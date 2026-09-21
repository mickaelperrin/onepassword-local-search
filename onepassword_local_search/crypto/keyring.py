"""A keyring indexed by `kid`, and the walk that fills it.

Every encrypted value 1Password stores names the key that opens it, in its `kid`,
and names the algorithm, in its `enc`. So rather than hard-wiring the hierarchy --
account key, then vault key, then item -- decryption is a lookup: find the key
called `kid`, dispatch on `enc`. That is what makes rotated keysets and vaults
shared through a group work without special cases, where the previous version of
this tool raised an exception and stopped.

Two facts were measured on the live database rather than assumed, and both shape
this module:

`enc_vault_key.kid` equals the keyset's `key_name` and its `encPriKey.kid`. A
keyset has one identity, and both its symmetric key and its RSA private key
answer to it -- so one `kid` can carry two kinds of key material, and `enc` is
what picks between them.

The eight chained keysets wrap their `encSymKey` with **RSA-OAEP**, not AES-GCM;
only the two root keysets use AES-GCM, under the MUK. Chained keysets are
therefore unwrapped with another keyset's RSA private key. Dispatching on `enc`
handles this; assuming a symmetric parent would not have.

Resolution is a fixed point rather than an ordered walk, because nothing in the
database says which keyset wraps which. Keysets whose `kid` never becomes
available -- a vault shared with a group we are not in, say -- are counted and
skipped, never fatal.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from onepassword_local_search.crypto.primitives import (
    aes_gcm_decrypt,
    b64u_decode,
    rsa_oaep_decrypt,
    rsa_private_key_from_jwk,
    wipe,
)

ENC_AES_GCM = "A256GCM"
ENC_RSA_OAEP = "RSA-OAEP"

#: The kid the Master Unlock Key answers to. Root keysets name it in encSymKey.kid.
MASTER_KID = "mp"


class KeyringError(Exception):
    """Base class for keyring failures."""


class UnknownKeyError(KeyringError):
    """The value names a key the keyring does not hold."""

    def __init__(self, kid: str) -> None:
        super().__init__(f"no key registered under kid {kid!r}")
        self.kid = kid


class UnsupportedEncryptionError(KeyringError):
    """The value names an algorithm this version does not implement."""


@dataclass
class KeyEntry:
    """What a single `kid` can open. Both halves may be present."""

    aes: bytearray | None = None
    rsa: RSAPrivateKey | None = None


@dataclass
class Keyring:
    """Key material for one account, addressed by `kid`."""

    _keys: dict[str, KeyEntry] = field(default_factory=dict)
    #: Human-facing names (`vault:<uuid>`) pointing at a real kid.
    _aliases: dict[str, str] = field(default_factory=dict)
    #: kids that were needed but never became available, for reporting.
    unresolved: set[str] = field(default_factory=set)

    def add_aes(self, kid: str, key: bytes | bytearray) -> None:
        self._keys.setdefault(kid, KeyEntry()).aes = bytearray(key)

    def add_rsa(self, kid: str, key: RSAPrivateKey) -> None:
        self._keys.setdefault(kid, KeyEntry()).rsa = key

    def alias(self, name: str, kid: str) -> None:
        self._aliases[name] = kid

    def resolve(self, name: str) -> str:
        return self._aliases.get(name, name)

    def has(self, kid: str | None) -> bool:
        if kid is None:
            return False
        return self.resolve(kid) in self._keys

    def __len__(self) -> int:
        return len(self._keys)

    def decrypt(self, value: dict) -> bytes:
        """Open one encrypted value, choosing the key by `kid` and the algorithm by `enc`."""
        kid = self.resolve(value.get("kid", ""))
        entry = self._keys.get(kid)
        if entry is None:
            raise UnknownKeyError(kid)

        enc = value.get("enc")
        if enc == ENC_AES_GCM:
            if entry.aes is None:
                raise UnknownKeyError(kid)
            return aes_gcm_decrypt(
                key=bytes(entry.aes),
                iv=b64u_decode(value["iv"]),
                ciphertext=b64u_decode(value["data"]),
            )
        if enc == ENC_RSA_OAEP:
            if entry.rsa is None:
                raise UnknownKeyError(kid)
            return rsa_oaep_decrypt(entry.rsa, b64u_decode(value["data"]))
        raise UnsupportedEncryptionError(f"unsupported encryption {enc!r} for kid {kid!r}")

    def decrypt_json(self, value: dict) -> dict:
        return json.loads(self.decrypt(value))

    def wipe(self) -> None:
        """Erase symmetric key material and drop every reference."""
        for entry in self._keys.values():
            if entry.aes is not None:
                wipe(entry.aes)
            entry.rsa = None
        self._keys.clear()
        self._aliases.clear()


def _register_jwk(ring: Keyring, jwk: dict) -> str:
    """Register a decrypted JWK under the kid it declares. Returns that kid."""
    kid = jwk["kid"]
    if jwk.get("kty") == "oct":
        ring.add_aes(kid, b64u_decode(jwk["k"]))
    else:
        ring.add_rsa(kid, rsa_private_key_from_jwk(jwk))
    return kid


def build_keyring(muk: bytes | bytearray, keysets: Iterable[dict]) -> Keyring:
    """Unwrap an account's keysets, starting from the Master Unlock Key.

    `keysets` are the decoded `objects_associated` rows of type 36, each carrying
    `key_name`, `encSymKey` and `encPriKey`.

    The loop is a fixed point: on every pass it opens whatever has become
    openable, and stops when a pass achieves nothing. Ordering is not available
    from the data, and a wrong guess would leave rotated keysets shut.
    """
    ring = Keyring()
    ring.add_aes(MASTER_KID, muk)

    pending = list(keysets)
    while pending:
        progressed = False
        for keyset in list(pending):
            sym = keyset.get("encSymKey")
            if not sym or not ring.has(sym.get("kid")):
                continue

            sym_kid = _register_jwk(ring, ring.decrypt_json(sym))

            # The keyset's own name is how vault keys address it, and it is the
            # same identity as the symmetric key -- measured, not assumed.
            key_name = keyset.get("key_name")
            if key_name and key_name != sym_kid:
                ring.alias(key_name, sym_kid)

            pri = keyset.get("encPriKey")
            if pri and ring.has(pri.get("kid")):
                _register_jwk(ring, ring.decrypt_json(pri))

            pending.remove(keyset)
            progressed = True

        if not progressed:
            ring.unresolved.update(
                ks.get("key_name", "?") for ks in pending
            )
            break

    return ring


def load_vault_keys(ring: Keyring, vaults: Iterable[dict]) -> tuple[int, list[str]]:
    """Unwrap each vault key into the ring, aliased as `vault:<uuid>`.

    Returns how many opened and which vaults were skipped. A vault whose `kid` is
    unknown is one we have no access to -- shared with a group we are not in, or
    of a type this account cannot read. That is a normal state of affairs, not an
    error: version 1.x treated it as fatal and that is why `list` used to die on
    accounts with such vaults.
    """
    opened = 0
    skipped: list[str] = []
    for vault in vaults:
        vault_uuid = vault.get("vault_uuid") or vault.get("uuid") or "?"
        enc = vault.get("enc_vault_key")
        if not enc:
            skipped.append(vault_uuid)
            continue
        try:
            jwk = ring.decrypt_json(enc)
        except (UnknownKeyError, UnsupportedEncryptionError, InvalidTag, ValueError):
            skipped.append(vault_uuid)
            continue
        kid = _register_jwk(ring, jwk)
        ring.alias(f"vault:{vault_uuid}", kid)
        opened += 1
    return opened, skipped
