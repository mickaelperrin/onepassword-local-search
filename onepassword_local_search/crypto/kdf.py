"""Two-Secret Key Derivation: recompute the Master Unlock Key.

The MUK is the root of 1Password's key hierarchy and the one thing never written
to disk -- it lives only in the app's memory while unlocked. Since `op` 2.x
stopped exporting OP_SESSION_*, stealing it is no longer possible, so this module
recomputes it the way 1Password itself does when a master password is typed:

    salt = HKDF-SHA256(ikm=b64url(p2s), salt=email, info=alg, L=32)
    k1   = PBKDF2-HMAC-SHA256(NFKD(master password), salt, p2c, 32)
    k2   = HKDF-SHA256(ikm=secret key data, salt=account id, info=version, L=32)
    MUK  = k1 XOR k2

Neither secret alone is enough, which is the point of the scheme: the master
password is memorable and therefore guessable, the Secret Key is high-entropy but
stored on the device. `p2c`, `p2s` and `alg` come from the account's root keyset
in the local database and are not secrets.

The encodings below are not guesses. The white paper fixes the shape but leaves
several details unstated, so `spikes/spike_2skd.py` swept the plausible
combinations against the real database; these are the ones that authenticate.
That spike is kept, because it turns a future encoding change into a five-second
answer instead of a blind hunt.

This module is deliberately free of I/O and of any other project import, so it can
be tested against RFC 5869 and RFC 6070 vectors rather than only against a live
database -- otherwise the only available check would be circular.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from onepassword_local_search.crypto.primitives import b64u_decode, xor_bytes

#: The only KDF 1Password uses for the root keyset today. If this ever changes --
#: to Argon2, say -- we want a named error, not an authentication failure three
#: layers down that looks like a wrong password.
PBES2_ALG = "PBES2g-HS256"

DERIVED_KEY_BYTES = 32
SECRET_KEY_LENGTH = 34  # "A3" + 6-character account id + 26 characters of data

#: `p2c` is read from a file 1Password owns. Bounds keep a corrupted or tampered
#: database from either weakening the derivation or hanging the daemon on a
#: billion iterations.
MIN_ITERATIONS = 10_000
MAX_ITERATIONS = 10_000_000


class KdfError(ValueError):
    """Base class for everything this module refuses to do."""


class MalformedSecretKeyError(KdfError):
    """The Secret Key is not in the expected A3 format."""


class UnsupportedKdfError(KdfError):
    """The keyset asks for a derivation this version does not implement."""


@dataclass(frozen=True)
class SecretKey:
    """A Secret Key, split the way the derivation consumes it.

    `A3-XXXXXX-YYYYY-YYYYY-YYYYY-YYYYY-YYYYY` becomes version `A3`, account id
    `XXXXXX`, and 26 characters of key data.
    """

    version: str
    account_id: str
    data: str

    @classmethod
    def parse(cls, raw: str) -> "SecretKey":
        """Accept the key as pasted, hyphens, spaces and casing included."""
        compact = raw.upper().replace("-", "").replace(" ", "").strip()
        if len(compact) != SECRET_KEY_LENGTH:
            raise MalformedSecretKeyError(
                f"expected {SECRET_KEY_LENGTH} characters once hyphens are removed, "
                f"got {len(compact)}"
            )
        if not compact.startswith("A3"):
            raise MalformedSecretKeyError("expected an A3-format Secret Key")
        return cls(version=compact[:2], account_id=compact[2:8], data=compact[8:])

    def __repr__(self) -> str:
        # A traceback or a log line must never carry this value.
        return "<SecretKey A3-XXXXXX-...>"


@dataclass(frozen=True)
class Pbes2Params:
    """The non-secret derivation parameters carried by an encrypted keyset."""

    alg: str
    iterations: int
    salt: str  # base64url, exactly as stored

    @classmethod
    def from_jwe_header(cls, header: dict) -> "Pbes2Params":
        alg = header.get("alg")
        if alg != PBES2_ALG:
            raise UnsupportedKdfError(
                f"unsupported key derivation algorithm {alg!r}; this version implements "
                f"{PBES2_ALG} only"
            )
        iterations = header.get("p2c")
        if not isinstance(iterations, int) or isinstance(iterations, bool):
            raise UnsupportedKdfError(f"iteration count is not an integer: {iterations!r}")
        if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
            raise UnsupportedKdfError(
                f"iteration count {iterations} outside the accepted range "
                f"[{MIN_ITERATIONS}, {MAX_ITERATIONS}]"
            )
        salt = header.get("p2s")
        if not isinstance(salt, str) or not salt:
            raise UnsupportedKdfError("the keyset carries no derivation salt")
        return cls(alg=alg, iterations=iterations, salt=salt)


def normalize_email(email: str) -> bytes:
    """Trim and lowercase, then UTF-8. Established by the spike."""
    return email.strip().lower().encode("utf-8")


def normalize_password(password: str) -> bytes:
    """NFKD, then UTF-8.

    No stripping: a leading or trailing space in a master password is part of it,
    and silently removing one would make a correct password fail.
    """
    return unicodedata.normalize("NFKD", password).encode("utf-8")


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = DERIVED_KEY_BYTES) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def derive_salt(params: Pbes2Params, email: str) -> bytes:
    """Stretch the stored salt with the account's e-mail address.

    Binding the salt to the e-mail is what stops one account's precomputation from
    helping against another's.
    """
    return _hkdf(
        ikm=b64u_decode(params.salt),
        salt=normalize_email(email),
        info=params.alg.encode("ascii"),
    )


def derive_k1(password: str, salt: bytes, iterations: int) -> bytes:
    """The slow half: the master password stretched against the derived salt."""
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=DERIVED_KEY_BYTES,
        salt=salt,
        iterations=iterations,
    ).derive(normalize_password(password))


def derive_k2(secret_key: SecretKey) -> bytes:
    """The fast half: the Secret Key expanded to the same width.

    The key data goes in as the ASCII of its characters, not base32-decoded --
    one of the details the white paper leaves unstated and the spike settled.
    """
    return _hkdf(
        ikm=secret_key.data.encode("ascii"),
        salt=secret_key.account_id.encode("ascii"),
        info=secret_key.version.encode("ascii"),
    )


def derive_muk(password: str, secret_key: SecretKey, email: str, params: Pbes2Params) -> bytearray:
    """Recompute the Master Unlock Key.

    Returns a mutable buffer so the caller can erase it on lock. Nothing here
    checks the result: the caller proves it by decrypting the account's
    `encSymKey`, and a wrong MUK fails that AES-GCM tag.

    The two halves are not erased, and pretending otherwise would be worse than
    saying so: `derive()` hands back immutable `bytes`, which cannot be
    overwritten in place. They become garbage on return. This is the same limit
    `primitives.wipe` documents -- what bounds exposure here is the daemon never
    holding item details in the clear, not an erasure Python cannot perform.
    """
    salt = derive_salt(params, email)
    k1 = derive_k1(password, salt, params.iterations)
    k2 = derive_k2(secret_key)
    return bytearray(xor_bytes(k1, k2))
