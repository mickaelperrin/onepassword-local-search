"""Low-level cryptographic operations, as 1Password uses them.

Successor to `lib/optestlib.py`, which came from David Schuetz's and Joël
Franusic's original reverse-engineering work:
    https://github.com/dschuetz/1password
    https://github.com/jpf/okta-jwks-to-pem

Four things changed in the move, beyond removing the dead `OP_SESSION_*` helpers:

`get_binary_from_string` used to try hex before base64, falling through on a bare
`except`. A base64url payload made only of [0-9a-f] with an even length decodes
cleanly as hex and silently yields the wrong bytes -- a corruption that surfaces
later as an unrelated authentication failure. Every value 1Password stores is
base64url, so that is the only decoder here.

`opb64d` passed `altchars='-_'` as a str, which `b64decode` rejects in Python 3.
The bare `except` around it hid that, so the function only ever worked through
its fallbacks. `urlsafe_b64decode` with computed padding does the job directly.

`rsa_decrypt` serialised the private key to PEM and immediately parsed it back.
`RSAPrivateNumbers.private_key()` returns a usable key; the round trip cost about
1 ms per vault, 123 times per unlock, for nothing.

`default_backend()` has been a deprecated no-op since cryptography 3.1.
"""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey,
    RSAPrivateNumbers,
    RSAPublicNumbers,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

GCM_TAG_BYTES = 16


def b64u_decode(value: str | bytes) -> bytes:
    """Decode base64url as 1Password writes it: URL alphabet, padding optional."""
    if isinstance(value, str):
        value = value.encode("ascii")
    return base64.urlsafe_b64decode(value + b"=" * (-len(value) % 4))


def b64u_encode(value: bytes) -> str:
    """Encode base64url without padding, the way 1Password writes it."""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64u_int(value: str | bytes) -> int:
    """Decode a base64url big-endian integer, as JWK encodes RSA members."""
    return int.from_bytes(b64u_decode(value), "big")


def b64u_from_int(value: int) -> str:
    """Encode an integer as a base64url big-endian JWK member."""
    length = max(1, (value.bit_length() + 7) // 8)
    return b64u_encode(value.to_bytes(length, "big"))


def aes_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, aad: bytes | None = None) -> bytes:
    """Decrypt AES-GCM where the 16-byte tag is appended to the ciphertext.

    Raises `cryptography.exceptions.InvalidTag` when the key is wrong. Callers
    rely on that: it is the oracle that tells a bad master password from a good
    one, and a 128-bit one at that.
    """
    if len(ciphertext) < GCM_TAG_BYTES:
        raise ValueError("ciphertext is shorter than the GCM tag")
    return AESGCM(key).decrypt(iv, ciphertext, aad)


def rsa_private_key_from_jwk(jwk: dict) -> RSAPrivateKey:
    """Rebuild an RSA private key from its JWK representation."""
    public_numbers = RSAPublicNumbers(b64u_int(jwk["e"]), b64u_int(jwk["n"]))
    private_numbers = RSAPrivateNumbers(
        p=b64u_int(jwk["p"]),
        q=b64u_int(jwk["q"]),
        d=b64u_int(jwk["d"]),
        dmp1=b64u_int(jwk["dp"]),
        dmq1=b64u_int(jwk["dq"]),
        iqmp=b64u_int(jwk["qi"]),
        public_numbers=public_numbers,
    )
    return private_numbers.private_key()


def rsa_oaep_decrypt(private_key: RSAPrivateKey, ciphertext: bytes) -> bytes:
    """Unwrap a vault key.

    SHA-1 is not a lapse to be tidied up later: it is the digest 1Password chose
    for this envelope, so changing it breaks decryption. OAEP's use of SHA-1 does
    not depend on collision resistance, which is what SHA-1 lost.
    """
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR two equal-length byte strings."""
    if len(left) != len(right):
        raise ValueError("cannot XOR byte strings of different lengths")
    return bytes(a ^ b for a, b in zip(left, right))


def wipe(buffer: bytearray) -> None:
    """Overwrite key material in place.

    Best effort, and it is worth being plain about why: Python's bytes are
    immutable and copies multiply through base64 decoding, json parsing and the
    cryptography layer, so some of them are unreachable from here. What actually
    limits exposure is holding as little as possible for as long as possible --
    which is why item details are never decrypted until they are asked for.
    """
    for i in range(len(buffer)):
        buffer[i] = 0
