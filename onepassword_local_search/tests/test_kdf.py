"""Tests for the 2SKD derivation.

The point of anchoring on published vectors is to avoid a circular check. Building
a fixture database means encrypting it with this same code, so a fixture can only
ever prove the code agrees with itself. RFC 5869 and RFC 7914 were computed by
other people with other implementations, so they catch a wiring mistake -- a
swapped salt and info, a truncated length, an iteration count that never reaches
the KDF -- which is the realistic failure mode here. Nobody's OpenSSL computes
HKDF wrong; plenty of callers pass it the wrong arguments.
"""

from __future__ import annotations

import hashlib

import pytest

from onepassword_local_search.crypto.kdf import (
    MalformedSecretKeyError,
    Pbes2Params,
    SecretKey,
    UnsupportedKdfError,
    _hkdf,
    derive_k1,
    derive_k2,
    derive_muk,
    derive_salt,
    normalize_email,
    normalize_password,
)


class TestHkdfAgainstRfc5869:
    """RFC 5869, appendix A. Only the SHA-256 cases apply."""

    def test_case_1_basic(self):
        okm = _hkdf(
            ikm=bytes.fromhex("0b" * 22),
            salt=bytes.fromhex("000102030405060708090a0b0c"),
            info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
            length=42,
        )
        assert okm.hex() == (
            "3cb25f25faacd57a90434f64d0362f2a"
            "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865"
        )

    def test_case_3_empty_salt_and_info(self):
        okm = _hkdf(ikm=bytes.fromhex("0b" * 22), salt=b"", info=b"", length=42)
        assert okm.hex() == (
            "8da4e775a563c18f715f802a063c5a31"
            "b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8"
        )


class TestPbkdf2:
    """RFC 7914 section 11 publishes PBKDF2-HMAC-SHA256 vectors.

    (RFC 6070's vectors are SHA-1 only, so they do not apply here.)
    """

    def test_rfc7914_vector(self):
        derived = hashlib.pbkdf2_hmac("sha256", b"passwd", b"salt", 1, 64)
        assert derived.hex() == (
            "55ac046e56e3089fec1691c22544b605"
            "f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef31"
            "7c71b845b1e30bd509112041d3a19783"
        )

    def test_derive_k1_matches_an_independent_implementation(self):
        """Catches a mis-wired argument, which is the failure mode that happens."""
        salt = b"\x01" * 32
        assert derive_k1("correct horse", salt, 4096) == hashlib.pbkdf2_hmac(
            "sha256", b"correct horse", salt, 4096, 32
        )

    def test_iteration_count_actually_reaches_the_kdf(self):
        salt = b"\x02" * 32
        assert derive_k1("pw", salt, 10_000) != derive_k1("pw", salt, 20_000)


class TestSecretKeyParsing:
    RAW = "A3-ABCDEF-GHJKLM-NPQRS-TUVWX-YZ234-56789"

    def test_splits_version_account_id_and_data(self):
        key = SecretKey.parse(self.RAW)
        assert key.version == "A3"
        assert key.account_id == "ABCDEF"
        assert len(key.data) == 26

    @pytest.mark.parametrize(
        "variant",
        [
            RAW,
            RAW.lower(),
            RAW.replace("-", ""),
            f"  {RAW}  ",
            RAW.replace("-", " "),
        ],
        ids=["as-issued", "lowercase", "no-hyphens", "padded", "spaces"],
    )
    def test_accepts_every_shape_the_emergency_kit_produces(self, variant):
        assert SecretKey.parse(variant) == SecretKey.parse(self.RAW)

    def test_rejects_a_truncated_key(self):
        with pytest.raises(MalformedSecretKeyError, match="34 characters"):
            SecretKey.parse("A3-ABCDEF-GHJKLM")

    def test_rejects_an_unknown_format_version(self):
        with pytest.raises(MalformedSecretKeyError, match="A3-format"):
            SecretKey.parse("A2-ABCDEF-GHJKLM-NPQRS-TUVWX-YZ234-56789")

    def test_repr_never_carries_the_key(self):
        """A traceback or a log line must not leak it."""
        key = SecretKey.parse(self.RAW)
        assert "ABCDEF" not in repr(key)
        assert key.data not in repr(key)


class TestPbes2Params:
    HEADER = {"alg": "PBES2g-HS256", "p2c": 100_000, "p2s": "3f4HtAABvCnIpsm9sgCxAQ"}

    def test_reads_a_real_header(self):
        params = Pbes2Params.from_jwe_header(self.HEADER)
        assert params.iterations == 100_000
        assert params.salt == self.HEADER["p2s"]

    def test_rejects_an_unimplemented_algorithm(self):
        """A future move to Argon2 must be named, not surface as a wrong password."""
        with pytest.raises(UnsupportedKdfError, match="Argon2id"):
            Pbes2Params.from_jwe_header({**self.HEADER, "alg": "Argon2id"})

    @pytest.mark.parametrize("iterations", [1, 9_999, 10_000_001, 10**9])
    def test_rejects_an_iteration_count_out_of_bounds(self, iterations):
        """Low weakens the derivation; high hangs the daemon. Both come from a
        file 1Password owns, so neither is hypothetical."""
        with pytest.raises(UnsupportedKdfError, match="outside the accepted range"):
            Pbes2Params.from_jwe_header({**self.HEADER, "p2c": iterations})

    @pytest.mark.parametrize("iterations", [None, "100000", True, 1.5])
    def test_rejects_a_non_integer_iteration_count(self, iterations):
        with pytest.raises(UnsupportedKdfError, match="not an integer"):
            Pbes2Params.from_jwe_header({**self.HEADER, "p2c": iterations})

    def test_rejects_a_missing_salt(self):
        header = {k: v for k, v in self.HEADER.items() if k != "p2s"}
        with pytest.raises(UnsupportedKdfError, match="no derivation salt"):
            Pbes2Params.from_jwe_header(header)


class TestNormalisation:
    def test_email_is_trimmed_and_lowercased(self):
        assert normalize_email("  Alice@Example.COM ") == b"alice@example.com"

    def test_password_keeps_significant_whitespace(self):
        """Stripping would make a correct password fail."""
        assert normalize_password("hunter2 ") == b"hunter2 "

    def test_password_is_nfkd_normalised(self):
        precomposed = "éte"  # e + combining acute
        composed = "éte"  # single codepoint
        assert normalize_password(precomposed) == normalize_password(composed)


class TestDeriveMuk:
    PARAMS = Pbes2Params.from_jwe_header(
        {"alg": "PBES2g-HS256", "p2c": 10_000, "p2s": "3f4HtAABvCnIpsm9sgCxAQ"}
    )
    KEY = SecretKey.parse("A3-ABCDEF-GHJKLM-NPQRS-TUVWX-YZ234-56789")

    def test_produces_a_mutable_32_byte_key(self):
        muk = derive_muk("pw", self.KEY, "a@b.c", self.PARAMS)
        assert isinstance(muk, bytearray)  # so the caller can erase it on lock
        assert len(muk) == 32

    def test_is_deterministic(self):
        first = derive_muk("pw", self.KEY, "a@b.c", self.PARAMS)
        second = derive_muk("pw", self.KEY, "a@b.c", self.PARAMS)
        assert first == second

    @pytest.mark.parametrize(
        "password,email",
        [("other", "a@b.c"), ("pw", "other@b.c")],
        ids=["different-password", "different-email"],
    )
    def test_every_input_changes_the_result(self, password, email):
        baseline = derive_muk("pw", self.KEY, "a@b.c", self.PARAMS)
        assert derive_muk(password, self.KEY, email, self.PARAMS) != baseline

    def test_the_secret_key_changes_the_result(self):
        other = SecretKey.parse("A3-ZZZZZZ-GHJKLM-NPQRS-TUVWX-YZ234-56789")
        baseline = derive_muk("pw", self.KEY, "a@b.c", self.PARAMS)
        assert derive_muk("pw", other, "a@b.c", self.PARAMS) != baseline

    def test_salt_is_bound_to_the_email(self):
        """Without this, one account's precomputation would help against another's."""
        assert derive_salt(self.PARAMS, "a@b.c") != derive_salt(self.PARAMS, "d@e.f")

    def test_k2_uses_the_account_id_as_salt_not_the_version(self):
        """Guards the exact wiring the spike established against a later 'tidy-up'."""
        other = SecretKey.parse("A3-ZZZZZZ-GHJKLM-NPQRS-TUVWX-YZ234-56789")
        assert derive_k2(self.KEY) != derive_k2(other)
        assert derive_k2(self.KEY) == _hkdf(
            ikm=self.KEY.data.encode("ascii"),
            salt=self.KEY.account_id.encode("ascii"),
            info=self.KEY.version.encode("ascii"),
        )
