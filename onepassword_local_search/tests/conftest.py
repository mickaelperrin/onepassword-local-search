"""Shared fixtures.

Replaces the previous conftest, which cleaned up `.*_cached` session files -- an
artefact of the OP_SESSION mechanism that no longer exists.
"""

from __future__ import annotations

import pytest

from onepassword_local_search.tests.factories.build_fixture_db import (
    FixtureManifest,
    FixtureSpec,
    build,
)


@pytest.fixture(scope="session")
def fixture_db(tmp_path_factory) -> FixtureManifest:
    """A synthetic 1Password 8 database, built once for the whole session.

    Session-scoped because building it generates several RSA-2048 keypairs, which
    is the only slow part of the suite.
    """
    path = tmp_path_factory.mktemp("op-local") / "1password.sqlite"
    return build(FixtureSpec(), path)
