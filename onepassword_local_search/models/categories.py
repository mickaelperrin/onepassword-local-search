"""Mapping 1Password's numeric category ids onto the names `op` prints.

The Raycast extension branches on this name: `actionsForItem` only offers the
full set of copy actions to LOGIN, PASSWORD, SERVER and DATABASE, and falls back
to a single "Open in 1Password" for anything else -- without raising. So a wrong
or missing mapping does not fail loudly, it silently strips actions from items.
That is why `test_live_contract` asserts every category present in the real
database is known here: an unrecognised id has to surface as a failing test, not
as a quietly diminished menu.

Names are `op`'s own SCREAMING_SNAKE spelling, because that is what the
extension's `CategoryName` union expects.
"""

from __future__ import annotations

CATEGORY_NAMES: dict[str, str] = {
    "001": "LOGIN",
    "002": "CREDIT_CARD",
    "003": "SECURE_NOTE",
    "004": "IDENTITY",
    "005": "PASSWORD",
    "006": "DOCUMENT",
    "100": "SOFTWARE_LICENSE",
    "101": "BANK_ACCOUNT",
    "102": "DATABASE",
    "103": "DRIVER_LICENSE",
    "104": "OUTDOOR_LICENSE",
    "105": "MEMBERSHIP",
    "106": "PASSPORT",
    "107": "REWARD_PROGRAM",
    "108": "SOCIAL_SECURITY_NUMBER",
    "109": "WIRELESS_ROUTER",
    "110": "SERVER",
    "111": "EMAIL_ACCOUNT",
    "112": "API_CREDENTIAL",
    "113": "MEDICAL_RECORD",
    "114": "SSH_KEY",
    # Internal 1Password bookkeeping, not a user item. `op item list` does not
    # return it, so neither may we: an item we list that op does not is exactly
    # the "present only on the daemon side" divergence that would make the two
    # sources untrustworthy against each other.
    "910": "SYSTEM",
}

#: Categories that hold 1Password's own records rather than the user's.
SYSTEM_CATEGORY_UUIDS = frozenset({"910"})

UNKNOWN_CATEGORY = "UNKNOWN"


def category_name(category_uuid: str | None) -> str:
    if not category_uuid:
        return UNKNOWN_CATEGORY
    return CATEGORY_NAMES.get(str(category_uuid), UNKNOWN_CATEGORY)


def is_system_category(category_uuid: str | None) -> bool:
    return str(category_uuid) in SYSTEM_CATEGORY_UUIDS
