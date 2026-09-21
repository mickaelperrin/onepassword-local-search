"""A single 1Password item, encrypted then decrypted in place.

The constructor takes a row from `StorageService`, whose shape changed with the
1Password 8.12 schema: `item_uuid` and `vault_uuid` instead of `uuid`, `id` and
`vault_id`, and `overview` / `details` arriving as JWE dicts rather than as JSON
strings to be wrapped in `Cipher`.

`get()` and the attributes it reads are deliberately unchanged: `onepassword-tools`
imports this class directly and calls `get()` on it, so the field-resolution
behaviour is a contract, not an implementation detail.
"""

from __future__ import annotations

from json import dumps as json_dumps

from onepassword_local_search.exceptions.ManagedException import ManagedException

#: The section title 1Password gives a one-time password field.
TOTP_SECTION_FIELD = "One-time password"


class Item:
    uuid: str
    vaultId: str
    accountUuid: str
    categoryUuid: str | None
    isFavorite: bool
    encryptedOverview: dict
    encryptedDetails: dict
    overview: dict
    details: dict

    def __init__(self, row: dict) -> None:
        self.uuid = row["item_uuid"]
        self.vaultId = row["vault_uuid"]
        self.accountUuid = row.get("account_uuid")
        # Both live in the row's plaintext payload rather than in the encrypted
        # overview, so they are available before anything is decrypted.
        self.categoryUuid = row.get("category_uuid")
        self.isFavorite = bool(row.get("is_favorite"))
        self.encryptedOverview = row.get("overview")
        self.encryptedDetails = row.get("details")
        self.overview = {}
        self.details = {}

    # -- field resolution ----------------------------------------------------

    def _sections(self) -> list:
        """Sections, or an empty list.

        The previous version iterated `self.details.get('sections')` directly, so
        an item without sections raised `TypeError: 'NoneType' is not iterable`
        from inside `get_totp`.
        """
        return self.details.get("sections") or []

    def _search_recursive_in_sections(self, field):
        for section in self._sections():
            for f in section.get("fields") or []:
                if (f.get("t") == field or f.get("n") == field) and "v" in f:
                    return f["v"]
        return None

    def _search_recursive_in_section(self, section_name, field):
        for section in self._sections():
            if section.get("title") != section_name:
                continue
            for f in section.get("fields") or []:
                if (f.get("t") == field or f.get("n") == field) and "v" in f:
                    return f["v"]
        return None

    def _get_details_field(self, field):
        for f in self.details.get("fields") or []:
            if f.get("name") == field:
                return f.get("value")
        return None

    def get(self, field=None, strict=True, output=True):
        if field is None:
            return self.output(self, output)

        path = field.split(";;")
        out = None

        if field == "totp":
            out = self.get_totp()
        elif field in ("title", "url"):
            out = self.overview.get(field)
        elif field in ("username", "password"):
            out = self.details.get(field)
            if out is None:
                out = self._get_details_field(field)
        elif field == "notesPlain":
            out = self.details.get(field)
        elif hasattr(self, field):
            out = getattr(self, field)
        elif len(path) > 1:
            out = self._search_recursive_in_section(path[0], path[1])

        if out is None:
            out = self._search_recursive_in_sections(field)

        if out is None:
            if strict:
                raise ManagedException(f"Unable to find field {field} of item {self.uuid}")
            return ""

        return self.output(out)

    def output(self, content, output=True):
        if not output:
            return content
        if isinstance(content, (str, int)):
            return content
        if isinstance(content, Item):
            # Serialising the item must never carry the ciphertext alongside the
            # plaintext: it doubles what a caller can accidentally print.
            return json_dumps(
                {
                    "uuid": content.uuid,
                    "vaultId": content.vaultId,
                    "accountUuid": content.accountUuid,
                    "overview": content.overview,
                    "details": content.details,
                }
            )
        return json_dumps(content)

    def get_totp(self):
        import pyotp

        token = self._search_recursive_in_sections(TOTP_SECTION_FIELD)
        if not token:
            raise ManagedException(
                f'Item {self.uuid} doesn\'t seem to have a field untitled "{TOTP_SECTION_FIELD}"'
            )
        return pyotp.TOTP(token.replace(" ", "")).now()

    def __repr__(self) -> str:
        # Never render overview or details: this object holds passwords once
        # decrypted, and a repr lands in tracebacks and logs.
        state = "decrypted" if self.details else "encrypted"
        return f"<Item {self.uuid} vault={self.vaultId} {state}>"
