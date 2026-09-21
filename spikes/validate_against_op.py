#!/usr/bin/env python3
"""Compare what we decrypt locally against what `op` returns, on the real database.

This is the acceptance check for the rewrite: every layer below has been proved
against a synthetic fixture, which can only ever show the code agrees with itself.
Here the answer comes from 1Password's own CLI.

Values are never printed and never compared directly -- only SHA-256 digests are,
so a mismatch says "these differ" without putting either secret on screen or in a
transcript.

Each `op item get` may cost an authorisation prompt, so the sample is small by
default. Raise it with --sample once you trust it.
"""

from __future__ import annotations

import argparse
import hashlib
import random
import subprocess
import sys
import time
from getpass import getpass

from onepassword_local_search.models.Item import Item
from onepassword_local_search.services.AccountService import AccountService
from onepassword_local_search.services.ConfigFileService import ConfigFileService
from onepassword_local_search.services.StorageService import StorageService

FIELD = "password"


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def op_value(item_uuid: str, account: str, field: str) -> tuple[str | None, str | None]:
    try:
        completed = subprocess.run(
            ["op", "item", "get", item_uuid, "--account", account, "--fields", field],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return None, str(exc)
    if completed.returncode != 0:
        return None, completed.stderr.strip().splitlines()[-1] if completed.stderr else "op failed"
    return completed.stdout.strip(), None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=int, default=10, help="items to compare (default 10)")
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()

    storage = StorageService()
    storage.assert_schema()
    config = ConfigFileService()
    accounts = AccountService(storage, config, password_provider=lambda email: getpass(f"Master password for {email}: "))

    print("Unlocking...")
    started = time.perf_counter()
    results = accounts.unlock_interactively()
    elapsed = time.perf_counter() - started
    for result in results:
        mark = "ok  " if result.ok else "FAIL"
        detail = "" if result.ok else f"  ({result.status}: {result.detail})"
        vaults = f"{result.vaults_opened} vaults" + (
            f", {len(result.vaults_skipped)} skipped" if result.vaults_skipped else ""
        )
        print(f"  {mark} {result.email:<34} {vaults}{detail}")
    if not any(r.ok for r in results):
        print("nothing unlocked", file=sys.stderr)
        return 2
    print(f"  unlocked in {elapsed:.2f}s (includes typing)")

    # `op --account` wants a shorthand, a URL or a user UUID -- an e-mail address
    # is rejected with "found no accounts for filter". Measured the hard way.
    handles = {}
    for result in results:
        if not result.ok:
            continue
        try:
            handles[result.account_uuid] = config.get_shorthand_from_account_uuid(
                result.account_uuid
            )
        except Exception:
            handles[result.account_uuid] = result.account_uuid

    print("\nListing (overviews only, no secret touched)...")
    started = time.perf_counter()
    rows = [
        row
        for row in storage.iter_items(account_uuids=accounts.unlocked_accounts)
        if accounts.can_decrypt(Item(row))
    ]
    listed = []
    for row in rows:
        item = Item(row)
        accounts.get_decryptor(item.vaultId).decrypt_item(item, part="overview")
        listed.append(item)
    elapsed = time.perf_counter() - started
    titled = [i for i in listed if i.overview.get("title")]
    print(f"  {len(listed)} readable items, {len(titled)} titled, in {elapsed:.2f}s")

    rng = random.Random(args.seed)
    sample = rng.sample(titled, min(args.sample, len(titled)))

    print(f"\nComparing {len(sample)} items against `op` (each may prompt)...")
    agreed = skipped = disagreed = 0
    local_times = []
    for item in sample:
        started = time.perf_counter()
        accounts.get_decryptor(item.vaultId).decrypt_item(item, part="details")
        mine = item.get(FIELD, strict=False)
        local_times.append(time.perf_counter() - started)

        theirs, error = op_value(item.uuid, handles[item.accountUuid], FIELD)
        title = (item.overview.get("title") or "")[:38]
        if error is not None:
            print(f"  skip {item.uuid}  {title:<40} op: {error[:50]}")
            skipped += 1
        elif not mine and not theirs:
            print(f"  skip {item.uuid}  {title:<40} no {FIELD} on either side")
            skipped += 1
        elif digest(mine) == digest(theirs):
            print(f"  ok   {item.uuid}  {title:<40} sha={digest(mine)}")
            agreed += 1
        else:
            print(f"  DIFF {item.uuid}  {title:<40} local={digest(mine)} op={digest(theirs)}")
            disagreed += 1

    if local_times:
        median = sorted(local_times)[len(local_times) // 2]
        print(f"\nLocal decryption of one secret: {median * 1000:.2f} ms median")
    print(f"agreed={agreed} disagreed={disagreed} skipped={skipped}")

    accounts.lock()
    storage.close()
    return 1 if disagreed else 0


if __name__ == "__main__":
    sys.exit(main())
