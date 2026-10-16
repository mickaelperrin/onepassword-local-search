# 1Password local search

> An **unofficial** tool that reads and decrypts the local 1Password 8 database,
> without going through the `op` CLI.

## Why

`op` is not slow because cryptography is slow. Measured on 1Password 8.12.36,
macOS 26, `op` 2.38.1:

| | `op` | `op-local` daemon |
| --- | --- | --- |
| Read one secret | 550 ms | **0.45 ms** |
| List every item | 450 ms (2793 items) | **20 ms** (5426 items) |
| After 10 minutes idle | 6.1 s **plus a Touch ID prompt** | ~1 s, Touch ID only |

The cost is process startup and authorisation round trips, not AES. Deriving a
key takes 24 ms; opening a secret takes under 2 ms. Keeping the keys resident
removes everything else.

## How it gets the keys

1Password's key hierarchy is rooted in the Master Unlock Key, which is never
written to disk -- it exists only in the app's memory while unlocked. Until
`op` 2.x, this tool scavenged it from a session file. That door is closed: no
`OP_SESSION_*` variable is exported any more.

So the MUK is **recomputed**, the way 1Password does when you type your password:

```
salt = HKDF-SHA256(ikm=b64url(p2s), salt=email, info=alg, L=32)
k1   = PBKDF2-HMAC-SHA256(NFKD(master password), salt, p2c, 32)
k2   = HKDF-SHA256(ikm=secret key data, salt=account id, info=version, L=32)
MUK  = k1 XOR k2
```

`p2c`, `p2s` and `alg` come from the account's root keyset in the local database
and are not secrets. The Secret Key is already in `~/.op/config` in the clear.
Only the master password has to be supplied, and only at unlock.

Nothing validates the result explicitly: a wrong password fails the AES-GCM
authentication tag on the account's `encSymKey`, which is a 128-bit proof and
free.

## Security model

The daemon reproduces 1Password's own policy, including the distinction it makes
between holding keys and being allowed to use them. Merging the two would mean
retyping a master password every ten minutes -- more friction than `op`, not less.

| State | Held | To leave it |
| --- | --- | --- |
| locked | nothing | master password **and** biometry |
| unauthorized | keys, in memory | biometry alone, about a second |
| authorized | keys, and serving | — |

Ten idle minutes, or waking from sleep, drop back to *unauthorized*. Twelve hours,
an explicit `op-local lock`, or stopping the daemon discard the keys entirely.

Both windows are configurable through `OP_LOCAL_IDLE_TTL` and `OP_LOCAL_HARD_TTL`,
in seconds. This is the honest lever if you are asked for your master password too
often: widening the window means a live process holds its keys longer, and nothing
is written down.

### Why the master password is not stored

It could be. A plain keychain item works from here -- but only a plain one: an
unbundled, ad-hoc-signed process has no keychain-access-group entitlement, so it
cannot own an item protected by Touch ID (`errSecMissingEntitlement`, measured).
The password would sit there readable, with no prompt, by anything running as you.

That is worse than it sounds, because of what is already on the disk. The Secret
Key is in `~/.op/config` in the clear -- that is how local derivation works at all.
1Password's design rests on its two secrets living in different places: the Secret
Key on the device, the password in your head. Putting both on the same disk turns
one file read into signing in to the account from anywhere -- changing the
password, adding devices, reading vaults that never synced here, locking you out.

The daemon's worst case today is the Master Unlock Key in the memory of a running
process: local decryption of already-synced data, gone at reboot. Those are not the
same failure, and the difference is the reason for the choice.

**Time alone bounds nothing.** An open window permits unlimited reads, so three
further controls apply:

- **Quota.** One authorisation is worth 25 secrets and 10 per minute. Exceeding
  it returns `quota_exceeded` *and* reverts to unauthorized, so a bulk read
  becomes a prompt storm rather than a silent drain.
- **Audit log.** Every secret served is recorded -- timestamp, item, client --
  and never its value.
- **Per-client authorisation.** Each enrolled client has its own window, quota
  and audit trail. Raycast authorising itself does not authorise a terminal.

Item *details*, where the passwords are, are decrypted one at a time on demand.
Only *overviews* -- titles, URLs, tags -- are held in memory, so a search never
puts thousands of passwords in the process.

### Surviving a restart

Keys in memory die with the process, so a reboot would cost every master password.
Instead, the key of each account whose password was **typed** is sealed to the
Secure Enclave: a CryptoKit key that never leaves the chip and cannot be used
without one of the fingers enrolled when it was made. After a restart, the first
request that finds the daemon locked opens the seal on a single Touch ID, and the
accounts reopen -- no master password, no ⌘U.

This needs no provisioning profile. The keychain does -- a biometric item requires
`keychain-access-groups` -- but the enclave is reached through CryptoKit, and what
it hands back is an opaque blob the daemon stores itself, next to the ciphertext.
A small Swift helper does the sealing. Run at login through the signed launcher
(see *Running at login*), it is built once by `daemon install`, signed with the same
certificate and kept inside `OpLocalDaemon.app`; the daemon checks its code-directory hash
before every use and refuses it if it changed. Started any other way, it is compiled on
first use into `~/.op-local`. Without `swiftc` nothing is sealed and a restart costs the
passwords, as before.

Three rules keep this from being weaker than what it replaces:

- **The cadence holds.** The seal dies with the hard limit (`--hard-ttl`), counted
  from the last typed password, not from the last restore; and `op-local lock`
  destroys it. The master password therefore still comes back on schedule.
- **Only what was typed is sealed.** An account opened through an unlock chain is
  reopened through it again.
- **Nothing fails silently.** A refused Touch ID, a fingerprint added or removed
  (which invalidates the enclave key) or a master password changed in 1Password
  all fall back to asking, and the next typed password seals again.

Any process of yours can read the sealed files and ask the enclave; that raises a
Touch ID prompt you can refuse -- the same exposure the daemon's own
re-authorisation has.

### What it does not protect against

Anyone who can read the daemon's memory gets the keys. Socket permissions (0600
in a 0700 directory) and client enrolment raise the bar from "open a unix socket"
to "run code as you, and extract an enrolled token"; pinning a client raises it to
"run code inside the pinned program". That is defence in depth, not a boundary.

Memory erasure is best effort. Python's `bytes` are immutable and copies multiply
through base64 decoding and JSON parsing, so some are unreachable. What actually
limits exposure is never holding item details in the clear.

## Install

```sh
python3.12 -m venv .venv
.venv/bin/pip install -e '.[biometrics]'
```

The `biometrics` extra is optional. Without it the daemon still runs; it asks for
the master password instead of a fingerprint, and `op-local status` says so.

## Use

```sh
op-local daemon run            # or: op-local daemon install, to run it at login
op-local unlock                # biometry, then one master password per account
op-local get <uuid> password
op-local list --format '{uuid}|{title}|{username}'
op-local status
op-local lock
```

Accounts are unlocked individually and are not assumed to share a master
password.

### Running at login

`op-local daemon install` writes a LaunchAgent (`fr.dkod.op-local`), loads it and
waits for the socket. The agent does not start Python directly: it starts a small
signed launcher, `~/Applications/OpLocalDaemon.app`, which runs the daemon.

Why: since macOS 27.0.1 a daemon started by launchd may not read the 1Password
database. It lives in another application's Group Container, which TCC protects, so the
daemon failed on every start with `authorization denied` in
`~/Library/Logs/op-local/daemon.log` (SQLite's wording for `Operation not permitted`),
while the same command run from a terminal worked: there, the terminal is the process TCC
holds responsible. The daemon needs **Full Disk Access**, granted to a stable identity.
The venv's interpreter is signed ad hoc and changes fingerprint with every rebuild, so the
agent starts a launcher signed with a real certificate instead. The launcher forks the
daemon and stays its parent, which makes it the responsible process TCC checks. It is
built from `op_local_runner.c` with `/usr/bin/clang` on `daemon install`, and only rebuilt
when its source, the interpreter, the signing identity or its signature changed.

**First install — grant Full Disk Access.** After `op-local daemon install`, open *System
Settings > Privacy & Security > Full Disk Access*, click **+**, add
`~/Applications/OpLocalDaemon.app` and enable it. launchd retries every 10 seconds, so the
daemon starts on its own once the grant is in place
(`launchctl kickstart -k gui/$(id -u)/fr.dkod.op-local` to skip the wait). A launcher
signed with a real certificate keeps the grant across rebuilds.

- **Signing identity**: the first codesigning certificate in your keychain among
  *Developer ID Application*, *Apple Development* and *Apple Distribution*. Override with
  `OP_LOCAL_SIGN_IDENTITY` (a name, a unique fragment of one, or a SHA-1; `-` forces ad
  hoc). With no certificate it falls back to ad hoc and says so: the Full Disk Access
  grant then has to be renewed after every rebuild.
- **Needs** the Command Line Tools (`xcode-select --install`) for `clang` and `swiftc`.
- **What it runs**: only `<this venv's python> -I -m onepassword_local_search daemon run`,
  fixed when it is compiled, with no arguments accepted. The environment is filtered too:
  only `HOME`, `TMPDIR`, `USER`, `LOGNAME`, the locale variables and the idle/hard TTL and
  log-level settings reach the daemon, `PATH` is fixed to the system directories, and
  Python runs isolated (`-I`, no `PYTHON*` variable honoured). Where the daemon keeps its
  files (`~/.op-local`, `~/Library/Application Support/op-local`, or whatever
  `OP_LOCAL_RUNTIME_DIR` / `OP_LOCAL_STATE_DIR` named when you ran `daemon install`) and
  which Secure Enclave helper it hands the unlock keys to are baked in too: setting those
  variables afterwards, through `launchctl setenv`, `open --env` or the plist, changes
  nothing. A launcher holding Full Disk Access that ran whatever it was handed would lend
  that access to any process of yours. Recreate the venv, or move a directory, and the next
  `daemon install` rebuilds it.
- **What it does not protect**: the interpreter and the code it imports stay writable by
  you (an editable install), so editing them runs the edit with Full Disk Access at the
  next start. Grant it knowingly. Nor does anything stop a process of yours from swapping
  a file between the moment it is checked and the moment it runs.
- **Stopping**: SIGTERM, SIGINT and SIGHUP reach the daemon (SIGHUP as SIGTERM), so a
  `launchctl bootout` still ends with `stopped, keys discarded` in the log.
- **Background item**: macOS lists the agent under *System Settings > General > Login
  Items & Extensions > Allow in the Background* as **OpLocalDaemon**, and may show a
  notification the first time. Leave it enabled. `daemon uninstall` removes the
  application; remove its Full Disk Access and background entries by hand if they linger.
- **`--no-runner`** starts the interpreter directly, as before. For diagnosis only: the
  daemon then cannot read the database under launchd.

### Clients

Anything connecting to the socket must be enrolled. The CLI enrols itself on
first run; other clients need a token:

```sh
op-local client enroll --name raycast   # shown once, store it in the client
op-local client pin --name raycast --preset raycast
op-local client list
op-local client revoke --name raycast
```

Enrolling a name that already exists is refused: it would retire the token that
client holds, silently on its side. `--replace` says that is what you want.

**Pinning** binds a token to the program it was issued to, so a process that has
read the token still cannot use it. It is checked by code signature, from the
connecting process's audit token rather than its pid. Raycast needs two
requirements, because its extensions do not run in `Raycast.app` but in a stock
Node.js that Raycast downloads: signed by the Node.js Foundation, which anyone can
download identically signed and run from a terminal. What the terminal copy lacks
is its parent, so the Raycast pin requires both an official Node.js *and* a parent
that is `Raycast.app`. The token is kept, so nothing has to be pasted again.

What a pin cannot say is *which* extension is speaking: every Raycast extension
shares that one backend process. The token, stored in the extension's own
preferences, which Raycast isolates per extension, is what tells them apart. The
CLI is not pinnable: an unbundled Python is only ad-hoc signed.

### One password for two accounts

When one account's master password is kept in the other's vault, typing the first
unlocks both:

```sh
op-local unlock-chain add --account you@work.example --from-item <uuid>
op-local unlock-chain list
```

Whoever holds the first password already holds the second, so this opens nothing
that was not already open. The stored password is read at unlock, audited without
its value, and never shown. Should it stop working -- changed in 1Password, item
not updated -- the account is asked for like any other.

### Fields

`get` resolves, in order: `title` and `url` from the overview; `username`,
`password` and `notesPlain` from the details; `section;;field` for a field in a
named section; then any field in any section. `totp` returns a live code from a
field titled `One-time password`.

### Custom uuids

1Password's uuid changes when an item moves between vaults. Add a `UUID` field to
the items you reference externally, run `op-local mapping update`, and `get`
accepts that value. `LASTPASS_ID` works the same way. The index lives in our own
database -- version 1.x wrote it inside 1Password's.

## Compatibility

| Release | Target |
| --- | --- |
| < 1.0.0 | 1Password 7 |
| 1.0.0 – 1.2.0 | 1Password 8, via an `op` session |
| ≥ 2.0.0 | 1Password 8.12, keys derived locally |

The database is opened read-only and is never written to. `op-local` still needs
`op` to be configured, but only to read the Secret Key out of `~/.op/config`.

## Troubleshooting

`op-local status` reports the state, which biometric route is in use, and how
much of the current authorisation is left.

If the schema changes under us, commands fail with a message naming the missing
table or column rather than an opaque SQL error. Run `pytest -m live` to check
the structural contract against your own database; it asserts shape only, never
a value.

## Tests

```sh
.venv/bin/pip install -e '.[dev,biometrics]'
pytest            # 150 tests against a synthetic database, no account needed
pytest -m live    # 14 structural checks against the real one
```

The fixture database is built from scratch by `tests/factories/`, so no real
secret is ever committed. The derivation is anchored on RFC 5869 and RFC 7914
vectors rather than only on that fixture, which could only prove the code agrees
with itself.

## Credits

The decryption chain was originally reverse-engineered by David Schuetz
([darthnull.org](https://darthnull.org/series/1password/)) and Joël Franusic.
