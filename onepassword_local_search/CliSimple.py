from sys import exit
from onepassword_local_search.exceptions.Hook import exception_handler
from onepassword_local_search.exceptions.ManagedException import ManagedException
from onepassword_local_search.exceptions.DaemonQuotaExceeded import DaemonQuotaExceeded
from onepassword_local_search.exceptions.DaemonRefused import DaemonRefused
from onepassword_local_search.OnePassword import OnePassword
from argparse import ArgumentParser, Namespace
import sys
sys.excepthook = exception_handler

#: sysexits.h EX_TEMPFAIL: the daemon refused on quota (per minute or per
#: authorisation). It also de-authorised the client: the next read needs a
#: Touch ID, and for the per-authorisation quota waiting alone does not help.
EX_TEMPFAIL = 75
#: The daemon refused the presence proof and no terminal could ask instead.
EX_NOPERM = 77


class CliSimple:

    onePassword: OnePassword
    args: Namespace
    command: str

    def __init__(self, *args):

        parser = ArgumentParser(prog='op-local', description='Performs get/list operations over the local 1Password database')
        parser.add_argument('--disable-session-caching', help='disable session caching. The session caching is required for multi accounts setups.', nargs='?', default=False,
                                const=True)
        subparsers = parser.add_subparsers(dest='command')

        action_get = subparsers.add_parser('get', help='retrieve a single field/object given a uuid')
        action_get.add_argument('uuid', help='uuid to fetch')
        action_get.add_argument('field', help='field to retrieve', nargs='?', default=None)
        action_get.add_argument('--use-custom-uuid', help='use custom UUID mapping', nargs='?', default=False, const=True)
        action_get.add_argument('--use-lastpass-uuid', help='use LastPass UUID mapping', nargs='?', default=False, const=True)

        action_list = subparsers.add_parser('list', help='list all available entries')
        action_list.add_argument('--format', help='custom format string')
        action_list.add_argument('--filter', help='filter over title entry', action='append')
        action_list.add_argument('--filter-operator', help='filter operator when multiple filters (default AND)', default='AND')
        action_list.add_argument('--output-encoding', help='encode values in one of the supported format: (json)', default=None)

        action_is_authenticated = subparsers.add_parser('is-authenticated', help='check if the daemon or this process holds unlocked keys')

        action_version = subparsers.add_parser('version')

        action_unlock = subparsers.add_parser('unlock', help='derive the keys and keep them in the daemon')
        action_lock = subparsers.add_parser('lock', help='discard the keys the daemon holds')
        action_status = subparsers.add_parser('status', help='what the daemon currently holds')
        action_status.add_argument('--json', action='store_true',
                                   help='print the daemon status as JSON (for scripts; no secret in it)')

        action_daemon = subparsers.add_parser('daemon', help='run or install the local daemon')
        action_daemon.add_argument('subcommand', choices=['run', 'install', 'uninstall', 'restart'])
        action_daemon.add_argument('--idle-ttl', type=float, default=None,
                                   help='seconds of inactivity before biometry is required again (default 600)')
        action_daemon.add_argument('--hard-ttl', type=float, default=None,
                                   help='seconds before the keys are discarded and the master password is required again (default 43200)')
        action_daemon.add_argument('--no-runner', action='store_true',
                                   help='install: start the interpreter directly instead of through the signed launcher (diagnosis only)')

        action_client = subparsers.add_parser('client', help='manage the clients allowed to connect')
        action_client.add_argument('subcommand', choices=['enroll', 'list', 'revoke', 'pin', 'unpin'])
        action_client.add_argument('--name', help='client name, e.g. raycast')
        action_client.add_argument('--replace', action='store_true',
                                   help='re-enrol an existing client: its current token stops working')
        action_client.add_argument('--preset', choices=['raycast'],
                                   help='pin: the program the client must connect from')

        action_chain = subparsers.add_parser('unlock-chain', help='unlock an account with a master password kept in another')
        action_chain.add_argument('subcommand', choices=['add', 'list', 'remove'])
        action_chain.add_argument('--account', help='the account to unlock this way, by e-mail or uuid')
        action_chain.add_argument('--from-item', help='uuid of the item that keeps its master password')
        action_chain.add_argument('--field', default='password', help='field of that item (default: password)')

        action_update_mapping = subparsers.add_parser('mapping', help='operations on uuid mapping')
        action_update_mapping.add_argument('subcommand', help='update or list', choices=['list', 'update'])
        action_update_mapping.add_argument('--use-lastpass-uuid', help='list using lastpass uuid', nargs='?', default=False, const=True)
        action_update_mapping.add_argument('--verbose', help='more verbose output', nargs='?', default=False, const=True)

        self.args = parser.parse_args(args[1:])

        # `--disable-session-caching` used to erase the copies this tool made of
        # `op`'s session files. There are no session files any more: keys are
        # derived from the master password, so there is nothing to cache and
        # nothing to clear. The flag is accepted and ignored so that existing
        # invocations keep working.

        if self.args.command is None:
            parser.print_help()

    def run(self):
        try:
            if self.args.command is None or self.args.command == 'version':
                return self.version()
            # These talk to the daemon, or manage it. None of them needs a
            # decryption stack of their own, and building one would prompt for a
            # master password the command has no use for.
            if self.args.command in ('unlock', 'lock', 'status', 'daemon', 'client', 'unlock-chain'):
                return getattr(self, self.args.command.replace('-', '_'))()
            custom_uuid_mapping = None
            if hasattr(self.args, 'use_custom_uuid') and self.args.use_custom_uuid:
                custom_uuid_mapping = 'UUID'
            elif hasattr(self.args, 'use_lastpass_uuid') and self.args.use_lastpass_uuid:
                custom_uuid_mapping = 'LASTPASS'
            self.onePassword = OnePassword(custom_uuid_mapping=custom_uuid_mapping, disable_session_caching=self.args.disable_session_caching)
            return getattr(self, self.args.command.replace('-', '_'))()
        except DaemonQuotaExceeded as e:
            # Before ManagedException, and with its own code: a script must be able
            # to tell "wait a minute" from "this secret cannot be read".
            print(f'op-local: quota exceeded: {e}', file=sys.stderr)
            sys.exit(EX_TEMPFAIL)
        except DaemonRefused as e:
            # The daemon wanted a presence proof and no terminal could take a
            # master password instead: "nobody approved this read", not "unreadable".
            print(f'op-local: daemon refused: {e}', file=sys.stderr)
            sys.exit(EX_NOPERM)
        except ManagedException as e:
            print(e.args[0], file=sys.stderr)
            sys.exit(1)
        except (BrokenPipeError, IOError):
            sys.stderr.close()
            pass

    def get(self):
        if self.args.use_custom_uuid:
            custom_uuid_mapping = 'UUID'
        elif self.args.use_lastpass_uuid:
            custom_uuid_mapping = 'LASTPASS'
        else:
            custom_uuid_mapping = None
        return self.onePassword.get(self.args.uuid, self.args.field, custom_uuid_mapping)

    def list(self):
        return self.onePassword.list(self.args.format, self.args.filter, self.args.filter_operator, result_encoding=self.args.output_encoding)

    def mapping(self):
        return self.onePassword.mapping(self.args.subcommand, self.args.use_lastpass_uuid, self.args.verbose)

    # -- daemon ------------------------------------------------------------

    def _client(self):
        from onepassword_local_search.daemon.client import DaemonClient

        return DaemonClient()

    def unlock(self):
        from onepassword_local_search.daemon.client import (
            DaemonFailure, DaemonSocketRejected, DaemonUnavailable, UNLOCK_TIMEOUT_S,
        )

        try:
            result = self._client().request('unlock', timeout=UNLOCK_TIMEOUT_S)
        except DaemonSocketRejected as exc:
            # Not "start it": a daemon may be running behind a socket we refuse to trust.
            raise ManagedException(str(exc))
        except DaemonUnavailable as exc:
            raise ManagedException(
                f'{exc}\nStart it with: op-local daemon run'
            )
        except DaemonFailure as exc:
            raise ManagedException(f'{exc.code}: {exc.message}')
        for account in result['accounts']:
            mark = 'ok  ' if account['status'] == 'unlocked' else 'FAIL'
            detail = '' if account['status'] == 'unlocked' else f"  ({account['status']}: {account['detail']})"
            via = {
                'chain': '  (with the password kept in another account)',
                'enclave': '  (Touch ID, from the Secure Enclave)',
            }.get(account.get('via'), '')
            print(f"{mark} {account['email']}{detail}{via}")

    def lock(self):
        from onepassword_local_search.daemon.client import DaemonSocketRejected, DaemonUnavailable

        try:
            self._client().request('lock')
            print('locked; the Touch ID seal is destroyed too, so the next unlock needs a master password')
        except DaemonSocketRejected as exc:
            raise ManagedException(f'{exc}\nsocket rejected: the daemon may still hold keys')
        except DaemonUnavailable:
            print('no daemon running; nothing to lock')

    def status(self):
        from onepassword_local_search.daemon.client import DaemonSocketRejected, DaemonUnavailable

        try:
            status = self._client().request('status')
        except DaemonSocketRejected as exc:
            print(f'daemon: socket rejected ({exc})')
            sys.exit(1)
        except DaemonUnavailable as exc:
            print(f'daemon: not running ({exc})')
            sys.exit(1)
        if getattr(self.args, 'json', False):
            # The machine contract: scripts read this, not the aligned text below.
            import json as _json
            print(_json.dumps(status, sort_keys=True))
            return
        print(f"state          : {status['state']}")
        print(f"biometry       : {status['biometry']}"
              f"{'' if status['biometry_usable'] else '  (degraded: master password required)'}")
        if status.get('idle_expires_in') is not None:
            print(f"idle expires in: {int(status['idle_expires_in'])}s")
        if status.get('hard_expires_in') is not None:
            print(f"keys discarded in: {int(status['hard_expires_in'] / 60)}min")
        print(f"secrets left   : {status['secrets_remaining']} of this authorisation")
        if 'secrets_this_minute' in status:
            # Callers parse this line (sync-autoupdate-locks `secret_pace`): keep its shape.
            print(f"this minute    : {status['secrets_this_minute']} of "
                  f"{status['max_secrets_per_minute']}, frees in {status['minute_frees_in']:.0f}s")
        if status.get('sealed_until'):
            import time as _time
            until = _time.strftime('%Y-%m-%d %H:%M', _time.localtime(status['sealed_until']))
            print(f"after a restart: Touch ID, until {until}")
        else:
            print("after a restart: master password (nothing sealed)")
        for account in status['accounts']:
            mark = 'unlocked' if account['unlocked'] else 'locked  '
            print(f"  {mark}  {account['email']}")

    def daemon(self):
        if self.args.subcommand == 'run':
            from onepassword_local_search.daemon.server import run

            sys.exit(run())
        from onepassword_local_search.macos import launchd

        if self.args.subcommand == 'install':
            try:
                path = launchd.install(
                    idle_ttl=self.args.idle_ttl,
                    hard_ttl=self.args.hard_ttl,
                    use_runner=not self.args.no_runner,
                    notify=print,
                )
            except launchd.InstallError as error:
                # Surfaced rather than swallowed: the previous version returned as
                # soon as launchctl exited, so a failure to start looked like a
                # success and only showed up as a missing socket one command later.
                raise ManagedException(f'could not start the daemon.\n{error}')
            print(f'installed and running: {path}')
            print(f'socket: {launchd.paths.socket_path()}')
            print('Unlock it with: op-local unlock')
        elif self.args.subcommand == 'restart':
            launchd.restart()
            print('restarted: the keys are gone from memory. While a Touch ID seal holds, the next '
                  'request reopens them on a finger; otherwise run `op-local unlock`')
        else:
            launchd.uninstall(notify=print)
            print('uninstalled')

    def client(self):
        from onepassword_local_search.daemon import paths
        from onepassword_local_search.daemon.peers import PeerRegistry

        registry = PeerRegistry(paths.clients_path())
        if self.args.subcommand == 'enroll':
            if not self.args.name:
                raise ManagedException('--name is required')
            token = registry.enroll(self.args.name, replace=self.args.replace)
            print(f'Enrolled {self.args.name}. Paste this token into the client; '
                  f'it is shown once and cannot be recovered:\n\n  {token}\n')
        elif self.args.subcommand == 'pin':
            if not self.args.name:
                raise ManagedException('--name is required')
            if self.args.preset != 'raycast':
                raise ManagedException('--preset is required; the only one is raycast')
            from onepassword_local_search.daemon.peer_identity import raycast_pin
            try:
                pin = raycast_pin()
            except (ImportError, ValueError) as exc:
                raise ManagedException(f'cannot read Raycast\'s signature: {exc}')
            try:
                registry.pin(self.args.name, pin)
            except KeyError:
                raise ManagedException(f'{self.args.name} is not enrolled')
            print(f'{self.args.name} is pinned to Raycast. Its token now only works from Raycast\'s '
                  f'extension backend -- an official Node.js launched by Raycast.app -- and stays '
                  f'the same, so nothing has to be pasted again.')
        elif self.args.subcommand == 'unpin':
            if not self.args.name:
                raise ManagedException('--name is required')
            try:
                registry.unpin(self.args.name)
            except KeyError:
                raise ManagedException(f'{self.args.name} is not enrolled')
            print(f'{self.args.name} is unpinned: its token works from any program again')
        elif self.args.subcommand == 'revoke':
            if not self.args.name:
                raise ManagedException('--name is required')
            print('revoked' if registry.revoke(self.args.name) else 'no such client')
        else:
            for entry in registry.list_clients():
                pinned = 'pinned' if entry.requirement else 'unpinned'
                print(f"{entry.name}\t{entry.created_at or ''}\t{pinned}")

    def unlock_chain(self):
        import time

        from onepassword_local_search.daemon import paths
        from onepassword_local_search.services.AccountService import (
            read_unlock_chain_entries,
            write_unlock_chain_entries,
        )
        from onepassword_local_search.services.StorageService import StorageService

        storage = StorageService()
        emails = {a['account_uuid']: a.get('user_email') or a['account_uuid'] for a in storage.get_accounts()}
        path = paths.unlock_chains_path()
        entries = read_unlock_chain_entries(path)

        if self.args.subcommand == 'list':
            if not entries:
                print('no unlock chain')
            for account_uuid, entry in entries.items():
                print(f"{emails.get(account_uuid, account_uuid)}  <-  item {entry['item_uuid']} "
                      f"({entry.get('field', 'password')}) of {emails.get(entry.get('source_account'), '?')}")
            return

        if not self.args.account:
            raise ManagedException('--account is required')
        wanted = self.args.account.lower()
        target = next((uuid for uuid, email in emails.items() if wanted in (uuid.lower(), email.lower())), None)
        if target is None:
            raise ManagedException(f"no account {self.args.account!r} in the local database; "
                                   f"it has {', '.join(emails.values())}")

        if self.args.subcommand == 'remove':
            if entries.pop(target, None) is None:
                raise ManagedException(f'{emails[target]} has no unlock chain')
            write_unlock_chain_entries(path, entries)
            print(f'{emails[target]} will be asked for again')
            return

        if not self.args.from_item:
            raise ManagedException('--from-item is required')
        row = storage.get_item(self.args.from_item)
        if row is None:
            raise ManagedException(f'no item {self.args.from_item} in the local database')
        if row['account_uuid'] == target:
            raise ManagedException(f'{emails[target]} cannot be unlocked with a password kept in its own vault')
        entries[target] = {
            'item_uuid': self.args.from_item,
            'field': self.args.field,
            'source_account': row['account_uuid'],
            'added_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        }
        write_unlock_chain_entries(path, entries)
        print(f"{emails[target]} will be unlocked with the master password kept in item {self.args.from_item} "
              f"of {emails[row['account_uuid']]}, from the next unlock on. Should it stop working, "
              f"it is asked for instead.")

    def version(self):
        return OnePassword.version()

    def is_authenticated(self):
        if not self.onePassword.is_authenticated():
            sys.exit(1)

