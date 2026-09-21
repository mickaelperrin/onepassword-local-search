from os import environ as os_environ, path as os_path
from json import load as json_load
from onepassword_local_search.exceptions.ManagedException import ManagedException


class ConfigFileService:

    config: dict
    latest_signin: str

    def __init__(self):
        self.config = self._get_local_config()
        self.latest_signin = self.get_latest_signin()

    @staticmethod
    def _config_paths():
        """Both places `op` has kept its config, oldest first.

        The previous version preferred `~/.config/op/config` and only fell back to
        `~/.op/config` when the first was absent. On a machine that has both, that
        is backwards: here the preferred one dates from January 2023 while the
        fallback is current, so the tool was reading three-year-old accounts.

        Returning them oldest-first lets the caller merge with the newer winning,
        which also handles an account present in one file and not the other.
        """
        override = os_environ.get('ONEPASSWORD_CONFIG_FILE_PATH')
        if override:
            if not os_path.isfile(override):
                raise ManagedException(
                    'ONEPASSWORD_CONFIG_FILE_PATH points at a missing file: %s' % override
                )
            return [override]

        home = os_environ.get('HOME')
        candidates = [
            os_path.join(home, '.config', 'op', 'config'),
            os_path.join(home, '.op', 'config'),
        ]
        existing = [path for path in candidates if os_path.isfile(path)]
        return sorted(existing, key=lambda path: os_path.getmtime(path))

    @classmethod
    def _get_local_config(cls):
        paths = cls._config_paths()
        if not paths:
            raise ManagedException(
                'OnePassword CLI configuration is not present. Ensure you have run op signin'
            )

        merged = {}
        accounts = {}
        for path in paths:
            with open(path) as config_file:
                payload = json_load(config_file)
            merged.update({k: v for k, v in payload.items() if k != 'accounts'})
            for account in payload.get('accounts', []):
                # Newer file wins, since paths are ordered oldest first.
                accounts[account.get('accountUUID') or account.get('userUUID')] = account
        merged['accounts'] = list(accounts.values())
        return merged

    def get_secret_key_from_account_uuid(self, account_uuid):
        """The Secret Key `op` stores in the clear, one half of the derivation.

        Matching on either identifier because the database addresses accounts by
        `account_uuid` while some config entries only carry `userUUID`.
        """
        for account in self.config['accounts']:
            if account_uuid in (account.get('accountUUID'), account.get('userUUID')):
                key = account.get('accountKey')
                if key:
                    return key
                raise ManagedException(
                    'The op configuration has no Secret Key for account %s' % account_uuid
                )
        raise ManagedException('Unable to find account %s in the op configuration' % account_uuid)

    def get_latest_signin(self):
        if hasattr(self, 'latest_signin') and self.latest_signin:
            return self.latest_signin
        if not self.config.get('latest_signin'):
            raise ManagedException('Missing latest_signin information. Ensure you are sign in')
        return self.config.get('latest_signin')

    def get_account_uuid_from_latest_signin(self):
        for account in self.config['accounts']:
            if account['shorthand'] != self.get_latest_signin():
                continue
            else:
                return account['accountUUID']

    def get_accounts(self):
        return self.config['accounts']

    def get_shorthand_from_account_uuid(self, account_uuid):
        for account in self.config['accounts']:
            if account['accountUUID'] == account_uuid:
                return account['shorthand']
        raise ManagedException('Unable to find shorthand for account with account uuid %s' % account_uuid)

    def get_account_uuid_from_user_uuid(self, user_uuid):
        for account in self.config['accounts']:
            if account['userUUID'] == user_uuid:
                return account['accountUUID']
        raise ManagedException('Unable to find accountUUID for account with user uuid %s' % user_uuid)

    def get_user_uuid_from_account_uuid(self, account_uuid):
        for account in self.config['accounts']:
            if account['accountUUID'] == account_uuid:
                return account['userUUID']
        raise ManagedException('Unable to find userUUID for account with account uuid %s' % account_uuid)

    def get_user_uuid_from_account_shorthand(self, shorthand):
        for account in self.config['accounts']:
            if account['shorthand'] == shorthand:
                return account['userUUID']
        raise ManagedException('Unable to find userUUID for account with account shorthand %s' % shorthand)

    def get_account_uuid_from_account_shorthand(self, shorthand):
        for account in self.config['accounts']:
            if account['shorthand'] == shorthand:
                return account['accountUUID']
        raise ManagedException('Unable to find accountUUID for account with account shorthand %s' % shorthand)