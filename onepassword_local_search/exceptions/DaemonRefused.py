class DaemonRefused(Exception):
    """The daemon refused to prove presence, and no terminal can ask instead.

    Deliberately not a ManagedException, like DaemonQuotaExceeded: the CLI exits
    with its own code (77, EX_NOPERM) so a script can tell "nobody approved this
    read" from "this secret cannot be read". Carries the daemon's error code.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
