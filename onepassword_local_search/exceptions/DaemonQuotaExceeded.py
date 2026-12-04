class DaemonQuotaExceeded(Exception):
    """The daemon refused a read because the client spent its quota.

    Deliberately not a ManagedException: the CLI must exit with its own code
    (75, EX_TEMPFAIL) rather than the generic 1, so that a script can tell a
    transient refusal from a secret it cannot read.
    """
