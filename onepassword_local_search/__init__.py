"""Local read and decryption of the 1Password 8 database.

This used to eagerly `from .CliSimple import CliSimple`, which meant importing any
part of the package dragged in the whole legacy decryption chain -- and with it
`six`, a dependency that was never declared. Importing a model should not require
the CLI to be loadable, so the re-export is gone.

Nothing imported it that way: the console script and `onepassword-tools` both
import by module path (`onepassword_local_search.CliSimple`,
`onepassword_local_search.OnePassword`, `.models.Item`, `.lib.utils`).
"""
