"""macOS-specific integration, kept at arm's length.

Everything here degrades rather than fails: PyObjC is an optional extra, and the
daemon has to remain usable on a machine where it is not installed.
"""
