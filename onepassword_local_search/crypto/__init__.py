"""Cryptographic layer: primitives, key derivation and the keyring.

Nothing here touches SQLite, the filesystem or the network. That is deliberate:
it is what lets the derivation be tested against published RFC vectors rather
than only against a live 1Password database.
"""
