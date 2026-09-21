"""The local daemon: keys in memory, behind a unix socket.

The daemon exists for one measured reason. Decryption itself is free -- 24 ms to
derive a key, under 2 ms to open a secret -- while starting a Python process costs
50 ms and asking `op` costs 550 ms, or 6.1 s and a Touch ID prompt when its
authorisation has lapsed. Keeping the keys resident removes the only cost that
was ever real.
"""
