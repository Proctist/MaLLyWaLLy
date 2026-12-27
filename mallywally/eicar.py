"""Build the standard antivirus test file at runtime.

The pieces are split so this source file does not contain the contiguous
test string. The generated file is the public EICAR test used to check
antivirus tools. It is not malware.
"""

from __future__ import annotations


def marker() -> str:
    return "".join(("EIC", "AR-", "STAND", "ARD-", "ANTIV", "IRUS-", "TEST-", "FILE"))


def payload() -> bytes:
    head = "".join(("X5O!P%@AP", "[4\\PZX54(P^)7CC)7}$"))
    tail = "!$H+H*"
    return (head + marker() + tail).encode("ascii")
