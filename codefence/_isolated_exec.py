"""
Run a command inside a fresh network namespace (no network), with the loopback interface brought up so tests that talk
to localhost still work. Used by the Test Engine through `unshare --user --map-root-user --net`:

    unshare -rn python3 -m codefence._isolated_exec -- <command> [args...]

Linux only, and only where unprivileged user namespaces are permitted. `network_isolation_available()` (sandbox.py)
checks this before it is relied on.
"""

import os
import socket
import struct
import sys

_SIOCGIFFLAGS, _SIOCSIFFLAGS, _IFF_UP = 0x8913, 0x8914, 0x1


def _loopback_up() -> None:
    if sys.platform != "linux":
        raise RuntimeError("Network namespaces require Linux")
    import fcntl

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifreq = struct.pack("16sh14s", b"lo", 0, b"\0" * 14)
        flags = struct.unpack("16sh14s", fcntl.ioctl(s, _SIOCGIFFLAGS, ifreq))[1]
        fcntl.ioctl(s, _SIOCSIFFLAGS, struct.pack("16sh14s", b"lo", flags | _IFF_UP, b"\0" * 14))
    finally:
        s.close()


def main(argv: list[str]) -> int:
    if "--" not in argv:
        print("usage: _isolated_exec -- command [args...]", file=sys.stderr)
        return 2
    command = argv[argv.index("--") + 1:]
    try:
        _loopback_up()
    except OSError:
        pass                      # no loopback is a degraded sandbox, not a reason to skip the isolation itself
    os.execvp(command[0], command)
    return 127                    # pragma: no cover - execvp does not return


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
