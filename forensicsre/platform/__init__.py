"""What differs between Windows and Linux, behind one interface (CLAUDE.md section 5). First part (vx-03): small network questions that need no raw packets.

echo(address, seconds)      -> {"ttl", "ms"} or None: one ordinary ping
disk_facts(path) -> what the system says about a disk, or None when this system is not supported (copy-01)
connection(address, port, seconds) -> {"window", "timestamps", ...} or None: what the system knows about one ordinary connection
"""
import sys

if sys.platform == "win32":
    from .windows import connection, disk_facts, echo
elif sys.platform.startswith("linux"):
    from .linux import connection, disk_facts, echo
else:
    def echo(address, seconds):
        return None

    def connection(address, port, seconds):
        return None

    def disk_facts(path):
        return None

__all__ = ["connection", "disk_facts", "echo"]
