"""Facts about the running computer, behind one interface (branch win-01; CLAUDE.md section 5). Used by the Live Response
Collector only. Every part asks the system itself (Windows: functions of Windows by ctypes; Linux: /proc, /etc and /run). No
other program is started, no network packet is sent, nothing is written.

PARTS: name -> function giving (rows, touched, problems). "touched" names what was asked or opened.
"""
import sys

if sys.platform == "win32":
    from .live_windows import PARTS, is_admin
elif sys.platform.startswith("linux"):
    from .live_linux import PARTS, is_admin
else:
    PARTS = {}

    def is_admin():
        return False

__all__ = ["PARTS", "is_admin"]
