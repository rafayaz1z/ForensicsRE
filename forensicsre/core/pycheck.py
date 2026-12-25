"""Python version check at start-up (session 2026-12-13d, owner decision).

On Windows, ForensicsRE refuses to start on Python older than 3.12: os.path.isjunction appeared in 3.12, and without it
core/case.py cannot see a Windows junction (a folder link), so a case or reports folder that points somewhere else
would not be refused. On Linux a junction does not exist and symlinks are found with Path.is_symlink on any version.
This module uses only syntax that old Python versions can read, so the message is shown instead of a crash.
"""
import os
import sys

MINIMUM_WINDOWS = (3, 12)


def python_problem(version=None, os_name=None):
    """None when this Python may run ForensicsRE; otherwise the message to print."""
    version = tuple(sys.version_info[:3] if version is None else version)
    os_name = os.name if os_name is None else os_name
    if os_name == "nt" and version[:2] < MINIMUM_WINDOWS:
        return ("ForensicsRE needs Python 3.12 or newer on Windows (this is Python %d.%d). Older versions have no "
                "os.path.isjunction, so a junction (folder link) in a case folder could not be refused. Start it with "
                "py -3.14 (or another 3.12+ version)." % (version[0], version[1]))
    return None
