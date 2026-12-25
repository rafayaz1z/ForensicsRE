"""A lock between programs on the same PC (Stage 3, checkpoint 3f3). Standard library only.

Analogy: a "one at a time" sign on a door. Before a program writes the next custody entry it takes the sign; any other
ForensicsRE program that wants to write waits until the sign is free. The sign is held by the operating system, not
written into a file: if the program crashes or is killed, the system takes the sign back at once, so a forgotten
lock can never block a case for ever.

How:
  * the lock is taken on a separate, empty file (for the custody log: custody.lock next to custody.jsonl); nothing is
    ever written into it, so it holds no data and needs no clean-up;
  * POSIX: fcntl.flock(LOCK_EX | LOCK_NB) on the whole file; Windows: msvcrt.locking(LK_NBLCK) on byte 0;
  * a busy lock is tried again every 50 ms until the timeout (about 30 seconds), then TimeoutError (an OSError) is
    raised with a clear message, and the caller writes nothing.
Limits (docs/GAPS.md G32): it protects only against programs that take the same lock (this version of ForensicsRE);
an older version, an editor or a copy tool does not take it. Network drives may not honour these locks.
"""
from __future__ import annotations

import contextlib
import errno
import os
import time

POLL = 0.05
_BUSY = {errno.EACCES, errno.EAGAIN, getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
         getattr(errno, "EDEADLK", errno.EAGAIN), getattr(errno, "EDEADLOCK", errno.EAGAIN)}

if os.name == "nt":
    import msvcrt

    def _try_lock(fd) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno in _BUSY:
                return False
            raise
        return True

    def _unlock(fd) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _try_lock(fd) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in _BUSY:
                return False
            raise
        return True

    def _unlock(fd) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def file_lock(path, timeout: float, what: str = "file"):
    """Hold an exclusive lock on `path` (created empty if missing) for the `with` block.

    Waits up to `timeout` seconds; then raises TimeoutError. The lock is released at the end of the block, or by the
    operating system if the process dies."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)
    try:
        deadline = time.monotonic() + timeout
        while not _try_lock(fd):
            if time.monotonic() >= deadline:
                raise TimeoutError(errno.ETIMEDOUT,
                                   f"could not lock the {what} within {timeout:g} seconds (another ForensicsRE program "
                                   f"is writing to it, lock file {os.path.basename(path)}); nothing was written")
            time.sleep(POLL)
        try:
            yield
        finally:
            _unlock(fd)
    finally:
        os.close(fd)
