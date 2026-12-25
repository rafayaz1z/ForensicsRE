"""Background jobs of the GUI (web/gui.py): every button that changes something runs `cli.run_args(argv)`, the same
parser and the same command function as `run.py`, in one worker thread. Its printed lines are kept for the job page.

Analogy: a clerk who types exactly the command you would type, while you watch over the shoulder. The clerk has no
other powers: the GUI can never do something the command line cannot.

* Output: sys.stdout and sys.stderr are replaced (while a GUI runs) by a router that sends a line to the job of the
  current thread, and everything else to the original stream. terminal.say()/warn() look up sys.stdout at call time.
* One job at a time (the custody log has its own lock; one job keeps the order of entries plain to read).
* Cancel is cooperative: the job stops at its next printed line (scans print progress often; an analysis prints at its
  end, so it usually finishes). Steps finished before that stay in the case and its custody log; nothing is deleted.
* A job never reads the keyboard: run.py init is only started with --authorized (the GUI's tick box).
"""
from __future__ import annotations

import io
import shlex
import sys
import threading
import time
from itertools import count

MAX_OUTPUT = 2 * 1024 * 1024        # characters kept per job; the rest is counted, not kept
KEEP_JOBS = 60                      # finished jobs kept in memory (newest)

_local = threading.local()


class JobCancelled(BaseException):
    """Raised inside a job's thread at its next printed line after Cancel (BaseException: never caught as an error)."""


class Busy(Exception):
    """Another job is still running."""


class Job:
    def __init__(self, number, label, argv, case_id, shown=None):
        self.id = f"J{number:04d}"
        self.label, self.argv, self.case_id = label, list(argv), case_id
        self.shown = list(shown) if shown is not None else None     # the command as shown (a question is not repeated)
        self.status = "queued"                  # queued, running, done, failed, cancelled
        self.exit_code = None
        self.started = self.ended = None
        self.cancel_requested = False
        self.recover_record = None              # (work file, finding id) of the recovery this job wrote
        self.progress = None                    # GUI v2: {"what": "hashing", "done": bytes, "total": bytes} while hashing
        self._parts, self._size, self.dropped = [], 0, 0
        self._lock = threading.Lock()

    def add(self, text, err=False):
        with self._lock:
            if self._size >= MAX_OUTPUT:
                self.dropped += len(text)
                return
            self._parts.append(text)
            self._size += len(text)

    def output(self) -> str:
        with self._lock:
            return "".join(self._parts)

    def command_line(self) -> str:
        """The same command for the terminal (without --root, which the GUI adds)."""
        shown = [a if " " not in a and a else shlex.quote(a) for a in (self.shown or self.argv)]
        return "py -3.14 run.py " + " ".join(shown)

    def seconds(self) -> float:
        if self.started is None:
            return 0.0
        return (self.ended or time.monotonic()) - self.started

    @property
    def finished(self) -> bool:
        return self.status in ("done", "failed", "cancelled")


class _Router(io.TextIOBase):
    """sys.stdout / sys.stderr while a GUI runs: a job's thread writes into its job, every other thread to `base`."""

    def __init__(self, base, err):
        super().__init__()
        self.base, self.err = base, err

    @property
    def encoding(self):
        return "utf-8"

    @property
    def errors(self):
        return "strict"

    def writable(self):
        return True

    def isatty(self):
        return False

    def write(self, text):
        job = getattr(_local, "job", None)
        if job is None:
            return self.base.write(text)
        if job.cancel_requested:
            raise JobCancelled()
        job.add(text, self.err)
        return len(text)

    def flush(self):
        if getattr(_local, "job", None) is None:
            try:
                self.base.flush()
            except (OSError, ValueError):
                pass


_install_lock = threading.Lock()
_installs = 0


def install():
    """Put the routers in place (counted: several GUIs in one process, as in the tests, share them)."""
    global _installs
    with _install_lock:
        if _installs == 0 or not isinstance(sys.stdout, _Router):
            sys.stdout = _Router(sys.stdout, False)
            sys.stderr = _Router(sys.stderr, True)
        _installs += 1


def uninstall():
    global _installs
    with _install_lock:
        _installs = max(0, _installs - 1)
        if _installs == 0:
            if isinstance(sys.stdout, _Router):
                sys.stdout = sys.stdout.base
            if isinstance(sys.stderr, _Router):
                sys.stderr = sys.stderr.base


class Jobs:
    def __init__(self, root):
        self.root = str(root)
        self._lock = threading.Lock()
        self._numbers = count(1)
        self.items = {}
        self.current = None

    def start(self, label, argv, case_id=None, password_text=None, shown=None) -> Job:
        with self._lock:
            if self.current is not None and not self.current.finished:
                raise Busy(f"job {self.current.id} ({self.current.label}) is still running")
            job = Job(next(self._numbers), label, argv, case_id, shown)
            self.items[job.id] = job
            self.current = job
            for old in sorted(self.items)[:-KEEP_JOBS]:
                if self.items[old].finished:
                    del self.items[old]
        t = threading.Thread(target=self._run, args=(job, password_text), name=f"gui-{job.id}", daemon=True)
        t.start()
        return job

    def _run(self, job, password_text):
        from .. import cli
        from ..core import hashing, recover
        _local.job = job
        job.started, job.status = time.monotonic(), "running"

        def hashed(done, total):                # hashing progress (GUI v2) and Cancel while a big file is hashed
            job.progress = {"what": "hashing", "done": done, "total": total}
            if job.cancel_requested:
                raise JobCancelled()
        hashing.set_progress(hashed)

        def counted(done, total):               # "Recover all": the count, and Stop at the next file
            job.progress = {"what": "recovering", "done": done, "total": total}
            if job.cancel_requested:
                raise JobCancelled()

        def written(name, finding):             # the record this job wrote (its own, not the newest of the case)
            job.recover_record = (name, finding)
        recover.set_progress(counted, written)
        try:
            code = cli.run_args(["--root", self.root, *job.argv], password_text=password_text)
            job.exit_code = code
            job.status = "done" if code == 0 else "failed"
        except JobCancelled:
            job.status = "cancelled"
        except SystemExit as exc:                    # argparse: a wrong option (the message is in the output)
            job.exit_code = exc.code if isinstance(exc.code, int) else 2
            job.status = "failed"
        except Exception as exc:                     # noqa: BLE001 - shown on the job page, never a traceback
            job.exit_code = 1
            job.status = "failed"
            job.add(f"Internal error: {type(exc).__name__}: {exc}\n", True)
        finally:
            hashing.set_progress(None)
            recover.set_progress(None)
            _local.job = None
            job.ended = time.monotonic()

    def get(self, job_id):
        return self.items.get(job_id)

    def cancel(self, job_id) -> bool:
        job = self.items.get(job_id)
        if job is None or job.finished:
            return False
        job.cancel_requested = True
        return True

    def wait(self, job, timeout=None) -> bool:
        """For tests and the demo runner: wait until the job has finished."""
        end = None if timeout is None else time.monotonic() + timeout
        while not job.finished:
            if end is not None and time.monotonic() > end:
                return False
            time.sleep(0.02)
        return True
