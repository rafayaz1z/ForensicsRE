"""GUI v2 batches: several run.py commands one after another (each one a normal GUI job, web/gui_jobs.py).

Analogy: a list handed to the same clerk. The clerk still does one command at a time and still types exactly the
run.py command; the list only says what comes next. Cancel stops the running job at its next step (hashing chunks,
printed lines) and the steps not started are never started. Steps already finished stay in the case and in its
custody log; nothing is deleted or undone.
"""
from __future__ import annotations

import threading
import time
from itertools import count

from .. import gui_jobs

KEEP = 60


class Batch:
    def __init__(self, number, label, case_id, steps):
        self.id = f"B{number:04d}"
        self.label, self.case_id = label, case_id
        self.steps = list(steps)              # [(label, argv)] or [(label, argv, shown)]: shown hides a question
        self.jobs = []                        # job ids, in order
        self.status = "queued"                # queued, running, done, failed, cancelled
        self.cancel_requested = False
        self.note = ""
        self._done = threading.Event()

    @property
    def finished(self):
        return self.status in ("done", "failed", "cancelled")

    def wait(self, timeout=None) -> bool:
        return self._done.wait(timeout)

    def row(self, jobs) -> dict:
        got = [jobs.get(j) for j in self.jobs]
        states = [j.status if j else "gone" for j in got]
        return {"id": self.id, "label": self.label, "case": self.case_id, "status": self.status, "jobs": list(self.jobs),
                "steps": [s[0] for s in self.steps], "job_status": states, "finished": self.finished, "note": self.note,
                "started": len(self.jobs), "total": len(self.steps),
                "seconds": round(sum(j.seconds() for j in got if j), 1),
                "has_timeline": any(list(s[1][:1]) == ["timeline"] for s in self.steps)}


def _store(gui):
    if not hasattr(gui, "v2_batches"):
        gui.v2_batches = {}
        gui.v2_batch_numbers = count(1)
        gui.v2_batch_lock = threading.Lock()
    return gui.v2_batches


def start(gui, label, case_id, steps) -> Batch:
    store = _store(gui)
    with gui.v2_batch_lock:
        b = Batch(next(gui.v2_batch_numbers), label, case_id, steps)
        store[b.id] = b
        for old in sorted(store)[:-KEEP]:
            if store[old].finished:
                del store[old]
    threading.Thread(target=_run, args=(gui, b), name=f"gui-{b.id}", daemon=True).start()
    return b


def _start_job(gui, b, label, argv, shown=None):
    """Start one job; if another job (outside this batch) is running, wait for it (Cancel still works)."""
    while True:
        if b.cancel_requested:
            return None
        try:
            return gui.jobs.start(label, argv, b.case_id, shown=shown)
        except gui_jobs.Busy:
            time.sleep(0.2)


def _run(gui, b):
    b.status = "running"
    failed = False
    try:
        for step in b.steps:
            job = _start_job(gui, b, step[0], step[1], step[2] if len(step) > 2 else None)
            if job is None:
                break
            b.jobs.append(job.id)
            if b.cancel_requested:
                gui.jobs.cancel(job.id)
            gui.jobs.wait(job)
            if job.status == "cancelled" or b.cancel_requested:
                b.cancel_requested = True
                break
            if job.status == "failed":
                failed = True                 # the next steps still run (each analysis stands on its own)
        if b.cancel_requested:
            b.status = "cancelled"
            left = len(b.steps) - len(b.jobs)
            b.note = f"Cancelled; {left} step{'s' if left != 1 else ''} not started." if left else "Cancelled."
        else:
            b.status = "failed" if failed else "done"
    finally:
        b._done.set()


def cancel(gui, batch_id) -> bool:
    b = _store(gui).get(batch_id)
    if b is None or b.finished:
        return False
    b.cancel_requested = True
    for jid in b.jobs:
        gui.jobs.cancel(jid)
    return True


def get(gui, batch_id):
    return _store(gui).get(batch_id)


def all_batches(gui) -> list:
    return sorted(_store(gui).values(), key=lambda b: b.id, reverse=True)
