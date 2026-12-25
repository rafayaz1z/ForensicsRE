"""vx-02 (gap G58): many ports in one loop. Only 127.0.0.1 is contacted; the practice VM and nmap -p-: lab/oracle_all_ports.py."""
import socket
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402,F401

from forensicsre.engines.scan import discover  # noqa: E402


class SweepTests(unittest.TestCase):
    def test_finds_every_open_port_among_many(self):
        doors = [socket.create_server(("127.0.0.1", 0)) for _ in range(25)]
        try:
            opened = sorted(d.getsockname()[1] for d in doors)
            closed = [p for p in range(1, 700) if p not in opened]
            with mock.patch.object(discover, "MAX_OPEN", 200):
                row = discover.ports(discover.Scope(["127.0.0.1"]), sorted(opened + closed), discover.Pace(1000), 4.0)["127.0.0.1"]
        finally:
            for d in doors:
                d.close()
        self.assertTrue(set(opened) <= set(row["open"]))
        self.assertEqual(len(row["open"]) + row["closed"] + len(row["no answer"]) + sum(map(len, row["other"].values())), len(opened + closed))

    def test_pace_is_kept(self):
        start = time.monotonic()
        list(discover.sweep([("127.0.0.1", 9)] * 20, discover.Pace(20), 0.5))
        self.assertGreater(time.monotonic() - start, 0.9)

    def test_never_more_open_at_once_than_allowed(self):
        now, most = set(), [0]
        real = socket.socket

        class Watched(real):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                now.add(id(self))
                most[0] = max(most[0], len(now))

            def close(self):
                now.discard(id(self))
                super().close()
        with mock.patch.object(discover, "MAX_OPEN", 5), mock.patch.object(discover.socket, "socket", Watched):
            got = list(discover.sweep([("127.0.0.1", p) for p in range(1, 41)], discover.Pace(1000), 0.3))
        self.assertEqual(len(got), 40)
        self.assertLessEqual(most[0], 7)                                  # the watcher itself may hold one or two

    def test_silent_ports_are_asked_twice_but_never_outside_the_scope(self):
        asked = []

        def fake(jobs, pace, seconds):
            for job in jobs:
                asked.append(job)
                yield job, "closed" if job[1] == 1 else "no answer" if asked.count(job) == 1 else "open"
        with mock.patch.object(discover, "sweep", fake):
            row = discover.ports(discover.Scope(["10.0.0.5"]), [1, 2], discover.Pace(1000))["10.0.0.5"]
            self.assertEqual((row["open"], row["no answer"], row["closed"]), ([2], [], 1))
            self.assertEqual(asked, [("10.0.0.5", 1), ("10.0.0.5", 2), ("10.0.0.5", 2)])
            asked.clear()
            row = discover.ports(discover.Scope(["10.0.0.5"]), [2, 3], discover.Pace(1000))["10.0.0.5"]     # nobody there at all: not asked again
            self.assertEqual(len(asked), 2)
        with self.assertRaises(PermissionError):
            discover.Scope(["10.0.0.5"]).check("10.0.0.6")

    def test_empty_list(self):
        self.assertEqual(list(discover.sweep([], discover.Pace(10))), [])


if __name__ == "__main__":
    unittest.main()
