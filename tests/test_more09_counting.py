"""reva-more-09 (G9): byte counts of large files made by several processes. The counts must be exactly those of one process,
and any problem with the processes must fall back to one process, with the same answer."""
import os
import random
import sys
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import entropy  # noqa: E402

B = entropy.BLOCK


def sample(blocks: int) -> bytes:
    r = random.Random(9)
    parts = [r.randbytes(B), bytes(B), (b"plain text, line after line\n" * (B // 28 + 1))[:B], bytes([7]) * B]
    return b"".join(parts[i % 4] for i in range(blocks)) + r.randbytes(12345)


class Counting(unittest.TestCase):
    def test_processes_give_exactly_the_counts_of_one(self):
        data = sample(10)
        with mock.patch.object(entropy, "PARALLEL_OVER", 4 * B), mock.patch.object(entropy, "WINDOW", 3 * B), \
                mock.patch.dict(os.environ, {"FORENSICSRE_COUNT_WORKERS": "2"}):
            many = entropy.ByteCounts(data)
            got = many.counts(100, len(data) - 7)
            self.assertEqual(many.how, "2 processes")
        self.assertEqual(got, Counter(data[100:len(data) - 7]))
        self.assertEqual(many.entropy(5, len(data)), entropy.range_entropy(data, 5, len(data)))

    def test_one_worker_or_a_small_file_stays_in_this_process(self):
        data = sample(6)
        with mock.patch.object(entropy, "PARALLEL_OVER", 4 * B), mock.patch.dict(os.environ, {"FORENSICSRE_COUNT_WORKERS": "1"}):
            one = entropy.ByteCounts(data)
            self.assertEqual(one.counts(0, len(data)), Counter(data))
            self.assertEqual(one.how, "1 process")
        small = entropy.ByteCounts(data)
        small.counts(0, len(data))
        self.assertEqual(small.how, "1 process")                           # under PARALLEL_OVER

    def test_a_broken_pool_falls_back_to_one_process(self):
        data = sample(8)
        with mock.patch.object(entropy, "PARALLEL_OVER", 4 * B), mock.patch.dict(os.environ, {"FORENSICSRE_COUNT_WORKERS": "2"}), \
                mock.patch.object(entropy, "_pool", side_effect=OSError("no processes here")):
            c = entropy.ByteCounts(data)
            self.assertEqual(c.counts(0, len(data)), Counter(data))
            self.assertEqual(c.how, "1 process (other processes could not be used: no processes here)")

    def test_far_apart_blocks_never_ask_for_a_large_window(self):
        data = sample(12)
        sizes = []
        from multiprocessing import shared_memory
        made = shared_memory.SharedMemory

        def watch(*a, **k):
            if k.get("create"):
                sizes.append(k["size"])
            return made(*a, **k)
        with mock.patch.object(entropy, "PARALLEL_OVER", 2 * B), mock.patch.object(entropy, "WINDOW", 2 * B), \
                mock.patch.dict(os.environ, {"FORENSICSRE_COUNT_WORKERS": "2"}), mock.patch.object(shared_memory, "SharedMemory", side_effect=watch):
            c = entropy.ByteCounts(data)
            c._many([0, 5, 6, 11])
        self.assertEqual(c.how, "2 processes")
        self.assertTrue(sizes and max(sizes) <= 2 * B, sizes)
        self.assertEqual({n: c.blocks[n] for n in (0, 5, 6, 11)}, {n: Counter(data[n * B:(n + 1) * B]) for n in (0, 5, 6, 11)})

    def test_workers_setting(self):
        for value, want in (("3", 3), ("0", 1), ("x", None), ("64", 16)):
            with mock.patch.dict(os.environ, {"FORENSICSRE_COUNT_WORKERS": value}):
                got = entropy.workers()
                self.assertEqual(got, want if want is not None else min(4, max(1, (os.cpu_count() or 2) // 2)))


if __name__ == "__main__":
    unittest.main()
