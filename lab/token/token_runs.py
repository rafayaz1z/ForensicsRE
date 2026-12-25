"""Run TokenTests.test_near_tokens_are_404_and_the_right_one_is_200 many times with a seeded token (lab only).

    py -3.14 lab/token/token_runs.py TEST_FILE FIRST_SEED COUNT

TEST_FILE is a copy of tests/test_stage3_closing.py (the old or the fixed one). For seed s the server's token is
base64url(32 bytes from random.Random(s)), the same shape as secrets.token_urlsafe(32). Prints one line per failing
seed (seed, first and last token character) and a summary: runs, failures, and how many tokens start with "A".
"""
import base64
import importlib.util
import io
import random
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))


def seeded_token(seed):
    raw = random.Random(seed).getrandbits(256).to_bytes(32, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def main(argv):
    path, first, count = Path(argv[1]), int(argv[2]), int(argv[3])
    spec = importlib.util.spec_from_file_location("token_test_under_check", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.ROOT = ROOT                     # the copy may live outside tests/; ROOT is the project folder
    fails = starts_a = 0
    for seed in range(first, first + count):
        tok = seeded_token(seed)
        starts_a += tok[0] == "A"
        with mock.patch.object(mod.server.secrets, "token_urlsafe", lambda n=32, t=tok: t):
            suite = unittest.TestSuite([mod.TokenTests("test_near_tokens_are_404_and_the_right_one_is_200")])
            res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
        if not res.wasSuccessful():
            fails += 1
            msg = (res.failures + res.errors)[0][1].strip().splitlines()
            sub = next((ln for ln in msg if "bad=" in ln), "")
            print(f"FAIL seed={seed} first={tok[0]!r} last={tok[-1]!r} | {sub.strip()[-60:]} | {msg[-1][:60]}",
                  flush=True)
    print(f"file={path.name} seeds={first}..{first + count - 1} runs={count} failures={fails} "
          f"tokens_starting_with_A={starts_a}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
