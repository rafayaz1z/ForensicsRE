"""LAB ONLY (reva-final-09): our matcher against Python's re on patterns and data made by chance.   py -3.14 lab/regex_fuzz.py [HOW MANY] [SEED]"""
import random
import re
import sys
import time
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.rules import regex  # noqa: E402

ATOMS = ["a", "b", "c", "A", "\\n", ".", "[ab]", "[^a]", "[a-c]", "\\d", "\\W", "\\s", "\\x00", "1", "[^\\w]", "[]b]", "{", "é"]


def make(r, deep=0, looks=False):
    out = []
    for _ in range(r.randint(1, 4)):
        x = r.random()
        if x < 0.25 and deep < 3:
            one = r.choice(["(", "(?:"]) + make(r, deep + 1, looks) + ")"
        elif x < 0.32 and deep < 2:
            one = "(?:" + "|".join(make(r, deep + 1, looks) for _ in range(r.randint(2, 3))) + ")"
        elif looks and x < 0.42:
            one = r.choice(["(?=", "(?!", "(?<=", "(?<!"]) + r.choice(ATOMS[:14]) + ")" if x < 0.38 else r.choice(["^", "$", "\\b", "\\B", "\\A", "\\Z"])
            out.append(one)
            continue
        else:
            one = r.choice(ATOMS)
        if r.random() < 0.4 and one != "{":
            one += r.choice(["*", "+", "?", "{2}", "{1,3}", "{0,2}", "{,2}", "{2,}"]) + r.choice(["", "", "?"])
        out.append(one)
    return "".join(out) + ("|" + make(r, 3, looks) if deep == 0 and r.random() < 0.15 else "")


def main(count, seed):
    warnings.simplefilter("ignore")
    r, same, refused, invalid, own, matches, begun, spent = random.Random(seed), 0, 0, 0, 0, 0, time.time(), 0
    for n in range(count):
        text, now = make(r, looks=n % 3 == 0), time.time()
        pattern, flags = text.encode(), r.choice([0, re.DOTALL, re.IGNORECASE, re.DOTALL | re.IGNORECASE])
        try:
            rx = re.compile(pattern, flags)
        except re.error:
            rx = None
        try:
            mine = regex.Matcher(pattern, flags)
        except regex.RegexRefused:
            refused, invalid = refused + (rx is not None), invalid + (rx is None)
            continue
        assert rx, (text, "re does not know this pattern")
        own += mine.own is not None
        for part in range(4):
            data = bytes(r.choices(b"aabbcA1\n\0 _.\xc3\xa9", k=r.choice((0, 3, 9, 16 if mine.own else 60))))
            want = [m.span() for m in rx.finditer(data)]
            if part == 3 and mine.own is None:
                mine.piece = r.choice((1, 2, 7))                            # borders of the pieces
            t = time.time()
            got = mine.scan(data, 1000)
            spent = max(spent, time.time() - t)
            if got != want:
                print("DIFFERENT", repr(text), flags, data, got[:5], want[:5])
                return
            matches += len(want)
        same += 1
        if spent > 0.5:
            print("slow", repr(text), flags, f"{spent:.1f} s ours", "own" if mine.own else mine.steps, flush=True)
            spent = 0
    print(f"patterns {count}: {same} the same ({own} with our own matcher), {matches} matches; refused by us only {refused}, by both {invalid}; {time.time() - begun:.0f} s")


main(int(sys.argv[1]) if len(sys.argv) > 1 else 20000, int(sys.argv[2]) if len(sys.argv) > 2 else 1)
