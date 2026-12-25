"""LAB ONLY (reva-more-04): works out how instruction words are built that our own readers do not know yet, by experiment: one bit of a word is changed, GNU objdump says what the
new word means, and the difference shows what the bit stands for. The result is a table (which bits are fixed, which bits make which number), not a copy of any program.
Because objdump is the teacher here, it cannot be the only judge: lab/oracle_word_table.py asks LLVM, which is written by other people.
    python3 lab/make_word_table.py arm64|mips... OUT.json [WORDS PER TOP BYTE]"""
import json
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

KINDS = {"arm64": (["aarch64-linux-gnu-objdump", "-m", "aarch64"], "little"),
         "mips": (["mipsel-linux-gnu-objdump", "-m", "mips:isa32r5", "-EL", "-M", "gpr-names=numeric,cp0-names=numeric,no-aliases,dsp,dspr2,dspr3,mt,msa"], "little")}
LINE = re.compile(r"\s*([0-9a-f]+):\t(?:[0-9a-f]{8}|(?:[0-9a-f]{4} ?)+) *\t(.*)$")
PATTERNS = {"pow2": 0, **{f"vl{n}": n for n in range(1, 9)}, "vl16": 9, "vl32": 10, "vl64": 11, "vl128": 12, "vl256": 13, "mul4": 29, "mul3": 30, "all": 31}
PAT = re.compile(r"\b(pow2|vl\d+|mul[34]|all)\b")
SLOT = re.compile(r"(?<![\w.])(?:(pn|za|zt|z|p|x|w|v|q|d|s|h|b|pat|prf|\$ac|\$f|\$w|\$)(\d+)|goal(-?\d+)|(xzr|wzr|wsp|sp)\b|(0x[0-9a-f]+)|(-?\d+))")
PRF = re.compile(r"^(?:(pld|pst)l([123])(keep|strm)|#(6|7|14|15))(?=,)")
SKIP = {"msr", "mrs", "sys", "sysl", "tlbi", "dc", "ic", "at", "msrr", "mrrs", "sysp", "tlbip", "zero", "cfp", "dvp", "cpp", "cosp", "brb", "trcit", "gcspushm", "gcspopm", "gcsss1", "gcsss2"}
SPOTS = [(a, b) for a in range(0, 28) for b in range(a + 3, 29)]


def dis(words, kind):
    tool, order = KINDS[kind]
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(b"".join(w.to_bytes(4, order) for w in words))
        f.flush()
        text = subprocess.run([tool[0], "-D", "-z", "-b", "binary", *tool[1:], f.name], capture_output=True, text=True, check=True).stdout
    out = [None] * len(words)
    for line in text.splitlines():
        m = LINE.match(line)
        if m:
            t = re.sub(r"\s*//.*$", "", m[2]).replace("\t", " ").strip()
            t = re.sub(r" <[^>]*>$", "", t)
            if t.startswith("cb"):                                         # compare and branch: how far, not where to
                t = re.sub(r"(?:0x)?([0-9a-f]+)$", lambda x: f"goal{int(x[1], 16) - int(m[1], 16)}", t)
            out[int(m[1], 16) // 4] = None if t.startswith((".inst", "udf", ".word", "0x", ".short")) else t
    return out


def shape(text):
    """(text with marks, numbers, which of them were written as zero register or stack pointer)."""
    name, _, rest = text.partition(" ")
    if name in SKIP or re.search(r"\d\.\d+e[+-]", rest):
        return None
    if name.startswith("prf") and len(name) == 4:
        rest = PRF.sub(lambda m: f"prf{m[4] or (m[1] == 'pst') * 8 + int(m[2]) * 2 - 2 + (m[3] == 'strm')}", rest)
    marks = []
    if re.match(r"(cnt|[su]?q?inc|[su]?q?dec|ptrue)", name):
        rest = PAT.sub(lambda m: f"pat{PATTERNS[m[1]]}", rest)
        rest = re.sub(r"#(1[4-9]|2[0-8])(?=$|, mul)", r"pat\1", rest)
    values = []

    def one(m):
        if m[1]:
            values.append(int(m[2]))
            return m[1] + "@"
        if m[4]:
            marks.append((len(values), m[4][-1] == "p"))
            values.append(31)
            return m[4][0].replace("s", "x") + "@"
        values.append(int(m[5], 16) if m[5] else int(m[3] or m[6]))
        return "goal@" if m[3] else "%" if m[5] else "@"
    out = SLOT.sub(one, rest)
    # the later registers of a list follow the first one, and begin again at 0 behind 31
    for m in re.finditer(r"\{([^}]*)\}", out):
        first = out[:m.start()].count("@") + out[:m.start()].count("%")
        n = m[1].count("@")
        if "za" not in m[1] and 1 < n <= 4 and "[" not in m[1]:
            top = 16 if "p@" in m[1] else 32
            for k in range(1, n):
                values[first + k] = ("+", (values[first + k] - values[first]) % top, first)
    plus = tuple((i, v[1], v[2]) for i, v in enumerate(values) if type(v) is tuple)
    return (name, out, plus), [0 if type(v) is tuple else v for v in values], marks


def learn(kind, seeds, rounds, known):
    """seeds: {word: text}. Yields patterns."""
    rng = random.Random(4)
    patterns, left = defaultdict(list), dict(seeds)
    hard = Counter()
    for turn in range(rounds):
        by = {}
        for w, t in left.items():
            got = shape(t)
            if got and hard[got[0]] < 12:
                by.setdefault(got[0], []).append(w)
        bases = [(k, rng.choice(v)) for k, v in by.items()]
        if not bases:
            break
        flips = dis([w ^ 1 << i for _, w in bases for i in range(32)], kind)
        models, ask = [], []
        for n, (k, w) in enumerate(bases):
            _, base, _ = shape(left[w])
            free, weights = [], {}
            for i in range(32):
                t = flips[32 * n + i]
                got = shape(t) if t else None
                if got and got[0] == k:
                    free.append(i)
                    weights[i] = [b - a if not w >> i & 1 else a - b for a, b in zip(base, got[1])]
            start = [v - sum(weights[i][j] for i in free if w >> i & 1) for j, v in enumerate(base)]
            tries = []
            for _ in range(500):
                x = w
                for i in free:
                    x = x & ~(1 << i) | rng.getrandbits(1) << i
                tries.append(x)
            models.append((k, w, free, weights, start, tries))
            ask += tries
        answers = dis(ask, kind)
        new = 0
        for n, (k, w, free, weights, start, tries) in enumerate(models):
            good, bad, marks = [], [], [set(), set()]
            for x, t in zip(tries, answers[500 * n:500 * n + 500]):
                got = shape(t) if t else None
                want = [v + sum(weights[i][j] for i in free if x >> i & 1) for j, v in enumerate(start)]
                if got and got[0] == k and got[1] == want:
                    good.append(x)
                    for m, stack in got[2]:
                        marks[stack].add(m)
                else:
                    bad.append(x)
            nots = []
            while bad and good and len(nots) < 9:                          # what do the exceptions have in common that no good word has?
                best = None
                for size in range(1, 9):
                    for lo in range(0, 33 - size):
                        if not all(i in free for i in range(lo, lo + size)):
                            continue
                        m = (1 << size) - 1 << lo
                        here = {x & m for x in good}
                        v, c = max(Counter(x & m for x in bad if x & m not in here).items(), key=lambda r: r[1], default=(0, 0))
                        if c >= 2 and (best is None or c > best[0]):
                            best = c, m, v
                same = None                                                  # two fields that must not be equal
                if len(bad) < 260:
                    for size in (5, 4, 3):
                        for a, b in SPOTS:
                            m = (1 << size) - 1
                            if b - a >= size and b + size <= 32:
                                c = sum(x >> a & m == x >> b & m for x in bad)
                                if c > (same or (max(2, best[0] if best else 0),))[0] and not any(x >> a & m == x >> b & m for x in good):
                                    same = c, size, a, b
                if same:
                    size, a, b = same[1:]
                    nots.append([-size, a << 8 | b])
                    bad = [x for x in bad if x >> a & (1 << size) - 1 != x >> b & (1 << size) - 1]
                    continue
                if best is None or best[0] < max(2, len(bad) // 40):
                    break
                nots.append([best[1], best[2]])
                bad = [x for x in bad if x & best[1] != best[2]]
            if bad and turn < 2 and k[0][:3] not in ("cpy", "set") and hard[k] == 0:
                print("   ", k[0], k[1], len(good), "good;", [(f"{x:08x}", dis([x], kind)[0]) for x in bad[:3]], "from", f"{w:08x}", left[w])
            if bad or len(good) < 60 and len(free) > 6 or not good and free:
                hard[k] += 1
                if bad and len(good) > 20:                                  # one bit fewer may make it clean
                    pass
                continue
            mask = 0xFFFFFFFF
            for i in free:
                mask &= ~(1 << i)
            slots = []
            for j, v in enumerate(start):
                fields = [[i, weights[i][j]] for i in free if weights[i][j]]
                slots.append([v, fields])
            p = {"mask": mask, "value": w & mask, "name": k[0], "text": k[1], "plus": k[2], "slots": slots, "not": nots, "zero": sorted(marks[0]), "stack": sorted(marks[1])}
            patterns[mask, w & mask] = p
            new += 1
        flat = list(patterns.values())
        index = defaultdict(list)
        for p in flat:
            index[p["name"]].append(p)
        for w in [w for w, t in left.items() if any(fits(p, w) for p in index[t.partition(" ")[0]])]:
            del left[w]
        print(f"round {turn}: shapes {len(bases)}, new patterns {new}, together {len(patterns)}, words left {len(left)}", flush=True)
        if not new and turn > 12:
            break
    return list(patterns.values()), left


def fits(p, w):
    if w & p["mask"] != p["value"]:
        return False
    return not any(w & m == v if m >= 0 else w >> (v >> 8) & (1 << -m) - 1 == w >> (v & 255) & (1 << -m) - 1 for m, v in p["not"])


def unread(kind):
    if kind == "arm64":
        from forensicsre.engines.binary import arm64
        
        def old(w):
            try:
                return not arm64._own(w, 0)
            except (arm64.Unknown, IndexError, KeyError):
                return True
        return old
    from forensicsre.engines.binary import mips
    return lambda w: mips.decode(w.to_bytes(4, "little"), 0, 0).name == "(bad)"


def main():
    kind, out, each = sys.argv[1], sys.argv[2], int((sys.argv + [4000])[3])
    rng, ours = random.Random(41), unread(kind)
    tops = [t for t in range(256) if t & 0xFE != 0xD4] if kind == "arm64" else [t for t in range(256)]
    words = [t << 24 | rng.getrandbits(24) for t in tops for _ in range(each)]
    seeds, shapes, seen = {}, {}, Counter()
    for turn in range(7):
        texts = dis(words, kind)
        fresh = []
        for w, t in zip(words, texts):
            got = shape(t) if t else None
            if not got or seen[got[0]] >= 40:
                continue
            if got[0] not in shapes:
                shapes[got[0]] = 0
            if shapes[got[0]] == 0 and seen[got[0]] < 12 or shapes[got[0]] == 1:
                if shapes[got[0]] == 0 and ours(w):
                    shapes[got[0]] = 1
                    fresh.append(w)
                if shapes[got[0]] == 1:
                    seeds[w] = t
            seen[got[0]] += 1
        print(f"search {turn}: {len(words)} words, shapes {len(shapes)}, unread by us {sum(shapes.values())}", flush=True)
        words = [w ^ 1 << i for w in fresh for i in range(32)] + [w ^ 1 << i ^ 1 << j for w in fresh for i in range(32) for j in rng.sample(range(32), 6)] + \
            [w ^ rng.getrandbits(32) & rng.getrandbits(32) & rng.getrandbits(32) & 0x00FFFFFF for w in rng.sample(sorted(seeds), min(len(seeds), 20000)) for _ in range(6)]
    patterns, left = learn(kind, seeds, 40, None)
    json.dump({"patterns": patterns, "left": {f"{w:08x}": t for w, t in left.items()}}, open(out, "w"))
    print("patterns", len(patterns), "words left", len(left), Counter(t.partition(" ")[0] for t in left.values()).most_common(60))


if __name__ == "__main__":
    main()
