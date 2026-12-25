"""LAB ONLY (rx-19): does the tool say "names replaced on purpose" for Go programs built with garble, and never for plain ones?
    python3 lab/oracle_go_garble.py SAMPLES [PLAIN ...]
SAMPLES: made by lab/go_garble_samples.sh (the file name says garble or not: the answer key). PLAIN: files or folders of ordinary Go programs
(for example the official Go toolchains); every Go program found there must NOT be called replaced."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import callmap, elf, gocode, pe  # noqa: E402


def check(path: Path):
    data = path.read_bytes()
    parsed = elf.parse(data) if data[:4] == b"\x7fELF" else pe.parse(data) if data[:2] == b"MZ" else None
    if not parsed or not parsed.get("ok"):
        return None
    res = gocode.read(callmap.Image(data, parsed))
    return gocode.replaced(res, data) if res and res.get("functions") else None


right = wrong = plain_seen = 0
for p in sorted(Path(sys.argv[1]).iterdir()):
    if p.is_dir():
        continue
    got, want = check(p), "garble" in p.name
    if got is None:
        print("NOT READ", p.name); wrong += 1; continue
    ok = got["likely"] == want
    right, wrong = right + ok, wrong + (not ok)
    print(("right " if ok else "WRONG ") + f"{p.name}: replaced {got['replaced']} of {got['replaced'] + got['kept']} ({got['share']:.1%})")
for item in sys.argv[2:]:
    for p in sorted(Path(item).rglob("*")) if Path(item).is_dir() else [Path(item)]:
        if not p.is_file() or p.stat().st_size < 200_000:
            continue
        got = check(p)
        if got is None:
            continue
        plain_seen += 1
        if got["likely"]:
            wrong += 1
            print(f"WRONG {p}: called replaced, {got['replaced']} of {got['replaced'] + got['kept']}")
        else:
            right += 1
print(f"TOTAL right {right}, wrong {wrong} (ordinary Go programs among them: {plain_seen})")
