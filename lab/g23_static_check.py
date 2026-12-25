"""LAB ONLY (Linux): gap G23. For every statically linked ELF file under the given folders, run the capability rules
of the installed pack (0.6.1: same conditions as 0.6.0) and of the frozen 0.5.0 copy, and print what changed. Read only; nothing is run.
    python3 lab/g23_static_check.py OUT.txt FOLDER...
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import capabilities, elf, strings  # noqa: E402
from forensicsre.engines.rules import load_rule_packs  # noqa: E402


def main():
    out, folders = sys.argv[1], sys.argv[2:]
    frozen_root = Path(tempfile.mkdtemp(prefix="g23-frozen-"))
    shutil.copytree(ROOT / "lab" / "rule_packs_0.5.0" / "capabilities-core",
                    frozen_root / "packs" / "rule_packs" / "capabilities-core")
    new, old = load_rule_packs(ROOT), load_rule_packs(frozen_root)
    assert new.sources[0]["version"] == "0.6.1" and old.sources[0]["version"] == "0.5.0"
    seen, lines, n_static, n_unstripped, changed = set(), [], 0, 0, 0
    for folder in folders:
        for root, _d, files in os.walk(folder):
            for f in files:
                p = os.path.join(root, f)
                try:
                    st = os.stat(p, follow_symlinks=False)
                    if not os.path.isfile(p) or os.path.islink(p) or (st.st_dev, st.st_ino) in seen or st.st_size > 64 << 20:
                        continue
                    seen.add((st.st_dev, st.st_ino))
                    with open(p, "rb") as fh:
                        if fh.read(4) != b"\x7fELF":
                            continue
                        fh.seek(0)
                        data = fh.read()
                except OSError:
                    continue
                parsed = elf.parse(data)
                if not parsed.get("ok") or parsed.get("linking") != "static" or parsed["header"]["type"] == 1:
                    continue   # object files (type REL) are not programs
                n_static += 1
                stripped = parsed["symbols"]["stripped"]
                n_unstripped += int(stripped is False)
                s = strings.extract(data)
                a = {c["id"] for c in capabilities.analyze(data, parsed, s, ruleset=old)["capabilities"]}
                b = {c["id"] for c in capabilities.analyze(data, parsed, s, ruleset=new)["capabilities"]}
                if a != b:
                    changed += 1
                lines.append(f"{p}\tstripped={stripped}\tadded={sorted(b - a)}\tremoved={sorted(a - b)}")
    head = [f"static programs (not object files): {n_static}; unstripped: {n_unstripped}; rules changed on: {changed}"]
    Path(out).write_text("\n".join(head + sorted(lines)) + "\n", encoding="utf-8")
    print(head[0])
    for l in lines:
        if "added=[]" not in l or "removed=[]" not in l:
            print(l)


if __name__ == "__main__":
    main()
