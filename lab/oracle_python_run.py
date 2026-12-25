"""LAB ONLY (rx-12): rebuilds our own sample program from its compiled form of every Python version, to be run next to the original.
    py -3.14 lab/oracle_python_run.py FOLDER        sample-3.8.pyc .. -> rebuilt-3.8.py ..; app-3.12 -> app-3.12-source.txt"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forensicsre.engines.binary import python_code  # noqa: E402

for f in sorted(Path(sys.argv[1]).iterdir()):
    if f.suffix == ".pyc" or f.name.startswith("app-") and not f.name.endswith(".txt"):
        t = time.time()
        box = python_code.open_file(f.read_bytes())
        _, text, n, _ = python_code.source(box)
        f.with_name(f.stem.replace("sample", "rebuilt") + ".py" if f.suffix == ".pyc" else f.name + "-source.txt").write_text("\n".join(text), "utf-8", newline="\n")
        print(f.name, box["kind"], box["version"], "own", [m[0] for m in box["modules"]][:9], "standard", len(box["standard"]), {k: v for k, v in n.items() if v}, box["problems"], f"{time.time() - t:.1f} s")
