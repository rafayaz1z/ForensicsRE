"""Lab only: ask the real local model the demo questions, on COPIES of cases, and save every raw answer.

    py -3.14 lab/ai_chat_try.py --model meta-llama-3-8b-instruct [--extra] [--out FILE]

The originals in cases/ are only read (their SHA-256 is compared before and after). The copies go to a new folder
lab/out/ai-try-<time>/ with its own ai_config.json. Rejected answers are shown here for the owner to judge the checks;
run.py itself never shows them.
"""
import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.core.terminal import safe_parts  # noqa: E402
from forensicsre.helper import ai_chat, chat  # noqa: E402

QUESTIONS = (("DEMO-P4", "what happened with the USB stick?"),
             ("DEMO-P4", "was the log cleared and by whom?"),
             ("DEMO-P5", "is the program signature OK?"),
             ("DEMO-P5", "what is the password in the .NET program?"),
             ("DEMO-P5", "is the server vulnerable?"))
EXTRA = (("DEMO-P4", "were files copied to the stick?"),          # --extra: not used while writing the instructions
         ("DEMO-P4", "which file was downloaded in the browser?"),
         ("DEMO-P5", "who changed the second program?"))


def tree_hash(folder):
    h = hashlib.sha256()
    for p in sorted(folder.rglob("*")):
        if p.is_file():
            h.update(p.relative_to(folder).as_posix().encode() + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--base-url", default="http://127.0.0.1:1234/v1")
    ap.add_argument("--out")
    ap.add_argument("--extra", action="store_true", help="ask the questions in EXTRA instead")
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    base = ROOT / "lab" / "out" / f"ai-try-{datetime.now():%Y%m%d-%H%M%S}"
    (base / "cases").mkdir(parents=True)
    names = sorted({c for c, _ in QUESTIONS})
    before = {c: tree_hash(ROOT / "cases" / c) for c in names}
    for c in names:
        shutil.copytree(ROOT / "cases" / c, base / "cases" / c)
    for d in ("addons", "packs"):
        shutil.copytree(ROOT / d, base / d)
    (base / "ai_config.json").write_text(json.dumps({"enabled": True, "base_url": a.base_url, "model": a.model,
                                                     "timeout_seconds": 300}), encoding="utf-8")
    log = open(a.out, "x", encoding="utf-8", newline="\n") if a.out else None

    def tell(text=""):
        print(text, flush=True)
        if log:
            log.write(text + "\n")

    tell(f"Model {a.model}, copies in {base.name}, {datetime.now():%Y-%m-%d %H:%M}")
    for c, q in EXTRA if a.extra else QUESTIONS:
        case = Case(base, c)
        chat.ask(case, q, root=base)
        r = ai_chat.ask_ai(case, q, base)
        tell(f"\n===== {c}: {q}\nRESULT: {'PASSED the checks' if r['used'] else 'NOT USED: ' + r['reason']}; "
             f"{r['seconds']} s\nRAW ANSWER: {json.dumps(r['text'], ensure_ascii=False)}\nSHOWN:")
        for line in r["lines"]:
            tell("  " + safe_parts(line))
    for c in names:
        tell(f"\n{c}: original unchanged: {tree_hash(ROOT / 'cases' / c) == before[c]}; "
             f"custody of the copy: {Case(base, c).custody.verify()}")


if __name__ == "__main__":
    main()
