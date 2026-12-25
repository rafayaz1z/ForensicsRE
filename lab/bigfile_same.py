"""LAB ONLY (rx-24): the whole program add-on on one file, its findings and report written as one JSON file without times, ids of the run
and paths, so that two versions of the code can be compared byte for byte.   py -3.14 lab/bigfile_same.py FILE NEWFOLDER OUT.json"""
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import cases  # noqa: E402
from forensicsre.core import addons  # noqa: E402

TIMES = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?|\b\d+(?:\.\d+)? s(?:econds)?\b")


def clean(x, box):
    if isinstance(x, dict):
        return {k: clean(v, box) for k, v in x.items() if k not in ("created", "seconds", "elapsed", "started", "finished", "report_path", "time", "duration")}
    if isinstance(x, list):
        return [clean(v, box) for v in x]
    if isinstance(x, str):
        return TIMES.sub("<time>", x.replace(str(box), "<box>").replace(str(box).replace("\\", "/"), "<box>"))
    return x


box = Path(sys.argv[2])
box.mkdir()
case = cases.new_case(box / "case", "SAME24")
item = case.evidence.add(Path(sys.argv[1]))
t = time.monotonic()
result = addons.load_entry(ROOT, "programs_malware")[0].run(case, item["id"], root=ROOT)
took = time.monotonic() - t
report = json.loads(Path(result["report_path"]).read_text(encoding="utf-8"))
found = [{"title": f.title, "detail": f.detail, "severity": f.severity, "confidence": f.confidence, "tags": f.tags, "not_checked": f.not_checked,
          "location": f.location} for f in case.findings.all()]
out = clean({"findings": found, "report": report, "summary": result.get("summary_text")}, box)
Path(sys.argv[3]).write_text(json.dumps(out, indent=1, sort_keys=True, default=str), encoding="utf-8")
print(f"{Path(sys.argv[1]).name}: analyzed in {took:.0f} s, {len(found)} findings")
