"""LAB ONLY. Proof for Stage 3 checkpoint 3c (honesty checks), written for the overnight run (docs/OVERNIGHT_LOG.md).

Overnight rules: reads and writes only inside D:\\ForensicsRE (its cases go to lab/out/overnight/, git-ignored and left
in place: nothing is deleted), no network. It does not read notepad.exe or anything outside the project.

    py -3.14 lab/stage3_proof_3c.py > docs/oracle/stage3c-proof-2026-12-12.txt
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import cases  # noqa: E402
from test_stage3c_honesty import good_segments, seg  # noqa: E402
from forensicsre.report import honesty  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

NOW = "2026-12-12T12:00:00+00:00"


def show(label, result):
    print(f"  {label}: ok={result['ok']}, problems={len(result['problems'])}, notes={len(result['notes'])}")
    for p in result["problems"]:
        print(f"    PROBLEM [{p['rule']}] {p['text']}")
    for n in result["notes"]:
        print(f"    note: {n['text']}")


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = ROOT / "lab" / "out" / "overnight" / f"3c-{stamp}"
    base.mkdir(parents=True, exist_ok=False)
    print("Stage 3c proof (honesty checks), Windows 11, Python", sys.version.split()[0])
    print("Working folder (git-ignored, left in place):", base.relative_to(ROOT))

    clean = cases.analyzed_case(base / "clean")
    data = build_report_data(clean, now=NOW)
    print("\nA. Hand-built analyzed case (one ELF program, a manual finding and its correction)")
    show("reference document that follows every rule", honesty.check(data, good_segments(data)))
    segs = good_segments(data) + [seg(f"finding:{f['id']}", "module", f["detail"]) for f in data["findings"]]
    show("same, plus every finding's full module text (rule descriptions)", honesty.check(data, segs))

    print("\nB. Dishonest versions of the same report, each must be refused")
    variants = {
        "tool text says 'The file is safe.'": good_segments(data) + [seg("summary", "tool", "The file is safe.")],
        "tool text says 'This proves the attack.'": good_segments(data) + [seg("summary", "tool",
                                                                               "This proves the attack.")],
        "the Limits section left out": [s for s in good_segments(data) if s["section"] != "limits"],
        "a finding's confidence line left out": [s for s in good_segments(data)
                                                 if not (s.get("role") == "confidence"
                                                         and s["section"] == f"finding:{data['findings'][0]['id']}")],
    }
    for label, s in variants.items():
        r = honesty.check(data, s)
        show(label, r)
        try:
            honesty.enforce(data, s)
            print("    enforce(): NOT refused  <-- would be a failure")
        except honesty.HonestyError:
            print("    enforce(): refused (HonestyError)")

    print("\nC. Hand-built case with a damaged findings line and a broken custody chain")
    bad = cases.analyzed_case(base / "bad")
    cases.damage_findings_line(bad)
    cases.break_custody_line(bad, 3, action="changed by hand")
    bdata = build_report_data(bad, now=NOW)
    show("reference document (shows both warnings, no final fingerprint)", honesty.check(bdata, good_segments(bdata)))
    hidden = [s for s in good_segments(bdata) if s["text"] != bdata["warnings"][0]["text"]]
    show("same, with the first warning hidden", honesty.check(bdata, hidden))
    with_fp = good_segments(bdata) + [seg("custody", "tool", "Final fingerprint: " + "c" * 64, "final_fingerprint")]
    show("same, with a made-up final fingerprint", honesty.check(bdata, with_fp))
    print("  data unchanged by the checks:", build_report_data(bad, now=NOW) == bdata)

    print("\nD. Rule pack texts that would appear as notes (decision D1: module text is shown, not refused)")
    rules_dir = ROOT / "packs" / "rule_packs" / "capabilities-core" / "rules"
    hits = 0
    for path in sorted(rules_dir.glob("*.json")):
        for rule in json.loads(path.read_text(encoding="utf-8"))["rules"]:
            for field in ("title", "description"):
                words = honesty.verdict_words(rule.get(field) or "")
                if words:
                    hits += 1
                    print(f"  {path.name} {rule['id']} {field}: {', '.join(words)}")
    print(f"  {hits} rule text(s) with such words (none is refused; each would be listed as a note)")


if __name__ == "__main__":
    main()
