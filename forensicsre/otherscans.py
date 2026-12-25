"""run.py vuln import and vuln compare (va-23, gap G58): what another scanner wrote, kept apart from our own results."""
from __future__ import annotations

import json
from pathlib import Path

from .core.hashing import hash_bytes
from .engines.scan import reports
from .vulncheck import ADDON_ID, save

NOT_CHECKED = ["whether these results are right: this tool only copied them and tried nothing", "when and how the other scan was made, beyond what the file says", "what the other scanner did not look at"]
MAX_FINDINGS = 200


def load(case, evidence_id: str) -> dict:
    """The report from a registered file that is still the registered one."""
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise ValueError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    data = Path(item["path"]).read_bytes()
    if hash_bytes(data)["sha256"] != item["sha256"]:
        raise ValueError(f"evidence {evidence_id} has changed since it was registered; nothing was read")
    return reports.read(data)


def _host(h: dict) -> str:
    return h["host"] + (f" ({', '.join(h['names'][:3])})" if h["names"] else "")


def bring_in(case, root, evidence_id: str) -> dict:
    """One finding per result of the other scanner (same result on several hosts: one finding), the plain ones only counted."""
    got = load(case, evidence_id)
    groups: dict = {}
    for h in got["hosts"]:
        for r in h["results"]:
            if r["severity"] != "info":
                groups.setdefault((r["id"], r["title"], r["severity"]), []).append((h, r))
    total, plain = sum(len(h["results"]) for h in got["hosts"]), sum(r["severity"] == "info" for h in got["hosts"] for r in h["results"])
    lines = [f"Report of {got['scanner']}: {len(got['hosts'])} host(s), {total} results, {plain} of them for information only.", "Said by the other scanner, not checked by this tool."]
    lines += [f"  {_host(h)}: {len(h['results'])} results" + (f", {h['system'].splitlines()[0][:80]}" if h["system"] else "") + {True: ", with a login", False: ", without a login", None: ""}[h["login"]] for h in got["hosts"][:40]]
    if len(got["hosts"]) > 40:
        lines.append(f"  and {len(got['hosts']) - 40} more hosts (work file)")
    ids = [case.findings.add(title=f"Report of another scanner ({got['scanner']}): {total} results on {len(got['hosts'])} host(s)", detail="\n".join(lines), severity="info", confidence="medium", source=ADDON_ID, evidence_id=evidence_id,
                             tags=["scan", "other-scanner"], not_checked=[*NOT_CHECKED, *got["notes"]]).id]
    order = sorted(groups.items(), key=lambda g: (-reports.LEVELS.index(g[0][2]), g[0][1], g[0][0]))
    for (name, title, severity), seen in order[:MAX_FINDINGS]:
        r = seen[0][1]
        detail = [f"{got['scanner']} reports this (its number {name}{', family ' + r['family'] if r['family'] else ''}); this tool did not check it.", f"Seen at {len(seen)} place(s): " + ", ".join(f"{h['host']}{':' + str(x['port']) + '/' + x['protocol'] if x['port'] else ''}" for h, x in seen[:20])]
        detail += [f"Score in that report: {r['score']}"] if r["score"] is not None else []
        detail += [f"How sure the other scanner is (quality of detection): {r['quality']} of 100"] if r["quality"] is not None else []
        detail += [f"Ids: {', '.join(r['cve'][:30])}{' and more' if len(r['cve']) > 30 else ''}"] if r["cve"] else []
        detail += [f"Its advice: {' '.join(r['solution'].split())[:400]}"] if r["solution"] else []
        ids.append(case.findings.add(title=f"{got['scanner']} reports: {title[:200]}", detail="\n".join(detail), severity=severity, confidence="low", source=ADDON_ID, evidence_id=evidence_id, location=", ".join(dict.fromkeys(h["host"] for h, _ in seen[:5])),
                                     tags=["scan", "other-scanner", *r["cve"][:20]], not_checked=NOT_CHECKED).id)
    if len(order) > MAX_FINDINGS:
        lines.append(f"{len(order) - MAX_FINDINGS} more kinds of results are in the work file only.")
    lines += [f"  Note: {n}." for n in got["notes"]]
    return {"lines": lines, "findings": ids, "report_path": save(case, root, "import", {"evidence": evidence_id, **got}, ids)}


def compare(case, root, evidence_id: str, files: list, host: str | None) -> dict:
    """Our own work files against the report of the other scanner, for one host, by CVE id."""
    got = load(case, evidence_id)
    chosen = [h for h in got["hosts"] if host is None or host == h["host"] or host in h["names"]]
    if len(chosen) != 1:
        raise ValueError(f"say which host with --host: {', '.join(h['host'] for h in got['hosts'][:20]) or 'the report names none'}")
    mine: dict = {}
    for name in files:
        path = case.dir / "work" / name
        if Path(name).name != name or not path.is_file():
            raise ValueError(f"{name} is no work file of this case")
        for cve, how in reports.ours(json.loads(path.read_text(encoding="utf-8"))).items():
            mine.setdefault(cve, how)
    res = reports.compare(chosen[0], mine)
    lines = [f"{_host(chosen[0])}: compared by CVE id; our side: {', '.join(files)}.", f"Same: {len(res['same'])}. Only ours: {len(res['only_ours'])}. Only {got['scanner']}: {len(res['only_theirs'])}.",
             f"Results of {got['scanner']} without an id, not comparable in this way: {res['without_cve']}."]
    for title, key in (("Only ours", "only_ours"), (f"Only {got['scanner']}", "only_theirs"), ("Same", "same")):
        lines += [f"{title}: {r['cve']}" + (f"; ours: {r['ours']}" if "ours" in r else "") + (f"; theirs: {r['theirs'][:100]}" if "theirs" in r else "") for r in res[key][:25]]
        lines += [f"and {len(res[key]) - 25} more (work file)"] if len(res[key]) > 25 else []
    found = [case.findings.add(title=f"Comparison with {got['scanner']} on {chosen[0]['host']}: {len(res['same'])} same, {len(res['only_ours'])} only ours, {len(res['only_theirs'])} only theirs", detail="\n".join(lines), severity="info", confidence="medium",
                               source=ADDON_ID, evidence_id=evidence_id, location=chosen[0]["host"], tags=["scan", "other-scanner", "comparison"],
                               not_checked=["which side is right where they differ", "whether both looked at the same computer on the same day: the examiner chose the files", "results without a CVE id"]).id]
    return {"lines": lines, "findings": found, "report_path": save(case, root, "compare", {"evidence": evidence_id, "host": chosen[0]["host"], "files": files, **res}, found)}
