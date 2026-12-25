"""LAB ONLY (va-23): our reading of public sample reports against a plain count with regular expressions.   py -3.14 lab/oracle_reports.py FOLDER"""
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import reports  # noqa: E402

for path in sorted(Path(sys.argv[1]).iterdir()):
    if path.suffix not in (".nessus", ".xml"):
        continue
    data = path.read_bytes()
    text, got = data.decode("utf-8", "replace"), reports.read(data)
    rows = [r for h in got["hosts"] for r in h["results"]]
    if got["scanner"] == "Nessus":
        items = re.findall(r"<ReportItem [^>]*>.*?</ReportItem>|<ReportItem [^>]*/>", text, re.S)
        theirs = (text.count("<ReportHost "), len(items), Counter(re.search(r'severity="(\d)"', i)[1] for i in items), sum(len(set(re.findall(r"<cve>(.*?)</cve>", i))) for i in items), sum(int(re.search(r'\bport="(\d+)"', i)[1]) for i in items))
        mine = (len(got["hosts"]), len(rows), Counter(str(reports.LEVELS.index(r["severity"])) for r in rows), sum(len(r["cve"]) for r in rows), sum(r["port"] for r in rows))
    else:
        items = re.findall(r"<result id=.*?</result>", text, re.S)
        theirs = (len(items), sum(len(set(re.findall(r'CVE-\d{4}-\d{4,}', " ".join(re.findall(r"<ref [^>]*>|<cve>.*?</cve>", i))))) for i in items), Counter(re.search(r"</nvt>.*?<severity>(.*?)</severity>", i, re.S)[1] for i in items))
        mine = (len(rows), sum(len(r["cve"]) for r in rows), Counter(str(r["score"]) for r in rows))
    print("equal    " if mine == theirs else "DIFFERENT", path.name, got["scanner"], mine, "" if mine == theirs else theirs, got["notes"][:2])
