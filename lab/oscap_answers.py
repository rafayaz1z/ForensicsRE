"""LAB ONLY (vx-18): OpenSCAP's answers as [(rule, [CIS numbers], result)] for lab/oracle_cis_login.py.
    python3 lab/oscap_answers.py DATASTREAM.xml RESULTS OUT.json     (the CIS numbers come from the rules' references to cisecurity.org/benchmark)
RESULTS: the --results XML file, or the text that oscap xccdf eval prints ("Rule ..." then "Result ..."; used when oscap cannot save
its XML file, as when /tmp is full)."""
import json
import sys
import xml.etree.ElementTree as ET

numbers = {}
for _, el in ET.iterparse(sys.argv[1]):
    if el.tag.endswith("}Rule"):
        refs = [r.text.strip() for r in el if r.tag.endswith("}reference") and "cisecurity.org/benchmark/" in (r.get("href") or "") and r.text]
        numbers[el.get("id")] = [n for t in refs for n in t.replace(",", " ").split()]
        el.clear()
out = []
if open(sys.argv[2], "rb").read(5) == b"<?xml":
    for _, el in ET.iterparse(sys.argv[2]):
        if el.tag.endswith("}rule-result"):
            result = next((c.text for c in el if c.tag.endswith("}result")), None)
            out.append((el.get("idref"), numbers.get(el.get("idref"), []), result))
            el.clear()
else:
    rule = None
    for line in open(sys.argv[2], encoding="utf-8", errors="replace", newline="\n"):
        key, _, value = line.rstrip("\n").partition("\t")
        key = key.strip()                                               # oscap writes "Rule\r\t..." (a carriage return before the tab)
        if key == "Rule":
            rule = value.strip()
        elif key == "Result" and rule:
            out.append((rule, numbers.get(rule, []), value.strip()))
            rule = None
json.dump(out, open(sys.argv[3], "w"))
print(len(out), "results,", sum(bool(n) for _, n, _ in out), "with CIS numbers")
