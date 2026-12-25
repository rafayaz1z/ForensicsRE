"""LAB ONLY (va-13, in the VM): the text of a PDF report as pdftotext reads it, against the HTML report and the findings of the case.
    python3 lab/oracle_va_pdf.py CASEFOLDER REPORTFOLDER"""
import html
import json
import re
import subprocess
import sys
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

case, folder = Path(sys.argv[1]), Path(sys.argv[2])


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.out, self.skip = [], 0

    def handle_starttag(self, tag, _attrs):
        self.skip += tag in ("style", "script", "title")
        self.out.append(" ")

    def handle_endtag(self, tag):
        self.skip -= tag in ("style", "script", "title")
        self.out.append(" ")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


page = Text()
page.feed((folder / "report.html").read_text(encoding="utf-8"))
raw = subprocess.run(["pdftotext", "-raw", str(folder / "report.pdf"), "-"], capture_output=True, check=True).stdout.decode()
sheets = raw.split("\f")
lines = [x for s in sheets for x in s.splitlines()]
common = {x for x, n in Counter(lines).items() if n >= max(3, len(sheets) - 2)}
tight = lambda s: re.sub(r"\s+", "", s)  # noqa: E731
pdf = tight("\n".join(x for x in lines if x not in common and not re.fullmatch(r"(?:Page|page) \d+.*", x)))
web = tight("".join(page.out))
print(len(sheets) - 1, "pages; lines on every page:", sorted(common)[:4], "| letters in the PDF", len(pdf), "in the page", len(web))
hold = {"title": [0, 0], "detail line": [0, 0], "not checked": [0, 0]}
missing = []
for line in (case / "findings.jsonl").read_text(encoding="utf-8").splitlines() if (case / "findings.jsonl").is_file() else []:
    f = json.loads(line)
    for kind, texts in (("title", [f["title"]]), ("detail line", f["detail"].splitlines()), ("not checked", f["not_checked"])):
        for text in texts:
            if not text.strip():
                continue
            hold[kind][1] += 1
            here, there = tight(text) in pdf, tight(text) in web
            hold[kind][0] += here
            if not here:
                missing.append((f["id"], kind, "also not in the page" if not there else "in the page", text[:150]))
print({k: f"{a} of {b}" for k, (a, b) in hold.items()})
print(*missing[:25], sep="\n")
words = Counter(re.findall(r"[^\s]+", "".join(page.out))) - Counter(re.findall(r"[^\s]+", raw))
print("words of the page that the PDF does not hold as often (line breaks cut long words):", sum(words.values()), words.most_common(12))
