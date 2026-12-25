"""LAB ONLY (G8, re-09): planted PDFs written by pikepdf (qpdf) in several forms, and ordinary PDFs, against pikepdf.
    PY lab/oracle_pdf.py OUTDIR [ORDINARY.pdf ...]"""
import hashlib
import sys
from pathlib import Path

import pikepdf

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.document import examine, pdf  # noqa: E402

out = Path(sys.argv[1])
out.mkdir(exist_ok=True)
blob, js = Path("/usr/bin/true").read_bytes()[:20000], "app.alert('hello (1) \u00e9');"
SAVE = {"plain": {}, "packed": {"object_stream_mode": pikepdf.ObjectStreamMode.generate}, "linear": {"linearize": True},
        "raw": {"compress_streams": False}, "locked": {"encryption": pikepdf.Encryption(owner="o", user="u")}}
good = total = 0
for where in ("open", "page", "names", "stream"):
    for form, options in SAVE.items():
        p = pikepdf.new()
        p.add_blank_page()
        action = pikepdf.Dictionary(S=pikepdf.Name.JavaScript, JS=p.make_stream(js.encode("latin-1")) if where == "stream" else pikepdf.String(js))
        if where == "page":
            p.pages[0].AA = pikepdf.Dictionary(O=p.make_indirect(action))
        elif where == "names":
            p.Root.Names = pikepdf.Dictionary(JavaScript=pikepdf.Dictionary(Names=[pikepdf.String("a"), p.make_indirect(action)]))
        else:
            p.Root.OpenAction = p.make_indirect(action)
        p.attachments["t\u00e9st.bin"] = blob
        path = out / f"{where}-{form}.pdf"
        p.save(path, **options)
        r = examine.examine(path.read_bytes(), "pdf")
        code, files = [c["text"] for c in r["code"]], [(n, hashlib.sha256(b).hexdigest()) for n, b in r["members"]]
        found = {s["id"] for s in r["signs"]}
        if form == "locked":
            ok = "encrypted" in found and not code and not files
        else:
            ok = code == [js] and files == [("t\u00e9st.bin", hashlib.sha256(blob).hexdigest())] and "javascript" in found and \
                ("starts_by_itself" in found) == (where != "names")
        good, total = good + ok, total + 1
        if not ok:
            print("DIFFERENT", path.name, found, code, files, r["notes"])
print(f"planted: {good} of {total} as expected")
same = 0
for name in sys.argv[2:]:
    ours = pdf.read(Path(name).read_bytes())
    with pikepdf.open(name) as p:
        want = [o for o in p.objects if not isinstance(o, (int, type(None)))]
    r = examine.examine(Path(name).read_bytes(), "pdf")
    same += ours["objects"] >= len(want)
    print(Path(name).name, "objects ours", ours["objects"], "qpdf", len(want), [s["id"] for s in r["signs"]], ours["notes"][:2])
