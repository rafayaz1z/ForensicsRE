"""GUI step 3 (branch gui-03): Programs (the work files of the programs_malware add-on, the revocation check) and the
Code Viewer (listings, rebuilt source and pseudo-C of the code_viewer add-on, with search and side by side).

Pages only read work files; the buttons start run.py analyze or run.py revocation as jobs."""
from __future__ import annotations

import html as _html
import re

from .gui import Refused, attr, esc, link, options, table
from .gui_case import check_input_file, pick_evidence
from .gui_pages import field, ok, register
from .gui_view import download_link, file_picker, load_json, render, section, start_of, text_view, work_files

PROGRAM_SECTIONS = [
    ("summary", "Summary (plain language, rule-based)"),
    ("parsed", "File structure: headers, sections, imports, exports, time stamps"),
    ("capabilities", "Capabilities (rules that matched, with their evidence)"),
    ("indicators", "Indicators found in the strings (addresses, names, paths)"),
    ("signer_chain", "Signature: certificates, chain and time stamp (no trust store; revocation: see below)"),
    ("catalog", "Catalog signature"), ("in_catalog", "Listed in a catalog"),
    ("resources", "Resources (hashed, typed by content)"),
    ("upx", "UPX packing (header)"), ("upx_unpacked", "UPX unpacked in memory (own code)"),
    ("package", "Packer or installer"), ("obfuscation", "Signs of obfuscation (each with its own confidence)"),
    ("hidden_text", "Hidden text: base64 and one-byte XOR"),
    ("hidden_text_more", "Hidden text: longer XOR keys, rolling XOR, ADD/ROL, RC4, text built on the stack"),
    ("hidden_text_deep", "Hidden text with keys from the same file (AES, DES, 3DES, RC2, ChaCha20)"),
    ("runtime_lookups", "Functions looked up while running (GetProcAddress, dlsym, names hidden as numbers)"),
    ("functions", "Function starts and known C library functions (stripped programs)"),
    ("archive", "Archive: table of contents (password-protected archives opened with a given password)"),
    ("split_archive", "Split archive"), ("nested", "Files inside files"),
    ("document", "Documents and macros (Office, PDF, scripts)"),
    ("strings_overview", "Strings overview"),
]
CODE_KINDS = [("", "listing"), ("source", "rebuilt source (C#, Java, Python)"), ("pseudo", "pseudo-C"),
              ("native", "native code listing"), ("native-pseudo", "native pseudo-C"),
              ("native-methods", "native methods"), ("resources", "resources"), ("manifest", "manifest")]


# ----------------------------------------------------------------------------------------------------------- programs
def programs_page(ctx):
    names = work_files(ctx.case, r"E[0-9]{3}-programs_malware-[0-9]{3}\.json")
    body = []
    if not names:
        body.append(f"<p>No program analysis yet. {link(ctx.curl('analyze'), 'Analyze a program')} "
                    "(add-on programs_malware).</p>")
    else:
        chosen = ctx.q("w") if ctx.q("w") in names else names[-1]
        d = load_json(ctx.case, chosen)
        ev = d.get("evidence") or {}
        s = d.get("summary") or {}
        body += [file_picker(ctx, "programs", names, chosen),
                 table(["Field", "Value"], [["Evidence", f"{ev.get('id')} {ev.get('path')}"], ["SHA-256", ev.get("sha256")],
                                            ["File type", d.get("file_type")], ["Analyzed", d.get("analyzed_at")],
                                            ["Add-on", f"{(d.get('addon') or {}).get('id')} {(d.get('addon') or {}).get('version')}"],
                                            ["Static only (never run)", "yes" if d.get("static_only") else "no"]]),
                 f"<h2>{esc(s.get('headline') or 'Summary')}</h2>",
                 f"<p>Attention: <strong>{esc(s.get('attention') or '-')}</strong> {esc(s.get('attention_text') or '')}</p>"]
        if s.get("not_checked"):
            body += ["<p>Not checked:</p><ul>"] + [f"<li>{esc(n)}</li>" for n in s["not_checked"]] + ["</ul>"]
        for key, title in PROGRAM_SECTIONS:
            body.append(section(title, d.get(key), open_=key == "summary"))
        extra = [k for k in d if k not in dict(PROGRAM_SECTIONS) and k not in
                 ("tool", "addon", "packs", "analyzed_at", "evidence", "file_type", "static_only", "findings")]
        for k in extra:
            body.append(section(k, d.get(k)))
        strings = re.sub(r"\.json$", "-strings.json", chosen)
        body.append(f"<p>{download_link(ctx, chosen)} | "
                    + (download_link(ctx, strings) if strings in work_files(ctx.case, re.escape(strings)) else "no strings file")
                    + "</p>")
        rev = work_files(ctx.case, rf"{re.escape(chosen[:5])}revocation-[0-9]{{3}}\.json")
        body.append("<h2>Revocation (were the certificates taken back?)</h2>")
        for r in rev:
            body.append(section(f"Revocation check {r}", load_json(ctx.case, r), open_=True))
        if not rev:
            body.append("<p>No revocation check yet for this evidence.</p>")
        body.append(ctx.post(ctx.curl("do/revocation"),
                             f'<input type="hidden" name="evidence" value="{attr(ev.get("id") or "")}">'
                             '<p><label>Revocation list files (.crl), one full path on each line (optional): '
                             '<textarea name="crl" rows="2" maxlength="4000"></textarea></label></p>'
                             '<p><label>Servers you allow to be asked (names from the certificate), separated by spaces '
                             '(optional; without them nothing goes on the network): <input type="text" name="online" '
                             'maxlength="500" size="60"></label></p>', "Check revocation (run.py revocation)", cls="block"))
    return ok(ctx, "Programs", body, current="programs",
              limits="Shows the work file of one static program analysis: the program is read, never run. Rules and "
                     "signs are indicators, not proof; \"nothing found\" never means safe. Lists show at most 200 rows "
                     "(download the work file for all). A signature check without a revocation check does not say "
                     "whether a certificate was taken back.")


def revocation(ctx, fields):
    eid = pick_evidence(ctx, fields)
    argv = ["revocation", "--case", ctx.case.case_id, "--evidence", eid]
    for line in field(fields, "crl").splitlines():
        if line.strip():
            argv += ["--crl", check_input_file(line, "revocation list")]
    for name in field(fields, "online").split():
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", name):
            raise Refused(f"{name!r} is not a server name.")
        argv += ["--online", name]
    return ctx.gui.start_job(ctx, f"Revocation check of {eid}", argv, ctx.case.case_id)


# -------------------------------------------------------------------------------------------------------- code viewer
def _texts(ctx, base) -> list:
    stem = base[:-5]
    return [n for n in work_files(ctx.case, re.escape(stem) + r"(-[a-z-]+)?\.txt")]


def code_page(ctx):
    names = work_files(ctx.case, r"E[0-9]{3}-code_viewer-[0-9]{3}\.json")
    body = []
    if not names:
        body.append(f"<p>No code listing yet. {link(ctx.curl('analyze'), 'Analyze a program')} with the add-on "
                    "code_viewer.</p>")
        return ok(ctx, "Code Viewer", body, current="code", limits=CODE_LIMITS)
    chosen = ctx.q("w") if ctx.q("w") in names else names[-1]
    d = load_json(ctx.case, chosen)
    texts = _texts(ctx, chosen)
    left = ctx.q("left") if ctx.q("left") in texts else (texts[0] if texts else "")
    right = ctx.q("right") if ctx.q("right") in texts else ""
    query = ctx.q("q").strip()[:200]
    ev = d.get("evidence") or {}
    body += [file_picker(ctx, "code", names, chosen),
             f"<p>Evidence {esc(ev.get('id'))} {esc(ev.get('path'))}, SHA-256 {esc(ev.get('sha256'))}. "
             f"Problem: {esc(d.get('problem') or 'none')}.</p>"]
    kinds = [k for k in ("java", "android", "assembly", "machine_code", "python", "counts", "limits", "types",
                         "native_functions", "rebuilt_source", "pseudo_code", "android_native", "texts", "references")
             if d.get(k) not in (None, [], {})]
    for k in kinds:
        body.append(section(k.replace("_", " "), d.get(k)))
    if texts:
        topts = [(t, f"{t} ({_kind(t)})") for t in texts]
        body.append(f'<form method="get" action="{ctx.curl("code")}"><fieldset><legend>View</legend>'
                    f'<input type="hidden" name="w" value="{attr(chosen)}">'
                    f'<label>Left: <select name="left">{options(topts, left)}</select></label>'
                    f'<label>Right (side by side): <select name="right">{options([("", "none")] + topts, right)}</select></label>'
                    f'<label>Search: <input type="text" name="q" value="{attr(query)}" maxlength="200"></label>'
                    '<button type="submit">Show</button></fieldset></form>')
        keep = {"w": chosen, "left": left, "right": right}
        start = start_of(ctx)
        if right:
            body.append('<div class="cols">'
                        f"<div><h3>{esc(left)}</h3>{text_view(ctx, 'code', left, query, start, keep)}</div>"
                        f"<div><h3>{esc(right)}</h3>{text_view(ctx, 'code', right, query, start, keep)}</div></div>")
        else:
            body.append(f"<h3>{esc(left)}</h3>" + text_view(ctx, "code", left, query, start, keep))
        body.append("<p>" + " | ".join(download_link(ctx, t) for t in texts) + "</p>")
    return ok(ctx, "Code Viewer", body, current="code", limits=CODE_LIMITS)


CODE_LIMITS = ("Listings are the tool's own reading of the instructions (x86, x64, ARM, Thumb, ARM64, MIPS, IL, Java "
               "bytecode, Dalvik, Python); rebuilt source and pseudo-C are approximations: a part that could not be "
               "rebuilt is shown as instructions and says so. Nothing is run. Search is a plain text search in the "
               "chosen files (at most 200 matching lines shown); the page shows 400 lines at a time.")


def _kind(name) -> str:
    m = re.search(r"-code_viewer-[0-9]{3}(?:-([a-z-]+))?\.txt$", name)
    k = (m.group(1) or "") if m else ""
    return dict(CODE_KINDS).get(k, k or "listing")


register(pages={"programs": programs_page, "code": code_page}, actions={"revocation": revocation},
         built={"programs": "Programs", "code": "Code Viewer"})
