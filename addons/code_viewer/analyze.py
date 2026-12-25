"""Code Viewer add-on 0.3.0: classes, methods, instructions and rebuilt source of .NET programs and of Java (.class, .jar). 0.4.0: machine code of x86 and x86-64 programs. 0.5.0: simple pseudo-C from it. 0.6.0: Android (.dex, .apk). 0.7.0: rebuilt source, manifest and resources of it. 0.8.0: floating point and vectors in the pseudo-C.

Reads the evidence once, read-only, checks its fingerprint, saves the whole listing as text and a short JSON file in
the case's work folder, and writes one finding. The program is never run. The source is rebuilt from the IL, it is not the original.
"""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile
from pathlib import Path

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import packs
from forensicsre.core.codes import code_text
from forensicsre.core.custody import utc_now
from forensicsre.core.hashing import hash_file
from forensicsre.engines.binary import android as app_parts, android_set, apksig, dex, dex_source, dotnet, dotnet_source, elf, java, java_source, kotlin_meta, oatdex, native as machine_code, packages, pe, python_code

ADDON_ID = "code_viewer"
MAX_FILE = 64 * 1024 * 1024
MAX_PYTHON = 512 * 1024 * 1024                 # PyInstaller programs bring a whole Python and its libraries along
MAX_APP = 512 * 1024 * 1024                    # Android apps and other ZIP files: machine code for several processors makes them large
APP_SECONDS = 60.0                             # for the machine code of one app
SCREEN_LINES = 70
NOT_CHECKED = [
    "the program was not run; the behaviour while running is not known",
    "this is IL (the .NET instruction language), not the source code; comments and most local names are not in the file",
    "the rebuilt source is a reading aid made from the IL, not the original source; the IL listing is what counts when they differ; lambdas, iterators, async methods and inner functions are put back "
    "from the helper classes of the compiler, and only the listing still shows these classes; async iterators and programs changed by an obfuscator keep them",
    "names are shown as stored; an obfuscator can rename everything or hide texts, and that is not undone",
    "precompiled native code, resources and code loaded or built while running are not listed",
]

PYTHON_NOT_CHECKED = [
    "the program was not run; the behaviour while running is not known",
    "the rebuilt source is a reading aid, not the original: comments are not stored, and a return may stand at another place than in the original",
    "modules of the Python standard library and of PyInstaller itself are only named: whether they were changed was not checked",
    "a module counts as standard by its name alone",
    "program libraries (.so, .pyd, .dll) inside the package are not listed here; the program that starts the Python is not listed either",
    "whether the rebuilt source does the same as this very program: that was checked on our own random functions and on Python's own test files, not on this file",
    "in about 1 of 1,000 functions with nested try parts the rebuilt source names another earlier error (\"During handling of ...\") than the original",
    "a function whose steps are not understood stays a list of instructions, with the reason",
]
JAVA_NOT_CHECKED = [
    "the program was not run; the behaviour while running is not known",
    "this is bytecode (the Java instruction language), not the source code; comments are not in the file",
    "the rebuilt source is a reading aid made from the bytecode, not the original source; the listing is what counts when they differ",
    "names are shown as stored; an obfuscator can rename everything or hide texts, and that is not undone",
    "archives inside a .jar file, native libraries, signatures of the .jar file and code loaded while running are not read",
]

DEX_NOT_CHECKED = [
    "the program was not run; the behaviour while running is not known",
    "the listing shows Dalvik instructions (the instruction language of Android), not source code; the rebuilt source is a reading aid made from them, "
    "not the original source, and cannot be compiled as it is; the listing is what counts when they differ",
    "names are shown as stored; an obfuscator can rename everything or hide texts, and that is not undone",
    "of an .apk the files it carries along (pictures, data, programs in places other than lib) are not read; machine code and the signature have findings of their own",
    "code that is loaded, decrypted or built while running is not seen",
]

APP_NATIVE_NOT_CHECKED = [
    "the library was not run; which parts of it the app really uses is not known",
    "the machine code is listed for one kind of processor; the libraries for the others are only compared by their names",
    "a method whose code is given to Android while the library runs is only found when its name stands in a ready list of the library; a list built while running, encrypted or packed code is not seen",
    "a library that the app fetches or unpacks later is not in this file",
]

SET_NOT_CHECKED = [
    "pieces that are not in this file: an app store hands out only the pieces that fit one device",
    "whether the pieces came from the same download: only package name, version code and signer are compared",
    "pictures, data and expansion files (.obb) beside the .apk files",
]

NATIVE_NOT_CHECKED = [
    "the program was not run; the behaviour while running is not known",
    "this is machine code as text (assembly), not source code",
    "the pseudo-C is a reading aid made from the machine code, not the original source: names and kinds of variables, structures and comments are not "
    "in the file, a function without a result looks as if it returned one; the listing is what counts when they differ",
    "of floating point and vector instructions the pseudo-C has only common ones; the others stay there as ASM lines",
    "functions that are only reached through an address computed while running can be missing; a jump table (switch) is only followed when it can be read for certain",
    "code that is packed, encrypted or changed while running is not seen",
    "names sub_... and loc_... are made by this tool from the address; they are not in the file",
    "rare instructions are not known (listed in docs/GAPS.md) and shown as (bad)",
]

RISC_NOT_CHECKED = [
    "ARM, ARM64 and MIPS: results of 8 bytes in two 32-bit registers, functions with a stack size that changes (alloca), saturating and rounding "
    "vector instructions, SVE, SME, MIPS MSA, microMIPS and MIPS16 are not rebuilt; very small numbers count as they are, the vector part of 32-bit ARM may treat them as 0",
]


def _quoted(text: str) -> str:
    return f"\"{code_text(text[:120], single_line=True, quoted=True)}\""


def _write(path: Path, text: str) -> str:
    raw = text.encode("utf-8", "replace")
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _native(case, machine, why: str, evidence_id: str, sha256: str, path: Path, work: Path, stem: str, files: dict, report: dict) -> tuple:
    """Listing and finding for machine code (x86, x86-64, ARM, ARM64, MIPS); fills files and report."""
    lines = [code_text(x, single_line=True) for x in machine.listing()]
    c, name = machine.counts, f"{stem}.txt"
    kind = machine_code.processor(machine)
    files[name] = _write(work / name, "\n".join([
        f"ForensicsRE machine code listing of evidence {evidence_id}, SHA-256 {sha256}",
        f"{kind} instructions, not source code. The program was not run. Names sub_... and loc_... are made from the address.", "", *lines]) + "\n")
    rebuilt, pseudo_name = [code_text(x, single_line=True) for x in machine.pseudo()], f"{stem}-pseudo.txt"
    files[pseudo_name] = _write(work / pseudo_name, "\n".join([
        f"// ForensicsRE: simple pseudo-C made from the machine code of evidence {evidence_id}, SHA-256 {sha256}",
        "// Not the original source: names, kinds of variables and comments are not in the file. The program was not run.",
        f"// {c['pseudo_whole']} functions rebuilt, {c['pseudo_with_asm']} with ASM lines inside, {c['pseudo_not']} not (the reason stands there).", "", *rebuilt]) + "\n")
    named = [machine.name(a) for a in machine.starts if a in machine.names]
    report.update({"problem": None, "machine_code": {"bits": machine.bits, **c, "limits": machine.limits, "named_functions": named}, "listing": name, "pseudo_code": pseudo_name})
    finding = case.findings.add(
        source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="medium", location=str(path),
        title=f"Machine code listing: {c['functions']} functions, {c['instructions']} {kind} instructions (not source code)",
        detail="\n".join([f"No .NET code: {why}.", f"Functions found: {c['functions_found']}; listed: {c['functions']}; with a name in the file: {len(named)}",
                          f"Instructions: {c['instructions']}; bytes that could not be read as an instruction: {c['not_decoded']}",
                          f"Blocks: {c['blocks']}; loops: {c['loops']}; jump tables (switch) followed: {c['jump_tables']}",
                          f"Jumps to an address computed while running (not followed): {c['computed_jumps']}", f"Full listing: work/{name}",
                          f"Simple pseudo-C (a reading aid, not the source): work/{pseudo_name}; {c['pseudo_whole']} functions rebuilt, "
                          f"{c['pseudo_with_asm']} with assembly lines inside, {c['pseudo_not']} not"]),
        not_checked=NATIVE_NOT_CHECKED + (RISC_NOT_CHECKED if kind[:3] != "x86" else []) + machine.limits, tags=["code-listing", "machine-code"])
    more = [f"... {len(lines) - SCREEN_LINES} more lines in the listing file"] if len(lines) > SCREEN_LINES else []
    return finding, "\n".join([finding.title, f"Listing: {work / name}", f"Simple pseudo-C (not the source): {work / pseudo_name}", "", *lines[:SCREEN_LINES], *more])


def _manifest(case, parts: dict, evidence_id: str, sha256: str, path: Path, work: Path, stem: str, files: dict, report: dict):
    """What the app says about itself: a second finding, the manifest as XML and the list of resources."""
    f, name = parts["facts"], f"{stem}-manifest.txt"
    files[name] = _write(work / name, f"<!-- ForensicsRE: AndroidManifest.xml of evidence {evidence_id}, SHA-256 {sha256}, written back as text -->\n"
                         + "\n".join(code_text(x, single_line=True) for x in app_parts.xml_text(parts["manifest"]).split("\n")) + "\n")
    items = parts["resources"]["items"] if parts["resources"] else []
    detail = [f"Package: {_quoted(f['package'] or '?')}; version: {_quoted(f['version'] or '?')}; shown name: {_quoted(f['label'] or '?')}",
              f"Made for Android API level {f['target_sdk'] or '?'}, runs from level {f['min_sdk'] or '1'}"]
    detail += ["The app allows debugging (debuggable): unusual for a published app"] if f["debuggable"] else []
    asked = [p.rpartition(".")[2] for p in f["permissions"]]
    strong = [p for p in asked if p in app_parts.SENSITIVE]
    detail += [f"Permissions asked for: {len(asked)}" + (": " + ", ".join(_quoted(p) for p in asked[:60]) if asked else "")]
    detail += [f"Of them, permissions that reach private data, calls, messages or other apps: {', '.join(strong)} (many ordinary apps ask for these too)"] if strong else []
    for kind in ("activity", "service", "receiver", "provider"):
        rows = [p for p in f["parts"] if p["kind"].startswith(kind)]
        opened = [p for p in rows if p["exported"] == "true"]
        detail += [f"{kind.capitalize()} entries: {len(rows)}, open to other apps: {len(opened)}" + "".join(
            f"\n  - {_quoted(p['name'])}" + (f" reacts to {', '.join(_quoted(a) for a in p['actions'][:6])}" if p["actions"] else "") for p in opened[:15])] if rows else []
    detail += [f"Manifest as text: work/{name}"]
    if items:
        table = f"{stem}-resources.txt"
        files[table] = _write(work / table, f"ForensicsRE: resources of evidence {evidence_id}, SHA-256 {sha256} (number, name, variant, value)\n" + "\n".join(
            code_text(f"0x{n:08x} {label} ({variant}) " + (one if one is not None else "{" + ", ".join(f"{k}={v}" for k, v in many) + "}"), single_line=True) for n, label, variant, one, many in items) + "\n")
        detail += [f"Resources: {len(items)}; list: work/{table}"]
    report["android"].update({"manifest": f, "resources": len(items)})
    case.findings.add(
        source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="high", location=str(path),
        title=f"Android app {_quoted(f['package'] or '?')}: {len(asked)} permissions asked for, {len(f['parts'])} entry points", detail="\n".join(detail),
        not_checked=["what the app does with its permissions: asking for one says nothing about the purpose", "permissions and parts that are added while running",
                     "files inside the app other than the manifest, the resource table and the code", "the signature of the app (a finding of its own)", *parts["problems"]], tags=["android", "manifest"])


def _seal(case, piece: dict, notes: list, evidence_id: str, path: Path) -> None:
    """The signature finding of one .apk."""
    values = apksig.finding(piece["signature"])
    if piece["name"]:
        values["title"] = f"{_quoted(piece['name'])}: {values['title']}"
    values["detail"] = "\n".join([values["detail"], *notes])
    case.findings.add(source=ADDON_ID, evidence_id=evidence_id, location=str(path) + (f" : {piece['name']}" if piece["name"] else ""), **values)


def _app_set(case, found: dict, evidence_id: str, path: Path) -> None:
    """Which pieces an app consists of and whether they belong together."""
    rows, wrong = [], android_set.together(found) if found["kind"] != "bundle" else []
    for p in found["pieces"] or found["modules"]:
        f = p["facts"]
        libraries = sorted({x["abi"] for x in p["libraries"]})
        rows.append(f"  - {_quoted(p['name'] or path.name)}: " + (f"piece {_quoted(f['split'])}" if f["split"] else "base package") + f", package {_quoted(f['package'] or '?')}, version code {f['code'] or '?'}"
                    + (", with app code" if p["dex"] else "") + (f", machine code for {', '.join(libraries)}" if libraries else "") + (f"; {p['problem']}" if p.get("problem") else ""))
    what = {"set": "a set of .apk files", "bundle": "an app bundle (.aab), from which a store builds the .apk files", "apk": "one piece of an app that comes in several"}[found["kind"]]
    level = next((s for s in ("medium", "low") if s in [w[0] for w in wrong]), "info")
    case.findings.add(
        source=ADDON_ID, evidence_id=evidence_id, severity=level, confidence="high", location=str(path),
        title=f"Android app in pieces: {len(rows)} read" + (f"; points that do not fit together: {sum(w[0] != 'info' for w in wrong)}" if level != "info" else ""),
        detail="\n".join([f"This is {what}.", *rows[:60], *([f"  ... and {len(rows) - 60} more"] if len(rows) > 60 else []), *(f"Note: {text}" for _, text in wrong[:40]),
                          "How it was found: the manifest of every part was read." if found["kind"] == "bundle" else
                          "How it was found: the manifest and the signature of every piece were read and compared with those of the base package."]),
        not_checked=SET_NOT_CHECKED + (["the resource tables of modules other than base"] if found["kind"] == "bundle" else []) + found["problems"][:10], tags=["android", "split-app"])


def _app_native(case, data: bytes, found: dict, natives: list, evidence_id: str, sha256: str, path: Path, work: Path, stem: str, files: dict, report: dict) -> None:
    """The machine code inside an app, with the Java methods that call it."""
    places = [(p["name"], x) for p in found["pieces"] or found["modules"] for x in p["libraries"]]
    if not places:
        return
    end, exports, tables, rows, problems = time.monotonic() + APP_SECONDS, {}, {}, [], []
    chosen = {id(x) for x in android_set.chosen([x for _, x in places])}
    listing, pseudo, names_of = [], [], {}
    total = {"functions": 0, "instructions": 0, "pseudo_whole": 0}
    inner = {}                                                            # one opened .apk at a time
    with zipfile.ZipFile(io.BytesIO(data)) as outer:
        for piece, x in places:
            label = (f"{piece}/" if piece and found["kind"] == "set" else "") + x["path"]
            row = {"file": label, "processor": x["abi"], "size": x["size"], "sha256": None, "functions": None, "note": None}
            rows.append(row)
            if x["size"] > android_set.MAX_MEMBER:
                row["note"] = "not read (size limit)"
                continue
            try:
                if found["kind"] == "set":
                    if piece not in inner:
                        inner.clear()
                        inner[piece] = zipfile.ZipFile(io.BytesIO(outer.read(piece)))
                    blob = inner[piece].read(x["path"])
                else:
                    blob = outer.read(x["path"])
            except android_set.BROKEN as exc:
                row["note"] = f"could not be unpacked ({type(exc).__name__})"
                continue
            row["sha256"] = hashlib.sha256(blob).hexdigest()
            if blob[:4] != b"\x7fELF":
                row["note"] = "not a program library, despite its place"
                continue
            parsed = elf.parse(blob)
            real = android_set.MACHINES.get(int.from_bytes(blob[18:20], "big" if blob[5] == 2 else "little"), "?")
            if x["abi"] in android_set.ABIS and real[:3] != x["abi"][:3]:
                row["note"] = f"lies in the folder for {x['abi']}, but is made for {real}"
            names = {e["name"] for e in parsed.get("exports", [])}
            names_of.setdefault(x["name"], {})[x["abi"]] = {n for n in names if n.startswith("Java_")}
            if id(x) not in chosen:
                continue
            exports[label] = names
            try:
                tables[label] = android_set.registered(blob, parsed)
            except (ValueError, IndexError, KeyError, OverflowError) as exc:
                problems.append(f"{label}: its list of names could not be read ({type(exc).__name__})")
            if time.monotonic() > end:
                row["note"] = "its machine code was not listed: the time limit for one app was reached"
                continue
            try:
                machine = machine_code.read(blob, parsed)
                lines = list(machine.listing())
                rebuilt = list(machine.pseudo())
            except machine_code.NotReadable as exc:
                row["note"] = str(exc)
                continue
            c = machine.counts
            row["functions"] = c["functions"]
            total = {k: total[k] + c[k] for k in total}
            listing += [f"// ===== {label}", "", *lines, ""]
            pseudo += [f"// ===== {label}", "", *rebuilt, ""]
            problems += [f"{label}: {text}" for text in machine.limits]
    natives = list(dict.fromkeys(natives))                                # the same class can stand in several pieces
    got = android_set.matches(natives, exports, tables)
    java_name = dex.java_name
    say = lambda n: f"{java_name(n[0])}.{n[1]}"                           # noqa: E731
    head = [f"of evidence {evidence_id}, SHA-256 {sha256}", "The app was not run. Names sub_... are made from the address."]
    name, source, links = f"{stem}-native.txt", f"{stem}-native-pseudo.txt", f"{stem}-native-methods.txt"
    table = [f"{say(n)} {n[2]} -> {entry} in {', '.join(libs)}" for n, entry, libs in got["found"]] \
        + [f"{say(n)} {n[2]} -> 0x{a:x} in {lib} (from its ready list of names" + (f"; {many} methods of the app have this name and these kinds" if many > 1 else "") + ")" for n, a, lib, many in got["listed"]] \
        + [f"{say(n)} {n[2]} -> no code found" for n in got["open"]] + [f"(no such method in the app) -> {entry} in {lib}" for lib, entry in got["unused"]]
    files[name] = _write(work / name, "\n".join(["ForensicsRE machine code listing of the libraries " + head[0], head[1], "", *(code_text(x, single_line=True) for x in listing)]) + "\n")
    files[source] = _write(work / source, "\n".join(["// ForensicsRE: simple pseudo-C of the libraries " + head[0], "// A reading aid, not the original source. " + head[1], "", *(code_text(x, single_line=True) for x in pseudo)]) + "\n")
    files[links] = _write(work / links, "\n".join(["ForensicsRE: native methods of the app and their machine code, " + head[0], "", *(code_text(x, single_line=True) for x in table)]) + "\n")
    report["android_native"] = {"libraries": rows, "methods": len(natives), "by_name": len(got["found"]), "by_list": len(got["listed"]), "open": [say(n) for n in got["open"]], "unused": [e for _, e in got["unused"]],
                                **total, "files": [name, source, links]}
    detail = [f"Libraries and programs: {len(rows)}"] + [f"  - {_quoted(r['file'])} ({r['processor']}, {r['size']:,} bytes" + (f", {r['functions']} functions" if r["functions"] is not None else "")
                                                         + ")" + (f": {r['note']}" if r["note"] else "") for r in rows[:40]]
    detail += [f"  ... and {len(rows) - 40} more"] if len(rows) > 40 else []
    if natives:
        detail += [f"Native methods of the app: {len(natives)}; code found by the name: {len(got['found'])}, by a ready list in the library: {len(got['listed'])}, not found: {len(got['open'])}"]
        detail += [f"  - no code found for {_quoted(say(n))}" for n in got["open"][:15]]
    if got["unused"]:
        coded = any(p["dex"] for p in found["pieces"] or found["modules"])
        detail += [f"Names made for a Java method that this {'app does not have' if coded else 'piece does not have, it holds no app code'}: {len(got['unused'])}{' (often left over, or used by another piece)' if coded else ''}"] + [f"  - {_quoted(e)}" for _, e in got["unused"][:10]]
    for lib, kinds in sorted(names_of.items()):
        if len(kinds) > 1 and len({frozenset(v) for v in kinds.values()}) > 1:
            all_names = set.union(*kinds.values())
            detail += [f"{_quoted(lib)} does not offer the same Java names for every processor: " + "; ".join(f"{abi}: {len(v)} of {len(all_names)}" for abi, v in sorted(kinds.items()))]
    detail += [f"Methods and their code: work/{links}", f"Machine code listing ({total['functions']} functions, {total['instructions']} instructions): work/{name}", f"Simple pseudo-C (a reading aid, not the source): work/{source}",
               "How it was found: the names that JNI (the bridge from Java to machine code) prescribes, and lists of names and addresses inside the library."]
    odd = any(r["note"] and "is made for" in r["note"] or r["note"] and "despite" in r["note"] for r in rows)
    case.findings.add(
        source=ADDON_ID, evidence_id=evidence_id, severity="low" if odd else "info", confidence="high", location=str(path),
        title=f"Machine code in the app: {len(rows)} libraries or programs" + (f", {len(got['found']) + len(got['listed'])} of {len(natives)} native methods linked to their code" if natives else ""),
        detail="\n".join(detail), not_checked=APP_NATIVE_NOT_CHECKED + problems[:10], tags=["android", "machine-code"])


def _beside(case, item: dict) -> tuple:
    """(content, note) of the .idsig file of the same case that belongs to this .apk; its fingerprint is checked too."""
    want = Path(item["path"]).name + ".idsig"
    for e in case.evidence.all():
        if Path(e["path"]).name == want:
            try:
                raw = Path(e["path"]).read_bytes() if Path(e["path"]).stat().st_size <= android_set.MAX_MEMBER else b""
            except OSError:
                return None, f"The v4 signature file {e['id']} could not be opened."
            if hashlib.sha256(raw).hexdigest() != e["sha256"]:
                return None, f"The v4 signature file {e['id']} has changed since it was registered; it was not used."
            return raw, f"The v4 signature comes from evidence {e['id']} of this case."
    return None, None


def _pieces(case, data: bytes, item: dict, evidence_id: str, sha256: str, path: Path, work: Path, stem: str, files: dict, report: dict) -> tuple:
    """An Android app: one .apk, a set of them, or a bundle."""
    raw, note = _beside(case, item)
    found = android_set.read(data, raw)
    box, natives = {"files": [], "problems": list(found["problems"])}, []
    for p in found["pieces"]:
        if p["dex"]:
            try:
                one = dex.open_file(p["data"])
                box["files"] += [((f"{p['name']}/" if p["name"] else "") + n, d) for n, d in one["files"]]
                box["problems"] += one["problems"]
            except dex.NotReadable as exc:
                box["problems"].append(f"{p['name'] or path.name}: {exc}")
    if found["kind"] == "bundle":
        with zipfile.ZipFile(io.BytesIO(data)) as outer:
            for m in found["modules"]:
                for n in m["dex"]:
                    try:
                        box["files"].append((n, dex.Dex(outer.read(n) if outer.getinfo(n).file_size <= dex.MAX_DEX else b"")))
                    except (dex.NotReadable, *android_set.BROKEN, IndexError) as exc:
                        box["problems"].append(f"{n}: {exc or type(exc).__name__}")
    done, main = None, next((p for p in found["pieces"] if not p["facts"]["split"]), None)
    if box["files"]:
        done = _dex(case, main["data"] if main else data, box, evidence_id, sha256, path, work, stem, files, report, natives)
    else:
        report["android"] = {"files": 0, "not_read": box["problems"]}
        parts = app_parts.read(main["data"] if main else data)
    if found["kind"] == "bundle" and (first := next((m for m in found["modules"] if m["name"] == "base" and m["rows"]), None)):
        parts = {"manifest": first["rows"], "resources": first.get("resources"), "problems": [] if first.get("resources") else ["the resource table of the bundle: none was read"], "facts": app_parts.about(first["rows"], first.get("resources"))}
        _manifest(case, parts, evidence_id, sha256, path, work, stem, files, report)
    elif not box["files"]:
        if parts and parts["manifest"]:
            _manifest(case, parts, evidence_id, sha256, path, work, stem, files, report)
    report["android"].update({"kind": found["kind"], "pieces": [{"name": p["name"], **p["facts"], "libraries": p["libraries"], "signature": p.get("signature")} for p in found["pieces"] or found["modules"]]})
    if found["kind"] == "bundle":
        report["android"]["signature"] = sealed = apksig.bundle(data)
        case.findings.add(source=ADDON_ID, evidence_id=evidence_id, location=str(path), **apksig.bundle_finding(sealed))
    if found["kind"] != "apk" or android_set.missing_pieces(found):
        _app_set(case, found, evidence_id, path)
    for p in found["pieces"]:
        if found["kind"] == "apk" or p is main:
            _seal(case, p, [note] if note else [], evidence_id, path)
    _app_native(case, data, found, natives, evidence_id, sha256, path, work, stem, files, report)
    if done:
        return done
    finding = case.findings.add(
        source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="high", location=str(path), title="Android file without app code (DEX)",
        detail="\n".join(["No DEX file was found in it" + (f" ({box['problems'][0]})" if box["problems"] else "") + ". Pieces that only carry pictures, texts or machine code look like this."]),
        not_checked=["the code of the app: it is in another piece"], tags=["android", "not-analyzed"])
    return finding, finding.title + "."


def _kotlin(pairs, evidence_id: str, sha256: str, work: Path, stem: str, files: dict, report: dict) -> list:
    """The notes of the Kotlin compiler (reva-final-07): a work file and lines for the finding."""
    got = kotlin_meta.collect(pairs)
    if not got["classes"]:
        return []
    name = f"{stem}-kotlin.txt"
    files[name] = _write(work / name, "\n".join([
        f"// ForensicsRE: what the Kotlin compiler wrote about the classes of evidence {evidence_id}, SHA-256 {sha256}",
        "// Declarations only, no code. The notes can be old, changed or left out; the program itself does not need them.", "", *(code_text(x, single_line=True) for x in got["lines"])]) + "\n")
    renamed = got["renamed"]
    report["kotlin"] = {"file": name, "classes": got["classes"], "renamed": [{"now": a, "before": b} for a, b in renamed[:5000]], "not_read": got["unread"]}
    out = [f"Notes of the Kotlin compiler: {got['classes']} classes, declarations with the names of the parameters in work/{name}" + (f"; {got['unread']} could not be read" if got["unread"] else "")]
    if renamed:
        out += [f"Classes whose name was changed after compiling (the notes still hold the old one): {len(renamed)}"] + [f"  - {_quoted(a)} was {_quoted(b)}" for a, b in renamed[:20]]
    return out


def _dex(case, data: bytes, box: dict, evidence_id: str, sha256: str, path: Path, work: Path, stem: str, files: dict, report: dict, methods: list | None = None) -> tuple:
    """Listing and finding for Android DEX files; fills files and report."""
    lines, c, texts = [], {}, 0
    for name, d in box["files"]:
        lines += [f"// {name or 'DEX file'}, version {d.version}", ""] + [code_text(x, single_line=True) for x in dex.listing(d, c)]
        texts += d.tables["string"][0]
    wrong = [f"{name or 'the file'}: {what} does not fit" for name, d in box["files"] for what, good in d.checks.items() if not good]
    name = f"{stem}.txt"
    files[name] = _write(work / name, "\n".join([
        f"ForensicsRE Android code listing of evidence {evidence_id}, SHA-256 {sha256}",
        "Dalvik instructions, not source code. The program was not run.", "", *lines]) + "\n")
    rebuilt = {}
    source = [code_text(x, single_line=True) for _, d in box["files"] for x in dex_source.source(d, rebuilt)]
    source_name = f"{stem}-source.txt"
    files[source_name] = _write(work / source_name, "\n".join([
        f"// ForensicsRE: simple Java-like source rebuilt from the Dalvik instructions of evidence {evidence_id}, SHA-256 {sha256}",
        "// Not the original source: names of variables and comments are not in the file. v0, v1 ... are registers. The program was not run.",
        f"// {rebuilt['rebuilt']} methods rebuilt, {rebuilt['with_goto']} of them with goto, {rebuilt['not_rebuilt']} not rebuilt (the reason stands there).", "", *source]) + "\n")
    parts = app_parts.read(data)
    natives = c.pop("native")
    (methods if methods is not None else []).extend(c.pop("native_parts", []))
    report.update({"android": {**c, "files": len(box["files"]), "texts": texts, "native_methods": natives, "checksums_that_do_not_fit": wrong,
                               "not_read": box["problems"],
                               **({"container": {k: v for k, v in box["made"].items() if k != "files"}} if "made" in box else {})}, "listing": name, "rebuilt_source": {"file": source_name, **rebuilt}})
    detail = [f"DEX files: {len(box['files'])}; classes: {c['classes']}; methods: {c['methods']}, with code: {c['with_code']}; instructions: {c['instructions']}; "
              f"parts that could not be decoded: {c['not_decoded']}"]
    detail += box.get("about", [])
    detail += [f"Checksum inside the file: {w} (changed afterwards, or damaged)" for w in wrong]
    detail += [f"Methods that call native code: {len(natives)}"] + [f"  - {_quoted(n)}" for n in natives[:20]] if natives else []
    detail += [f"Texts in the word list: {texts}", f"Full listing: work/{name}",
               f"Rebuilt source (a reading aid, not the original): work/{source_name}; {rebuilt['rebuilt']} methods, {rebuilt['with_goto']} with goto, {rebuilt['not_rebuilt']} not rebuilt"]
    detail += _kotlin([x for _, d in box["files"] for x in kotlin_meta.of_dex(d)], evidence_id, sha256, work, stem, files, report)
    not_checked = DEX_NOT_CHECKED + ([f"{len(box['problems'])} DEX files were not read; the first: {_quoted(box['problems'][0])}"] if box["problems"] else [])
    not_checked += ["the rest of the code: the limit of the listing was reached"] if c.get("limit") else []
    not_checked += [p for p in parts["problems"]] if parts else []
    not_checked += box.get("not_checked", [])
    finding = case.findings.add(
        source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="high", location=str(path),
        title=f"Android code listing: {c['classes']} classes, {c['methods']} methods, {c['instructions']} instructions (Dalvik, not source code)",
        detail="\n".join(detail), not_checked=not_checked, tags=["code-listing", "android"])
    if parts and parts["manifest"]:
        _manifest(case, parts, evidence_id, sha256, path, work, stem, files, report)
    more = [f"... {len(lines) - SCREEN_LINES} more lines in the listing file"] if len(lines) > SCREEN_LINES else []
    return finding, "\n".join([finding.title, f"Listing: {work / name}", "", *lines[:SCREEN_LINES], *more])


def _java(case, box: dict, evidence_id: str, sha256: str, path: Path, work: Path, stem: str, files: dict, report: dict) -> tuple:
    """Listing, rebuilt source and finding for Java; fills files and report."""
    classes, lines, numbers = [c for _, c in box["classes"]], [], {}
    for c in classes:
        lines += java.listing(c)
    lines = [code_text(x, single_line=True) for x in lines]
    source = [code_text(x, single_line=True) for x in java_source.source(classes, numbers)]
    methods = sum(len(c.methods) for c in classes)
    steps = sum(x.startswith("    ") and not x.startswith("    //") for x in lines)
    listing_name, source_name = f"{stem}.txt", f"{stem}-source.txt"
    files[listing_name] = _write(work / listing_name, "\n".join([
        f"ForensicsRE Java code listing of evidence {evidence_id}, SHA-256 {sha256}",
        "Bytecode (the Java instruction language), not source code. The program was not run.", "", *lines]) + "\n")
    files[source_name] = _write(work / source_name, "\n".join([
        f"// ForensicsRE: Java-like source rebuilt from the bytecode of evidence {evidence_id}, SHA-256 {sha256}",
        "// Not the original source: comments are not in the file. The program was not run.",
        f"// {numbers['methods']} methods rebuilt, {numbers['not_rebuilt']} not rebuilt (the reason stands there).", "", *source]) + "\n")
    texts = list(dict.fromkeys(c.text(v) for c in classes for tag, v in c.pool.values() if tag == 8))
    main = next((x.split(":", 1)[1].strip() for x in box["manifest"].splitlines() if x.startswith("Main-Class:")), None)
    natives = [f"{c.name}.{m['name']}".replace("/", ".") for c in classes for m in c.methods if m["flags"] & 0x100]
    report.update({"java": {"classes": [c.name.replace("/", ".") for c in classes], "methods": methods, "instructions": steps, "main_class": main,
                            "not_read": box["problems"]}, "texts": texts, "listing": listing_name,
                   "rebuilt_source": {"file": source_name, **numbers}})
    detail = [f"Classes: {len(classes)}; methods: {methods}; instructions: {steps}",
              f"Class format versions: {', '.join(map(str, sorted({c.major for c in classes}))) or 'none'}"]
    detail += [f"The manifest names this start class: {_quoted(main)}"] if main else []
    detail += [f"Methods that call native code: {len(natives)}"] + [f"  - {_quoted(n)}" for n in natives[:20]] if natives else []
    detail += [f"Texts used in the code: {len(texts)}"] + [f"  - {_quoted(t)}" for t in texts[:20]]
    detail += [f"Full listing: work/{listing_name}", f"Rebuilt Java-like source (not the original): work/{source_name}, "
               f"{numbers['methods']} methods rebuilt, {numbers['not_rebuilt']} not"]
    detail += _kotlin([x for c in classes if (x := kotlin_meta.of_java(c))], evidence_id, sha256, work, stem, files, report)
    not_checked = JAVA_NOT_CHECKED + ([f"{len(box['problems'])} parts of the .jar file were not read; the first: {_quoted(box['problems'][0])}"]
                                      if box["problems"] else [])
    finding = case.findings.add(
        source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="high", location=str(path),
        title=f"Java code listing: {len(classes)} classes, {methods} methods, {steps} instructions (bytecode, not source code)",
        detail="\n".join(detail), not_checked=not_checked, tags=["code-listing", "java"])
    more = [f"... {len(lines) - SCREEN_LINES} more lines in the listing file"] if len(lines) > SCREEN_LINES else []
    return finding, "\n".join([finding.title, f"Listing: {work / listing_name}",
                               f"Rebuilt Java-like source (not the original): {work / source_name}", "", *lines[:SCREEN_LINES], *more])


def _python(case, box: dict, evidence_id: str, sha256: str, path: Path, work: Path, stem: str, files: dict, report: dict) -> tuple:
    """Listing, rebuilt source and finding for compiled Python; fills files and report."""
    lines, source, n, texts = python_code.source(box)
    lines, source = ([code_text(x, single_line=True) for x in rows] for rows in (lines, source))
    version = ".".join(map(str, box["version"]))
    listing_name, source_name = f"{stem}.txt", f"{stem}-source.txt"
    files[listing_name] = _write(work / listing_name, "\n".join([
        f"ForensicsRE Python code listing of evidence {evidence_id}, SHA-256 {sha256}",
        f"Bytecode of Python {version}, not source code. The program was not run.", "", *lines]) + "\n")
    files[source_name] = _write(work / source_name, "\n".join([
        f"# ForensicsRE: Python source rebuilt from the bytecode of evidence {evidence_id}, SHA-256 {sha256}",
        "# Not the original source: comments are not in the file. The program was not run.",
        f"# {n['functions'] - n['not_rebuilt']} functions rebuilt, {n['not_rebuilt']} not rebuilt (the reason stands there).",
        "", *source]) + "\n")
    scripts = [m[0] for m in box["modules"] if m[1] == "script"]
    others = [m[0] for m in box["modules"] if m[1] != "script"]
    report.update({"python": {"kind": box["kind"], "version": version, "scripts": scripts, "modules": others, "standard_modules": box["standard"],
                              "not_read": box["problems"], "left_out": n["left_out"]}, "texts": texts, "listing": listing_name,
                   "rebuilt_source": {"file": source_name, "methods": n["functions"] - n["not_rebuilt"], "not_rebuilt": n["not_rebuilt"], "reasons": n["reasons"]}})
    detail = [f"This is {box['kind']}, Python {version}"]
    detail += [f"Start scripts: {', '.join(_quoted(s) for s in scripts[:20])}"] if scripts else []
    detail += [f"Other modules that are not part of Python itself: {len(others)}"] + [f"  - {_quoted(m)}" for m in others[:30]] if box["standard"] or scripts else []
    detail += [f"Modules of Python and PyInstaller, only named in the report file: {len(box['standard'])}"] if box["standard"] else []
    detail += [f"Texts used in the code: {len(texts)}"] + [f"  - {_quoted(t)}" for t in texts[:20]]
    detail += [f"Full listing: work/{listing_name}", f"Rebuilt source (not the original): work/{source_name}, {n['functions'] - n['not_rebuilt']} functions rebuilt, {n['not_rebuilt']} not"]
    not_checked = PYTHON_NOT_CHECKED + [f"not read: {code_text(p[:200], single_line=True)}" for p in box["problems"][:10]]
    not_checked += [f"{n['not_read']} modules could not be read"] if n["not_read"] else []
    not_checked += [f"{len(n['left_out'])} modules were left out because the time or size limit was reached; the report file names them"] if n["left_out"] else []
    finding = case.findings.add(
        source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="high", location=str(path),
        title=f"Python code listing: {n['modules']} modules, {n['functions']} functions (Python {version} bytecode, not source code)",
        detail="\n".join(detail), not_checked=not_checked, tags=["code-listing", "python"])
    more = [f"... {len(source) - SCREEN_LINES} more lines in the source file"] if len(source) > SCREEN_LINES else []
    return finding, "\n".join([finding.title, f"Listing: {work / listing_name}", f"Rebuilt source (not the original): {work / source_name}", "", *source[:SCREEN_LINES], *more])


def run(case, evidence_id: str, root=None, manifest: dict | None = None, chosen_by: str = "examiner") -> dict:
    root = Path(root or case.root)
    addon = {"id": ADDON_ID, "version": (manifest or {}).get("version", "unknown")}
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise FileNotFoundError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    path = Path(item["path"])
    with open(path, "rb") as handle:
        data = handle.read(MAX_FILE + 1)
        limit = MAX_APP if data[:2] == b"PK" else MAX_FILE
        if limit == MAX_FILE < len(data) and (data[:2] == b"MZ" or data[:4] == b"\x7fELF"):
            handle.seek(0, 2)
            size = handle.tell()
            handle.seek(max(0, size - 65536))
            if size <= MAX_PYTHON and packages.PYI_MAGIC in handle.read():
                limit = MAX_PYTHON
            handle.seek(len(data))
        data += handle.read(limit + 1 - len(data)) if limit > MAX_FILE else b""
    too_large = len(data) > limit
    sha256 = hash_file(path)["sha256"] if too_large else hashlib.sha256(data).hexdigest()
    if sha256 != item["sha256"]:
        case.custody.record("analysis_refused", {
            "evidence_id": evidence_id, "addon": addon, "reason": "fingerprint changed since registration",
            "sha256_registered": item["sha256"], "sha256_now": sha256})
        raise ValueError(f"evidence {evidence_id} has changed since it was registered. Analysis refused.")
    case.custody.record("analysis_started", {
        "evidence_id": evidence_id, "addon": addon, "sha256_verified": sha256, "mode": "static, read-only",
        "addon_chosen_by": chosen_by})

    program, problem, lines = None, None, []
    box = None                                    # set for Java
    machine = None                                # set for machine code
    android = None                                # set for Android
    snake = None                                  # set for Python
    app_kind = beside = extra = None
    aside = ""
    if too_large:
        problem = f"the file is larger than {limit // (1024 * 1024)} MiB"
    elif apksig.is_v4(data):
        values = apksig.finding(apksig.v4(data))
        values.update(title="Android v4 signature without its package", severity="info")
        values["not_checked"] = ["whether it fits the package: add the .apk file of the same name to this case and analyze that one", *values["not_checked"]]
        beside = case.findings.add(source=ADDON_ID, evidence_id=evidence_id, location=str(path), **values)
        problem = "this is the v4 signature of an Android package (.idsig), it holds no code"
    elif app_kind := android_set.kind(data):
        pass
    elif oatdex.is_one(data):
        try:
            made = oatdex.read(data)
        except dex.NotReadable as exc:
            problem = str(exc)
        else:
            about, unread = oatdex.about(made)
            if made["files"]:
                android = {"files": made["files"], "problems": [], "made": made, "about": about, "not_checked": unread}
            else:                                                         # only compiled code: that part goes on below as machine code
                named = ".odex" if made["kind"] == "oat" else ".vdex"
                extra = case.findings.add(source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="high", location=str(path),
                                          title=f"Android {named} file without the code text of the app", detail="\n".join(about), not_checked=unread, tags=["code-listing", "android"])
                if made["kind"] == "vdex":
                    beside, extra, problem = extra, None, "this .vdex file holds no DEX files"
    elif data[:4] == b"dex\n" or dex.is_apk(data):
        try:
            android = dex.open_file(data)
        except dex.NotReadable as exc:
            problem = str(exc)
    elif data[:4] == b"\xca\xfe\xba\xbe" or data[:2] == b"PK":
        try:
            box = java.open_file(data)
        except java.NotReadable as exc:
            problem = str(exc)
    elif python_code.is_pyc(data):
        try:
            snake = python_code.open_file(data)
        except (python_code.NotReadable, python_code.NotRead) as exc:
            problem = str(exc)
    else:
        try:
            snake = python_code.open_file(data) if python_code.is_packed(data) else None
        except (python_code.NotReadable, python_code.NotRead) as exc:
            aside = f"; a PyInstaller package was seen, but {exc}"
    if snake is None and problem is None and not (too_large or beside or app_kind or android or box):
        try:
            program = dotnet.read(data, pe.parse(data))
            lines = list(program.listing())
        except dotnet.NotReadable as exc:
            problem = str(exc) + aside
            if data[:2] == b"MZ" or data[:4] == b"\x7fELF":
                try:
                    machine = machine_code.read(data, elf.parse(data) if data[:1] == b"\x7f" else pe.parse(data))
                    if not machine.starts:
                        machine, problem = None, problem + "; no start of a function was found in its machine code"
                except machine_code.NotReadable as other:
                    problem += f"; {other}"

    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    run_no = len(list(work.glob(f"{evidence_id}-{ADDON_ID}-[0-9][0-9][0-9].json"))) + 1
    stem, files = f"{evidence_id}-{ADDON_ID}-{run_no:03d}", {}
    report = {"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "packs": packs.snapshot(root),
              "analyzed_at": utc_now(), "evidence": item, "static_only": True, "problem": problem}

    if app_kind:
        finding, summary = _pieces(case, data, item, evidence_id, sha256, path, work, stem, files, report)
    elif beside is not None:
        finding, summary = beside, f"{beside.title}. {problem}."
    elif android is not None:
        finding, summary = _dex(case, data, android, evidence_id, sha256, path, work, stem, files, report)
    elif box is not None:
        finding, summary = _java(case, box, evidence_id, sha256, path, work, stem, files, report)
    elif snake is not None:
        finding, summary = _python(case, snake, evidence_id, sha256, path, work, stem, files, report)
    elif machine is not None:
        finding, summary = _native(case, machine, problem, evidence_id, sha256, path, work, stem, files, report)
    elif program is None:
        finding = case.findings.add(
            source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="high", location=str(path),
            title=f"No {'Android' if data[:4] == b'dex' + bytes([10]) or dex.is_apk(data) or oatdex.is_one(data) else 'Java' if data[:4] == bytes.fromhex('cafebabe') or data[:2] == b'PK' else 'Python' if python_code.is_pyc(data) else '.NET'}"
                  " code listing was made", detail=f"Reason: {problem}.\nNothing was guessed.",
            not_checked=["the code of this file: it was not listed"], tags=["code-listing", "not-analyzed"])
        summary = f"{finding.title}. Reason: {problem}."
    else:
        c = program.counts
        listing_name = f"{stem}.txt"
        head = [f"ForensicsRE .NET code listing of evidence {evidence_id}, SHA-256 {sha256}",
                "IL instructions (the .NET instruction language), not source code. The program was not run.", ""]
        files[listing_name] = _write(work / listing_name, "\n".join(head + lines) + "\n")
        source_name = f"{stem}-source.txt"
        rebuilt = list(dotnet_source.source(program))
        r = program.rebuilt
        files[source_name] = _write(work / source_name, "\n".join([
            f"// ForensicsRE: C#-like source rebuilt from the IL of evidence {evidence_id}, SHA-256 {sha256}",
            "// Not the original source: comments and most local names are not in the file. The program was not run.",
            f"// {r['methods']} methods rebuilt, {r['not_rebuilt']} not rebuilt (the reason stands there).", "", *rebuilt]) + "\n")
        name = f"{program.assembly['name']} {program.assembly['version']}" if program.assembly else "(no assembly name)"
        texts = [t for t in program.strings if t.strip()]
        native = [f"{n['function']} in {n['library']} (from {n['method']})" for n in program.native]
        report.update({"assembly": program.assembly, "runtime": program.runtime, "references": program.references,
                       "counts": c, "limits": program.limits, "native_functions": program.native, "texts": texts,
                       "types": [{"token": t["token"], "name": t["name"], "kind": t["kind"],
                                  "methods": [{"token": m["token"], "declaration": m["declaration"]} for m in t["methods"]]}
                                 for t in program.types], "listing": listing_name,
                       "rebuilt_source": {"file": source_name, **r}})
        detail = [f"Assembly: {name}; runtime {program.runtime}", f"Uses: {', '.join(program.references[:12]) or 'nothing'}",
                  f"Methods with IL: {c['with_code']} of {c['methods']}; instructions: {c['instructions']}; "
                  f"methods that could not be decoded completely: {c['not_decoded']}",
                  f"Native functions called by name: {len(native)}"] + [f"  - {n}" for n in native[:20]]
        detail += [f"Texts used in the code: {len(texts)}"] + [f"  - {_quoted(t)}" for t in texts[:20]]
        detail += [f"Full listing: work/{listing_name}",
                   f"Rebuilt C#-like source (not the original): work/{source_name}, {r['methods']} methods rebuilt, {r['not_rebuilt']} not"]
        if r["helpers_undone"] or r["helpers_left"]:
            detail.append(f"Lambdas, iterators and async methods: helper classes of the compiler put back into their methods: {r['helpers_undone']}; "
                          f"methods still shown with them: {r['helpers_left']}")
        not_checked = NOT_CHECKED + program.limits
        if c["not_decoded"]:
            not_checked.append(f"{c['not_decoded']} methods could not be decoded completely")
        finding = case.findings.add(
            source=ADDON_ID, evidence_id=evidence_id, severity="info", confidence="high", location=str(path),
            title=f".NET code listing: {c['types']} types, {c['methods']} methods, {c['instructions']} instructions "
                  "(IL instructions, not source code)",
            detail="\n".join(detail), not_checked=not_checked, tags=["code-listing", "dotnet"])
        shown = lines[:SCREEN_LINES]
        more = [f"... {len(lines) - len(shown)} more lines in the listing file"] if len(lines) > len(shown) else []
        summary = "\n".join([finding.title, f"Listing: {work / listing_name}",
                             f"Rebuilt C#-like source (not the original): {work / source_name}", ""] + shown + more)

    ids = [finding.id] + ([extra.id] if extra else [])
    report["findings"] = ids
    report_path = work / f"{stem}.json"
    files[report_path.name] = _write(report_path, json.dumps(report, indent=2, ensure_ascii=False, default=str))
    case.custody.record("analysis_finished", {
        "evidence_id": evidence_id, "addon": addon, "findings": ids,
        "outputs": {name: {"sha256": digest} for name, digest in files.items()}})
    return {"report_path": str(report_path), "findings": ids, "summary_text": summary, "attention": None,
            "warnings": []}
