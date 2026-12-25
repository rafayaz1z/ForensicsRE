"""Plain-language summary of a program, built from fixed rules (no AI).

Analogy: the short note a mechanic writes after looking at a car without
driving it: what it is, what condition the parts are in, what to check.

Honesty rules (CLAUDE.md, section 4):
  * never says a file is "safe" or "malicious": it gives an attention level;
  * every summary says it is based on indicators, not proof;
  * every summary lists what was not checked.
"""
from __future__ import annotations

from .strings import indicators

ATTENTION_TEXT = {
    "high": "HIGH: behaviors that malware often uses were found. Look closer.",
    "medium": "MEDIUM: some warning signs were found. They have innocent explanations too.",
    "low": "LOW: only minor signs were found.",
    "none found": "NONE FOUND: no warning signs matched. This does not mean the file is safe.",
}
DISCLAIMER = ("This is a static reading of indicators, not proof. The file was not run, and code "
              "that is packed, encrypted or downloaded later cannot be seen.")

_PE_MACHINES = {"I386": "32-bit Intel/AMD (x86)", "AMD64": "64-bit Intel/AMD (x86-64)",
                "ARM64": "64-bit ARM", "ARMNT": "32-bit ARM"}
_PE_SUBSYSTEMS = {"WINDOWS_GUI": "with windows (GUI)", "WINDOWS_CUI": "console (text window)",
                  "NATIVE": "native (driver or system component)"}


def _onoff(value) -> str:
    return "on" if value else "off"


# Attention calibration (G6 proposal P5, applied with rule pack 0.2.0). Signs of hiding or packing that
# corroborate a high-severity ability. Structure anomalies come from the parsers, rules from the packs.
CORROBORATING_ANOMALIES = frozenset({"packer_section_name", "writable_executable_section",
                                     "entry_outside_sections", "tiny_import_table"})
CORROBORATING_RULES = frozenset({"win.evasion.packed", "elf.evasion.packed", "win.anti.vm",
                                 "win.evasion.dynamic_api", "win.evasion.self_delete", "any.net.tor"})
ONE_KIND_REASON = ("one kind of high-severity ability ({kind}) without other warning signs, so the overall "
                   "level is MEDIUM; the finding itself keeps severity high")


def ability_kind(rule_id: str) -> str:
    """The kind of an ability is the second part of the rule id: win.inject.apc -> inject."""
    parts = rule_id.split(".")
    return parts[1] if len(parts) > 2 else rule_id


def attention_with_reason(parsed: dict, caps: list) -> tuple:
    """The attention level and one plain sentence saying why (P5 calibration).

    HIGH needs (a) a critical ability, or (b) an ability whose rule is marked alone_is_enough, or
    (c) high abilities of at least two different kinds, or (d) a high ability plus a corroborating
    sign of hiding or packing. One kind of high ability alone gives MEDIUM.
    """
    high = [c for c in caps if c["severity"] in ("high", "critical")]
    anomalies = (parsed or {}).get("anomalies", [])
    anomaly_ids = {a["id"] for a in anomalies}
    anomaly_sev = [a["severity"] for a in anomalies]
    if high:
        critical = [c["id"] for c in high if c["severity"] == "critical"]
        if critical:
            return "high", f"a critical ability was found ({', '.join(critical)})"
        alone = [c["id"] for c in high if c.get("alone_is_enough")]
        if alone:
            return "high", f"a combination strong enough on its own was found ({', '.join(alone)})"
        kinds = sorted({ability_kind(c["id"]) for c in high})
        if len(kinds) >= 2:
            return "high", f"high-severity abilities of {len(kinds)} different kinds ({', '.join(kinds)})"
        signs = sorted((anomaly_ids & CORROBORATING_ANOMALIES)
                       | ({c["id"] for c in caps} & CORROBORATING_RULES))
        if signs:
            return "high", f"a high-severity ability plus signs of hiding or packing ({', '.join(signs)})"
        return "medium", ONE_KIND_REASON.format(kind=kinds[0])
    if any(c["severity"] == "medium" for c in caps):
        return "medium", "at least one medium-severity ability"
    if anomaly_sev.count("medium") + anomaly_sev.count("high") >= 1:
        return "medium", "a medium-severity warning sign in the file structure"
    if any(c["severity"] == "low" for c in caps) or anomaly_sev:
        return "low", "only low-severity abilities or minor structure notes"
    return "none found", "no rule or structure check matched"


def _attention(parsed: dict, caps: list) -> str:
    return attention_with_reason(parsed, caps)[0]


def _pe_lines(p: dict) -> list:
    opt, coff = p["optional"], p["coff"]
    kind = "library (DLL)" if p["is_dll"] else "program (EXE)"
    if opt["subsystem_name"] == "NATIVE" and not p["is_dll"]:
        kind = "driver or native system program"
    machine = _PE_MACHINES.get(coff["machine_name"], coff["machine_name"])
    sub = _PE_SUBSYSTEMS.get(opt["subsystem_name"], opt["subsystem_name"].lower().replace("_", " "))
    if p["is_dll"] and opt["subsystem_name"] in ("WINDOWS_GUI", "WINDOWS_CUI"):
        sub = None          # a library runs inside the program that loads it: the field says nothing about a window
    lines = [f"What it is: a {p['bits']}-bit Windows {kind}, {sub + ', ' if sub else ''}for {machine}."]
    clr = p.get("clr") or {}
    if p.get("is_dotnet") and clr.get("valid", True):     # files parsed before 6d-2 have no "clr" entry
        lines.append("It is a .NET program: its code is kept in a readable form. The Code Viewer add-on can list its "
                     "methods and instructions (analyze --addon code_viewer).")
    elif p.get("is_dotnet"):
        lines.append(f"It has a .NET (CLR) directory, but {clr.get('problem') or 'the header is not valid'}, "
                     "so it is not treated as a .NET program.")
    s = p["security"]
    lines.append(f"Built-in protections: ASLR {_onoff(s['aslr'])}, DEP {_onoff(s['dep'])}, "
                 f"CFG {_onoff(s['cfg'])}.")
    cert = p.get("certificate") or {}
    status = (cert.get("check") or {}).get("status")
    chain = (cert.get("check") or {}).get("chain")        # certchain.state() when the chain could be read (G3)
    limits = chain["summary"] if chain else "signer trust and the certificate chain were not checked"
    if status == "match":
        lines.append("It carries an embedded digital signature, and the file matches the hash stored in it "
                     f"({limits}).")
        if chain and chain["expired"]:
            lines.append("An expired certificate alone does not mean that something is wrong with the file: Windows "
                         "normally keeps a signature valid after expiry when it carries a trusted timestamp"
                         + (f" ({chain['ended']})." if chain.get("stamped") else " (this tool did not read one)."))
    elif status == "mismatch":
        lines.append("It carries an embedded digital signature, but the file does NOT match the hash stored in it: "
                     f"changed after signing, or the signature is from another file ({limits}).")
    elif cert.get("present"):
        lines.append("It carries an embedded digital signature (present, but not verified by this tool).")
    else:
        lines.append("No embedded digital signature (Windows system files are often signed through "
                     "a catalog instead, so this alone means little).")
    n_libs = len(p.get("imports", []))
    n_funcs = sum(len(d["functions"]) for d in p.get("imports", []))
    incomplete = p.get("incomplete_steps", {})
    if "imports" in incomplete:   # G17: do not present a partial count as the whole list
        text = (f"Its import list was not read completely ({n_funcs} functions from {n_libs} libraries "
                "were read before the parser stopped)")
    else:
        text = f"It asks Windows for {n_funcs} functions from {n_libs} libraries"
    if p.get("delay_imports"):
        text += f", plus {len(p['delay_imports'])} libraries loaded on first use"
    lines.append(text + ".")
    if p.get("timestamp_note"):
        lines.append("Its build date field holds a hash (reproducible build), not a real date.")
    elif "debug directory" in incomplete and coff.get("timestamp"):
        lines.append("Its build date field was not interpreted: the debug directory, which says whether the "
                     "field is a date or a hash, was not read completely.")
    elif coff.get("timestamp_utc"):
        lines.append(f"Build date field says {coff['timestamp_utc']} (this field can be faked).")
    return lines


def _elf_lines(p: dict) -> list:
    h = p["header"]
    hard = p.get("hardening", {})
    if h["type"] == 1:
        kind = "object file (not linked yet)"
    elif h["type"] == 4:
        kind = "core dump (a memory snapshot of a crashed program)"
    elif hard.get("pie") == "dso":
        kind = "shared library"
    elif p.get("linking") == "unknown":
        kind = "program (static or dynamic linking not known: the file was not read completely)"
    else:
        kind = f"{'static' if p.get('linking') == 'static' else 'dynamically linked'} program"
        if hard.get("pie") == "yes":
            kind += " (PIE)"
    lines = [f"What it is: a {h['bits']}-bit Linux/Unix {kind} for {h['machine_name']}, "
             f"{h['endian']}-endian."]
    if hard.get("applicable"):
        lines.append(f"Built-in protections: NX {hard['nx']}, PIE {hard['pie']}, RELRO {hard['relro']}, "
                     f"stack canary {hard['canary']}, fortify {hard['fortify']}.")
    libs = p.get("libraries", [])
    if libs:
        shown = ", ".join(libs[:5]) + (" ..." if len(libs) > 5 else "")
        lines.append(f"It needs {len(libs)} libraries ({shown}) and uses {len(p.get('imports', []))} "
                     "functions from them.")
    elif p.get("linking") == "static":
        lines.append("It is statically linked: library code is built in, so the import list is empty.")
    if p.get("symbols", {}).get("stripped"):
        lines.append("Symbol names were removed (stripped). This is normal for released programs.")
    if p.get("interpreter"):
        lines.append(f"Loader: {p['interpreter']}.")
    return lines


def summarize(parsed: dict, strings_result: dict | None, caps_result: dict | None) -> dict:
    """Build the summary. Returns {headline, attention, lines, abilities, warning_signs, not_checked}."""
    caps = (caps_result or {}).get("capabilities", [])
    ok = bool(parsed and parsed.get("ok"))
    if ok and parsed["format"] == "pe":
        lines = _pe_lines(parsed)
    elif ok and parsed["format"] == "elf":
        lines = _elf_lines(parsed)
    else:
        reason = (parsed or {}).get("error") or "unknown format"
        lines = [f"What it is: not readable as a Windows or Linux program ({reason})."]

    if ok and parsed.get("warnings"):
        lines.insert(1, f"Parts of the file could not be read ({len(parsed['warnings'])} problems, listed under "
                        "'Not checked'): it may be damaged or cut short, so some warning signs below may "
                        "come from the damage itself.")

    packed = any(c["id"].endswith("evasion.packed") for c in caps)
    if ok:
        lines.append("It looks packed or compressed: the real code may stay hidden until it runs."
                     if packed else "No signs of packing were found.")

    abilities = [f"{c['title']} [{c['severity']}"
                 + (f", ATT&CK {', '.join(c['attack'])}" if c["attack"] else "") + "]" for c in caps]
    warning_signs = [a["text"] for a in (parsed or {}).get("anomalies", []) if a["severity"] in ("medium", "high")]

    # Count unique values (the same numbers the indicators finding shows), not strings.
    unique = indicators((strings_result or {}).get("strings", []))
    found = [(len(unique.get("url", [])), "web address", "web addresses"),
             (len(unique.get("ip", [])), "IP address", "IP addresses"),
             (len(unique.get("domain", [])), "domain name", "domain names")]
    found = [f"{n} {one if n == 1 else many}" for n, one, many in found if n]
    if found:
        lines.append("Text inside mentions " + ", ".join(found)
                     + " (kept as indicators for later threat-intelligence lookups).")

    attention, attention_reason = attention_with_reason(parsed if ok else {}, caps)
    not_checked = list((caps_result or {}).get("not_checked", []))
    for w in (parsed or {}).get("warnings", []):
        not_checked.append(f"part of the file could not be read: {w}")
    first = lines[0].replace("What it is: ", "")
    return {
        "headline": f"{first[0].upper()}{first[1:]} Attention: {attention}.",
        "attention": attention,
        "attention_text": ATTENTION_TEXT[attention],
        "attention_reason": attention_reason,
        "lines": lines,
        "abilities": abilities,
        "warning_signs": warning_signs,
        "disclaimer": DISCLAIMER,
        "not_checked": not_checked,
    }


def render_text(summary: dict) -> str:
    """The summary as plain text for the command line and reports."""
    out = [summary["headline"], ""]
    out += summary["lines"]
    out += ["", "Abilities found:" if summary["abilities"] else "Abilities found: none matched the rules."]
    out += [f"  - {a}" for a in summary["abilities"]]
    if summary["warning_signs"]:
        out += ["", "Warning signs in the file structure:"]
        out += [f"  - {w}" for w in summary["warning_signs"]]
    out += ["", f"Attention level: {summary['attention_text']}"]
    if summary.get("attention_reason"):
        out.append(f"Why this level: {summary['attention_reason']}.")
    out += [summary["disclaimer"], "", "Not checked:"]
    out += [f"  - {n}" for n in summary["not_checked"]]
    return "\n".join(out)
