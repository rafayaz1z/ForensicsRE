"""LAB ONLY. Review of the held Linux proposals L1b, N1, I1 and the ELF structure notes (G6, checkpoint 6e-4).

Reads the records of the Linux re-scan with rule pack 0.4.0 (lab/out/falsealarm-linux-0.4.0.jsonl, git-ignored)
and prints the numbers used in docs/FALSE_ALARMS_linux-2026-12-12.md, section "6e-4". It changes nothing.

Self-check first: the product's attention rule (summary.attention_with_reason, imported read-only) applied to each
record's saved capabilities and anomalies, with the "alone is enough" flags of the installed pack, must give the
recorded attention for every analyzed file; the high_entropy_section notes must be recomputed exactly from the
saved sections. Only then are the proposals simulated.

    py -3.14 lab/falsealarm_review_linux_6e4.py            # everything
    py -3.14 lab/falsealarm_review_linux_6e4.py --list     # also every file of each group
    py -3.14 lab/falsealarm_review_linux_6e4.py --replay-0-5-0   # 6e-5 proof: real 0.5.0 pack + parser check vs
                                                                 # the simulation, file by file
    py -3.14 lab/falsealarm_review_linux_6e4.py --replay-6e6     # 6e-6 proof on the 0.5.0 records: the real
                                                                 # odd-name check vs the simulation
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary.entropy import HIGH  # noqa: E402
from forensicsre.engines.binary.summary import attention_with_reason  # noqa: E402

RAW = ROOT / "lab" / "out" / "falsealarm-linux-0.4.0.jsonl"
# The records were made with rule pack 0.4.0; since 6e-5 the installed pack is 0.5.0, so the frozen copy is used.
PACK = ROOT / "lab" / "rule_packs_0.4.0" / "capabilities-core" / "rules"
LEVELS = ["high", "medium", "low", "none found"]

# L1b as proposed in 6e-2: imports dlsym and exports 3 or more of these C library names.
HOOKS = ["readdir", "readdir64", "opendir", "fopen", "fopen64", "open", "open64", "stat", "lstat", "__xstat",
         "accept", "pam_authenticate"]
# N1 as proposed in 6e-2.
RESOLVE = ["getaddrinfo", "gethostbyname*", "getnameinfo", "inet_pton", "inet_aton", "inet_addr", "inet_ntop"]
SOCKETS_TODAY = ["socket", "connect", "WSAStartup", "WSASocket*", "send", "recv", "getaddrinfo", "gethostbyname",
                 "bind", "listen"]

OLD_TRUE_OR_UNCLEAR = [
    "/usr/bin/bash", "/usr/bin/perl", "/usr/bin/python3.14", "/usr/lib/x86_64-linux-gnu/libperl.so.5.40.1",
    "/usr/lib/x86_64-linux-gnu/libpython3.14.so.1.0", "/usr/lib/x86_64-linux-gnu/libtcl8.6.so",
    "/usr/lib/x86_64-linux-gnu/libssh.so.4.10.3", "/usr/lib/initramfs-tools/bin/busybox",
    "/usr/lib/x86_64-linux-gnu/libvulkan_nouveau.so"]


def load():
    with RAW.open(encoding="utf-8") as fh:
        meta = json.loads(next(fh))["_meta"]
        recs = [json.loads(line) for line in fh]
    return meta, [r for r in recs if r.get("status") == "analyzed"]


def alone_flags():
    return alone_flags_of(PACK)


def alone_flags_of(folder):
    """The records were made with rule pack 0.4.0: its flags reproduce them (lab/rule_packs_0.4.0 since 6e-5)."""
    flags = {}
    for path in folder.glob("*.json"):
        for rule in json.loads(path.read_text(encoding="utf-8"))["rules"]:
            flags[rule["id"]] = bool(rule.get("alone_is_enough", False))
    return flags


def caps_of(rec, flags):
    return [dict(c, alone_is_enough=flags.get(c["id"], False)) for c in rec["capabilities"]]


def level(rec, caps, anomalies=None):
    return attention_with_reason({"anomalies": rec["anomalies"] if anomalies is None else anomalies}, caps)


def has(imports, pattern):
    return any(fnmatchcase(i, pattern) for i in imports)


ROUND = 0.0005   # the scan saves entropy rounded to 3 decimals


def _candidates(rec, low):
    return [s for s in rec.get("sections", []) if s.get("entropy") is not None and s["entropy"] >= low
            and s["size"] >= 512 and not s["name"].startswith((".debug", ".zdebug"))]


def high_sections(rec):
    """Sections behind the recorded high_entropy_section note (the recorded note decides; rounding-safe)."""
    if not any(a["id"] == "high_entropy_section" for a in rec["anomalies"]):
        return []
    return _candidates(rec, HIGH - ROUND)


def entropy_borderline(rec):
    """True if a saved entropy is so close to the limit that rounding hides which side it was on."""
    return any(abs(s["entropy"] - HIGH) < ROUND for s in _candidates(rec, HIGH - ROUND))


def table(counter, total=None):
    return ", ".join(f"{k} {v}" + (f" ({100 * v / total:.1f}%)" if total else "") for k, v in counter.most_common())


def levels_line(counter):
    return " / ".join(f"{lv.upper()} {counter.get(lv, 0)}" for lv in LEVELS)


def short(p):
    return p.replace("/usr/lib/x86_64-linux-gnu/", "…/x86_64-linux-gnu/")


# --- sections of the review ------------------------------------------------------------------------------

def self_check(recs, flags):
    bad = [r["path"] for r in recs if level(r, caps_of(r, flags))[0] != r["attention"]]
    border = [r["path"] for r in recs if entropy_borderline(r)]
    ent_bad = [r["path"] for r in recs if r["path"] not in border
               and bool(_candidates(r, HIGH)) != any(a["id"] == "high_entropy_section" for a in r["anomalies"])]
    print(f"SELF-CHECK attention: {len(recs) - len(bad)}/{len(recs)} reproduced; mismatches {bad[:5]}")
    print(f"SELF-CHECK high_entropy_section from saved sections: {len(recs) - len(ent_bad) - len(border)}/"
          f"{len(recs)} reproduced, {len(border)} too close to the limit to tell after rounding {border}; "
          f"mismatches {ent_bad[:5]}")
    return not bad and not ent_bad


def old_files(recs):
    by = {r["path"]: r for r in recs}
    print("\n== The 7 true-ability and 2 unclear files of the old HIGH list ==")
    for p in OLD_TRUE_OR_UNCLEAR:
        r = by[p]
        rules = [f"{c['id']} ({c['severity']})" for c in r["capabilities"] if c["severity"] != "info"]
        print(f"  {short(p)} | imports {len(r['imports'])} | {r['attention'].upper()} | {r['attention_reason']} | "
              f"{', '.join(rules) or '-'} | anomalies {sorted({a['id'] for a in r['anomalies']}) or '-'}")


def l1b(recs, flags, show):
    print("\n== L1b: elf.evasion.libc_hooks (imports dlsym, exports >= N of the hook names) ==")
    print(f"  hook names: {', '.join(HOOKS)}")
    dl = [r for r in recs if "dlsym" in r["imports"]]
    capped = [r["path"] for r in recs if r.get("exports_total", 0) > len(r.get("exports", []))]
    print(f"  files importing dlsym: {len(dl)}; export lists cut by the cap: {len(capped)}")
    for n in (1, 2, 3, 5):
        hit = [r for r in dl if len(set(HOOKS) & set(r.get("exports", []))) >= n]
        print(f"  N={n}: {len(hit)} files")
    no_dl = [r for r in recs if "dlsym" not in r["imports"] and len(set(HOOKS) & set(r.get("exports", []))) >= 3]
    print(f"  export 3+ hook names but do NOT import dlsym (rule would not fire): {len(no_dl)}, for example "
          f"{[short(r['path']) for r in no_dl[:8]]}")
    for n in (3, 2):
        hit = [r for r in dl if len(set(HOOKS) & set(r.get("exports", []))) >= n]
        before, after, moved = Counter(), Counter(), []
        for r in recs:
            caps = caps_of(r, flags)
            old = r["attention"]
            if r in hit:
                caps = caps + [{"id": "elf.evasion.libc_hooks", "severity": "high", "why": [],
                                "alone_is_enough": False}]
            new, why = level(r, caps)
            before[old] += 1
            after[new] += 1
            if new != old:
                moved.append((r, old, new, why))
        print(f"\n  Simulation N={n}: {levels_line(before)}  ->  {levels_line(after)}; {len(moved)} files change")
        for r in hit:
            ex = sorted(set(HOOKS) & set(r["exports"]))
            others = [c["id"] for c in r["capabilities"] if c["severity"] != "info"]
            new = next((m[2] for m in moved if m[0] is r), r["attention"])
            print(f"    {short(r['path'])} | exports {r['exports_total']} | imports {len(r['imports'])} | hooks "
                  f"{len(ex)}: {', '.join(ex)} | {r['attention'].upper()} -> {new.upper()} | other rules: "
                  f"{', '.join(others) or '-'}")
        if not show and n == 2:
            break


def n1(recs, show):
    print("\n== N1: any.net.sockets split ==")
    fires = [r for r in recs if "any.net.sockets" in r["rules_fired"]]
    groups = defaultdict(list)
    for r in fires:
        i = r["imports"]
        connect = "socket" in i and "connect" in i and any(has(i, p) for p in RESOLVE)
        accept = "socket" in i and "bind" in i and "listen" in i and has(i, "accept*")
        key = ("connect+accept" if connect and accept else "connect" if connect else "accept" if accept
               else "socket+connect, no address function" if "socket" in i and "connect" in i else "neither")
        groups[key].append(r)
    print(f"  fires today: {len(fires)} files ({100 * len(fires) / len(recs):.1f}%)")
    for k, v in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        print(f"  {k}: {len(v)}")
    conn = len(groups["connect"]) + len(groups["connect+accept"])
    acc = len(groups["accept"]) + len(groups["connect+accept"])
    print(f"  => 'Can connect to other computers' {conn}; 'Can accept network connections' {acc}; "
          f"'Uses sockets (not decided)' {len(groups['socket+connect, no address function']) + len(groups['neither'])}")
    vague = groups["socket+connect, no address function"] + groups["neither"]
    pairs = Counter()
    for r in groups["neither"]:
        pairs[" + ".join(sorted(n for n in SOCKETS_TODAY if has(r["imports"], n)))] += 1
    print(f"  'neither' fired on: {table(pairs)}")
    ind = sum(1 for r in vague if r["indicators"]["counts"].get("url", 0) + r["indicators"]["counts"].get("ip", 0))
    print(f"  of the {len(vague)} vague files, {ind} also contain a URL or IP (cannot tell local from network)")
    if show:
        for k, v in groups.items():
            print(f"   [{k}] " + "; ".join(short(r["path"]) for r in v))


def ip_class(v):
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return "invalid"
    if a.is_loopback:
        return "loopback 127/8"
    if a.is_unspecified:
        return "0.0.0.0"
    if v == "255.255.255.255":
        return "broadcast"
    if a in ipaddress.ip_network("192.0.2.0/24") or a in ipaddress.ip_network("198.51.100.0/24") or \
            a in ipaddress.ip_network("203.0.113.0/24"):
        return "documentation"
    if a.is_link_local:
        return "link-local 169.254/16"
    if a.is_multicast:
        return "multicast 224/4"
    if a.is_private:
        return "private (10/8, 172.16/12, 192.168/16, other reserved)"
    if a.is_reserved:
        return "reserved 240/4"
    o = [int(x) for x in v.split(".")]
    if o[0] < 10 and o.count(0) >= 2:
        return "public, looks like a version or OID (x.0.0.y)"
    return "public"


def i1(recs, show):
    print("\n== I1: any.indicators.network ==")
    fires = [r for r in recs if "any.indicators.network" in r["rules_fired"]]
    u = sum(1 for r in fires if r["indicators"]["counts"]["url"] and not r["indicators"]["counts"]["ip"])
    ip = sum(1 for r in fires if r["indicators"]["counts"]["ip"] and not r["indicators"]["counts"]["url"])
    both = len(fires) - u - ip
    print(f"  fires: {len(fires)} files; URL only {u}, IP only {ip}, both {both}")
    only = [r for r in fires if [c for c in r["rules_fired"]] == ["any.indicators.network"]]
    print(f"  files where it is the ONLY rule: {len(only)}")
    hosts, schemes = Counter(), Counter()
    for r in fires:
        seen = set()
        for v in r["indicators"]["values"]["url"]:
            try:
                parts = urlsplit(v)
                h = (parts.hostname or "?").lower()
            except ValueError:
                h = "?"
                parts = None
            schemes[(parts.scheme.lower() if parts else "?")] += 1
            seen.add(h[4:] if h.startswith("www.") else h)
        hosts.update(seen)
    print(f"  URL hosts (files per host, first 20 URLs per file): {table(Counter(dict(hosts.most_common(25))))}")
    print(f"  URL schemes (values): {table(schemes)}")
    cut_url = sum(1 for r in fires if r["indicators"]["values_total"]["url"] > 20)
    cut_ip = sum(1 for r in fires if r["indicators"]["values_total"]["ip"] > 20)
    print(f"  files with more than 20 values (only the first 20 kept): URL {cut_url}, IP {cut_ip}")
    cls_files, cls_vals, pub = Counter(), Counter(), Counter()
    for r in fires:
        cs = set()
        for v in r["indicators"]["values"]["ip"]:
            c = ip_class(v)
            cls_vals[c] += 1
            cs.add(c)
            if c == "public":
                pub[v] += 1
        cls_files.update(cs)
    print(f"  IP values by range: {table(cls_vals)}")
    print(f"  IP files by range: {table(cls_files)}")
    print(f"  most frequent public IP values (files): {table(Counter(dict(pub.most_common(20))))}")
    # Tightened IP check: only 'public' (not version-like) addresses count. URL files are unaffected.
    drop, unknown = [], []
    for r in fires:
        if r["indicators"]["counts"]["url"]:
            continue
        vals = r["indicators"]["values"]["ip"]
        if any(ip_class(v) == "public" for v in vals):
            continue
        (unknown if r["indicators"]["values_total"]["ip"] > len(vals) else drop).append(r)
    print(f"  tightened IP check: {len(drop)} IP-only files would no longer fire (all values known); "
          f"{len(unknown)} unknown (more than 20 values, none of the first 20 public)")
    print(f"  => rule would fire on {len(fires) - len(drop)} files (or {len(fires) - len(drop) - len(unknown)} "
          f"if the unknown ones drop too)")
    if show:
        for r in drop:
            print(f"    drop: {short(r['path'])} {r['indicators']['values']['ip'][:6]}")


def structure(recs, flags, show):
    print("\n== ELF structure facts ==")
    n = len(recs)
    for key in ("machine", "endian", "type", "linking", "stripped"):
        print(f"  {key}: {table(Counter(str(r['elf'].get(key)) for r in recs))}")
    print(f"  bits: {table(Counter(r['bits'] for r in recs))}")
    inc = Counter(s for r in recs for s in r.get("incomplete_steps", []))
    print(f"  unfinished parser steps: {sum(1 for r in recs if r.get('incomplete_steps'))} files {dict(inc)}")
    noimp = [r for r in recs if not r["imports"]]
    print(f"  no imports: {len(noimp)}; of these linking: {table(Counter(r['elf']['linking'] for r in noimp))}; "
          f"type: {table(Counter(r['elf']['type'] for r in noimp))}")
    stat = [r for r in recs if r["elf"]["linking"] == "static"]
    print(f"  static programs: {len(stat)}: {', '.join(short(r['path']) for r in stat[:25])}"
          f"{' …' if len(stat) > 25 else ''}")
    an_files = Counter()
    for r in recs:
        an_files.update({a["id"] for a in r["anomalies"]})
    print(f"  structure notes (files): {table(an_files)}")
    for aid in ("writable_executable_segment", "writable_executable_section"):
        print(f"    {aid}: {[short(r['path']) for r in recs if any(a['id'] == aid for a in r['anomalies'])]}")

    # odd_section_name: which names
    from forensicsre.engines.binary.elf import _section_name_known   # read-only use of the parser's own list
    odd = Counter()
    odd_files = defaultdict(set)
    for r in recs:
        if not any(a["id"] == "odd_section_name" for a in r["anomalies"]):
            continue
        for s in r["sections"]:
            if s["name"] and not _section_name_known(s["name"]):
                odd[s["name"]] += 1
                odd_files[s["name"]].add(r["path"])
    folders = Counter()
    for r in recs:
        if any(a["id"] == "odd_section_name" for a in r["anomalies"]):
            folders["/".join(r["path"].split("/")[:4])] += 1
    print(f"  odd_section_name: {sum(folders.values())} files; folders: {table(Counter(dict(folders.most_common(8))))}")
    print(f"  odd names (files): {table(Counter({k: len(v) for k, v in sorted(odd_files.items(), key=lambda kv: -len(kv[1]))[:25]}))}")
    print(f"  distinct odd names: {len(odd)}")
    print(f"  odd-name files where it is the only reason for LOW: "
          f"{sum(1 for r in recs if r['attention'] == 'low' and {a['id'] for a in r['anomalies']} == {'odd_section_name'} and not [c for c in r['capabilities'] if c['severity'] != 'info'])}")

    # high_entropy_section: which sections, executable or not
    hs_name, hs_flags, hs_files = Counter(), Counter(), []
    for r in recs:
        hs = high_sections(r)
        if hs:
            hs_files.append(r)
            hs_name.update({s["name"] for s in hs})
            hs_flags.update({("X" if "X" in s["flags"] else "not X") for s in hs})
    print(f"\n  high_entropy_section: {len(hs_files)} files; section names (files): {table(hs_name)}")
    print(f"  executable or not (files with at least one): {table(hs_flags)}")
    ex_files = [r for r in hs_files if any("X" in s["flags"] for s in high_sections(r))]
    for r in ex_files:
        print(f"    executable high-entropy section: {short(r['path'])} "
              f"{[(s['name'], s['entropy'], s['size'], s['flags']) for s in high_sections(r) if 'X' in s['flags']]} "
              f"| type {r['elf']['type']} | {r['attention'].upper()}")
    before, after, moved = Counter(), Counter(), []
    for r in recs:
        caps = caps_of(r, flags)
        an = r["anomalies"]
        if high_sections(r) and not any("X" in s["flags"] for s in high_sections(r)):
            an = [a for a in an if a["id"] != "high_entropy_section"]
        new = level(r, caps, an)[0]
        before[r["attention"]] += 1
        after[new] += 1
        if new != r["attention"]:
            moved.append((r, new))
    print(f"  Simulation 'executable sections only' (like Windows P2): {levels_line(before)} -> {levels_line(after)}; "
          f"{len(moved)} files change ({table(Counter(rec['attention'] + '->' + new for rec, new in moved))})")
    if show:
        for r in hs_files:
            print(f"    {short(r['path'])} {[(s['name'], s['entropy'], s['flags']) for s in high_sections(r)]}")
    # entropy of executable sections overall
    xs = sorted(((s["entropy"], r["path"], s["name"]) for r in recs for s in r["sections"]
                 if "X" in s["flags"] and s.get("entropy") is not None and s["size"] >= 4096), reverse=True)
    print(f"  highest entropy of an executable section (>= 4 KiB): "
          f"{[(e, short(p), nm) for e, p, nm in xs[:6]]}")
    unstripped = [r for r in recs if r["elf"]["stripped"] is False]
    print(f"  not stripped: {len(unstripped)}; folders: "
          f"{table(Counter('/'.join(r['path'].split('/')[:4]) for r in unstripped))}")
    rel = [r for r in recs if r["elf"]["type"].startswith("REL")]
    print(f"  relocatable objects (REL): {len(rel)}; with odd_section_name {sum(1 for r in rel if any(a['id']=='odd_section_name' for a in r['anomalies']))}; "
          f"with high_entropy_section {sum(1 for r in rel if high_sections(r))}")


def oid_shaped(v):
    """X.509 / ASN.1 object identifiers written with dots: first number 0, 1 or 2 and second below 40."""
    o = [int(x) for x in v.split(".")]
    return o[0] <= 2 and o[1] < 40


def ident_name(name):
    """A section name that is a plain C identifier (no dot): the form a program gives its own sections with
    __attribute__((section)) so that the linker makes __start_/__stop_ symbols for it."""
    return name.isidentifier()


EXTRA_TOOLCHAIN = (".relro_padding", ".note", ".probes", ".altinstructions", ".altinstr_replacement")
EXTRA_PREFIXES = ("rodata.cst", ".gresource.")


def extras(recs, flags, show):
    print("\n== Extra checks ==")
    # L1b details
    one = [r for r in recs if "dlsym" in r["imports"] and set(HOOKS) & set(r.get("exports", []))]
    print("  L1b files with 1+ hook export and dlsym: " + "; ".join(
        f"{short(r['path'])} ({', '.join(sorted(set(HOOKS) & set(r['exports'])))})" for r in one))
    pre = [r for r in recs if "elf.persist.ld_preload" in r["rules_fired"]]
    combo = [r for r in pre if "dlsym" in r["imports"] and len(set(HOOKS) & set(r.get("exports", []))) >= 2]
    print(f"  ld_preload files: {[short(r['path']) for r in pre]}; with dlsym: "
          f"{[short(r['path']) for r in pre if 'dlsym' in r['imports']]}; hooks(>=2)+preload mention: {len(combo)}")
    cut = [(short(r["path"]), r["exports_total"]) for r in recs if r.get("exports_total", 0) > len(r.get("exports", []))]
    print(f"  export lists cut by the cap: {cut}")

    # I1: OID-shaped values
    fires = [r for r in recs if "any.indicators.network" in r["rules_fired"]]
    pub = Counter()
    for r in fires:
        for v in r["indicators"]["values"]["ip"]:
            if ip_class(v).startswith("public"):
                pub["OID-shaped" if oid_shaped(v) else "other public"] += 1
    other = Counter(v for r in fires for v in set(r["indicators"]["values"]["ip"])
                    if ip_class(v).startswith("public") and not oid_shaped(v))
    print(f"  public IP values: {table(pub)}")
    print(f"  other public values (files): {table(Counter(dict(other.most_common(25))))}")
    drop2, unk2 = [], []
    for r in fires:
        if r["indicators"]["counts"]["url"]:
            continue
        vals = r["indicators"]["values"]["ip"]
        if any(ip_class(v).startswith("public") and not oid_shaped(v) for v in vals):
            continue
        (unk2 if r["indicators"]["values_total"]["ip"] > len(vals) else drop2).append(r)
    print(f"  tightened IP check + OID-shaped excluded: {len(drop2)} IP-only files drop, {len(unk2)} unknown; "
          f"rule fires on {len(fires) - len(drop2)}")
    pct = Counter()
    for r in fires:
        for v in r["indicators"]["values"]["url"]:
            if "%" in v:
                pct["URL with % (format text)"] += 1
            if "localhost" in v or "127.0.0.1" in v:
                pct["URL to localhost"] += 1
    print(f"  {table(pct)}")
    if show:
        for r in drop2:
            print(f"    drop: {short(r['path'])} {r['indicators']['values']['ip'][:8]}")

    # Static programs (not objects)
    sp = [r for r in recs if r["elf"]["linking"] == "static" and not r["elf"]["type"].startswith("REL")]
    print(f"\n  static, not object files: {len(sp)}: " + "; ".join(
        f"{short(r['path'])} ({r['elf']['type'].split()[0]}, imports {len(r['imports'])}, {r['attention']})" for r in sp))
    zi = [r for r in recs if not r["imports"] and r["elf"]["linking"] == "dynamic"]
    print(f"  dynamic but 0 imports: {len(zi)}; folders "
          f"{table(Counter('/'.join(r['path'].split('/')[:5]) for r in zi))}")

    # high_entropy_section: downgrade instead of drop
    after = Counter()
    for r in recs:
        an = r["anomalies"]
        if high_sections(r) and not any("X" in s["flags"] for s in high_sections(r)):
            an = [dict(a, severity="low") if a["id"] == "high_entropy_section" else a for a in an]
        after[level(r, caps_of(r, flags), an)[0]] += 1
    print(f"\n  high_entropy_section on non-executable sections LOW instead of MEDIUM: {levels_line(after)}")
    gh = [(short(r["path"]), s["entropy"], s["size"]) for r in recs for s in high_sections(r) if s["name"] == ".gnu.hash"]
    print(f"  .gnu.hash with high entropy: {gh}")

    # odd_section_name options
    from forensicsre.engines.binary.elf import _section_name_known

    def odd_left(r, rel=False, ident=False, extra=False):
        if rel and r["elf"]["type"].startswith("REL"):
            return []
        out = []
        for s in r["sections"]:
            n = s["name"]
            if not n or _section_name_known(n):
                continue
            if ident and ident_name(n):
                continue
            if extra and (n in EXTRA_TOOLCHAIN or n.startswith(EXTRA_PREFIXES)):
                continue
            out.append(n)
        return out

    # Combined: the variants suggested in section 6e-4 (L1b N=2, E2, O1 + O3 without the C-identifier step)
    kw = dict(rel=True, extra=True)
    left_c = [r for r in recs if odd_left(r, **kw)]
    after, moved = Counter(), Counter()
    for r in recs:
        caps = caps_of(r, flags)
        if "dlsym" in r["imports"] and len(set(HOOKS) & set(r.get("exports", []))) >= 2:
            caps = caps + [{"id": "elf.evasion.libc_hooks", "severity": "high", "why": [], "alone_is_enough": False}]
        an = r["anomalies"]
        if high_sections(r) and not any("X" in s["flags"] for s in high_sections(r)):
            an = [dict(a, severity="low") if a["id"] == "high_entropy_section" else a for a in an]
        if any(a["id"] == "odd_section_name" for a in an) and not odd_left(r, **kw):
            an = [a for a in an if a["id"] != "odd_section_name"]
        new = level(r, caps, an)[0]
        after[new] += 1
        if new != r["attention"]:
            moved[f"{r['attention']}->{new}"] += 1
    print(f"  COMBINED (L1b N=2, E2, O1+O3 without identifiers): {levels_line(after)}; "
          f"{sum(moved.values())} files change ({table(moved)}); odd-name files left {len(left_c)}")
    names = Counter(n for r in left_c for n in set(odd_left(r, **kw)))
    print(f"    names left (files): {table(Counter(dict(names.most_common(15))))}")

    for label, kw in (("skip relocatable objects (REL)", dict(rel=True)),
                      ("+ C-identifier names", dict(rel=True, ident=True)),
                      ("+ toolchain names (.relro_padding, .note, .probes, .altinstr*, rodata.cst*, .gresource.*)",
                       dict(rel=True, ident=True, extra=True))):
        left = [r for r in recs if odd_left(r, **kw)]
        after = Counter()
        for r in recs:
            an = r["anomalies"]
            if any(a["id"] == "odd_section_name" for a in an) and not odd_left(r, **kw):
                an = [a for a in an if a["id"] != "odd_section_name"]
            after[level(r, caps_of(r, flags), an)[0]] += 1
        print(f"  odd names, {label}: {len(left)} files keep the note; {levels_line(after)}")
        if kw.get("extra"):
            names = Counter(n for r in left for n in set(odd_left(r, **kw)))
            print(f"    names left (files): {table(names)}")
            if show:
                for r in left:
                    print(f"      {short(r['path'])}: {sorted(set(odd_left(r, **kw)))}")


def simulate_0_5_0(rec, flags):
    """6e-5 as decided: L1b with 2 hooks (+ combined rule), E2 (data sections give a low note). N1 is info only."""
    caps = caps_of(rec, flags)
    hooks = "dlsym" in rec["imports"] and len(set(HOOKS) & set(rec.get("exports", []))) >= 2
    if hooks:
        caps = caps + [{"id": "elf.evasion.libc_hooks", "severity": "high", "alone_is_enough": False}]
        if "elf.persist.ld_preload" in rec["rules_fired"]:
            caps = caps + [{"id": "elf.evasion.preload_rootkit", "severity": "high", "alone_is_enough": True}]
    an = rec["anomalies"]
    if high_sections(rec) and not any("X" in s["flags"] for s in high_sections(rec)):
        an = [dict(a, severity="low") if a["id"] == "high_entropy_section" else a for a in an]
    return level(rec, caps, an)[0]


def replay_0_5_0(recs, flags_040):
    """Run the REAL installed pack (0.5.0) and the REAL ELF parser check on the saved facts.

    Rules: the new and changed rules of 0.5.0 run through the rule engine on each file's saved imports, exports and
    import count; the only text they need is /etc/ld.so.preload, present where the saved record shows that
    elf.persist.ld_preload fired. Their results replace the recorded ones; every other recorded finding is kept.
    Structure: the parser's own _find_anomalies runs on the saved sections (name, size, flags, entropy) and its
    high_entropy_section notes replace the recorded ones (only on files that have the recorded note: the saved
    entropy is rounded to 3 decimals).
    """
    from forensicsre.engines.binary import elf as elfmod
    from forensicsre.engines.rules import load_rule_packs
    rs = load_rule_packs(ROOT, only=["capabilities-core"])
    if rs.sources[0]["version"] != "0.5.0":
        print(f"replay needs rule pack 0.5.0 installed, found {rs.sources[0]['version']}")
        return None
    meta05 = {r.meta["id"]: r.meta for r in rs.rules}
    new_ids = {"elf.evasion.libc_hooks", "elf.evasion.preload_rootkit", "elf.net.connect", "elf.net.accept"}
    out = {}
    for r in recs:
        feats = {"import": [i.lower() for i in r["imports"]], "export": [e.lower() for e in r.get("exports", [])],
                 "import_count": len(r["imports"])}
        data = b"/etc/ld.so.preload" if "elf.persist.ld_preload" in r["rules_fired"] else b""
        got = {m["id"] for m in rs.match(data, features=feats, scope="elf")["matches"]} & new_ids
        caps = [dict(c, alone_is_enough=meta05.get(c["id"], {}).get("alone_is_enough", False))
                for c in r["capabilities"] if c["id"] not in new_ids]
        caps += [{"id": i, "severity": meta05[i]["severity"], "alone_is_enough": meta05[i]["alone_is_enough"]}
                 for i in sorted(got)]
        an = [a for a in r["anomalies"] if a["id"] != "high_entropy_section"]
        if any(a["id"] == "high_entropy_section" for a in r["anomalies"]):
            res = {"header": {"type": 1, "entry_point": 0}, "segments": [], "anomalies": [], "warnings": [],
                   "sections": [{"name": s["name"], "size": s["size"], "entropy": s["entropy"],
                                 "writable": "W" in s["flags"], "executable": "X" in s["flags"], "truncated": False}
                                for s in r["sections"]]}
            elfmod._find_anomalies(res)
            an += [a for a in res["anomalies"] if a["id"] == "high_entropy_section"]
        out[r["path"]] = (level(r, caps, an)[0], sorted(got))
    return out


RAW_050 = ROOT / "lab" / "out" / "falsealarm-linux-0.5.0.jsonl"
ELF_TYPES = {"REL": 1, "EXEC": 2, "DYN": 3}


def replay_6e6() -> int:
    """6e-6 proof: the real ELF parser check (O1 except kernel modules + toolchain names) on the 0.5.0 records.

    Simulation: drop odd_section_name where every odd name is a toolchain name, or where the file is an object file
    without .modinfo / .gnu.linkonce.this_module (computed here from the saved section names).
    Real: the parser's own _find_anomalies runs on the saved file type and sections; its odd_section_name notes
    replace the recorded ones; every other recorded finding is kept. Rule pack 0.5.0 is unchanged by 6e-6.
    """
    from forensicsre.engines.binary import elf as elfmod
    from forensicsre.engines.binary.elf import _section_name_known
    with RAW_050.open(encoding="utf-8") as fh:
        meta = json.loads(next(fh))["_meta"]
        recs = [r for r in (json.loads(x) for x in fh) if r.get("status") == "analyzed"]
    flags = alone_flags_of(ROOT / "packs" / "rule_packs" / "capabilities-core" / "rules")
    print(f"records: {RAW_050.name}, packs {meta['packs']}, analyzed {len(recs)}")
    bad = [r["path"] for r in recs if level(r, caps_of(r, flags))[0] != r["attention"]]
    print(f"SELF-CHECK attention: {len(recs) - len(bad)}/{len(recs)} reproduced; mismatches {bad[:5]}")
    if bad:
        return 1
    module = {".modinfo", ".gnu.linkonce.this_module"}
    sim, real, kept = {}, {}, Counter()
    for r in recs:
        names = {s["name"] for s in r["sections"]}
        is_obj = r["elf"]["type"].startswith("REL") and not (names & module)
        left = [] if is_obj else [n for n in names if n and not _section_name_known(n)
                                  and n not in EXTRA_TOOLCHAIN and not n.startswith(EXTRA_PREFIXES)]
        an = r["anomalies"]
        if not left:
            an = [a for a in an if a["id"] != "odd_section_name"]
        sim[r["path"]] = level(r, caps_of(r, flags), an)[0]
        res = {"header": {"type": ELF_TYPES[r["elf"]["type"].split()[0]], "entry_point": 0}, "segments": [],
               "anomalies": [], "warnings": [], "program_headers_complete": True, "section_headers_complete": True,
               "sections": [{"name": s["name"], "size": s["size"], "entropy": None, "writable": "W" in s["flags"],
                             "executable": "X" in s["flags"], "truncated": False} for s in r["sections"]]}
        elfmod._find_anomalies(res)
        odd = [a for a in res["anomalies"] if a["id"] == "odd_section_name"]
        if odd:
            kept["files"] += 1
        an2 = [a for a in r["anomalies"] if a["id"] != "odd_section_name"] + odd
        real[r["path"]] = level(r, caps_of(r, flags), an2)[0]
    print(f"recorded (0.5.0 parser of 6e-5): {levels_line(Counter(r['attention'] for r in recs))}")
    print(f"simulation (O1 + toolchain):     {levels_line(Counter(sim.values()))}")
    print(f"real parser of 6e-6:             {levels_line(Counter(real.values()))}; odd-name note on {kept['files']} files")
    diff = [p for p in sim if sim[p] != real[p]]
    moved = Counter(f"{r['attention']}->{real[r['path']]}" for r in recs if r["attention"] != real[r["path"]])
    print(f"files changing level: {sum(moved.values())} ({table(moved)}); simulation vs real: {len(diff)} differ {diff[:10]}")
    return 0 if not diff else 1


def main() -> int:
    if "--replay-6e6" in sys.argv:
        return replay_6e6()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", action="store_true", help="print every file of each group")
    ap.add_argument("--replay-0-5-0", action="store_true",
                    help="6e-5: compare the simulation with the real installed pack 0.5.0 and parser check")
    args = ap.parse_args()
    meta, recs = load()
    flags = alone_flags()
    print(f"records: {RAW.name}, packs {meta['packs']}, analyzed {len(recs)}")
    if args.replay_0_5_0:
        flags = {**alone_flags_of(ROOT / "lab" / "rule_packs_0.4.0" / "capabilities-core" / "rules")}
    if not self_check(recs, flags):
        print("SELF-CHECK FAILED: no simulation printed.")
        return 1
    if args.replay_0_5_0:
        sim = {r["path"]: simulate_0_5_0(r, flags) for r in recs}
        real = replay_0_5_0(recs, flags)
        if real is None:
            return 1
        print(f"recorded (0.4.0):        {levels_line(Counter(r['attention'] for r in recs))}")
        print(f"simulation (6e-5):       {levels_line(Counter(sim.values()))}")
        print(f"real 0.5.0 pack + parser: {levels_line(Counter(v[0] for v in real.values()))}")
        diff = [p for p in sim if sim[p] != real[p][0]]
        moved = Counter(f"{r['attention']}->{real[r['path']][0]}" for r in recs if r["attention"] != real[r["path"]][0])
        print(f"files changing level: {sum(moved.values())} ({table(moved)}); simulation vs real: {len(diff)} differ "
              f"{diff[:10]}")
        hits = Counter(i for v in real.values() for i in v[1])
        print(f"new rules on the saved facts: {table(hits)}")
        for p, (lv, got) in real.items():
            if {"elf.evasion.libc_hooks", "elf.evasion.preload_rootkit"} & set(got):
                print(f"  {short(p)}: {got} -> {lv.upper()}")
        return 0 if not diff else 1
    print(f"recorded attention: {levels_line(Counter(r['attention'] for r in recs))}")
    old_files(recs)
    l1b(recs, flags, args.list)
    n1(recs, args.list)
    i1(recs, args.list)
    structure(recs, flags, args.list)
    extras(recs, flags, args.list)
    return 0


if __name__ == "__main__":
    sys.exit(main())
