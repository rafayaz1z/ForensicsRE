"""LAB ONLY: predict the effect of the Linux proposals (G6 checkpoint 6e-2) on the saved Linux scan.

Nothing in the product is changed and no system file is opened. Input:
  lab/out/falsealarm-linux-0.3.0.jsonl   raw results of lab/falsealarm_scan.py --format elf (Ubuntu 26.04.1)

    py -3.14 lab\\falsealarm_simulate_linux.py [--list] [--replay]

--replay (6e-3): after the simulation, run the INSTALLED rule pack (0.4.0, the real engine) on the saved facts
for the four changed rules and check that every file gets the level the simulation of S1+S2+S3+L1a predicted.
The "today" flags come from the frozen rule pack 0.3.0 (lab/rule_packs_0.3.0), the pack the records were made with.

Self-check first: the product's own attention rule (summary.attention_with_reason, imported read-only)
must reproduce the recorded attention level of every analyzed file from the recorded capabilities and
anomalies, otherwise the simulation stops.

What the saved records allow (and what they do not):
  * the full import list of every file, its size, every rule that fired with its "why" lines, and the
    anomaly ids. Strings are NOT saved, so a string condition is known only where a rule that needs it
    fired. Where the simulation needs an unknown string it assumes the string IS present (the worst case
    for false alarms) and counts those files separately.
  * exports, section names and section entropies are NOT saved, so proposals that use them (the
    LD_PRELOAD hook library, entropy of code sections) cannot be simulated here; they need a re-scan.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from fnmatch import fnmatchcase
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.binary.summary import attention_with_reason  # noqa: E402

RAW = ROOT / "lab" / "out" / "falsealarm-linux-0.3.0.jsonl"
# The records were made with rule pack 0.3.0, so its flags reproduce them (frozen copy since 6e-3).
PACK = ROOT / "lab" / "rule_packs_0.3.0" / "capabilities-core" / "rules"
LEVELS = ["high", "medium", "low", "none found"]

# The real exec family of the C library (proposal S1). Today's rules use the wildcard exec*, which also
# matches a program's own helper names such as exec_context_done (systemd-executor).
EXEC_FAMILY = {"execl", "execle", "execlp", "execv", "execve", "execvp", "execvpe", "execveat", "fexecve"}
SPAWN = {"posix_spawn", "posix_spawnp"}
COMPACT_IMPORTS = 40          # S3: "small and single-purpose" = at most this many imported names


def load_alone_flags() -> dict:
    flags = {}
    for path in PACK.glob("*.json"):
        for rule in json.loads(path.read_text(encoding="utf-8"))["rules"]:
            flags[rule["id"]] = bool(rule.get("alone_is_enough", False))
    return flags


def load_records():
    with RAW.open(encoding="utf-8") as fh:
        meta = json.loads(next(fh))
        recs = [json.loads(line) for line in fh]
    return meta, [r for r in recs if r.get("status") == "analyzed"]


def attention(rec, caps) -> str:
    return attention_with_reason({"anomalies": rec["anomalies"]}, caps)[0]


def with_flags(caps, flags):
    return [dict(c, alone_is_enough=flags.get(c["id"], False)) for c in caps]


def imp(rec):
    return {i.lower() for i in rec["imports"]}


def has(imports, pattern):
    return any(fnmatchcase(i, pattern) for i in imports)


# --- today's two shell rules re-implemented from the imports (checked against the record) ---------
def bind_today(i):
    return ("bind" in i and "listen" in i and has(i, "accept*") and "dup2" in i
            and (has(i, "exec*") or "system" in i))


def reverse_imports_today(i):
    return "dup2" in i and "connect" in i and (has(i, "exec*") or "system" in i or has(i, "posix_spawn*"))


def bind_s1(i):
    return ("bind" in i and "listen" in i and has(i, "accept*") and "dup2" in i
            and bool(i & (EXEC_FAMILY | {"system"})))


def reverse_imports_s1(i):
    return "dup2" in i and "connect" in i and bool(i & (EXEC_FAMILY | {"system"} | SPAWN))


def shell_string(rec, i):
    """Is a shell path (/bin/sh, /bin/bash ...) in the file? True, False, or None (not known)."""
    if "elf.exec.reverse_shell" in rec["rules_fired"]:
        return True
    if reverse_imports_today(i):
        return False           # every import condition of reverse_shell held, so only $sh was missing
    return None


def simulate(rec, flags, *, s1=False, s2=False, s3=None, ld_medium=False, unknown_sh=True):
    """Return (caps, notes) after the chosen proposals. s3 = import limit for the compact rule, or None."""
    i = imp(rec)
    caps = [dict(c) for c in rec["capabilities"]
            if c["id"] not in ("elf.exec.bind_shell", "elf.exec.reverse_shell")]
    sh = shell_string(rec, i)
    sh_known = sh is not None
    sh_val = sh if sh_known else unknown_sh
    bind = bind_s1(i) if s1 else bind_today(i)
    if s2:
        bind = bind and sh_val
    rev_imports = reverse_imports_s1(i) if s1 else reverse_imports_today(i)
    rev = rev_imports and (sh is True)          # needs $sh; True only where it is known to be there
    notes = []
    if s2 and bind and not sh_known:
        notes.append("bind: shell string not known, assumed present")
    alone = s3 is None
    for rid, fired in (("elf.exec.bind_shell", bind), ("elf.exec.reverse_shell", rev)):
        if fired:
            caps.append({"id": rid, "severity": "high", "why": [], "alone_is_enough": alone})
    if s3 is not None and (bind or rev) and len(rec["imports"]) <= s3 and len(rec["imports"]) > 0:
        caps.append({"id": "elf.exec.compact_remote_shell", "severity": "high", "why": [],
                     "alone_is_enough": True})
    for c in caps:
        if ld_medium and c["id"] == "elf.persist.ld_preload":
            c["severity"] = "medium"
        c.setdefault("alone_is_enough", flags.get(c["id"], False))
    return caps, notes


REPLAYED = {"elf.exec.bind_shell", "elf.exec.reverse_shell", "elf.exec.compact_remote_shell",
            "elf.persist.ld_preload"}


def replay(recs, flags) -> int:
    """6e-3: run the INSTALLED rule pack (the real engine) on each record's saved facts, for the four rules
    that 0.4.0 changed, and compare every file's level with the Python simulation of S1+S2+S3+L1a.

    The data given to the engine holds only what the record proves is in the file: a shell path where the
    reverse rule fired (or, as in the simulation, where it is unknown) and /etc/ld.so.preload where that
    rule fired. All other recorded capabilities are kept as they are (their rules did not change)."""
    from forensicsre.engines.rules import load_rule_packs
    rules = load_rule_packs(ROOT, only=["capabilities-core"])
    version = rules.sources[0]["version"]
    counts, mismatches, changed = Counter(), [], []
    for r in recs:
        i = imp(r)
        sh = shell_string(r, i)
        data = (b"\x00/bin/sh\x00" if sh is not False else b"") + \
               (b"\x00/etc/ld.so.preload\x00" if "elf.persist.ld_preload" in r["rules_fired"] else b"")
        feats = {"import": list(r["imports"]), "import_count": len(r["imports"])}
        res = rules.match(data, features=feats, scope="elf")
        caps = [dict(c, alone_is_enough=flags.get(c["id"], False)) for c in r["capabilities"]
                if c["id"] not in REPLAYED]
        caps += [{"id": m["id"], "severity": m["severity"], "why": [],
                  "alone_is_enough": bool(m.get("alone_is_enough", False))}
                 for m in res["matches"] if m["id"] in REPLAYED]
        lv = attention(r, caps)
        sim = attention(r, simulate(r, flags, s1=True, s2=True, s3=COMPACT_IMPORTS, ld_medium=True)[0])
        counts[lv] += 1
        if lv != sim:
            mismatches.append((r["path"], lv, sim))
        if lv != r["attention"]:
            changed.append(r["path"])
    print(f"Replay with the installed rule pack {version} (real engine), {len(recs)} files:")
    print("  " + ", ".join(f"{lv.upper()} {counts[lv]}" for lv in LEVELS) + f"; {len(changed)} files changed level")
    print(f"  files where the real pack and the simulation (S1+S2+S3+L1a) disagree: {len(mismatches)}")
    for m in mismatches[:20]:
        print("   ", m)
    return 1 if mismatches else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true", help="list every file whose level changes")
    ap.add_argument("--replay", action="store_true",
                    help="6e-3: also run the installed rule pack on the saved facts and compare with the simulation")
    args = ap.parse_args()
    flags = load_alone_flags()
    meta, recs = load_records()
    print(f"Input: {RAW.name}; {len(recs)} analyzed files; packs {meta['_meta']['packs']}")

    # Self-check 1: attention reproduced.
    bad = [r["path"] for r in recs if attention(r, with_flags(r["capabilities"], flags)) != r["attention"]]
    # Self-check 2: today's shell rules reproduced from the imports (reverse needs the string, so only
    # "fired implies the import part holds" can be checked for it).
    bad_bind = [r["path"] for r in recs
                if bind_today(imp(r)) != ("elf.exec.bind_shell" in r["rules_fired"])]
    bad_rev = [r["path"] for r in recs
               if "elf.exec.reverse_shell" in r["rules_fired"] and not reverse_imports_today(imp(r))]
    print(f"Self-check: attention reproduced for {len(recs) - len(bad)}/{len(recs)}; "
          f"bind_shell from imports {len(recs) - len(bad_bind)}/{len(recs)}; "
          f"reverse_shell import part holds on all fired files: {not bad_rev}")
    if bad or bad_bind or bad_rev:
        print("SELF-CHECK FAILED:", bad[:5], bad_bind[:5], bad_rev[:5])
        return 1

    today = Counter(r["attention"] for r in recs)
    scenarios = [
        ("S1 exact exec family", dict(s1=True)),
        ("S1+S2 bind needs a shell path (unknown = present)", dict(s1=True, s2=True)),
        ("S1+S2 bind needs a shell path (unknown = absent)", dict(s1=True, s2=True, unknown_sh=False)),
        ("S3 only (compact <= 40, broad rules not alone)", dict(s3=COMPACT_IMPORTS)),
        ("S1+S2+S3 (compact <= 40)", dict(s1=True, s2=True, s3=COMPACT_IMPORTS)),
        ("L1 ld_preload mention high -> medium", dict(ld_medium=True)),
        ("ALL: S1+S2+S3 + L1", dict(s1=True, s2=True, s3=COMPACT_IMPORTS, ld_medium=True)),
    ]
    print(f"\n{'Scenario':52} " + " ".join(f"{lv.upper():>10}" for lv in LEVELS) + "  changed")
    print(f"{'today (rule pack 0.3.0)':52} " + " ".join(f"{today[lv]:>10}" for lv in LEVELS))
    for name, kw in scenarios:
        counts, changed, notes = Counter(), [], Counter()
        for r in recs:
            caps, n = simulate(r, flags, **kw)
            lv = attention(r, caps)
            counts[lv] += 1
            notes.update(n)
            if lv != r["attention"]:
                changed.append((r["path"], r["attention"], lv))
        print(f"{name:52} " + " ".join(f"{counts[lv]:>10}" for lv in LEVELS) + f"  {len(changed):>7}")
        for k, v in notes.items():
            print(f"{'':54}note: {v} files, {k}")
        if args.list:
            for p, a, b in sorted(changed):
                print(f"{'':54}{a} -> {b}  {p}")

    # Sensitivity of the S3 limit: how many of today's shell-rule files stay HIGH (S1+S2 applied).
    print("\nS3 limit sensitivity (S1+S2 applied): import limit -> files still HIGH")
    for limit in (20, 30, 40, 50, 60, 80, 100, 150):
        hi = [r["path"] for r in recs
              if attention(r, simulate(r, flags, s1=True, s2=True, s3=limit)[0]) == "high"]
        print(f"  <= {limit:>3}: {len(hi):>3}  {', '.join(hi[:6])}{' ...' if len(hi) > 6 else ''}")

    # any.net.sockets: which kind of socket use (info only; attention never changes).
    net = [r for r in recs if "any.net.sockets" in r["rules_fired"]]
    resolve = {"getaddrinfo", "gethostbyname", "gethostbyname2", "gethostbyname_r", "getnameinfo",
               "inet_pton", "inet_aton", "inet_addr", "inet_ntop"}
    client = [r for r in net if {"socket", "connect"} <= imp(r)]
    client_inet = [r for r in client if imp(r) & resolve]
    server = [r for r in net if {"socket", "bind", "listen"} <= imp(r) and has(imp(r), "accept*")]
    neither = [r for r in net if r not in client and r not in server]
    print(f"\nany.net.sockets: {len(net)} files; client (socket+connect) {len(client)}, "
          f"of these with an address or name lookup function {len(client_inet)}; "
          f"server (socket+bind+listen+accept) {len(server)}; neither pattern {len(neither)}")
    if args.replay:
        print()
        return replay(recs, flags)
    return 0


if __name__ == "__main__":
    sys.exit(main())
