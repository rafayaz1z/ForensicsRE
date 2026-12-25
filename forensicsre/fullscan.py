"""run.py vuln run (va-24, gap G58): one command for the whole check: scope, profile, safe questions only.

Order: open ports and services, the checks of the packs, version match with an offline list, and (only with --ssh) the check from the inside.
Analogy: one round through the house with one clipboard, instead of five rounds with five.
"""
from __future__ import annotations

from collections import Counter

from . import hostlogin, scanner, vulncheck
from .core.custody import utc_now
from .engines.scan import discover, remote, services, versions
from .report import scanpart

PROFILES = {
    "quick": {"ports": ",".join(map(str, (21, 22, 23, 25, 53, 80, 110, 111, 139, 143, 443, 445, 993, 995, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443))), "udp": [], "about": "22 well-known TCP ports"},
    "normal": {"ports": None, "udp": discover.UDP_USUAL, "about": "the usual TCP ports and 31 UDP ports"},
    "full": {"ports": "all", "udp": discover.UDP_USUAL, "about": "all 65,535 TCP ports and 31 UDP ports"},
}
NEVER = ["weaknesses that only show when they are tried out: no attack, no guessing, no login from a manual is part of any profile", "computers outside the given scope",
         "a result means an indicator with its source; whether the weakness can be used here was not tried"]


def plan(profile: str, targets: list, ssh: str | None, find=remote.target) -> dict:
    """Everything that can be refused is refused here, before anything is contacted."""
    if profile not in PROFILES:
        raise ValueError(f"there is no profile {profile!r}; choose one of {', '.join(PROFILES)}")
    scope = discover.Scope(targets)
    there = find(ssh) if ssh else None
    if there and there["address"] not in scope.addresses:
        raise ValueError(f"the SSH name leads to {there['address']}, which is not in the scope")
    ports = PROFILES[profile]["ports"]
    return {"targets": targets, "there": there, "ssh": ssh, "tcp": list(range(1, 65536)) if ports == "all" else services.ports(ports, discover.USUAL), "udp": list(PROFILES[profile]["udp"]), "profile": profile}


def run(case, root, todo: dict, sudo: bool = False, list_file: str | None = None, data: str | None = None, per_second: float = 100.0, seconds: float = 2.5, name: str = "", tell=lambda text: None, call=remote.call,
        level: int = 1) -> dict:
    case.custody.record("scan_run_started", {"profile": todo["profile"], "scope": discover.Scope(todo["targets"]).addresses, "login": todo["there"]["address"] if todo["there"] else "none", "root_rights": sudo})
    ids, files, skipped, lines = [], [], [], [f"Profile {todo['profile']}: {PROFILES[todo['profile']]['about']}."]

    def part(title, work):
        """One part that fails does not end the round; it is written down."""
        tell(title)
        try:
            result = work()
        except (ValueError, OSError, remote.NoLogin) as exc:
            skipped.append(f"{title}: not done ({exc})")
            return None
        ids.extend(result["findings"])
        files.append(result["report_path"])
        return result
    outside = part("Open ports, services and checks", lambda: scanner.scan(case, root, todo["targets"], todo["tcp"], todo["udp"], per_second, seconds, name, False, tell=tell))
    if outside:
        lines += outside["lines"][:1]
    if outside and data:
        programs = [(scanner.where(f), n) for f in outside["services"] for n in versions.programs(f)]
        if programs:
            part("Versions against the offline list", lambda: vulncheck.match(case, root, programs, data))
        else:
            skipped.append("versions against the offline list: no service named a program that the list knows")
    elif not data:
        skipped.append("versions of the services against a CVE list: no index was given (--data)")
    if todo["there"]:
        part("Check from the inside", lambda: hostlogin.login(case, root, todo["ssh"], sudo, list_file, data, tell=tell, there=todo["there"], call=call, level=level))
    else:
        skipped.append("packages, settings and kernel from the inside: no login was given (--ssh)")
    made = [f for f in case.findings.all() if f.id in set(ids)]
    rows = scanpart.rows(made)
    counts = Counter(r["severity"] for r in rows)
    say = ", ".join(f"{counts[s]} {s}" for s in scanpart.ORDER if counts[s]) or "none"
    detail = [*lines, f"Results: {say}.", *(f"Part left out: {s}." for s in skipped), "Each line: severity, confidence, how it was found, finding."]
    detail += [scanpart.line(r) for r in rows[:150]] + ([f"and {len(rows) - 150} more (findings of this case)"] if len(rows) > 150 else [])
    top = case.findings.add(title=f"Vulnerability scan, profile {todo['profile']}: {len(rows)} results ({say})", detail="\n".join(detail), severity="info", confidence="medium", source=vulncheck.ADDON_ID, location=", ".join(todo["targets"][:5]),
                            event_time=utc_now(), tags=["scan", scanpart.TAG, *(f"result:{r['id']}" for r in rows)], not_checked=[*NEVER, *skipped, *(outside["problems"] if outside and "problems" in outside else [])])
    path = vulncheck.save(case, root, "run", {"profile": todo["profile"], "targets": todo["targets"], "login": bool(todo["there"]), "results": rows, "skipped": skipped, "parts": [str(f).replace("\\", "/").rsplit("/", 1)[-1] for f in files]}, [top.id])
    return {"lines": detail, "findings": [top.id, *ids], "report_path": path, "rows": rows, "skipped": skipped}
