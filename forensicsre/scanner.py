"""run.py vuln scan (va-16 and later, gap G58): scope, open ports, services, facts, checks, findings. Safe questions only; nothing is tried out on the target."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from .core.custody import utc_now
from .engines.scan import checks, collect, discover, osguess
from .platform import connection, echo
from .vulncheck import ADDON_ID, program, save

RANK = checks.SEVERITIES


def count(number: int, word: str) -> str:
    return f"{number} {word}" + ("" if number == 1 else "es" if word.endswith("s") else "s")


def where(facts: dict) -> str:
    host = f"[{facts['address']}]" if ":" in facts["address"] else facts["address"]
    return f"{host}:{facts['port']}/{facts['protocol']}"


def findings(case, rows: list) -> list:
    """One finding per check that was seen, with every place. rows: [(place, row of checks.run)]"""
    groups: dict = {}
    for place, row in rows:
        if row["state"] == "seen":
            groups.setdefault(row["id"], []).append((place, row))
    made = []
    for name, found in sorted(groups.items(), key=lambda g: (-RANK.index(g[1][0][1]["severity"]), g[0])):
        r = found[0][1]
        numbers = [*r["cve"], *r["cwe"], *("CIS " + c for c in r["cis"])]
        detail = [f"Seen at {len(found)} place{'' if len(found) == 1 else 's'}:"]
        detail += [f"  {place}" + "".join(f"; {k}: {v}" for k, v in x["evidence"].items()) for place, x in found[:50]] + ([f"  and {len(found) - 50} more (work file)"] if len(found) > 50 else [])
        detail += [f"How it was found: {r['how']}. Check {name} from pack {r['pack']}.", f"Who advises against it: {r['source']}" + (f" ({', '.join(numbers)})" if numbers else ""), f"What helps: {r['fix']}"]
        made.append(case.findings.add(title=r["title"], detail="\n".join(detail), severity=r["severity"], confidence=r["confidence"], source=ADDON_ID, location=", ".join(p for p, _ in found[:5]), event_time=utc_now(),
                                      tags=["scan", r["family"], *r["cve"]], not_checked=[r["not_checked"]]).id)
    return made


def os_signs(address: str, rows: list, seconds: float = 2.0, raw=None) -> dict:
    """One ping and one ordinary connection more; raw: the packet maker of platform/linux.py, for one open and one closed port."""
    tcp = [r["port"] for r in rows if r.get("protocol", "tcp") == "tcp" and r["state"] == "open"]
    ping, link = echo(address, seconds), connection(address, tcp[0], seconds) if tcp else None
    packets = {}
    if raw:
        for name, port in (("open", tcp[0] if tcp else None), ("closed", next(p for p in range(1, 100) if p not in tcp))):
            answer = raw(address, port, seconds) if port else None
            if answer:
                packets[name] = osguess.packet(answer)
    return {"ping": ping, "connection": link, "packets": packets, **osguess.guess(osguess.signs([r for r in rows if r["state"] == "open"], ping, link, packets.get("open") or packets.get("closed")))}


def check_os(case, root, target: str, wanted: list, seconds: float = 2.0, raw=None) -> dict:
    """run.py vuln os"""
    scope = discover.Scope([target])
    address = scope.addresses[0]
    case.custody.record("service_check_started", {"target": address, "ports": len(wanted), "sends": "ordinary connections, at most one HTTP request and a few greetings per port, one ping"
                                                  + ("; with root rights two connection requests (SYN) that are never completed" if raw else "") + "; no login, no attack"})
    pace = discover.Pace(100)
    rows = discover.names(scope, discover.ports(scope, wanted, pace, seconds), pace, seconds)
    got = os_signs(address, rows, seconds, raw)
    best = got["order"][0] if got["order"] else None
    lines = [f"Asked: {address}, {len(wanted)} ports, {sum(r['state'] == 'open' for r in rows)} open.", *got["lines"]]
    if not raw:
        lines.append("Without packets made by hand (--raw, Linux with root rights), the order of the TCP options is not seen.")
    found = [case.findings.add(title=f"Operating system of {address}: " + (f"probably {best[0]}{', ' + best[2][0] if best[2] else ''} (guess)" if best else "no signs"), detail="\n".join(lines), severity="info",
                               confidence=got["confidence"], source=ADDON_ID, location=address, event_time=utc_now(), tags=["services", "operating-system"], not_checked=osguess.NOT_CHECKED).id]
    return {"lines": lines, "findings": found, "report_path": save(case, root, "os", {"target": address, "ports_asked": wanted, "rows": rows, **got}, found)}


def scan(case, root, targets: list, wanted: list, udp: list = (), per_second: float = 100.0, seconds: float = 2.5, name: str = "", default_logins: bool = False, tell=lambda text: None) -> dict:
    scope, pace = discover.Scope(targets), discover.Pace(per_second)
    known, problems = checks.load(root)
    case.custody.record("scan_started", {"scope": scope.addresses, "tcp_ports": len(wanted), "udp_ports": list(udp), "connections_per_second": per_second, "checks": len(known),
                                         "sends": ["ordinary connections", "at most one HTTP request, a TLS greeting and the first words of a few protocols per open port", "one ping", *(sends for *_, sends in collect.READERS)], "not_done": "no guessing, no attack" + ("" if default_logins else ", no login"), "default_logins": default_logins})
    found = discover.ports(scope, wanted, pace, seconds, tell=tell)
    rows = discover.names(scope, found, pace, seconds, udp)
    up = [r for r in rows if r["state"] == "open"]
    tell(f"{count(len(up), 'open port')}; reading facts")
    with ThreadPoolExecutor(8) as pool:
        read = list(pool.map(lambda r: collect.facts({**r, "name": name, "default_logins": default_logins}, seconds), up))
    answers = [(where(f), row) for f, _ in read for row in checks.run(known, "service", f)]
    problems += [p for _, some in read for p in some]
    states = {s: sum(r["state"] == s for _, r in answers) for s in ("seen", "not seen", "not checked")}
    alive = [a for a, r in found.items() if r["state"] == "answers"]
    lines = [f"Scope: {', '.join(scope.addresses[:8])}{' ...' if len(scope.addresses) > 8 else ''} ({count(len(scope.addresses), 'address')}, {count(len(wanted), 'TCP port')}{', ' + count(len(udp), 'UDP port') if udp else ''}). Answering: {len(alive)}."]
    guesses = {}
    for a in alive:
        lines.append(f"{a}: open {len(found[a]['open'])}, closed {found[a]['closed']}, no answer {len(found[a]['no answer'])}")
        lines += [f"  {r['port']}/{r['protocol']} {r['service'] or 'service not recognised'}, {program(r)}{' (inside ' + r['tls'] + ')' if r['tls'] else ''}" for r in up if r["address"] == a]
        guesses[a] = os_signs(a, [r for r in rows if r["address"] == a], seconds)
        lines.append("  " + guesses[a]["lines"][0] + " (signs in the work file)")
    shown = {}
    for f, _ in read:
        for k in (f.get("ssh") or {}).get("keys", []):
            shown.setdefault(f"{k['type']} {k['fingerprint']}", set()).add(f["address"])
    lines += [f"The same SSH host key on {', '.join(sorted(where_))}: {k}. One computer with several addresses, or a copied system." for k, where_ in shown.items() if len(where_) > 1]
    quiet = [r for r in rows if r["protocol"] == "udp" and r["state"] == "no answer"]
    lines += [f"UDP ports without an answer (open or filtered): {len(quiet)}"] if quiet else []
    lines.append(f"Checks asked: {len(answers)}; seen: {states['seen']}, not seen: {states['not seen']}, not checked: {states['not checked']}.")
    ids = [case.findings.add(title=f"Scan of {count(len(scope.addresses), 'address')}: {count(len(up), 'open port')}, {count(states['seen'], 'check')} with a result", detail="\n".join(lines), severity="info", confidence="medium",
                             source=ADDON_ID, location=", ".join(scope.addresses[:5]), event_time=utc_now(), tags=["scan", "services"],
                             not_checked=["ports that were not asked, and UDP ports without an answer", "names and versions: they are what each service says about itself", "the operating system: it is a guess from small signs", f"everything that the {len(known)} checks of the installed packs do not ask",
                                          "weaknesses that only show when they are tried out: nothing was tried", *(f"{p}/{r['id']}: {r['why']}" for p, r in answers if r["state"] == "not checked"), *problems][:60]).id]
    ids += findings(case, answers)
    path = save(case, root, "scan", {"scope": scope.addresses, "tcp_ports": wanted, "udp_ports": list(udp), "connections_per_second": per_second, "hosts": found, "operating_systems": guesses, "services": [f for f, _ in read],
                                     "silent_udp": [{"address": r["address"], "port": r["port"]} for r in quiet], "checks": [{"place": p, **r} for p, r in answers], "problems": problems}, ids)
    return {"lines": lines + [f"  {r['severity']:<8} {p}  {r['title']}" for p, r in sorted(answers, key=lambda x: -RANK.index(x[1]["severity"])) if r["state"] == "seen"] + problems, "findings": ids, "report_path": path, "answers": answers,
            "services": [f for f, _ in read], "hosts": found}
