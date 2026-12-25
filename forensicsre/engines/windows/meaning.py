"""What some Windows events mean (branch win-01): logons, accounts, services, clock, start and stop of the computer.

Analogy: the log is a diary written in numbers; this is the short word list for the numbers that matter most. Event numbers
are only unique together with their provider, so both are compared. All other events stay without a meaning here.
"""
from __future__ import annotations

import re
from datetime import datetime

AUDIT = "microsoft-windows-security-auditing"
LOGON = {"2": "at the keyboard", "3": "over the network", "4": "as a batch job", "5": "as a service", "7": "unlocked", "8": "over the network with a "
         "readable password", "9": "with other credentials", "10": "by remote desktop", "11": "at the keyboard with stored credentials"}
QUIET = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}
CLOCK_SECONDS = 60


def _who(d, name="TargetUserName", domain="TargetDomainName"):
    return "\\".join(x for x in (d.get(domain), d.get(name)) if x and x != "-") or "not given"


def _logon(e):
    d = e.data
    if d.get("LogonType") in ("0", "5") or (d.get("TargetUserName") or "") in QUIET or re.match(r"(DWM|UMFD)-\d+$", d.get("TargetUserName") or ""):
        return None                                        # Windows itself; counted nowhere, said in the text
    came = d.get("IpAddress")
    return f"{_who(d)}, {LOGON.get(d.get('LogonType'), 'kind ' + str(d.get('LogonType')))}" + (f", from {came}" if came not in (None, "", "-") else "")


def _clock(e):
    try:
        old, new = (datetime.fromisoformat(re.sub(r"(\.\d{6})\d*|Z$", r"\1", e.data[n]).rstrip("Z")) for n in
                    (("PreviousTime", "NewTime") if e.event_id == 4616 else ("OldTime", "NewTime")))
    except (KeyError, ValueError, TypeError):
        return "times not readable"
    step = new - old
    if abs(step.total_seconds()) < CLOCK_SECONDS:
        return None
    size = abs(step)
    text = f"{size.days} day{'' if size.days == 1 else 's'}" if size.days else f"{size.seconds // 60} minutes"
    return f"from {old:%Y-%m-%d %H:%M:%S} to {new:%Y-%m-%d %H:%M:%S} UTC ({text} {'back' if step.total_seconds() < 0 else 'forward'})" + (
        f", by {_who(e.data, 'SubjectUserName', 'SubjectDomainName')}" if e.event_id == 4616 else "")


def _service(e):
    d = e.data
    if e.event_id == 4697:
        return f"{d.get('ServiceName')}: {d.get('ServiceFileName')}, by {_who(d, 'SubjectUserName', 'SubjectDomainName')}"
    return f"{d.get('ServiceName')}: {d.get('ImagePath')}, start: {d.get('StartType')}, account: {d.get('AccountName') or 'not given'}"


def _account(word):
    return lambda e: f"{word}: {_who(e.data)}, by {_who(e.data, 'SubjectUserName', 'SubjectDomainName')}"


# id, title, severity, [(provider, event ids, line maker)], what it does not say
RULES = [
    ("logon", "Logons", "info", [(AUDIT, (4624,), _logon)], "Logons of Windows itself (services, SYSTEM) are left out."),
    ("logon_failed", "Failed logons", "low", [(AUDIT, (4625,), _logon)], "A wrong password by mistake looks the same as guessing."),
    ("account_changed", "User accounts created, deleted or added to a group", "low", [
        (AUDIT, (4720,), _account("created")), (AUDIT, (4726,), _account("deleted")),
        (AUDIT, (4732, 4728, 4756), lambda e: f"{e.data.get('MemberSid') or e.data.get('MemberName')} added to group {_who(e.data)}, by "
         f"{_who(e.data, 'SubjectUserName', 'SubjectDomainName')}")], "Setting up a computer creates such events too."),
    ("service_installed", "Services and drivers installed", "low", [
        ("service control manager", (7045,), _service), (AUDIT, (4697,), _service)], "Windows updates and drivers install services as well."),
    ("clock_changed", "The clock was changed by a minute or more", "low", [
        ("microsoft-windows-kernel-general", (1,), _clock), (AUDIT, (4616,), _clock)],
     "Time servers, virtual machines and a flat battery change the clock too. Times in all logs depend on it."),
    ("power", "Start and stop of the computer", "info", [
        ("eventlog", (6005,), lambda e: "event log started (computer start)"), ("eventlog", (6006,), lambda e: "event log stopped (shut down)"),
        ("eventlog", (6008,), lambda e: "the shutdown before this start was unexpected"),
        ("microsoft-windows-kernel-general", (12,), lambda e: "Windows started"),
        ("microsoft-windows-kernel-general", (13,), lambda e: "Windows shut down")], "Sleep is not in this list."),
]


def explain(log) -> list:
    """[{"id", "title", "severity", "count", "lines", "times", "note"}], one for each rule that has events."""
    out = []
    for name, title, severity, makers, note in RULES:
        rows = []
        for e in log.events:
            for provider, ids, line in makers:
                if e.event_id in ids and (e.provider or "").lower() == provider:
                    text = line(e)
                    if text:
                        rows.append((e.time, e.record, text))
        if rows:
            out.append({"id": name, "title": title, "severity": severity, "count": len(rows), "note": note, "times": [r[0] for r in rows if r[0]],
                        "lines": [f"{(t or 'no time').replace('T', ' ').replace('+00:00', ' UTC')}, record {n}: {text}" for t, n, text in rows]})
    return out
