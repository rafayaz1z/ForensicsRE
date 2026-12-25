"""run.py vuln login (va-18, gap G58): packages, settings and kernel of a Linux computer, read over SSH with an existing key. Nothing is written there."""
from __future__ import annotations

import re
from pathlib import Path

from . import vulncheck
from .core.custody import utc_now
from .core.hashing import hash_bytes
from .engines.scan import checks, cislevel2, hardening, installed, remote
from .scanner import findings

FACTS = [hardening.facts]                                              # each: function(sections, folder) -> (facts, notes)


def host_facts(text: dict, folder: Path) -> tuple:
    status = vulncheck.read_text(folder, "var/lib/dpkg/status")
    out, notes = {"packages": {n: p[0][0] for n, p in installed.read_status(status).items()} if status else {}, "kernel": text.get("file /proc/sys/kernel/osrelease", "").strip()}, []
    said = text.get("run reboot", "").split()
    if said:
        out["reboot_required"], out["reboot_packages"] = said[0] == "yes", said[1:]
    for read in FACTS:
        some, more = read(text, folder)
        out.update(some)
        notes += more
    return out, notes


def login(case, root, name: str, sudo: bool = False, list_file: str | None = None, data: str | None = None, tell=lambda text: None, there: dict | None = None, call=remote.call,
          level: int = 1) -> dict:
    there = there or remote.target(name)
    scripts = {"copy": remote.copy_script(), "read": remote.text_script(sudo)}
    case.custody.record("login_check_started", {"target": there["address"], "port": there["port"], "name": name, "ssh_program": there["version"], "root_rights": "sudo -n" if sudo else "none",
                                                "scripts_sha256": {k: hash_bytes(v.encode())["sha256"] for k, v in scripts.items()}, "writes": "nothing on the target; its own login records show the visit"})
    program = f"The login uses the SSH program of this computer ({there['program']}, {there['version']}); it is not part of ForensicsRE."
    tell(program)
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    stem = f"login-{len(list(work.glob('login-*-copy.tar'))) + 1:03d}"
    said = call(there, scripts["copy"], sudo, work / f"{stem}-copy.tar")
    tell("files copied")
    call(there, scripts["read"], sudo, work / f"{stem}-read.txt")
    raw = (work / f"{stem}-read.txt").read_bytes()
    text = remote.sections(raw.decode("utf-8", "replace"))
    if "end" not in text:
        raise remote.NoLogin("the answer is not complete; nothing was checked")
    folder = work / f"{stem}-system"
    got = remote.unpack(work / f"{stem}-copy.tar", text, folder)
    case.custody.record("login_check_copied", {"target": there["address"], "outputs": {f"{stem}-copy.tar": got["sha256"], f"{stem}-read.txt": hash_bytes(raw)["sha256"]}, "files": got["files"], "not_readable": got["denied"]})
    facts, notes = host_facts(text, folder)
    release = installed.read_release(vulncheck.read_text(folder, "etc/os-release") or "")
    lines, ids, skipped = [f"{there['address']}: {release.get('PRETTY_NAME', 'system not known')}, kernel {facts['kernel'] or 'not known'}; {got['files']} files copied, {'with' if sudo else 'without'} root rights."], [], []
    if got["denied"]:
        skipped.append("not readable without root rights (use --sudo when you may): " + ", ".join(got["denied"]))
    if not sudo:
        skipped.append("what the running SSH server uses (sshd -T needs root rights)")
    running = None
    if text.get("run sshd -T", "").strip():
        running = work / f"{stem}-sshd.txt"
        running.write_text(text["run sshd -T"], encoding="utf-8", newline="\n")
    results = []
    if list_file or data:
        results.append(vulncheck.packages(case, root, str(folder), list_file, data))
    else:
        skipped.append("packages: no list was given (--list, --data)")
    given = {"privileged": cislevel2.privileged_from_login(text.get("run privileged")), "apparmor": text.get("run cat /sys/kernel/security/apparmor/profiles") or None,
             "tlskeys": text.get("run tlskeys")}
    if sudo and "run auditctl -l" in text and re.search(r"(?m)^(?:-[wa] |No rules)", text["run auditctl -l"]):     # vx-18: the running audit rules
        given.update(auditctl=text["run auditctl -l"], status=text.get("run auditctl -s"))
    elif level >= 2:
        skipped.append("the running audit rules (auditctl -l needs root rights and the audit tools there)" if not sudo else "the running audit rules: auditctl -l gave no list (audit tools not installed?)")
    results.append(vulncheck.check_settings(case, root, str(folder), str(running) if running else None, got["lstat"],
                                              [line.split()[0] for line in text["run services"].splitlines() if line.strip()] if "run services" in text else None, text.get("run nft list ruleset"),
                                              level=level, given=given))
    known, problems = checks.load(root)
    asked = [(there["address"], r) for r in checks.run(known, "host", facts)]
    for r in results:
        lines += r["lines"]
        ids += r["findings"]
    lines += [f"  {r['severity']:<8} {r['title']}" for _, r in asked if r["state"] == "seen"]
    skipped += [f"{r['id']}: {r['why']}" for _, r in asked if r["state"] == "not checked"] + notes + got["notes"][:20] + problems
    ids += findings(case, asked)
    lines += [f"Skipped: {s}." for s in skipped]
    ids.insert(0, case.findings.add(title=f"Check with a login on {there['address']}: {len(asked)} questions, {sum(r['state'] == 'seen' for _, r in asked)} with a result; {len(skipped)} points skipped",
                                    detail="\n".join([lines[0], "How it was found: files and values read after an SSH login with a key; nothing was written there.", program, *(f"Skipped: {s}." for s in skipped)]), severity="info", confidence="high",
                                    source=vulncheck.ADDON_ID, location=there["address"], event_time=utc_now(), tags=["scan", "login"], not_checked=[*skipped, "programs that were installed without a package", "containers and other users' environments"]).id)
    path = vulncheck.save(case, root, "login", {"target": there, "root_rights": sudo, "release": release, "facts": {k: v for k, v in facts.items() if k != "packages"}, "packages": len(facts["packages"]),
                                                "checks": [r for _, r in asked], "skipped": skipped, "messages": said.splitlines()[:50]}, ids)
    return {"lines": lines, "findings": ids, "report_path": path, "answers": asked, "address": there["address"], "facts": facts}
