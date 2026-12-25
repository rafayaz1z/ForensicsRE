"""Command line for ForensicsRE (Stage 0 foundation + Stage 1 analyze)."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import TOOL_NAME, __version__
from .core import addons as addons_mod
from .core import coverage, packs
from .core.case import AUTH_STATEMENT, CASE_ID_RE, Case
from .core.terminal import say, say_parts, warn

DEFAULT_ROOT = Path(__file__).resolve().parent.parent


def _case(args) -> Case:
    if not (isinstance(args.case, str) and CASE_ID_RE.fullmatch(args.case)):
        raise ValueError("case id may only use letters, numbers, - and _ (2 to 64 characters); paths are refused")
    return Case(args.root, args.case)


def _typed_yes(prompt: str, option: str) -> bool:
    """Did the person type YES? Without a keyboard (a script, a closed input) there is nobody to ask: say which option to use instead."""
    try:
        return input(prompt).strip().upper() == "YES"
    except EOFError:
        raise PermissionError(f"no keyboard input, so nobody could type YES and nothing was done; add {option} to the command") from None


def cmd_init(args) -> int:
    authorized = args.authorized
    if not authorized:
        say(AUTH_STATEMENT, multiline=True)
        authorized = _typed_yes("Type YES to confirm: ", "--authorized (it means: I am authorized to examine this evidence)")
    case = Case.create(args.root, args.case_id, args.examiner, args.title or "", authorized,
                       description=getattr(args, "description", None) or "")
    say(f"Case {case.case_id} created at {case.dir}")
    say("Authorization recorded in the custody log.")
    return 0


def cmd_cases(args) -> int:
    base = Path(args.root) / "cases"
    names = sorted(p.parent.name for p in base.glob("*/case.json")) if base.exists() else []
    for name in names:
        say(name)
    if not names:
        say("No cases yet.")
    return 0


def cmd_evidence_add(args) -> int:
    item = _case(args).evidence.add(args.path, args.note or "")
    say(f"{item['id']} added: {item['path']}")
    say(f"  size   {item['size']} bytes")
    say(f"  sha256 {item['sha256']}")
    say(f"  md5    {item['md5']}")
    return 0


def cmd_evidence_list(args) -> int:
    items = _case(args).evidence.all()
    if not items:
        say("No evidence yet.")
    for item in items:
        say(f"{item['id']}  {item['sha256'][:16]}...  {item['size']} bytes  {item['path']}")
    return 0


def cmd_evidence_verify(args) -> int:
    results = _case(args).evidence.verify()
    bad = 0
    for r in results:
        if r["ok"]:
            say(f"{r['evidence_id']}  OK        fingerprints match")
        else:
            bad += 1
            say(f"{r['evidence_id']}  CHANGED   {r.get('error', 'fingerprints do not match')}")
    return 2 if bad else 0


def cmd_finding_add(args) -> int:
    case = _case(args)
    finding = case.findings.add(
        title=args.title, detail=args.detail or "", severity=args.severity, source=args.source,
        evidence_id=args.evidence, location=args.location, confidence=args.confidence,
        not_checked=args.not_checked or [], tags=args.tags or [], event_time=args.event_time,
        corrects=args.corrects,
    )
    detail = {"finding_id": finding.id, "severity": finding.severity, "source": finding.source,
              "title": finding.title}
    if finding.corrects:
        detail["corrects"] = finding.corrects
    case.custody.record("finding_added", detail)
    say(f"{finding.id} saved ({finding.severity}): {finding.title}"
          + (f" (corrects {finding.corrects})" if finding.corrects else ""))
    return 0


def _warn_problems(store) -> None:
    for p in store.read()[1]:
        warn(f"Warning: findings file: could not read line {p['line']}: {p['reason']} (line skipped, file not changed)")


def cmd_finding_list(args) -> int:
    store = _case(args).findings
    _warn_problems(store)
    findings = store.filter(severity=args.severity, min_severity=args.min_severity, tag=args.tag,
                            evidence_id=args.evidence, source=args.source)
    corrected = {}
    for f in store.all():
        if f.corrects:
            corrected.setdefault(f.corrects, []).append(f.id)
    if not findings:
        say("No findings match." if any((args.severity, args.min_severity, args.tag, args.evidence, args.source))
              else "No findings yet.")
    for f in findings:
        notes = []
        if f.corrects:
            notes.append(f"corrects {f.corrects}")
        if f.id in corrected:
            notes.append(f"corrected by {', '.join(corrected[f.id])}")
        say(f"{f.id}  {f.severity:<8} {f.source:<10} {f.title}" + (f"  [{'; '.join(notes)}]" if notes else ""))
    return 0


def cmd_finding_export(args) -> int:
    """The findings as a CSV file in the case's exports folder (one custody entry; no finding is added)."""
    from .report.csv_export import export_findings
    from .report.save import FilesNotSaved
    case = _case(args)
    _warn_problems(case.findings)
    try:
        r = export_findings(case, share=args.share, severity=args.severity, min_severity=args.min_severity,
                            tag=args.tag, evidence_id=args.evidence, source=args.source)
    except ValueError as exc:
        warn(f"{exc}; nothing was exported.")
        return 2
    except (OSError, FilesNotSaved) as exc:
        warn(f"The export could not be saved: {exc}")
        return 3
    if r["status"] == "nothing":
        warn(f"No findings match ({r['total']} in the case); nothing was exported.")
        return 2
    d = r["detail"]
    say(f"Exported {d['findings']} of {d['findings_in_case']} findings to {r['path']}")
    say(f"  sha256 {d['sha256']}")
    say("  The case folder stays the original; every row has its \"not checked\" list.")
    if d["cells_as_text"]:
        say(f"  {d['cells_as_text']} cell(s) got a leading ' so that a spreadsheet shows them as text, not as a formula.")
    if d["cells_cut"]:
        say(f"  {d['cells_cut']} cell(s) were too long for a spreadsheet and were cut; the cell says so.")
    if args.share:
        say("  Made for sharing: locations show only the file name. Titles and details may still contain paths"
            + (f", for example in {', '.join(r['paths_in_text'][:10])}." if r["paths_in_text"] else "; none was found."))
    if not d["custody_intact"]:
        warn("The custody log of this case is NOT intact; see custody verify.")
    if r["status"] == "not_logged":
        warn(f"The export was saved but not logged in the custody log: {r['reason']}")
        return 3
    return 0


def cmd_finding_show(args) -> int:
    store = _case(args).findings
    _warn_problems(store)
    f = store.get(args.finding_id)
    if f is None:
        raise FileNotFoundError(f"finding {args.finding_id} not found (or its line could not be read)")
    rows = [("Id", f.id), ("Title", f.title), ("Severity", f.severity),
            ("Confidence", f.confidence or "not recorded"), ("Source", f.source), ("Evidence", f.evidence_id or "-"),
            ("Location", f.location or "-"), ("Event time", f.event_time or "not known"), ("Recorded", f.created),
            ("Tags", ", ".join(f.tags) or "-")]
    if f.corrects:
        rows.append(("Corrects", f.corrects))
    later = [c.id for c in store.corrected_by(f.id)]
    if later:
        rows.append(("Corrected by", ", ".join(later)))
    for name, value in rows:
        say(f"{name + ':':<14}{value}")
    say()
    say("Detail:")
    say(f.detail or "(none)", multiline=True)
    say()
    say("Not checked:")
    say("\n".join(f"  - {n}" for n in f.not_checked) if f.not_checked else "  not recorded (this does not mean everything was checked)",
        multiline=True)
    return 0


CONTENT_ADDON = {"picture": "pictures", "disk_image": "disk", "volume_image": "disk", "pcap": "network"}


def choose_addon(case, evidence_id: str):
    """The add-on for evidence by its content (first bytes, read only; never by name): the same check the chat helper
    uses (helper/rules.py content_type). Returns (addon id, content type or None)."""
    from forensicsre.helper import rules
    ev = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if ev is None:
        return "programs_malware", None
    kind = rules.content_type(dict(ev, type="unidentified"))
    return CONTENT_ADDON.get(kind, "programs_malware"), (kind if kind != "unidentified" else None)


def _kind_detail(case, evidence_id: str) -> str:
    """The picture kind from the first bytes (for example "jpeg"), for the message only."""
    from forensicsre.engines.image import detect
    ev = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    try:
        with open(ev["path"], "rb") as handle:
            return detect.detect(handle.read(64))
    except (OSError, TypeError, KeyError):
        return "unknown"


def cmd_analyze(args) -> int:
    case = _case(args)
    chosen_by = "examiner"
    if args.addon is None:
        args.addon, kind = choose_addon(case, args.evidence)
        chosen_by = "content"
        what = {"picture": "a picture", "disk_image": "a disk image", "volume_image": "a volume image",
                "pcap": "a network recording"}.get(kind)
        say(f"Add-on chosen by content (first bytes, not the file name): {args.addon} "
            f"({'the content is ' + what if what else 'no picture, disk image or network recording found, the default'})."
            + (f" Content type: {_kind_detail(case, args.evidence)}." if what == "a picture" else ""))
    if getattr(args, "carve", False) and args.addon != "disk":
        warn(f"--carve works only with --addon disk (not {args.addon}); nothing was analyzed.")
        return 2
    if getattr(args, "extract_resources", False) and args.addon != "programs_malware":
        warn(f"--extract-resources works only with --addon programs_malware (not {args.addon}); nothing was analyzed.")
        return 2
    if getattr(args, "extract_unpacked", False) and args.addon != "programs_malware":
        warn(f"--extract-unpacked works only with --addon programs_malware (not {args.addon}); nothing was analyzed.")
        return 2
    secrets = None
    if getattr(args, "password_file", None) and getattr(args, "password_text", None) is not None:
        warn("Give the passwords either in a file or on the page, not both; nothing was analyzed.")
        return 2
    if getattr(args, "password_text", None) is not None:          # the GUI: typed on the page, never written down
        if args.addon != "programs_malware":
            warn(f"A password works only with --addon programs_malware (not {args.addon}); nothing was analyzed.")
            return 2
        from forensicsre.engines.binary import locked
        try:
            secrets = locked.Secrets(locked.read_passwords(args.password_text))
        except ValueError as exc:
            warn(f"The passwords were not used ({exc}); nothing was analyzed.")
            return 2
        if not secrets:
            warn("No password was given; nothing was analyzed.")
            return 2
    elif getattr(args, "password_file", None):
        if args.addon != "programs_malware":
            warn(f"--password-file works only with --addon programs_malware (not {args.addon}); nothing was analyzed.")
            return 2
        from forensicsre.engines.binary import locked
        try:
            secrets = locked.Secrets(locked.read_passwords(Path(args.password_file).read_text(encoding="utf-8")))
        except (OSError, ValueError) as exc:                              # also text that is not UTF-8
            warn(f"The password file was not used ({exc}); nothing was analyzed.")
            return 2
        if not secrets:
            warn("The password file holds no password; nothing was analyzed.")
            return 2
    limit_opts = {k: v for k, v in (("max_read_mib", getattr(args, "max_read_mib", None)),
                                    ("max_seconds", getattr(args, "max_seconds", None)),
                                    ("ntfs_records", getattr(args, "ntfs_records", None))) if v is not None}
    if limit_opts and args.addon != "disk":
        warn(f"--max-read-mib, --max-seconds and --ntfs-records work only with --addon disk (not {args.addon}); "
             "nothing was analyzed.")
        return 2
    if getattr(args, "all_traces", False):
        if args.addon != "windows_activity":
            warn(f"--all-traces works only with --addon windows_activity (not {args.addon}); nothing was analyzed.")
            return 2
        limit_opts["all_traces"] = True
    module, manifest = addons_mod.load_entry(args.root, args.addon)
    if limit_opts and args.addon == "disk":
        try:
            module.check_options(**limit_opts)
        except ValueError as exc:
            warn(f"{exc}; nothing was analyzed.")
            return 2
    say(f"Analyzing {args.evidence} with {manifest['name']} v{manifest.get('version')} "
          "(static: the file is read, never run)...")
    say()
    extra = {"carve": True} if getattr(args, "carve", False) else {}
    if getattr(args, "extract_resources", False):
        extra["extract_resources"] = True
    if getattr(args, "extract_unpacked", False):
        extra["extract_unpacked"] = True
    if secrets:
        extra["secrets"] = secrets
    extra.update(limit_opts)
    extra["chosen_by"] = chosen_by
    result = module.run(case, args.evidence, root=args.root, manifest=manifest, **extra)
    say(result["summary_text"], multiline=True)
    say()
    say(f"Findings saved: {', '.join(result['findings']) or 'none'}")
    say(f"Full report:    {result['report_path']}")
    for w in result.get("warnings", []):
        say(f"Warning: {w}")
    return 0


def cmd_vuln_services(args) -> int:
    from . import vulncheck
    from .engines.scan import services
    case = _case(args)
    try:
        udp = services.ports(args.udp, services.UDP_COMMON) if args.udp is not None else []
        wanted = services.ports(args.ports) if args.ports or not udp else []
        services.allowed(args.target)
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    if not args.authorized:
        warn("This command connects to the target. Add --authorized when you are allowed to do that; nothing was contacted.")
        return 2
    _vuln_result(vulncheck.check_services(case, args.root, args.target, wanted, args.timeout, udp))
    return 0


def cmd_vuln_os(args) -> int:
    from . import scanner
    from .engines.scan import discover, services
    case, raw = _case(args), None
    try:
        services.allowed(args.target)
        wanted = services.ports(args.ports, discover.USUAL)
        if args.raw:
            if not sys.platform.startswith("linux") or os.geteuid():
                raise ValueError("--raw needs Linux and root rights (sudo)")
            if ":" in args.target:
                raise ValueError("--raw is for IPv4 addresses only")
            from .platform.linux import syn as raw
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    if not args.authorized:
        warn("This command connects to the target. Add --authorized when you are allowed to do that; nothing was contacted.")
        return 2
    _vuln_result(scanner.check_os(case, args.root, args.target, wanted, args.timeout, raw))
    return 0


def cmd_vuln_ssh(args) -> int:
    from . import vulncheck
    from .engines.scan import services
    case = _case(args)
    try:
        services.allowed(args.target)
        if not 1 <= args.port <= 65535:
            raise ValueError(f"{args.port} is not a port")
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    if not args.authorized:
        warn("This command connects to the target. Add --authorized when you are allowed to do that; nothing was contacted.")
        return 2
    try:
        _vuln_result(vulncheck.check_ssh_lists(case, args.root, args.target, args.port, args.timeout))
    except OSError as exc:
        warn(f"No connection to {args.target} port {args.port}: {exc.strerror or type(exc).__name__}. Nothing was read.")
        return 1
    return 0


def cmd_vuln_web(args) -> int:
    from . import vulncheck
    from .engines.scan import services
    case = _case(args)
    try:
        services.allowed(args.target)
        if not 1 <= args.port <= 65535:
            raise ValueError(f"{args.port} is not a port")
        if not args.start.startswith("/"):
            raise ValueError("--start must be a path that begins with /")
        if not 0.2 <= args.rate <= 20:
            raise ValueError("--rate must be between 0.2 and 20 requests per second")
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    if not args.authorized:
        warn("This command connects to the target. Add --authorized when you are allowed to do that; nothing was contacted.")
        return 2
    _vuln_result(vulncheck.check_web(case, args.root, args.target, args.port, args.tls, "", args.start, args.probe, args.rate, args.pages, args.timeout, args.minutes * 60, args.data, tell=say))
    return 0


def cmd_vuln_scan(args) -> int:
    from . import scanner
    from .engines.scan import discover, services
    case = _case(args)
    try:
        discover.Scope(args.target)
        wanted = list(range(1, 65536)) if args.ports == "all" else services.ports(args.ports, discover.USUAL)
        udp = [] if args.udp is None else services.ports(args.udp, discover.UDP_USUAL)
        discover.Pace(args.rate)
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    if not args.authorized:
        warn("This command connects to the targets. Add --authorized when you are allowed to do that; nothing was contacted.")
        return 2
    try:
        _vuln_result(scanner.scan(case, args.root, args.target, wanted, udp, args.rate, args.timeout, args.name or "", args.default_logins, tell=say))
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    return 0


def cmd_vuln_login(args) -> int:
    from . import hostlogin
    from .engines.scan import remote
    case = _case(args)
    try:
        there = remote.target(args.ssh)
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    if not args.authorized:
        warn(f"This command logs in to {there['address']} and reads files there. Add --authorized when you are allowed to do that; nothing was contacted.")
        return 2
    try:
        _vuln_result(hostlogin.login(case, args.root, args.ssh, args.sudo, args.list, args.data, tell=say, there=there, level=args.level))
    except remote.NoLogin as exc:
        warn(f"No login or no complete answer: {exc}")
        return 1
    return 0


def cmd_vuln_snmp(args) -> int:
    from . import vulncheck
    from .engines.scan import services
    case = _case(args)
    word = os.environ.get(args.password_env, "") if args.password_env else ""
    hidden = os.environ.get(args.privacy_env, "") if args.privacy_env else ""
    try:
        if args.privacy and not (args.user and args.password_env and args.privacy_env):
            raise ValueError("--privacy needs --user, --password-env and --privacy-env")
        if args.privacy_env and len(hidden) < 8:
            raise ValueError(f"the environment variable {args.privacy_env} holds no password of 8 letters or more")
        services.allowed(args.target)
        if not 1 <= args.port <= 65535:
            raise ValueError(f"{args.port} is not a port")
        if bool(args.community) == bool(args.user):
            raise ValueError("give either --community (version 1 and 2c) or --user (version 3)")
        if args.password_env and len(word) < 8:
            raise ValueError(f"the environment variable {args.password_env} holds no password of 8 letters or more")
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    if not args.authorized:
        warn("This command connects to the target. Add --authorized when you are allowed to do that; nothing was contacted.")
        return 2
    _vuln_result(vulncheck.check_snmp(case, args.root, args.target, args.port, args.community, args.user, word, args.auth, args.timeout, args.privacy, hidden))
    return 0


def cmd_vuln_checks(args) -> int:
    from .engines.scan import checks
    rows, problems = checks.load(args.root)
    for c in rows:
        if not args.family or c["family"] == args.family:
            say(f"{c['id']:<24} {c['type']:<14} {c['severity']:<9} {c['title']}  [{', '.join(c.get('cve', []) + ['CIS ' + x for x in c.get('cis', [])]) or c['source']}]")
    for p in problems:
        warn(p)
    say(f"{len(rows)} checks. A check that cannot be answered is reported as not checked.")
    return 1 if problems else 0


def cmd_vuln_data(args) -> int:
    from .engines.scan import cvedata
    files = sorted(Path(args.nvd).glob("nvdcve-2.0-*.json.gz")) if args.nvd else []
    if args.nvd and not files:
        raise ValueError(f"no nvdcve-2.0-*.json.gz files in {args.nvd}")
    if files:
        say(f"Reading {len(files)} NVD files (about a minute for all years)...")
    info = cvedata.build(files, Path(args.out), Path(args.exploits) if args.exploits else None,
                         debian=Path(args.debian) if args.debian else None, osv=[Path(p) for p in args.osv or []], rpm=[Path(p) for p in args.rpm or []])
    say(f"Written: {args.out}; {info['entries']} entries, {info['without_product_list']} without a product list." if files else f"Written: {args.out}")
    for name, what in info["sources"].items():
        if name not in {p.name for p in files}:
            say(f"  {name}: {what['entries']} entries" + (f", as of {what['as_of']}" if what.get("as_of") else ""))
    return 0


def cmd_vuln_run(args) -> int:
    from . import fullscan
    from .engines.scan import discover
    case = _case(args)
    try:
        todo = fullscan.plan(args.profile, args.target, args.ssh)
        discover.Pace(args.rate)
    except ValueError as exc:
        warn(f"{exc}; nothing was contacted.")
        return 2
    if not args.authorized:
        warn("This command connects to the targets" + (" and logs in to " + todo["there"]["address"] if todo["there"] else "") + ". Add --authorized when you are allowed to do that; nothing was contacted.")
        return 2
    result = fullscan.run(case, args.root, todo, args.sudo, args.list, args.data, args.rate, args.timeout, args.name or "", tell=say, level=args.level)
    _vuln_result(result)
    say("See it all: run.py report --case " + case.case_id + ", or run.py serve --case " + case.case_id)
    return 0


def cmd_vuln_import(args) -> int:
    from . import otherscans
    _vuln_result(otherscans.bring_in(_case(args), args.root, args.evidence))
    return 0


def cmd_vuln_compare(args) -> int:
    from . import otherscans
    _vuln_result(otherscans.compare(_case(args), args.root, args.evidence, args.ours, args.host))
    return 0


def cmd_vuln_match(args) -> int:
    from . import vulncheck
    from .engines.scan import cvedata
    case = _case(args)
    programs = []
    for text in args.cpe or []:
        name = cvedata.cpe(text)
        if not name:
            warn(f"{text!r} is not a CPE name such as cpe:/a:openbsd:openssh:9.6p1; nothing was compared.")
            return 2
        programs.append(("the given name", name))
    if args.evidence:
        programs += vulncheck.programs_from_nmap(case, args.evidence)
    if args.services:
        programs += vulncheck.programs_from_services(case)
    if not (args.cpe or args.evidence or args.services):
        warn("Say what to compare: --evidence (an Nmap XML file), --services (the last service check) or --cpe.")
        return 2
    _vuln_result(vulncheck.match(case, args.root, programs, args.data, args.evidence))
    return 0


def cmd_vuln_packages(args) -> int:
    from . import vulncheck
    _vuln_result(vulncheck.packages(_case(args), args.root, args.system, args.list, args.data))
    return 0


def cmd_vuln_settings(args) -> int:
    from . import vulncheck
    if args.auditctl and args.level < 2:
        warn("--auditctl belongs to the Level 2 points: add --level 2.")
        return 2
    _vuln_result(vulncheck.check_settings(_case(args), args.root, args.system, args.sshd_t, every_file=600.0 if args.every_file else 0.0, level=args.level, auditctl=args.auditctl))
    return 0


def cmd_revocation(args) -> int:
    from . import revocation_check
    _vuln_result(revocation_check.run(_case(args), args.root, args.evidence, args.crl or [], args.online or []))
    return 0


def _vuln_result(result: dict) -> None:
    for line in result["lines"]:
        say(line)
    say()
    say(f"Findings saved: {', '.join(result['findings']) or 'none'}")
    say(f"Full report:    {result['report_path']}")


def cmd_copy(args) -> int:
    """Evidence copier: a raw image with MD5, SHA-256, a second read and a list of unreadable sectors."""
    from .core import copier
    case, shown = _case(args), [0]

    def progress(done, size):
        part = done * 10 // size
        if size >= 256 * copier.BLOCK and part > shown[0]:
            shown[0] = part
            say(f"  {part * 10}% copied")
    try:
        r = copier.copy(case, args.source, args.dest, device=args.device, progress=progress)
    except copier.CopyRefused as exc:
        warn(f"{exc}; nothing was copied.")
        return 2
    say(f"Copy:    {r['written_as']}")
    say(f"Size:    {r['size']:,} bytes")
    say(f"MD5:     {r['md5']}")
    say(f"SHA-256: {r['sha256']}")
    if r["unreadable"]:
        say(f"Unreadable sectors: {r['unreadable_sectors']:,} (zeros in the copy, listed in {r['report_path']})")
    else:
        say("Unreadable sectors: none")
    say(f"Finding saved: {r['finding']}")
    if not r["verified"]:
        warn("The second read does NOT fit: do not use this copy as evidence.")
        return 1
    say("Second read: source and copy are equal.")
    say(f'Next: run.py evidence add --case {args.case} "{r["written_as"]}"')
    return 0


def cmd_search(args) -> int:
    """Text, patterns and hash lists over the evidence files, the disks inside images and the extracted copies."""
    from .core import search
    case = _case(args)
    try:
        r = search.run(case, texts=args.text or [], patterns=args.pattern or [], hash_lists=args.hash_list or [],
                       evidence=args.evidence or [], ignore_case=args.ignore_case, max_seconds=args.max_seconds,
                       extracted=not args.no_extracted)
    except ValueError as exc:
        warn(f"{exc}; nothing was searched.")
        return 2
    for t in r["terms"]:
        say(f"{t['kind']} \"{t['term']}\": {t['hits']:,} hit{'' if t['hits'] == 1 else 's'}")
        for h in [h for h in r["hits"] if h["term"] == t["number"]][:search.SHOWN]:
            say(f"  {search.where_text(h)} [{h['encoding']}]: {h['before']}>>{h['match']}<<{h['after']}")
        if t["hits"] > search.SHOWN:
            say(f"  and {t['hits'] - search.SHOWN:,} more (CSV file)")
    if r["hash_lists"]:
        say(f"Files on a hash list: {len(r['hash_hits']):,}")
        for h in r["hash_hits"][:search.SHOWN]:
            say(f"  {search.where_text(h)}: {h['algorithm']} {h['hash']} (list {h['list']}, line {h['line']})")
    say(f"{search.MISSING}")
    for line in r["not_checked"]:
        say(f"  not searched: {line}")
    say(f"All hits: {r['report_path']}")
    say(f"Findings saved: {', '.join(r['findings'])}")
    return 0


def cmd_collect(args) -> int:
    """Live Response Collector: list what is running on this computer now."""
    case = _case(args)
    module, manifest = addons_mod.load_entry(args.root, "live_response")
    say(f"This lists what is running on this computer now. {module.NOTE[:1].upper()}{module.NOTE[1:]}.")
    say("Use it only on a computer you are allowed to examine.")
    if not args.yes and not _typed_yes("Type YES to start: ", "--yes (it means: I am allowed to examine this computer)"):
        warn("nothing was collected.")
        return 2
    r = module.collect(case, root=args.root, manifest=manifest)
    say(r["summary_text"], multiline=True)
    say("What was asked or opened:")
    for name, section in r["sections"].items():
        for line in section["touched"][:10]:
            say(f"  {name}: {line}")
        if len(section["touched"]) > 10:
            say(f"  {name}: and {len(section['touched']) - 10} more (work file)")
    say(f"All rows: {r['report_path']}")
    say(f"Finding saved: {r['finding']}")
    return 0


def cmd_timeline(args) -> int:
    """One sorted list of the times in the disk, picture and Windows work files (demo build item 4)."""
    from forensicsre.core import timeline
    case = _case(args)
    try:
        if args.local_offset is not None:
            timeline.parse_offset(args.local_offset)
        result = timeline.build(case, local_offset=args.local_offset)
    except ValueError as exc:
        warn(f"{exc}; no timeline was made.")
        return 2
    say(result["summary"], multiline=True)
    say(f"Finding saved: {result['finding']}")
    say(f"Timeline: {result['csv']}")
    return 0


def cmd_recover(args) -> int:
    """Deleted files of a disk image, copied into the case work folder (GUI v2 round 3, item 3)."""
    from forensicsre.core import recover
    case = _case(args)
    try:
        result = recover.recover(case, args.evidence, paths=args.path or [], all_deleted=args.all,
                                 listing=args.listing,
                                 progress=lambda done, total, path: say(f"recovering file {done + 1} of {total}: {path}"))
    except recover.Refused as exc:
        warn(f"{exc}; nothing was recovered or written.")
        return 2
    for r in result["results"]:
        if r.get("stored_as"):
            say(f"{r['state']} (confidence {r['confidence']}): {r['path']} -> work/{r['stored_as']} "
                f"(SHA-256 {r['sha256']})")
        else:
            say(f"{r['state']}: {r['path']}: {r['why']}")
    say(f"{result['recovered']} of {result['tried']} recovered. {recover_honesty()}")
    say(f"Finding saved: {result['finding']}")
    say(f"Work file: work/{result['work_file']}")
    return 0


def cmd_extract(args) -> int:
    """Live files the disk analysis listed but did not save, read from the evidence into the case work folder."""
    from forensicsre.core import extract
    case = _case(args)
    try:
        res = extract.extract(case, args.evidence, args.listing, args.path or [], chosen_by="examiner (run.py extract)")
    except extract.Refused as exc:
        warn(f"{exc}; nothing was extracted or written.")
        return 2
    for r in res["results"]:
        if r.get("stored_as"):
            say(f"{r['state']}: {r['path']} -> work/{r['stored_as']} ({r['size']:,} bytes, SHA-256 {r['sha256']})")
        else:
            say(f"{r['state']}: {r['path']}: {r['why']}")
    say(f"{res['extracted']} of {res['tried']} extracted. Work file: work/{res['work_file']}")
    return 0


def cmd_export(args) -> int:
    """Copies of saved content (live extracted, recovered, carved) into cases/<case>/exports/<time>/ with a manifest."""
    from forensicsre.core import export
    case = _case(args)
    if not args.all and not args.path:
        warn("name the files to export (--path, one or more) or ask for all (--all); nothing was exported.")
        return 2
    kinds = tuple(args.kind) if args.kind else export.KINDS
    items = export.content_items(case, evidence=args.evidence, kinds=kinds)
    if args.path:
        want = set(args.path)
        missing = sorted(want - {i["source_path"] for i in items})
        if missing:
            warn(f"no saved content for {missing[0]!r} (live extracted, recovered or carved); nothing was exported.")
            return 2
        items = [i for i in items if i["source_path"] in want]
    try:
        res = export.export(case, items, chosen_by="examiner (run.py export)",
                            what="all saved content" if args.all else "chosen paths")
    except export.Refused as exc:
        warn(f"{exc}.")
        return 2
    for name, o in res["outputs"].items():
        say(f"{name}: {o['kind']}, {o['size']:,} bytes, SHA-256 {o['sha256']} (from {o['saved_copy']})")
    for s in res["skipped"]:
        warn(f"left out: {s['source_path']}: {s['why']}")
    say(f"{res['files']} file(s) exported to cases/{case.case_id}/{res['relative']}/ with manifest.csv "
        f"(SHA-256 {res['manifest_sha256']}). Each exported copy has the SHA-256 of its saved copy.")
    return 0


def recover_honesty() -> str:
    from forensicsre.engines.disk.recover import HONESTY
    return HONESTY


def cmd_score(args) -> int:
    """Accuracy Scoring add-on: planted versus found, and ForensicsRE against other tools' found lists (demo item 3)."""
    case = _case(args)
    module, manifest = addons_mod.load_entry(args.root, "accuracy_scoring")
    try:
        result = module.score_case(case, args.evidence, args.truth, compare=args.compare or [], manifest=manifest)
    except ValueError as exc:
        warn(f"{exc}; nothing was scored.")
        return 2
    say(result["summary_text"], multiline=True)
    say(f"Findings saved: {', '.join(result['findings'])}")
    say(f"Comparison sheet: {result['sheet_path']}")
    return 0


def cmd_custody_show(args) -> int:
    for row in _case(args).custody.lines():
        e = row["entry"]
        if e is None:
            say(f"line {row['line']}: could not read: {row['reason']} (line not changed; run 'custody verify')")
            continue
        say(f"{str(e.get('seq', '?')):>3}  {str(e.get('time', '?'))}  {str(e.get('actor', '?')):<15} {e.get('action', '?')}"
              + (f"   [line {row['line']}: {row['reason']}]" if row["reason"] else ""))
    return 0


def cmd_custody_verify(args) -> int:
    case = _case(args)
    ok, message, count = case.custody.verify()
    if ok:
        say(f"OK: {message} ({count} entries)")
        say(f"Final fingerprint of the log: {case.custody.last_hash()}")
        return 0
    say(f"FAILED {message} ({count} lines). The chain is NOT intact. The file was not changed.")
    say(f"Fingerprint of the last readable entry (not a valid final fingerprint): {case.custody.last_hash()}")
    return 2


def cmd_report(args) -> int:
    from .report.save import save_report
    case = _case(args)
    formats = ("html", "pdf") if args.format == "both" else (args.format,)
    r = save_report(case, formats=formats, recheck=not args.no_recheck, share=args.share)
    if r["status"] == "refused":
        warn("Report refused by the honesty checks. Nothing was saved.")
        for p in r["problems"]:
            warn(f"  [{p['rule']}] {p['text']}")
        if r.get("logged"):
            warn("A report_refused entry was added to the custody log (rule ids and counts only).")
        else:
            warn(f"The refusal could not be logged in the custody log: {r.get('log_error')}")
        return 2
    if args.no_recheck:
        warn("WARNING: evidence was not re-checked for this report (--no-recheck); the report says so.")
    if r["status"] == "files_not_saved":
        warn(f"ERROR: report {r['report_id']} could not be saved completely: {r['reason']}")
        warn(f"Complete files in {r['folder']}: {', '.join(r['complete']) or 'none'}")
        warn(f"Unfinished .partial files kept there: {', '.join(r['partials']) or 'none'}")
        warn("No report_created entry was added; the next report warns about this folder.")
        return 3
    if not r["custody_intact"]:
        warn("WARNING: the custody log is NOT intact. The report was saved and says so; "
             "its report_created entry records custody_intact: false.")
    if r["status"] == "not_logged":
        warn(f"ERROR: report {r['report_id']} was saved in {r['folder']} but is not logged in the custody log: "
             f"{r['reason']}")
        return 3
    say(f"Report {r['report_id']} saved in {r['folder']}")
    for name, info in r["files"].items():
        say(f"  {name}  {info['size']} bytes  sha256 {info['sha256']}")
    say(f"Custody entry report_created added (seq {r['entry']['seq']}).")
    if r.get("share"):
        say("Shared version: local paths left out (case folder; evidence and location paths show the file name). "
            "Text from evidence elsewhere may still contain paths; see the honesty notes.")
        from .report.share import KEPT_FIELDS
        say("Kept in the shared version: " + ", ".join(KEPT_FIELDS) + " (identity fields are not removed).")
    if r["fingerprint_mismatch"]:
        warn("WARNING: the custody log changed while the report was being saved; the fingerprint printed in the "
             "report is not the one before its report_created entry (fingerprint_mismatch: true).")
    if r["notes"]:
        say(f"Honesty notes ({len(r['notes'])}): wording from modules or the examiner that uses a listed word; "
            "review it:")
        for n in r["notes"]:
            say(f"  - {n['text']}")
    return 0


def cmd_ask(args) -> int:
    """3h: answer a question about a case from the rule table and the guides (no AI). The question is never echoed;
    only the custody log is written (one ask_answered entry: intent, finding ids, answer SHA-256)."""
    from .helper.chat import ask
    case = _case(args)
    answer = ask(case, args.question, root=args.root)
    if getattr(args, "ai", False):              # 3j: optional AI wording first; the rule-made answer follows unchanged
        from .helper.ai import reword
        for line in reword(case, answer, args.root)["lines"]:
            say_parts(line)
    if getattr(args, "ai_chat", False):         # one question to a local model; the rule-made answer follows unchanged
        from .helper.ai_chat import ask_ai

        def tell(text):
            say(text)
            sys.stdout.flush()

        for line in ask_ai(case, args.question, args.root, tell)["lines"]:
            say_parts(line)
    for line in answer["lines"]:
        say_parts(line)
    if not answer["logged"]:
        warn(f"The question could not be logged in the custody log: {answer['log_error']}")
        return 3
    return 0


def cmd_serve(args) -> int:
    """3i: a local web page for one case on 127.0.0.1 only (findings, saved reports, Coverage Board, chat page).
    Prints the address with its random key once; writes nothing except ask_answered custody entries."""
    if getattr(args, "gui", False):            # the GUI: every built feature, each button runs this same CLI
        from .web.gui import serve_gui
        if args.case is not None:
            _case(args)                         # the case must exist (and its id is checked) before anything starts
        return serve_gui(args.root, port=args.port, case_id=args.case)
    if args.case is None:
        warn("Give --case ID (the read-only page of one case) or --gui (the GUI for every case).")
        return 2
    from .web.server import serve
    return serve(_case(args), port=args.port, root=args.root)


def _port(text) -> int:
    if not text.isdigit() or not 0 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError("port must be a number from 0 to 65535 (0 = any free port)")
    return int(text)


def cmd_board(args) -> int:
    rows = coverage.build_board(args.root)
    say(coverage.render_text(rows), multiline=True)
    if args.markdown:
        Path(args.markdown).write_text(coverage.render_markdown(rows), encoding="utf-8")
        say()
        say(f"Markdown copy written to {args.markdown}")
    return 0


def cmd_addons(args) -> int:
    for item in addons_mod.list_addons(args.root):
        flag = "  [PROBLEM: " + item["error"] + "]" if "error" in item else ""
        say(f"{item['id']:<22} {str(item.get('level', '?')):<4} {item.get('status', '?'):<9} {item.get('name', '')}{flag}")
    return 0


def cmd_packs_list(args) -> int:
    items = packs.list_packs(args.root)
    if not items:
        say("No packs installed.")
    for p in items:
        if "error" in p:
            say(f"{p['id']}  PROBLEM: {p['error']}")
        else:
            say(f"{p['id']:<24} {p['type']:<8} v{p['version']:<8} {p['name']}")
    return 0


def cmd_packs_install(args) -> int:
    data = packs.install_pack(args.root, args.folder)
    say(f"Installed {data['name']} v{data['version']} ({data['type']} pack)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="run.py", description=f"{TOOL_NAME} {__version__}")
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}", help="show the version and stop")
    p.add_argument("--root", default=str(DEFAULT_ROOT), help="project folder (default: where run.py lives)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init", help="create a new case")
    s.add_argument("--case-id", required=True)
    s.add_argument("--examiner", required=True)
    s.add_argument("--title", default="")
    s.add_argument("--description", default="", help="a short description of the case (kept in case.json)")
    s.add_argument("--authorized", action="store_true", help="confirm authorization without asking")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("cases", help="list cases")
    s.set_defaults(func=cmd_cases)

    ev = sub.add_parser("evidence", help="evidence commands").add_subparsers(dest="sub", required=True)
    s = ev.add_parser("add"); s.add_argument("path"); s.add_argument("--case", required=True)
    s.add_argument("--note"); s.set_defaults(func=cmd_evidence_add)
    s = ev.add_parser("list"); s.add_argument("--case", required=True); s.set_defaults(func=cmd_evidence_list)
    s = ev.add_parser("verify"); s.add_argument("--case", required=True); s.set_defaults(func=cmd_evidence_verify)

    fd = sub.add_parser("finding", help="findings notebook").add_subparsers(dest="sub", required=True)
    s = fd.add_parser("add"); s.add_argument("--case", required=True); s.add_argument("--title", required=True)
    s.add_argument("--detail"); s.add_argument("--severity", default="info")
    s.add_argument("--source", default="manual"); s.add_argument("--evidence")
    s.add_argument("--location"); s.add_argument("--confidence")
    s.add_argument("--not-checked", nargs="*"); s.add_argument("--tags", nargs="*")
    s.add_argument("--event-time", help="when it happened, ISO 8601, for example 2026-12-01T10:00:00+00:00")
    s.add_argument("--corrects", help="id of an earlier finding this one corrects (the old one is never changed)")
    s.set_defaults(func=cmd_finding_add)
    s = fd.add_parser("list"); s.add_argument("--case", required=True)
    s.add_argument("--severity", help="only this severity"); s.add_argument("--min-severity", help="this severity or higher")
    s.add_argument("--tag"); s.add_argument("--evidence"); s.add_argument("--source")
    s.set_defaults(func=cmd_finding_list)
    s = fd.add_parser("export", help="save the findings as a CSV file in the case's exports folder")
    s.add_argument("--case", required=True)
    s.add_argument("--severity", help="only this severity"); s.add_argument("--min-severity", help="this severity or higher")
    s.add_argument("--tag"); s.add_argument("--evidence"); s.add_argument("--source")
    s.add_argument("--share", action="store_true", help="locations that are paths keep only the file name")
    s.set_defaults(func=cmd_finding_export)
    s = fd.add_parser("show"); s.add_argument("--case", required=True); s.add_argument("finding_id")
    s.set_defaults(func=cmd_finding_show)

    s = sub.add_parser("analyze", help="analyze one evidence item with an add-on (static, read-only)")
    s.add_argument("--case", required=True)
    s.add_argument("--evidence", required=True, help="evidence id, for example E001")
    s.add_argument("--addon", default=None, help="add-on to use (default: chosen by the file's content: pictures, disk images, otherwise programs_malware)")
    s.add_argument("--carve", action="store_true",
                   help="disk add-on only: also search unused space for possible files (off by default)")
    s.add_argument("--extract-resources", action="store_true",
                   help="programs_malware only: save the resources of a Windows program in the case's work folder")
    s.add_argument("--extract-unpacked", action="store_true",
                   help="programs_malware only: save the program unpacked from a UPX-packed file in the case's work folder")
    s.add_argument("--password-file", metavar="FILE", default=None,
                   help="programs_malware only: a text file with the known password of an encrypted archive (UTF-8, one on each line, at most 5); it is never "
                        "written down")
    s.add_argument("--max-read-mib", type=int, default=None,
                   help="disk add-on only: read budget per image reader in MiB (default: tables 64, volumes and "
                        "carving 256)")
    s.add_argument("--max-seconds", type=float, default=None,
                   help="disk add-on only: time budget per image reader in seconds (default: tables 10, volumes and "
                        "carving 20)")
    s.add_argument("--ntfs-records", type=int, default=None,
                   help="disk add-on only: MFT records read per NTFS volume (default 200)")
    s.add_argument("--all-traces", action="store_true",
                   help="windows_activity only: also services, settings, recorded program runs (SYSTEM) and the meaning of logon, "
                        "account, service, clock and start/stop events (event logs)")
    s.set_defaults(func=cmd_analyze)

    s = sub.add_parser("revocation", help="were the certificates of a signed program taken back? (revocation lists from files, or servers you name)")
    s.add_argument("--case", required=True); s.add_argument("--evidence", required=True)
    s.add_argument("--crl", action="append", metavar="FILE", help="a revocation list (.crl); can be given more than once")
    s.add_argument("--online", action="append", metavar="SERVER", help="allow questions to this one server (its name stands in the certificate; run without it first to see the names)")
    s.set_defaults(func=cmd_revocation)

    vu = sub.add_parser("vuln", help="vulnerability check: services, offline CVE match, installed packages, settings").add_subparsers(dest="sub", required=True)
    s = vu.add_parser("services", help="read the greetings of the services of one address (this computer or a private address)")
    s.add_argument("--case", required=True); s.add_argument("--target", required=True, help="IP address")
    s.add_argument("--ports", help="for example 22,80,8000-8010 (default: 21 common ports)")
    s.add_argument("--udp", nargs="?", const="", metavar="PORTS", help="ask UDP ports (default: the 31 ports with a question of their own); without --ports, only these")
    s.add_argument("--timeout", type=float, default=2.0, help="seconds per step")
    s.add_argument("--authorized", action="store_true", help="confirm that you may connect to this target")
    s.set_defaults(func=cmd_vuln_services)
    s = vu.add_parser("scan", help="search for open ports and run the safe checks (this computer or private addresses)")
    s.add_argument("--case", required=True); s.add_argument("--target", required=True, action="append", help="IP address or network such as 192.168.10.0/28; can be given more than once; nothing else is contacted")
    s.add_argument("--ports", help="for example 22,80,8000-8010, or all (default: about 170 usual ports)")
    s.add_argument("--udp", nargs="?", const="", metavar="PORTS", help="ask UDP ports too (default: the 31 ports with a question of their own)")
    s.add_argument("--name", help="the name that clients use for this server; certificates are compared with it")
    s.add_argument("--default-logins", action="store_true", help="also try the few logins that stand in manuals (FTP, web, Redis, SNMP); only for services you set up yourself or may test in this way")
    s.add_argument("--rate", type=float, default=100.0, help="new connections per second (default 100)")
    s.add_argument("--timeout", type=float, default=2.5, help="seconds per step")
    s.add_argument("--authorized", action="store_true", help="confirm that you may connect to these targets")
    s.set_defaults(func=cmd_vuln_scan)

    s = vu.add_parser("login", help="check a Linux computer from the inside over SSH (read only, with a key you already have)")
    s.add_argument("--case", required=True); s.add_argument("--ssh", required=True, metavar="NAME", help="name or user@address for the SSH program of this computer; the host key must be known already")
    s.add_argument("--sudo", action="store_true", help="read with root rights (sudo without a password must be allowed there)")
    s.add_argument("--list", action="append", help="Ubuntu's OVAL file (see vuln packages); more than once for snaps made from another release"); s.add_argument("--data", help="index made by vuln data")
    s.add_argument("--level", type=int, choices=(1, 2), default=1, help="2: also the points of CIS Level 2 for servers; with --sudo also the running audit rules (auditctl -l, only read)")
    s.add_argument("--authorized", action="store_true", help="confirm that you may log in to this computer")
    s.set_defaults(func=cmd_vuln_login)

    s = vu.add_parser("run", help="the whole check in one command: ports, services, safe checks, versions and (with --ssh) packages and settings")
    s.add_argument("--case", required=True); s.add_argument("--target", required=True, action="append", help="IP address or private network; can be given more than once; nothing else is contacted")
    s.add_argument("--profile", choices=["quick", "normal", "full"], default="normal", help="quick: 22 ports; normal: the usual ports (default); full: all ports")
    s.add_argument("--ssh", metavar="NAME", help="also check from the inside over SSH; the address must be in the scope"); s.add_argument("--sudo", action="store_true", help="with --ssh: read with root rights")
    s.add_argument("--level", type=int, choices=(1, 2), default=1, help="with --ssh: 2 also checks the points of CIS Level 2 for servers")
    s.add_argument("--list", action="append", help="Ubuntu's OVAL file (see vuln packages); more than once for snaps made from another release"); s.add_argument("--data", help="index made by vuln data"); s.add_argument("--name", help="the name that clients use for this server")
    s.add_argument("--rate", type=float, default=100.0, help="new connections per second (default 100)"); s.add_argument("--timeout", type=float, default=2.5, help="seconds per step")
    s.add_argument("--authorized", action="store_true", help="confirm that you may connect to these targets")
    s.set_defaults(func=cmd_vuln_run)

    s = vu.add_parser("import", help="read the report of another scanner: a .nessus file or an OpenVAS/Greenbone XML report")
    s.add_argument("--case", required=True); s.add_argument("--evidence", required=True, metavar="ID", help="the report, registered with evidence add")
    s.set_defaults(func=cmd_vuln_import)

    s = vu.add_parser("compare", help="our own results against the report of another scanner, by CVE id")
    s.add_argument("--case", required=True); s.add_argument("--evidence", required=True, metavar="ID", help="the report of the other scanner")
    s.add_argument("--ours", required=True, action="append", metavar="FILE", help="work file of this case, such as vuln-packages-001.json; can be given more than once"); s.add_argument("--host", help="address or name of the computer in the other report")
    s.set_defaults(func=cmd_vuln_compare)

    s = vu.add_parser("snmp", help="read the system page of an SNMP service with a name or user that you know")
    s.add_argument("--case", required=True); s.add_argument("--target", required=True, help="IP address"); s.add_argument("--port", type=int, default=161)
    s.add_argument("--community", metavar="NAME", help="version 1 and 2c: the community name"); s.add_argument("--user", metavar="NAME", help="version 3: the user")
    s.add_argument("--password-env", metavar="VARIABLE", help="version 3: environment variable that holds the password (never written to the case)")
    s.add_argument("--auth", choices=["MD5", "SHA", "SHA-256", "SHA-512"], default="SHA"); s.add_argument("--timeout", type=float, default=2.0)
    s.add_argument("--privacy", choices=["DES", "AES", "AES-192", "AES-256", "3DES", "AES-192-C", "AES-256-C"], help="version 3 with encryption (authPriv); -C: Cisco's way of making the longer key")
    s.add_argument("--privacy-env", metavar="VARIABLE", help="version 3: environment variable that holds the password for encryption (never written to the case)")
    s.add_argument("--authorized", action="store_true", help="confirm that you may connect to this target")
    s.set_defaults(func=cmd_vuln_snmp)

    s = vu.add_parser("checks", help="list the checks of the installed check packs")
    s.add_argument("--family")
    s.set_defaults(func=cmd_vuln_checks)

    s = vu.add_parser("data", help="make the offline CVE list from downloaded NVD files")
    s.add_argument("--nvd", help="folder with nvdcve-2.0-YEAR.json.gz files; may be left out when another list is given"); s.add_argument("--out", required=True, help="new file")
    s.add_argument("--debian", help="second list: the JSON file of the Debian security tracker")
    s.add_argument("--rpm", action="append", help="list for RPM packages: OSV's all.zip of Rocky Linux, AlmaLinux or Red Hat, or the updateinfo file of Fedora; can be given more than once")
    s.add_argument("--osv", action="append", help="list for Python, npm, Ruby, Go or Rust packages: all.zip of PyPI, npm, RubyGems, Go or crates.io from OSV; can be given more than once")
    s.add_argument("--exploits", help="files_exploits.csv of the Exploit Database (names only)"); s.set_defaults(func=cmd_vuln_data)
    s = vu.add_parser("packages", help="installed packages of an Ubuntu system against Ubuntu's own list (read only, offline)")
    s.add_argument("--case", required=True); s.add_argument("--system", default="/", help="top folder of the system (default /; or a mounted copy)")
    s.add_argument("--data", help="index made by vuln data with --debian and --osv: compares Debian, Python, npm, Ruby, Go and Rust packages")
    s.add_argument("--list", action="append", help="com.ubuntu.CODENAME.usn.oval.xml(.bz2) or .cve.oval.xml(.bz2) from Canonical; more than once for snaps made from another release"); s.set_defaults(func=cmd_vuln_packages)
    s = vu.add_parser("settings", help="SSH settings, rights of important files, accounts and open ports of a Linux system (read only)")
    s.add_argument("--case", required=True); s.add_argument("--system", default="/", help="top folder of the system (default /; or a mounted copy)")
    s.add_argument("--sshd-t", metavar="FILE", help="saved output of: sudo sshd -T (names the built-in lists of ciphers, MACs and key exchanges)")
    s.add_argument("--every-file", action="store_true", help="also look at the rights of every file of this disk (minutes; only on the computer itself)")
    s.add_argument("--level", type=int, choices=(1, 2), default=1, help="2: also the points of CIS Level 2 for servers (file systems, audit system and its rules, ...)")
    s.add_argument("--auditctl", metavar="FILE", help="with --level 2: saved output of: sudo auditctl -l (the audit rules running now; compared with the files)")
    s.set_defaults(func=cmd_vuln_settings)
    s = vu.add_parser("os", help="guess the operating system of one address from small signs; several candidates with points, never a certain answer")
    s.add_argument("--case", required=True); s.add_argument("--target", required=True, help="IP address"); s.add_argument("--ports", help="ports to look at first (default: the usual ones)")
    s.add_argument("--raw", action="store_true", help="Linux with root rights: also send two connection requests made by hand and read the order of the options in the answers")
    s.add_argument("--timeout", type=float, default=2.5, help="seconds per step"); s.add_argument("--authorized", action="store_true", help="confirm that you may connect to this target")
    s.set_defaults(func=cmd_vuln_os)
    s = vu.add_parser("ssh", help="read the lists of ciphers, MACs and key exchanges an SSH server offers (no login)")
    s.add_argument("--case", required=True); s.add_argument("--target", required=True, help="IP address"); s.add_argument("--port", type=int, default=22)
    s.add_argument("--timeout", type=float, default=3.0); s.add_argument("--authorized", action="store_true", help="confirm that you may connect to this target")
    s.set_defaults(func=cmd_vuln_ssh)
    s = vu.add_parser("web", help="walk through one web site with GET only and list signs (errors, file lists, forms, cookies, versions); --probe adds harmless markers. Signs, not confirmed")
    s.add_argument("--case", required=True); s.add_argument("--target", required=True, help="IP address"); s.add_argument("--port", type=int, default=80); s.add_argument("--tls", action="store_true", help="HTTPS")
    s.add_argument("--start", default="/", help="first path (default /)"); s.add_argument("--probe", action="store_true", help="put one harmless made-up word into each value of a page and look whether it comes back unchanged or makes an error appear")
    s.add_argument("--rate", type=float, default=5.0, help="requests per second (default 5)"); s.add_argument("--pages", type=int, default=200, help="most pages to read (default 200)")
    s.add_argument("--minutes", type=float, default=15.0, help="time limit (default 15)"); s.add_argument("--timeout", type=float, default=8.0, help="seconds per request")
    s.add_argument("--data", help="file made by vuln data: compare the versions the site names with the offline CVE list"); s.add_argument("--authorized", action="store_true", help="confirm that you may connect to this target")
    s.set_defaults(func=cmd_vuln_web)
    s = vu.add_parser("match", help="compare program versions with the offline CVE list (possible matches, nothing is tested)")
    s.add_argument("--case", required=True); s.add_argument("--data", required=True, help="file made by vuln data")
    s.add_argument("--evidence", help="a registered Nmap XML file"); s.add_argument("--services", action="store_true", help="the last service check of this case")
    s.add_argument("--cpe", action="append", help="a CPE name; can be given more than once"); s.set_defaults(func=cmd_vuln_match)

    s = sub.add_parser("copy", help="copy a source to a raw image, read-only, with MD5, SHA-256 and a second read")
    s.add_argument("--case", required=True)
    s.add_argument("--source", required=True, help="the file to copy (or a disk, see --device)")
    s.add_argument("--dest", required=True, help="new file; an existing file is never replaced")
    s.add_argument("--device", action="store_true",
                   help="the source is a disk: Linux only, only when the system has marked it read-only; not yet tested "
                        "on a real disk")
    s.set_defaults(func=cmd_copy)

    s = sub.add_parser("search", help="search the evidence of a case, free space too: text, patterns, hash lists")
    s.add_argument("--case", required=True)
    s.add_argument("--text", action="append", help="a text, found as ASCII, UTF-8 and UTF-16 (can be given more than once)")
    s.add_argument("--pattern", action="append",
                   help="a pattern such as \\d{3}-\\d{4} or [a-z]+@[a-z]+\\.com; no ^ $ \\b, no look-around")
    s.add_argument("--hash-list", action="append", help="a text file with MD5, SHA-1 or SHA-256 values, one per line")
    s.add_argument("--evidence", action="append", help="only this evidence item (can be given more than once)")
    s.add_argument("--ignore-case", action="store_true")
    s.add_argument("--no-extracted", action="store_true", help="leave out the copies that analyses extracted")
    s.add_argument("--max-seconds", type=float, default=900, help="time limit (default 900); what was left out is said")
    s.set_defaults(func=cmd_search)

    s = sub.add_parser("collect", help="live response: list what is running on this computer now (reads and lists only)")
    s.add_argument("--case", required=True)
    s.add_argument("--yes", action="store_true", help="do not ask before starting")
    s.set_defaults(func=cmd_collect)

    s = sub.add_parser("timeline", help="one sorted list of every time in the case's disk, picture and Windows trace analyses, "
                                        "each with its source and zone (reads work files only)")
    s.add_argument("--case", required=True)
    s.add_argument("--local-offset", metavar="+HH:MM",
                   help="sort times stored without a zone (FAT, most EXIF) as if they were at this UTC offset")
    s.set_defaults(func=cmd_timeline)

    s = sub.add_parser("recover", help="copy deleted files of an analysed disk image into the case work folder, "
                                       "only where their space is free now (recovered, possibly overwritten)")
    s.add_argument("--case", required=True)
    s.add_argument("--evidence", required=True)
    s.add_argument("--path", action="append", help="a deleted entry's path as the listing shows it (repeat for more)")
    s.add_argument("--all", action="store_true", help="every deleted file entry of the latest disk analysis")
    s.add_argument("--listing", help="only this volume listing (work file name, for example E001-disk-001-fat-V1.json)")
    s.set_defaults(func=cmd_recover)

    s = sub.add_parser("extract", help="save the content of live files the disk analysis listed but did not save "
                                       "(its limits) into the case work folder, with SHA-256 and a custody entry")
    s.add_argument("--case", required=True)
    s.add_argument("--evidence", required=True)
    s.add_argument("--listing", required=True, help="the volume listing (work file), e.g. E001-disk-001-fat-V1.json")
    s.add_argument("--path", action="append", required=True, help="a live file's path as listed (repeat for more)")
    s.set_defaults(func=cmd_extract)

    s = sub.add_parser("export", help="copy saved content (live extracted, recovered, carved files) into "
                                      "cases/<case>/exports/<time>/ with manifest.csv; the evidence is not touched")
    s.add_argument("--case", required=True)
    s.add_argument("--evidence", help="only this evidence item")
    s.add_argument("--kind", action="append", choices=["live", "recovered", "carved"], help="only this kind (repeat)")
    s.add_argument("--path", action="append", help="a file's path as listed (repeat for more)")
    s.add_argument("--all", action="store_true", help="every saved content file (of --evidence and --kind)")
    s.set_defaults(func=cmd_export)

    s = sub.add_parser("score", help="score the disk analysis against a planted ground truth and compare it with other "
                                     "tools' found lists (Accuracy Scoring add-on; runs no other tool)")
    s.add_argument("--case", required=True)
    s.add_argument("--evidence", required=True)
    s.add_argument("--truth", required=True, help="ground truth file (forensicsre-groundtruth/1)")
    s.add_argument("--compare", action="append", metavar="NAME=FILE",
                   help="another tool's found list (forensicsre-found/1); may be given more than once")
    s.set_defaults(func=cmd_score)

    cu = sub.add_parser("custody", help="chain of custody log").add_subparsers(dest="sub", required=True)
    s = cu.add_parser("show"); s.add_argument("--case", required=True); s.set_defaults(func=cmd_custody_show)
    s = cu.add_parser("verify"); s.add_argument("--case", required=True); s.set_defaults(func=cmd_custody_verify)

    s = sub.add_parser("report", help="save an HTML and/or PDF report of a case (honesty-checked, logged)")
    s.add_argument("--case", required=True)
    s.add_argument("--format", choices=("html", "pdf", "both"), default="both")
    s.add_argument("--no-recheck", action="store_true", help="do not re-hash the evidence (the report says so)")
    s.add_argument("--share", action="store_true",
                   help="leave local paths out (case folder; evidence and location paths keep the file name)")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("ask", help="ask the chat helper about a case (rule table and guides, no AI)")
    s.add_argument("--case", required=True)
    group = s.add_mutually_exclusive_group()
    group.add_argument("--ai", action="store_true",
                       help="also show AI wording from the local AI in ai_config.json (off by default; facts stay "
                            "rule-made)")
    group.add_argument("--ai-chat", action="store_true",
                       help="EXPERIMENTAL: also ask the local AI (127.0.0.1 only, off by default) this question about the findings; "
                            "the question is stored in the custody log; AI answers must be checked")
    s.add_argument("question", help='for example "what should I do next?"')
    s.set_defaults(func=cmd_ask)

    s = sub.add_parser("serve", help="local web page for one case (127.0.0.1 only; read-only apart from questions); "
                                     "with --gui: the GUI for every case and feature")
    s.add_argument("--case", default=None, help="the case (needed without --gui; with --gui the page opens on it)")
    s.add_argument("--gui", action="store_true",
                   help="the GUI: cases, evidence, analysis, findings, reports and every other built part; each "
                        "button runs the same code as run.py (127.0.0.1 only, key in the address, CSRF tokens)")
    s.add_argument("--port", type=_port, default=0, help="port on 127.0.0.1 (default 0: any free port)")
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("board", help="show the Coverage Board")
    s.add_argument("--markdown", help="also write the board to this markdown file")
    s.set_defaults(func=cmd_board)

    s = sub.add_parser("addons", help="list add-ons"); s.set_defaults(func=cmd_addons)

    pk = sub.add_parser("packs", help="pack manager").add_subparsers(dest="sub", required=True)
    s = pk.add_parser("list"); s.set_defaults(func=cmd_packs_list)
    s = pk.add_parser("install"); s.add_argument("folder"); s.set_defaults(func=cmd_packs_install)
    return p


def main(argv=None) -> int:
    from .core import pycheck
    problem = pycheck.python_problem()           # session 2026-12-13d: Windows needs 3.12+ (os.path.isjunction)
    if problem:
        sys.stderr.write(problem + "\n")
        return 1
    return run_args(argv)


def run_args(argv, password_text=None) -> int:
    """Parse argv with the same parser as run.py and call the same command function. The GUI (web/gui.py) calls only
    this, so a button can never do something that run.py cannot. password_text: the GUI's typed archive passwords
    (one on each line) for analyze; they are never written to a file, the case or the custody log."""
    args = build_parser().parse_args(argv)
    if password_text is not None:
        args.password_text = password_text
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:        # 3f1: every OSError (also IsADirectoryError, I/O errors), not only four
        warn(f"Error: {exc}")
        return 1
