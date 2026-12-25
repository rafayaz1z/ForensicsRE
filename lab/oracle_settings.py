"""LAB ONLY (va-05): our settings check against sshd -T, ss and OpenSCAP (SCAP Security Guide, CIS Ubuntu 24.04 Level 1 Server) on this machine.
    sudo python3 -B lab/oracle_settings.py XCCDF-RESULTS.txt      (the text output of oscap xccdf eval; only reads)"""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import settings  # noqa: E402

ssh, facts, notes = settings.check_ssh("/")
files, more = settings.check_files("/")
people, rest = settings.check_accounts("/")
print("notes:", notes + more + rest)
truth = dict(line.split(" ", 1) for line in subprocess.run(["sshd", "-T"], capture_output=True, text=True, check=True).stdout.splitlines() if " " in line)
values, same, other = settings.sshd("/")["values"], 0, []
for option in sorted(set(settings.DEFAULTS)):
    ours, theirs = values.get(option, (settings.DEFAULTS[option],))[0], truth.get(option, "?")
    if ours.lower().replace("without-password", "prohibit-password") == theirs.lower().replace("without-password", "prohibit-password"):
        same += 1
    else:
        other.append((option, ours, theirs))
print(f"sshd -T: {same} of {len(settings.DEFAULTS)} values equal; different: {other}")
ports = {(("udp" if p[0].startswith("udp") else "tcp"), p[1], p[2]) for p in settings.open_ports("/")}
seen = set()
for line in subprocess.run(["ss", "-H", "-l", "-n", "-t", "-u"], capture_output=True, text=True, check=True).stdout.splitlines():
    kind, where = line.split()[0], line.split()[4]
    address, _, port = where.rpartition(":")
    address = re.sub(r"%.*", "", address.strip("[]"))
    seen.add((kind, address, int(port)))
star = {(k, a, p) for k, a, p in seen if a == "*"}
left = {(k, a, p) for k, a, p in ports ^ (seen - star) if not any((k, p) == (x, z) for x, _, z in star)}
print(f"ss: {len(seen)} waiting sockets, ours {len(ports)}; different: {sorted(left)}")

RULES = {"5.1.4": "sshd_limit_user_access", "5.1.5": "sshd_enable_warning_banner_net", "5.1.6": "sshd_use_strong_ciphers", "5.1.7": "sshd_set_idle_timeout sshd_set_keepalive",
         "5.1.10": "disable_host_auth", "5.1.11": "sshd_disable_rhosts", "5.1.12": "sshd_use_strong_kex", "5.1.13": "sshd_set_login_grace_time", "5.1.14": "sshd_set_loglevel_info",
         "5.1.15": "sshd_use_strong_macs", "5.1.16": "sshd_set_max_auth_tries", "5.1.17": "sshd_set_max_sessions", "5.1.18": "sshd_set_maxstartups", "5.1.19": "sshd_disable_empty_passwords",
         "5.1.20": "sshd_disable_root_login", "5.1.21": "sshd_do_not_permit_user_env", "5.1.22": "sshd_enable_pam", "5.4.2.1": "accounts_no_uid_except_zero",
         "7.2.2": "no_empty_passwords_etc_shadow", "5.1.2": "file_permissions_sshd_private_key", "5.1.3": "file_permissions_sshd_pub_key"}
FILES = {"5.1.1": "sshd_config", "7.1.1": "etc_passwd", "7.1.2": "backup_etc_passwd", "7.1.3": "etc_group", "7.1.4": "backup_etc_group", "7.1.5": "etc_shadow",
         "7.1.6": "backup_etc_shadow", "7.1.7": "etc_gshadow", "7.1.8": "backup_etc_gshadow", "7.1.10": "etc_security_opasswd"}
for number, name in FILES.items():
    RULES[number] = " ".join(f"file_{part}_{name}" for part in ("permissions", "owner", "groupowner"))
results = dict(re.findall(r"(?s)Rule\s+(?:xccdf_org\.ssgproject\.content_rule_)?(\S+).*?Result\s+(\w+)", Path(sys.argv[1]).read_text(encoding="utf-8")))
equal = 0
numbers = sorted({r["source"].split()[-1] for r in ssh + files + people}, key=lambda n: [int(x) for x in n.split(".")])
for number in numbers:
    rows = [r for r in ssh + files + people if r["source"].split()[-1] == number]
    states = {r["state"] for r in rows}
    ours = "differs" if "differs" in states else "not known" if "not known" in states else "as recommended"
    answers = [results.get(rule, "no result") for rule in RULES[number].split()]
    theirs = "differs" if "fail" in answers else "as recommended" if set(answers) == {"pass"} else "/".join(answers)
    equal += ours == theirs
    print(f"{'equal    ' if ours == theirs else 'DIFFERENT'} {number:8} ours {ours:15} OpenSCAP {theirs:15} {'' if ours == theirs else [(r['wanted'], r['seen'][:90]) for r in rows if r['state'] != 'as recommended' or ours == 'as recommended'][:3]}")
print(f"{equal} of {len(numbers)} benchmark numbers equal to OpenSCAP")
