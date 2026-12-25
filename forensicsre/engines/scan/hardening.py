"""More about a Linux computer from inside (va-21, gap G58): firewall, services that start on their own, journal, AppArmor, updates. Facts only; the questions are in the check pack.

Analogy: the inspector writes down which doors have a lock and which machines run at night; the clipboard (the pack) says what is advised.
What needs root rights and was not read stays away from the facts, so the checks say "not checked".
"""
from __future__ import annotations

import re
from pathlib import Path

from . import settings

# name of the unit -> number in the CIS Ubuntu Linux 24.04 LTS Benchmark (section 2.1)
SERVERS = {"autofs": "2.1.1", "avahi-daemon": "2.1.2", "isc-dhcp-server": "2.1.3", "isc-dhcp-server6": "2.1.3", "kea-dhcp4-server": "2.1.3", "named": "2.1.4", "bind9": "2.1.4", "dnsmasq": "2.1.5", "vsftpd": "2.1.6",
           "slapd": "2.1.7", "dovecot": "2.1.8", "nfs-server": "2.1.9", "ypserv": "2.1.10", "cups": "2.1.11", "rpcbind": "2.1.12", "rsync": "2.1.13", "smbd": "2.1.14", "snmpd": "2.1.15", "tftpd-hpa": "2.1.16", "squid": "2.1.17",
           "apache2": "2.1.18", "nginx": "2.1.18", "xinetd": "2.1.19"}


def _ini(folder: Path, names: list, notes: list) -> dict:
    """Key = value lines; later files win."""
    out = {}
    for name in names:
        try:
            text = settings._read(settings._inside(folder, name)) or ""
        except PermissionError:
            notes.append(f"{name} may not be read with the rights of this user")
            continue
        for line in text.splitlines():
            found = re.match(r"\s*([A-Za-z_:-]+)\s*[= ]\s*\"?([^\"#;]*?)\"?;?\s*$", line)
            if found and not line.lstrip().startswith(("#", ";", "//")):
                out[found[1].lower()] = found[2].strip()
    return out


def firewall(text: dict, folder: Path, notes: list) -> dict:
    out, ufw = {}, _ini(folder, ["/etc/ufw/ufw.conf"], notes)
    if "enabled" in ufw:
        out["ufw_on"] = ufw["enabled"].lower() == "yes"
        default = _ini(folder, ["/etc/default/ufw"], notes).get("default_input_policy")
        if default:
            out["ufw_input"] = default.upper()
    rules = text.get("run nft list ruleset")
    if rules is not None:                                                  # the kernel's own list: also holds what ufw, firewalld and iptables-nft set
        chains = re.findall(r"chain [^\n{]+\{\s*type filter hook input[^\n]*?policy (\w+);([^}]*)\}", rules)
        out["input_chains"], out["input_open"] = len(chains), not any(policy == "drop" or re.search(r"\b(?:drop|reject)\b", body) for policy, body in chains)
    states = [x for x in (out.get("ufw_on"), None if "input_open" not in out else not out["input_open"]) if x is not None]
    if "input_open" in out:
        out["filters"] = not out["input_open"]
    elif states:
        out["ufw_only"] = states[0]
    return out


def units(text: dict) -> dict:
    said = text.get("run services", "")
    names = sorted({line.split()[0] for line in said.splitlines() if re.match(r"[\w@.\\:-]+\.(?:service|socket)\s", line)})
    if not names:
        return {}
    return {"enabled": names, "servers": [f"{n} (CIS {SERVERS[n.rsplit('.', 1)[0]]})" for n in names if n.rsplit(".", 1)[0] in SERVERS]}


def journal(text: dict, folder: Path, notes: list) -> dict:
    files = ["/etc/systemd/journald.conf"] + [f"/etc/systemd/journald.conf.d/{p.name}" for p in sorted(settings._inside(folder, "/etc/systemd/journald.conf.d").glob("*.conf"))]
    values, there = _ini(folder, files, notes), text.get("run journal", "").strip()
    if there not in ("yes", "no"):
        return {}
    storage = values.get("storage", "auto").lower()
    return {"storage": storage, "kept": storage == "persistent" or storage == "auto" and there == "yes", "compress": values.get("compress", "yes").lower() not in ("no", "false", "0", "off")}


def apparmor(text: dict) -> dict:
    on, out = text.get("run apparmor", "").strip(), {}
    if on in ("Y", "N", "none"):
        out["on"] = on == "Y"
    rows = re.findall(r"(?m)^(.+) \((enforce|complain|unconfined|kill|prompt)\)$", text.get("run cat /sys/kernel/security/apparmor/profiles", ""))
    if rows:
        out.update(enforce=sum(m == "enforce" for _, m in rows), complain=[n for n, m in rows if m == "complain"], unconfined=sum(m == "unconfined" for _, m in rows))
    return out


def facts(text: dict, folder: Path) -> tuple:
    notes: list = []
    found = {"firewall": firewall(text, folder, notes), "units": units(text), "journal": journal(text, folder, notes), "apparmor": apparmor(text)}
    updates = _ini(folder, ["/etc/apt/apt.conf.d/20auto-upgrades"], notes)
    if updates:
        found["updates"] = {"automatic": updates.get("apt::periodic::unattended-upgrade", "0") not in ("", "0")}
    ports = settings.open_ports(folder)
    if ports is not None:
        found["mail_open"] = any(p[0].startswith("tcp") and p[2] == 25 and settings.reachable(p[1]) for p in ports)
    return {k: v for k, v in found.items() if v not in ({}, None)}, notes
