"""LAB ONLY (G10, re-11): writes the new rules of capabilities-core 0.7.0 into the rule pack. Run once.
Detection texts only; each rule names what it looks for and who uses the same thing in ordinary software.
    py -3.14 lab/add_rules_0_7_0.py"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "packs" / "rule_packs" / "capabilities-core" / "rules"


def text(value, **options):
    return {"text": value, **options}


ANYCASE = {"nocase": True, "wide": True}
WIDE = {"wide": True}
REG = '(import("RegSetValueEx*") or import("RegSetKeyValue*"))'


def rule(id_, title, severity, confidence, attack, condition, description=None, strings=None):
    scope = {"win": "pe", "elf": "elf", "any": "any"}[id_.split(".")[0]]
    out = {"id": id_, "title": title}
    if description:
        out["description"] = description
    out.update(severity=severity, confidence=confidence, attack=[attack], scope=[scope], notes="Added in 0.7.0 (G10, re-11).")
    if strings:
        out["strings"] = strings
    return {**out, "condition": condition}


NEW = {
    "windows.json": [
        rule("win.persist.wmi_event", "Can start something through a WMI event subscription", "medium", "medium", "T1546.003", "$f and ($c or $s)",
             "Names an event filter together with a consumer that starts a command or a script. Management software does this too.",
             {"$f": text("__EventFilter", **ANYCASE), "$c": text("CommandLineEventConsumer", **ANYCASE), "$s": text("ActiveScriptEventConsumer", **ANYCASE)}),
        rule("win.persist.winlogon", "Can change what Windows starts at log-on (Winlogon key)", "medium", "low", "T1547.004", f"$k and $u and {REG}",
             "Names the Winlogon key and its Userinit value, and can write to the registry. Kiosk and log-on software does this too.",
             {"$k": text("Windows NT\\CurrentVersion\\Winlogon", **ANYCASE), "$u": text("Userinit", fullword=True, **WIDE)}),
        rule("win.persist.image_options", "Can put another program in front of a program (Image File Execution Options)", "low", "low", "T1546.012", f"$k and $d and {REG}",
             "Names the Image File Execution Options key and its Debugger value, and can write to the registry. Debugging tools and installers do this too.",
             {"$k": text("Image File Execution Options", **ANYCASE), "$d": text("Debugger", fullword=True, **WIDE)}),
        rule("win.persist.appinit", "Names the setting that loads a library into many programs (AppInit_DLLs)", "medium", "low", "T1546.010", f"$a and {REG}",
             "Names the value AppInit_DLLs and can write to the registry. Old input and graphics software used it too.", {"$a": text("AppInit_DLLs", **ANYCASE)}),
        rule("win.credentials.browser", "Can read passwords saved by a browser", "medium", "medium", "T1555.003", '($l and ($u or $e) and import("CryptUnprotectData")) or ($j and $k)',
             "Names the password files of a browser, and for Chrome and Edge can also decrypt data of the current user. Browsers and password managers do this too.",
             {"$l": text("Login Data", **WIDE), "$u": text("User Data", **WIDE), "$e": text("encrypted_key", **WIDE), "$j": text("logins.json", **WIDE), "$k": text("key4.db", **WIDE)}),
        rule("win.credentials.manager", "Can read entries of the Windows Credential Manager", "low", "medium", "T1555.004", 'import("CredEnumerate*")',
             "Uses CredEnumerate, which lists saved log-ins. Many ordinary network programs do this too."),
        rule("win.evasion.firewall", "Contains commands that change the Windows firewall", "medium", "medium", "T1562.004", "$n and ($a or $o) and ($add or $set or $del)",
             "Names netsh and its firewall part together with add, set or delete. Installers of network software do this too.",
             {"$n": text("netsh", fullword=True, **ANYCASE), "$a": text("advfirewall ", **ANYCASE), "$o": text("firewall set ", **ANYCASE),
              "$add": text("add rule", **ANYCASE), "$set": text("set ", **ANYCASE), "$del": text("delete rule", **ANYCASE)}),
        rule("win.evasion.amsi", "Names the script scanning function of Windows and can change memory protection", "medium", "low", "T1562.001",
             '$a and import("VirtualProtect*") and not import("AmsiScanBuffer") and not export("AmsiScanBuffer")',
             "Names AmsiScanBuffer as text without importing it. Programs that switch the scan off do this; security software does it too.", {"$a": text("AmsiScanBuffer", **WIDE)}),
        rule("win.impact.raw_disk", "Can open a disk directly and write files", "medium", "low", "T1561", '$p and import("WriteFile") and import("CreateFile*")',
             "Names a physical disk as a file and can write files. Disk, backup and system tools do this too. Whether it writes to the disk or only reads it is not known.",
             {"$p": text("\\\\.\\PhysicalDrive", **ANYCASE)}),
        rule("win.privilege.token_theft", "Can start programs with the rights of another program or user", "medium", "low", "T1134.002",
             'import("OpenProcess") and import("OpenProcessToken") and import("DuplicateTokenEx") and import("CreateProcessWithTokenW")',
             "Opens the token of a process, copies it and starts a program with it. Services and installers do this too."),
        rule("win.discovery.shares", "Can list shared folders in the network", "low", "medium", "T1135",
             'import("NetShareEnum") or (import("WNetOpenEnum*") and import("WNetEnumResource*"))', "Normal for file managers and backup software."),
        rule("win.collect.microphone", "Can record sound", "low", "medium", "T1123", 'import("waveInOpen") and import("waveInStart")',
             "Uses the old Windows functions for recording. Normal for audio and call software."),
    ],
    "linux.json": [
        rule("elf.evasion.memory_file", "Can run a program from memory without a file on the disk (memfd)", "medium", "medium", "T1620",
             '(import("memfd_create") or linked("memfd_create")) and (import("fexecve") or import("execveat") or linked("fexecve"))',
             "Makes a file in memory and can run an open file. Container and sandbox tools do this too."),
        rule("elf.evasion.protection_off", "Contains commands that switch off Linux protection (SELinux, AppArmor, firewall)", "medium", "medium", "T1562", "any of them",
             "Administration tools use the same commands.",
             {"$s": text("setenforce 0"), "$u": text("ufw disable"), "$i": text("iptables -F"), "$a": text("stop apparmor"), "$f": text("stop firewalld")}),
        rule("elf.persist.kernel_module", "Can load a kernel module", "low", "medium", "T1547.006", 'import("init_module") or import("finit_module") or $i or $j',
             "Normal for system tools that manage hardware.", {"$i": text("insmod /"), "$j": text("insmod %s")}),
        rule("elf.discovery.docker_socket", "Names the control socket of Docker", "low", "medium", "T1611", "$d",
             "Who can use this socket can control the computer. Container tools name it too.", {"$d": text("/run/docker.sock")}),
    ],
    "common.json": [
        rule("any.net.chat_service", "Contains the address of a chat service for programs (Telegram bot or Discord webhook)", "medium", "medium", "T1102", "any of them",
             "Ordinary bots and notification tools use these addresses; some unwanted programs send data out this way.",
             {"$t": text("api.telegram.org/bot", **ANYCASE), "$d": text("discord.com/api/webhooks/", **ANYCASE), "$o": text("discordapp.com/api/webhooks/", **ANYCASE)}),
    ],
}

if __name__ == "__main__":
    for name, rules in NEW.items():
        path = RULES / name
        raw = path.read_bytes().decode("utf-8")
        have = {r["id"] for r in json.loads(raw)["rules"]}
        if have & {r["id"] for r in rules}:
            sys.exit(f"{name}: already added")
        eol = "\r\n" if "\r\n" in raw else "\n"
        body = raw.replace("\r\n", "\n").rstrip()
        end = body.rindex("]")
        blocks = ["    " + json.dumps(r, ensure_ascii=False, indent=2).replace("\n", "\n    ") for r in rules]
        new = body[:end].rstrip() + ",\n" + ",\n".join(blocks) + "\n  " + body[end:] + "\n"
        json.loads(new)
        path.write_bytes(new.replace("\n", eol).encode("utf-8"))
        print(name, "+", len(rules))
