"""LAB ONLY (G10, reva-final-10): writes the new rules of capabilities-core 0.8.0 into the rule pack. Run once.
Detection texts only; each rule names what it looks for and who uses the same thing in ordinary software.
    py -3.14 lab/add_rules_0_8_0.py"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "packs" / "rule_packs" / "capabilities-core" / "rules"
REG = '(import("RegSetValueEx*") or import("RegSetKeyValue*"))'


def t(value, **options):
    """Any case, 8-bit and Windows 16-bit letters."""
    return {"text": value, "nocase": True, "wide": True, **options}


def s(value, **options):
    """Exactly so, 8-bit (Linux)."""
    return {"text": value, **options}


def texts(letter, *values, make=t):
    return {f"${letter}{i}": make(v) for i, v in enumerate(values, 1)}


def rule(id_, title, severity, confidence, attack, condition, description, strings=None):
    scope = {"win": "pe", "elf": "elf", "any": "any"}[id_.split(".")[0]]
    out = {"id": id_, "title": title, "description": description, "severity": severity, "confidence": confidence, "attack": [attack], "scope": [scope],
           "notes": "Added in 0.8.0 (G10, reva-final-10)."}
    if strings:
        out["strings"] = strings
    return {**out, "condition": condition}


NEW = {
    "windows.json": [
        rule("win.persist.startup_folder", "Names the Startup folder and can write files", "low", "low", "T1547.001", '$s and (import("WriteFile") or import("CopyFile*") or import("MoveFile*"))',
             "What lies in this folder starts at every log-on. Installers use it too.", {"$s": t("\\Programs\\Startup")}),
        rule("win.persist.logon_script", "Names the hidden log-on script setting of Windows", "medium", "medium", "T1037.001", "$s",
             "The value UserInitMprLogonScript starts a script at every log-on. Few ordinary programs name it.", {"$s": t("UserInitMprLogonScript")}),
        rule("win.persist.active_setup", "Can start something once for each user (Active Setup)", "low", "low", "T1547.014", f"$k and $s and {REG}",
             "Names the Active Setup key and its StubPath value, and can write to the registry. Installers do this too.",
             {"$k": t("Active Setup\\Installed Components"), "$s": t("StubPath", fullword=True)}),
        rule("win.persist.screensaver", "Can change which screen saver program starts", "low", "low", "T1546.002", f"$s and $d and {REG}",
             "A screen saver is a program. Settings programs change this value too.", {"$s": t("SCRNSAVE.EXE"), "$d": t("Control Panel\\Desktop")}),
        rule("win.persist.bits", "Contains commands for the background transfer service (bitsadmin)", "medium", "medium", "T1197", "$b and any of ($o*)",
             "Loads files in the background or starts a command afterwards. Update tools do this too.",
             {"$b": t("bitsadmin"), **texts("o", "/transfer", "/SetNotifyCmdLine", "/addfile")}),
        rule("win.evasion.system_tools", "Contains commands that load or decode files through a tool of Windows itself (certutil)", "medium", "medium", "T1140", "$c and any of ($u*)",
             "certutil is made for certificates; loading or decoding other files with it goes past some checks. Administration scripts do it too.",
             {"$c": t("certutil"), **texts("u", "-urlcache", "/urlcache", "-decode ", "/decode ")}),
        rule("win.evasion.etw", "Names a logging function of Windows and can change memory protection", "medium", "low", "T1562.006",
             '$a and import("VirtualProtect*") and not import("EtwEventWrite*") and not export("EtwEventWrite*")',
             "Names EtwEventWrite as text without importing it. Programs that switch this logging off do this; security and debugging software does it too.",
             {"$a": {"text": "EtwEventWrite", "wide": True, "fullword": True}}),
        rule("win.evasion.direct_syscalls", "Calls the core of Windows directly, past its libraries", "medium", "medium", "T1106", '#c > 1 and not export("Nt*") and not export("Zw*")',
             "Holds the short code with which only ntdll.dll normally enters the core of Windows. Copy protection and security software does this too.",
             {"$c": {"hex": "4C 8B D1 B8 ?? ?? 00 00 [0-12] 0F 05 C3"}}),
        rule("win.evasion.hide_files", "Contains a command that hides files (attrib)", "low", "medium", "T1564.001", "any of them",
             "Installers and backup scripts use it too.", texts("a", "attrib +h", "attrib +s +h", "attrib +h +s", "attrib.exe +h")),
        rule("win.evasion.download_mark", "Names the mark that Windows puts on downloaded files", "low", "low", "T1553.005", '$z and (import("DeleteFile*") or import("WriteFile"))',
             "Zone.Identifier says that a file came from the internet. Browsers write it; some programs delete it so that no warning is shown.", {"$z": t(":Zone.Identifier")}),
        rule("win.credentials.account_database", "Names the places where Windows keeps password hashes", "medium", "medium", "T1003.002", "$s or ($n and any of ($i*))",
             "The account database (SAM), or that of a domain (ntds.dit) with a way to copy it. Backup and recovery tools name them too.",
             {"$s": t("SAM\\Domains\\Account\\Users"), "$n": t("ntds.dit"), **texts("i", "ntdsutil", "HarddiskVolumeShadowCopy")}),
        rule("win.credentials.wifi", "Can read saved Wi-Fi passwords", "medium", "medium", "T1552.001", '($w and $k) or (import("WlanGetProfile") and $m)',
             "Uses netsh wlan with key=clear, or asks for the profile and names its keyMaterial part. Network settings programs do this too.",
             {"$w": t("wlan show profile"), "$k": t("key=clear"), "$m": t("keyMaterial")}),
        rule("win.credentials.other_programs", "Names the places where several programs keep passwords", "medium", "medium", "T1552.001", "2 of them",
             "Remote access, file transfer and mail programs. Backup and moving tools name them too.",
             texts("p", "FileZilla\\recentservers.xml", "FileZilla\\sitemanager.xml", "WinSCP 2\\Sessions", "SimonTatham\\PuTTY\\Sessions", "Software\\RealVNC", "Thunderbird\\Profiles",
                   "Software\\ORL\\WinVNC3", "CoreFTP\\Sites", ".purple\\accounts.xml", "OpenVPN\\config")),
        rule("win.discovery.system_commands", "Contains several commands that look around on a computer", "medium", "medium", "T1082", "4 of them",
             "One of them alone means little; several together are typical for a first look around after a break-in. Support and inventory tools do this too.",
             texts("c", "ipconfig /all", "net localgroup", "net user", "net view", "net group", "systeminfo", "tasklist", "netstat -", "nltest /", "arp -a", "whoami", "route print", "quser")),
        rule("win.discovery.security_software", "Asks which antivirus program is installed", "low", "medium", "T1518.001", "$s and any of ($p*)",
             "Installers of security software and support tools ask this too.", {"$s": t("SecurityCenter2"), **texts("p", "AntiVirusProduct", "AntiSpywareProduct", "FirewallProduct")}),
        rule("win.collect.webcam", "Can take pictures with the camera", "low", "medium", "T1125", 'import("capCreateCaptureWindow*") or $c',
             "Uses the old Windows functions for a camera. Normal for video software.", {"$c": {"text": "capCreateCaptureWindow", "wide": True}}),
        rule("win.lateral.remote_service", "Can start a program on another Windows computer", "medium", "medium", "T1021.002",
             '($w and $n and $p) or ($a and import("OpenSCManager*") and import("CreateService*"))',
             "Through a service on its ADMIN$ share, or with wmic. Administration tools do this too.",
             {"$w": t("wmic"), "$n": t("/node:"), "$p": t("process call create"), "$a": t("\\ADMIN$")}),
        rule("win.impact.stop_programs", "Contains commands that stop databases, backup or security programs", "medium", "medium", "T1489", "any of ($k*) and 3 of ($n*)",
             "Ransomware stops such programs so that their files can be changed. Installers and backup software do this for their own programs.",
             {**texts("k", "taskkill /f", "taskkill.exe /f", "net stop ", "sc stop ", "sc config "),
              **texts("n", "sqlservr", "MSSQL$", "veeam", "sophos", "BackupExec", "MSExchange", "mysqld", "oracle.exe", "QuickBooks", "Acronis", "msftesql")}),
        rule("win.impact.wallpaper", "Can change the picture of the desktop", "low", "low", "T1491.001", f'import("SystemParametersInfo*") and $w and $d and {REG}',
             "Names the wallpaper settings and can write to the registry. Settings and picture programs do this too.", {"$w": t("WallpaperStyle"), "$d": t("Control Panel\\Desktop")}),
    ],
    "linux.json": [
        rule("elf.persist.shell_profile", "Contains a command that adds lines to a start-up file of the shell", "medium", "medium", "T1546.004", "any of them",
             "Lines in these files run at every log-on. Installers of developer tools do this too.",
             texts("p", ">> ~/.bashrc", ">>~/.bashrc", ">> $HOME/.bashrc", ">> ~/.profile", ">> ~/.bash_profile", ">> /etc/profile", ">> /etc/bash.bashrc", ">> %s/.bashrc", make=s)),
        rule("elf.persist.boot_scripts", "Can put itself among the start-up scripts of the system", "medium", "medium", "T1037.004", "$r or ($i and any of ($u*))",
             "Names /etc/rc.local with an added line, or a script in /etc/init.d with the command that switches it on. Installers of services do this too.",
             {"$r": s(">> /etc/rc.local"), "$i": s("/etc/init.d/"), **texts("u", "update-rc.d ", "chkconfig --add", "rc-update add", make=s)}),
        rule("elf.persist.udev", "Can start something when a device is plugged in (udev rule)", "medium", "low", "T1546.017", "$d and $r",
             "Names the folder of udev rules and the word that starts a command. Hardware tools do this too.", {"$d": s("/etc/udev/rules.d"), "$r": s("RUN+=")}),
        rule("elf.evasion.immutable", "Contains a command that makes files unchangeable or changeable again (chattr)", "medium", "medium", "T1222.002", "any of them",
             "Some unwanted programs protect their files like this. Administration scripts do it too.", texts("c", "chattr +i", "chattr -i", "chattr +a", "chattr -a", make=s)),
        rule("elf.evasion.login_records", "Names several log-in records of the system and can change files", "low", "low", "T1070.002",
             '3 of ($r*) and (import("ftruncate*") or import("truncate*") or import("unlink"))',
             "wtmp, btmp, utmp and lastlog together. Log-in programs and log cleaners of the system do this too.",
             texts("r", "/var/log/wtmp", "/var/log/btmp", "/var/run/utmp", "/var/log/lastlog", "/var/log/auth.log", "/var/log/secure", make=s)),
        rule("elf.inject.process_memory", "Can write into the memory of another program", "medium", "low", "T1055.008", 'import("process_vm_writev") or (import("ptrace") and $m)',
             "Normal for debuggers and some crash tools.", {"$m": s("/proc/%d/mem", fullword=True)}),
        rule("elf.net.sniffer", "Can record network traffic", "low", "medium", "T1040", 'import("pcap_open_live") or import("pcap_create")', "Normal for network analysis tools."),
        rule("elf.exec.terminal_upgrade", "Contains commands that turn a simple remote shell into a full one", "medium", "medium", "T1059.006", "any of them",
             "Typical for work by hand on a computer that was broken into. Few ordinary programs name them.",
             texts("p", "pty.spawn(\"/bin/", "pty.spawn('/bin/", "script -qc /bin/bash /dev/null", make=s)),
        rule("elf.impact.virtual_machines", "Contains commands that stop virtual machines on a VMware server", "medium", "medium", "T1489", "any of them",
             "Some ransomware for Linux stops virtual machines before it changes their files. Administration and backup tools do this too.",
             texts("v", "esxcli vm process kill", "vim-cmd vmsvc/power.off", "vim-cmd vmsvc/getallvms", make=s)),
        rule("elf.impact.wipe_disk", "Contains commands that overwrite or delete a whole disk", "medium", "medium", "T1561", "any of them",
             "Installers and disk tools use some of them too.", texts("d", "dd if=/dev/zero of=/dev/", "dd if=/dev/urandom of=/dev/", "--no-preserve-root /", "/ --no-preserve-root", make=s)),
        rule("elf.evasion.container_escape", "Names the parts used to break out of a container", "medium", "medium", "T1611", "($a and $n) or $c",
             "The release_agent file of a control group starts a program on the real computer. Container tools name these parts too.",
             {"$a": s("release_agent"), "$n": s("notify_on_release"), "$c": s("nsenter -t 1 -m")}),
    ],
    "common.json": [
        rule("any.net.own_address", "Asks a web service for the own internet address", "low", "medium", "T1016", "any of them",
             "Unwanted programs often do this first. Network tools and games do it too.",
             texts("a", "api.ipify.org", "icanhazip.com", "ifconfig.me", "checkip.amazonaws.com", "checkip.dyndns.org", "ip-api.com/", "ipinfo.io/ip", "myexternalip.com", "ident.me/")),
        rule("any.net.tunnel_service", "Contains the address of a tunnel or of a changing name (dynamic DNS)", "low", "medium", "T1572", "any of them",
             "Such names hide where a server stands. Developers and home users use them too.",
             texts("t", ".ngrok.io", ".ngrok-free.app", ".trycloudflare.com", ".duckdns.org", ".ddns.net", ".no-ip.org", ".hopto.org", ".serveo.net", ".zapto.org")),
        rule("any.net.paste_service", "Contains the address of a page where anyone can put text or files", "low", "medium", "T1102.001", "any of them",
             "Programs load their orders from such pages or put files there. Developers use them too.",
             texts("p", "pastebin.com/raw", "paste.ee/r/", "hastebin.com/raw", "https://transfer.sh/", "anonfiles.com", "https://file.io/", "gofile.io", "ghostbin.")),
        rule("any.credentials.wallets", "Names the places of several digital wallets", "medium", "medium", "T1552.001", "2 of them",
             "Files or browser extensions that keep keys for digital money. Backup and moving tools name them too.",
             texts("w", "wallet.dat", "\\Electrum\\wallets", "/.electrum/wallets", "exodus.wallet", "nkbihfbeogaeaoehlefnkodbefgpgknn", "\\Ethereum\\keystore", "/.ethereum/keystore",
                   "Atomic\\Local Storage", "\\Coinomi\\")),
        rule("any.credentials.cloud", "Names the places where cloud tools keep their keys", "low", "medium", "T1552.001", "2 of ($k*) or ($a and any of ($i*))",
             "Or asks a cloud computer for its own keys (169.254.169.254). The tools of the cloud companies do this too.",
             {**texts("k", ".aws/credentials", ".aws\\credentials", ".kube/config", ".docker/config.json", ".azure/accessTokens.json", "gcloud/credentials.db",
                      "gcloud/application_default_credentials.json"),
              "$a": t("169.254.169.254"), **texts("i", "iam/security-credentials", "computeMetadata/v1/instance/service-accounts")}),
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
