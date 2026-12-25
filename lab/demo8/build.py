"""LAB ONLY (Ubuntu VM): makes the two evidence files of demo scenario 8 (docs/DEMO_RUNBOOK_8.md). The story is made up.
  stick.E01      a 24 MiB disk of our own (MBR; FAT16 and NTFS) with four small texts, one of them deleted
  traffic.pcap   a recording of our own DNS and web server (lab/net_oracle_make.py) in a network that exists only in this program
Usage: python3 lab/demo8/build.py NEWFOLDER     needs sudo (loop mounts, network namespace), dosfstools, ntfs-3g, ewf-tools, tcpdump"""
import http.client
import http.server
import os
import socketserver
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve()
MIB = 1024 * 1024
WORD = "LANTERN-7"
NOTE = f"Shopping list: lamp oil, rope.\nThe plan {WORD} is ready. Ask courier@demo.invalid for the time.\n"
DRAFT = f"DRAFT, delete this. Send the plan {WORD} to files.demo.invalid before 21:00.\n"
PLAN = f"Plan {WORD}\r\nMeet at pier 9. Bring the lamp.\r\n"


def sh(*a, **kw):
    return subprocess.run([str(x) for x in a], check=True, capture_output=True, **kw).stdout.decode().strip()


def disk(out):
    img, m = out / "stick.dd", out / "mnt"
    m.mkdir()
    with open(img, "wb") as f:
        f.truncate(24 * MIB)
    sh("sfdisk", "-q", img, input=b"label: dos\nstart=2048, size=32768, type=6\nstart=34816, size=14336, type=7\n")
    for make, kind, at, size in ((["mkfs.vfat", "-F", "16", "-n", "DEMO8"], "vfat", 1, 16), (["mkntfs", "-F", "-Q", "-q", "-L", "DEMO8"], "ntfs-3g", 17, 7)):
        loop = sh("sudo", "-n", "losetup", "--show", "-f", "-o", at * MIB, "--sizelimit", size * MIB, img)
        try:
            sh("sudo", "-n", *make, loop)
            sh("sudo", "-n", "mount", "-t", kind, "-o", f"uid={os.getuid()}", loop, m)
            try:
                if kind == "vfat":
                    (m / "notes.txt").write_text(NOTE)
                    (m / "draft.txt").write_text(DRAFT)
                    os.sync()
                    (m / "draft.txt").unlink()
                else:
                    (m / "plans").mkdir()
                    (m / "plans" / "plan.txt").write_bytes(b"\xff\xfe" + PLAN.encode("utf-16-le"))
                    (m / "plans" / "readme.txt").write_text("Nothing important here.\n")
            finally:
                time.sleep(1)
                sh("sudo", "-n", "umount", m)
        finally:
            sh("sudo", "-n", "losetup", "-d", loop)
    sh("ewfacquire", "-u", "-t", out / "stick", "-f", "encase6", "-c", "deflate:best", "-S", "2GiB", "-C", "DEMO-8", "-E", "stick", "-e", "Demo lab",
       "-D", "made by lab/demo8/build.py", "-N", "own test image, made-up story", img)


def traffic(out):
    """In a network namespace of its own (started by main with sudo unshare -n)."""
    sys.path.insert(0, str(HERE.parent.parent))
    import net_oracle_make as net
    net.sh("ip", "link", "set", "lo", "mtu", "1500", "up")
    for a in (net.WEB, net.NAMES, net.ME):
        net.sh("ip", "addr", "add", a + "/24", "dev", "lo")
    net.serve(http.server.ThreadingHTTPServer((net.WEB, 80), net.Web))
    net.serve(socketserver.ThreadingUDPServer((net.NAMES, 53), net.DnsUdp))
    p = subprocess.Popen(["tcpdump", "-q", "-i", "lo", "-U", "-w", out / "traffic.pcap", "-Z", "root"], stderr=subprocess.DEVNULL)
    time.sleep(2)
    for name in ("weather.demo.invalid", "files.demo.invalid"):
        net.ask(name, 1)
        c = http.client.HTTPConnection(net.WEB, 80, source_address=(net.ME, 0))
        if name.startswith("files"):
            c.request("POST", "/upload/plan.txt?token=made-up-secret", DRAFT.encode(), {"Host": name, "User-Agent": "demo", "Cookie": "sid=made-up"})
        else:
            c.request("GET", "/today", headers={"Host": name, "User-Agent": "demo"})
        c.getresponse().read()
        c.close()
        time.sleep(1)
    time.sleep(1)
    p.terminate()
    p.wait()
    (out / "traffic.pcap").chmod(0o644)


def main():
    out = Path(sys.argv[1]).resolve()
    if sys.argv[2:] == ["traffic"]:
        return traffic(out)
    out.mkdir(parents=True)
    disk(out)
    subprocess.run(["sudo", "-n", "unshare", "-n", sys.executable, HERE, out, "traffic"], check=True)
    for name in ("stick.E01", "traffic.pcap"):
        print(sh("sha256sum", out / name).split()[0], "", name, (out / name).stat().st_size)


if __name__ == "__main__":
    main()
