#!/usr/bin/env python3
"""Boot the live ISO in QEMU and use the real menu on real (virtual) disks (branch fix-realpc-bugs, 2026-12-16).

    python3 liveusb/qemu_menu_test.py ISO OUTDIR      runs in the Ubuntu lab VM; exit 0 only when every check is ok

The three failures of the first complete real-PC run (docs/REAL_BOOT_TEST.md, section 9) are replayed on disks of the
same kind (make_menu_disks.sh): an internal NVMe disk with an NTFS partition, and a USB stick with a dirty exFAT
volume that is plugged in after the start. The program logs in on the serial console as examiner, starts
forensicsre-menu and types like an examiner: option 3 on NTFS, option 2 on a partition without a file system (must
fail and leave nothing behind), option 2 on the exFAT stick (must work). After every step the kernel's read-only flag
of every disk and partition and the mount table are read. Every disk image except the chosen output stick must have
the same SHA-256 before and after. judge() holds the rules and is tested without QEMU (tests/test_realpc_bugs.py).
"""
import hashlib
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
SHELL = r"examiner@forensicsre:[^\n]*\$ "
MENU = r"Choice: "
OUTPUT_MNT = "/mnt/output-drive"
SUSPECT_IMAGES = ["win.img", "bad.img", "disk1.img", "disk2.img", "suspect-ext4.img", "suspect-fat.img", "suspect-ntfs.img"]

# Written to /tmp/st in the live system: prints the state between two markers (the markers are split in the source, so
# the echo of the typed text on the serial line is never taken for the output).
PROBE = r'''a====; echo "${a}STATE $1"; for b in /sys/class/block/*; do n=${b##*/}; case $n in loop*|ram*|zram*|sr*) ;; *) echo "RO $n $(cat $b/ro)";; esac; done; findmnt -rn -o SOURCE,TARGET,FSTYPE,OPTIONS | grep "^/dev/" | sed "s/^/MNT /"; echo "${a}END $1"'''


def parse_states(text):
    """{name: {"ro": {device: "0"|"1"}, "mounts": [(source, target, fstype, [options])]}}"""
    states, cur = {}, None
    for ln in ANSI.sub("", text).replace("\r", "").split("\n"):
        ln = ln.strip()
        m = re.match(r"===STATE (\S+)$", ln)
        if m:
            cur = states[m.group(1)] = {"ro": {}, "mounts": []}
        elif ln.startswith("===END"):
            cur = None
        elif cur is not None:
            p = ln.split()
            if len(p) == 3 and p[0] == "RO":
                cur["ro"][p[1]] = p[2]
            elif len(p) == 5 and p[0] == "MNT":
                cur["mounts"].append((p[1].removeprefix("/dev/"), p[2], p[3], p[4].split(",")))
    return states


def judge(steps, states, dev):
    """steps: screen text per step; states: parse_states(); dev: {"win","ntfs","pending","bad","badpart","out","outpart",
    "neighbour"} -> device names. Returns [(check, ok, detail)]."""
    res = []

    def add(name, ok, detail=""):
        res.append((name, bool(ok), str(detail)))

    def mount_of(state, part):
        return next((m for m in states.get(state, {}).get("mounts", []) if m[0] == part), None)

    def writable(state):
        return sorted(d for d, v in states.get(state, {}).get("ro", {}).items() if v != "1")

    def banner(step):
        m = re.findall(r"(?m)^Mounted: ([^\n]*)$", steps.get(step, ""))
        return m[-1].strip() if m else "(no 'Mounted:' line)"

    add("path", re.search(r"(?m)^/(usr/)?sbin/blockdev$", steps.get("path", "")), "command -v blockdev as examiner")
    start = states.get("start", {}).get("ro", {})
    add("start-all-ro", start and not writable("start"), f"{len(start)} devices, writable: {writable('start') or 'none'}")

    ntfs = mount_of("after-ntfs", dev["ntfs"])
    add("ntfs-mounted-ro", ntfs and "ro" in ntfs[3] and ntfs[2] == "ntfs3", ntfs or "not mounted")
    add("ntfs-file-read", "ntfs suspect file" in steps.get("ntfs-read", ""), "text of note.txt")
    pend = mount_of("after-pending", dev["pending"])
    add("ntfs-pending-log-mounted-ro", pend and "ro" in pend[3] and pend[2] == "ntfs3", pend or "not mounted")
    add("ntfs-pending-log-file-read", "ntfs suspect file" in steps.get("pending-read", ""), "text of note.txt")
    add("ntfs-banner", banner("ntfs") == f"{dev['ntfs']} (suspect, ro)", banner("ntfs"))
    add("ntfs-all-ro", states.get("after-ntfs") and not writable("after-ntfs"), f"writable: {writable('after-ntfs') or 'none'}")

    add("bad-not-mounted", states.get("after-bad") and not mount_of("after-bad", dev["badpart"]) and
        not any(m[1] == OUTPUT_MNT for m in states["after-bad"]["mounts"]), mount_of("after-bad", dev["badpart"]) or "not mounted")
    add("bad-ro-again", states.get("after-bad") and not writable("after-bad"), f"writable: {writable('after-bad') or 'none'}")
    add("bad-banner", "output" not in banner("bad") and not banner("bad").startswith("(no"), banner("bad"))

    out = mount_of("after-out", dev["outpart"])
    add("output-mounted-rw", out and out[1] == OUTPUT_MNT and "rw" in out[3], out or "not mounted")
    w = writable("after-out")
    add("output-only-writable", w == sorted([dev["out"], dev["outpart"]]), f"writable: {w or 'none'}")
    add("neighbour-ro", states.get("after-out", {}).get("ro", {}).get(dev["neighbour"]) == "1", dev["neighbour"])
    add("output-case-folder", "Case folder: /mnt/output-drive/forensicsre" in steps.get("out", ""))
    add("output-dirty-warning", re.search(r"WARNING: [^\n]*not properly unmounted", steps.get("out", "")), "our warning, not only the kernel's")
    after_yes = steps.get("out", "").split("YES", 1)[-1]
    add("output-ro-table", re.search(rf"(?m)^\S*{dev['outpart']}\s.*\s0\s+part\b.*{OUTPUT_MNT}", after_yes), "lsblk table after mounting")
    add("output-banner", f"{dev['outpart']} (output, rw)" in banner("out") and f"{dev['ntfs']} (suspect, ro)" in banner("out"), banner("out"))
    add("output-write", "===WROTE 0" in steps.get("out-write", ""), "file written as examiner")
    add("selftest-saved", re.search(r"(?m)^Saved to /mnt/output-drive/forensicsre/selftest/selftest-\S+\.log", steps.get("selftest", "")) and
        "FRE-CHECK ro FAIL" not in steps["selftest"], "option 7 with the output drive in use")
    warned = re.findall(r"Trying to write to read-only block-device (\S+)", steps.get("dmesg", ""))
    add("no-write-to-ro-disk", steps.get("dmesg") and not warned, warned or "no kernel message about a write to a read-only device")
    return res


class Serial:
    def __init__(self, path, log):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(str(path))
        self.s.settimeout(1)
        self.buf = ""
        self.log = open(log, "ab")

    def read(self):
        try:
            data = self.s.recv(65536)
        except socket.timeout:
            return
        if not data:
            raise SystemExit("qemu_menu_test: the serial line was closed")
        self.log.write(data)
        self.log.flush()
        self.buf += data.decode("utf-8", "replace").replace("\r", "")

    def expect(self, pattern, timeout=120):
        """Wait for the pattern; returns the text up to and including it."""
        end = time.time() + timeout
        while True:
            plain = ANSI.sub("", self.buf)
            m = re.search(pattern, plain)
            if m:
                self.buf = plain[m.end():]
                return plain[:m.end()]
            if time.time() > end:
                raise SystemExit(f"qemu_menu_test: timeout, waited for {pattern!r}; last text:\n{plain[-1500:]}")
            self.read()

    def send(self, text):
        for i in range(0, len(text), 64):                 # small pieces: the guest's serial buffer is small
            self.s.sendall(text[i:i + 64].encode())
            time.sleep(0.05)

    def cmd(self, line, timeout=120):
        """One shell command: wait for a marker after it, then for the prompt."""
        self.send(f'{line}; b====; echo "${{b}}DONE"\n')
        out = self.expect(r"(?m)^===DONE$", timeout)
        self.expect(SHELL, 30)
        return out


class Machine:
    """QEMU with the ISO as a USB stick, the suspects, win.img on NVMe, bad.img on USB, and out.img ready to plug in."""

    def __init__(self, iso, out):
        self.out, self.iso = out, iso
        label = subprocess.run(["xorriso", "-indev", iso, "-pvd_info"], capture_output=True, text=True).stdout
        label = re.search(r"(?m)^Volume Id *: *(\S+)", label).group(1)
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/live/vmlinuz", f"{out}/vmlinuz",
                        "-extract", "/live/initrd.img", f"{out}/initrd.img"], check=True, capture_output=True)
        append = (HERE / "bootappend.txt").read_text().strip().replace("@LABEL@", label)
        ser, mon = out / "serial.sock", out / "monitor.sock"
        a = ["timeout", "3000", "qemu-system-x86_64", "-m", "2048", "-smp", "2", "-display", "none", "-no-reboot", "-nic", "none",
             "-monitor", f"unix:{mon},server,nowait", "-chardev", f"socket,id=ser,path={ser},server=on,wait=off",
             "-serial", "chardev:ser", "-device", "qemu-xhci,id=xhci,p2=8,p3=8",
             "-drive", f"if=none,id=nv,format=raw,file={out}/win.img", "-device", "nvme,drive=nv,serial=FREWIN",
             "-drive", f"file={out}/disk1.img,format=raw,if=virtio", "-drive", f"file={out}/disk2.img,format=raw,if=virtio"]
        for n, img in enumerate(["suspect-ext4", "suspect-fat", "suspect-ntfs", "bad"]):
            a += ["-drive", f"if=none,id=u{n},format=raw,file={out}/{img}.img",
                  "-device", f"usb-storage,bus=xhci.0,drive=u{n},removable=on,serial=FRE{img.upper().replace('-', '')}"]
        a += ["-drive", f"if=none,id=usbiso,format=raw,readonly=on,file={iso}",
              "-device", "usb-storage,bus=xhci.0,drive=usbiso,removable=on,serial=FRELIVE",
              "-drive", f"if=none,id=uout,format=raw,file={out}/out.img",
              "-kernel", f"{out}/vmlinuz", "-initrd", f"{out}/initrd.img", "-append", append]
        self.p = subprocess.Popen(a)
        time.sleep(2)
        self.mon_path = mon
        self.ser = Serial(ser, out / "serial-menu.log")

    def monitor(self, line):
        s = socket.socket(socket.AF_UNIX)
        s.connect(str(self.mon_path))
        time.sleep(0.5)
        s.sendall((line + "\n").encode())
        time.sleep(0.5)
        s.close()

    def wait_off(self, timeout):
        """Keep reading the serial line until QEMU ends; False when it had to be stopped."""
        end = time.time() + timeout
        while self.p.poll() is None and time.time() < end:
            try:
                self.ser.read()
            except (SystemExit, OSError):                 # the line closes when QEMU ends
                time.sleep(1)
        if self.p.poll() is None:
            self.stop()
            return False
        return True

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()                            # the QEMU this program started (through timeout)
            self.p.wait(60)

    def login(self):
        c = self.ser
        got = c.expect(rf"login: |{SHELL}", 600)
        time.sleep(15)
        c.read()
        if not re.search(SHELL, got + ANSI.sub("", c.buf)):
            c.send("examiner\n")
            c.expect("Password: ", 60)
            c.send("live\n")
            c.expect(SHELL, 60)
        c.send("\n")
        c.expect(SHELL, 60)
        c.send("stty cols 200; sudo dmesg -n 1\n")        # no line wrapping; kernel messages are read with dmesg
        c.expect(SHELL, 60)
        c.send("cat > /tmp/st <<'E'\n" + PROBE + "\nE\n")
        c.expect(SHELL, 60)

    def plug_in_output_stick(self):
        self.monitor("device_add usb-storage,bus=xhci.0,drive=uout,id=dout,removable=on,serial=FREOUT")
        time.sleep(10)

    def devices(self):
        """Serial numbers to device names; the output stick must be plugged in."""
        text = self.ser.cmd("lsblk -dnro NAME,SERIAL | sed 's/^/DEV /'")
        by = {m.group(2): m.group(1) for m in re.finditer(r"(?m)^DEV (\S+) (\S+)$", text)}
        win, bad, out = by["FREWIN"], by["FREBAD"], by["FREOUT"]
        return {"win": win, "ntfs": win + "p2", "pending": win + "p3", "bad": bad, "badpart": bad + "1", "out": out, "outpart": out + "1",
                "neighbour": out + "2"}


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def read_back(out):
    """Look at the output stick's exFAT partition on the host (read-only loop mount)."""
    script = (f'set -e; mkdir -p "{out}/mnt"; sudo mount -t exfat -o ro,loop,offset=1048576,sizelimit=419430400 "{out}/out.img" "{out}/mnt"; '
              f'ls "{out}/mnt/forensicsre" "{out}/mnt/forensicsre/selftest" | tr "\\n" " "; cat "{out}/mnt/forensicsre/menu-test.txt" || true; bash "{HERE}/unmount.sh" "{out}/mnt"')
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    return r.stdout + r.stderr


def main(argv):
    iso, out = str(Path(argv[1]).resolve()), Path(argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for script in ("make_test_disk.sh", "make_menu_disks.sh"):
        subprocess.run(["bash", str(HERE / script), str(out)], check=True)
    before = {n: sha(out / n) for n in SUSPECT_IMAGES}
    m = Machine(iso, out)
    try:
        return run(m, out, before)
    finally:
        m.stop()


def run(m, out, before):
    c, steps = m.ser, {}
    m.login()
    steps["path"] = c.cmd("command -v blockdev")
    m.plug_in_output_stick()
    dev = m.devices()
    print("devices:", dev)
    text = c.cmd("bash /tmp/st start")

    def shell(state, *lines):                             # menu 5, read the state, run lines, back to the menu
        nonlocal text
        c.send("5\n")
        c.expect(SHELL, 60)
        text += c.cmd(f"bash /tmp/st {state}")
        got = [c.cmd(ln, 300) for ln in lines]
        c.send("exit\n")
        c.expect(MENU, 60)
        return got

    c.send("forensicsre-menu\n")
    c.expect(MENU, 60)
    for key in ("ntfs", "pending"):
        c.send("3\n")
        c.expect("journal not replayed\\): ", 60)
        c.send(dev[key] + "\n")
        steps[key] = c.expect(MENU, 60)
        steps[key + "-read"], = shell(f"after-{key}", f"cat /mnt/ro-{dev[key]}/note.txt")

    for key, part in (("bad", dev["badpart"]), ("out", dev["outpart"])):
        c.send("2\n")
        c.expect("never a suspect disk\\): ", 60)
        c.send(part + "\n")
        c.expect("Type YES to confirm: ", 60)
        c.send("YES\n")
        steps[key] = c.expect(MENU, 900)
        got = shell(f"after-{key}", "echo menu-test > /mnt/output-drive/forensicsre/menu-test.txt; rc=$?; b====; echo \"${b}WROTE $rc\"; sync",
                    "sudo dmesg | grep -E 'read-only block-device|exFAT|ntfs3|FRE-GUARD|I/O error' | tail -60")
        steps[key + "-write"], steps["dmesg"] = got
    c.send("7\n")                                         # the saved self-test result, as on a real PC
    steps["selftest"] = c.expect(MENU, 900)
    c.send("6\n")
    off = m.wait_off(180)
    results = judge(steps, parse_states(text), dev) + [("menu-poweroff", off, "menu choice 6 ends the machine")]
    for n in SUSPECT_IMAGES:
        after = sha(out / n)
        results.append((f"unchanged-{n}", after == before[n], f"before={before[n]} after={after}"))
    back = read_back(out)
    results.append(("output-read-back", all(w in back for w in ("run.py", "menu-test", "selftest-")), " ".join(back.split())[:200]))
    for key in ("ntfs", "pending", "bad", "out", "selftest", "dmesg"):
        print(f"---- screen: {key}\n{steps[key]}")
    for name, ok, detail in results:
        print(f"HOST-CHECK {name} {'ok' if ok else 'FAIL'} {detail}")
    bad = [r[0] for r in results if not r[1]]
    print(f"MENU TEST RESULT: {'FAIL' if bad else 'PASS'} ({len(results) - len(bad)} of {len(results)} checks ok; failed: {bad or 'none'})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
