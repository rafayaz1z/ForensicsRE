"""LAB ONLY: makes the small harmless files of the capabilities tour (docs/DEMO_RUNBOOK.md).   py -3.14 lab/demo_files/make_tour.py NEWFOLDER"""
import shutil
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent.parent / "tests"), str(HERE.parent.parent)]
import document_builders as make  # noqa: E402

MACRO = ("Sub Document_Open()\r\n  ' starts by itself when the document is opened; it only shows a text\r\n"
         "  MsgBox \"Hello from the demo macro\"\r\nEnd Sub\r\n" + "'" + "=" * 300 + "\r\n")
LINUX = {
    "etc/os-release": 'ID=ubuntu\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\nPRETTY_NAME="Ubuntu 26.04 LTS"\n',
    "etc/ssh/sshd_config": "# made for the demo: two weak settings on purpose\nPermitRootLogin yes\nPasswordAuthentication yes\nCiphers aes256-ctr,3des-cbc\n",
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\nsecond:x:0:0:made for the demo:/:/bin/sh\nann:x:1000:1000::/home/ann:/bin/bash\n",
    "etc/group": "root:x:0:\n",
    "var/lib/dpkg/status": "".join(f"Package: {n}\nStatus: install ok installed\nArchitecture: amd64\n{'Source: ' + s + chr(10) if s != n else ''}Version: {v}\n\n"
                                   for n, s, v in (("openssh-server", "openssh", "1:10.2p1-2ubuntu3"), ("curl", "curl", "8.18.0-1ubuntu2"), ("base-files", "base-files", "14ubuntu6"))),
}


def main(out: Path) -> None:
    out.mkdir()
    (out / "letter_with_macro.doc").write_bytes(make.ole({"WordDocument": b"text", **make.project({"ThisDocument": MACRO}, "Macros/")}))
    (out / "form_with_script.pdf").write_bytes(make.pdf({1: b"<</Type/Catalog/OpenAction 2 0 R>>",
                                                         2: b"<</S/JavaScript/JS(app.alert\\(\"Hello from the demo\"\\))>>"}))
    with zipfile.ZipFile(out / "bundle.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for path in (HERE / "hello_puzzle.bin", out / "letter_with_macro.doc"):
            z.writestr(zipfile.ZipInfo(path.name, (2026, 12, 20, 0, 0, 0)), path.read_bytes())
    for name in ("shapes.class", "round.dex"):                     # our own Java programs, from the tests
        shutil.copyfile(HERE.parent.parent / "tests" / "data" / "java" / name, out / name)
    for name, text in LINUX.items():
        path = out / "linux_copy" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    more(out)
    locked_zip(out)
    run_e(out)
    run_22(out)


def run_e(out: Path) -> None:
    """Files of the tour steps added in run 2026-12-21e: a text behind AES-CFB8 with its key in the same file (rx-13), and the MIPS program
    with MSA vector words (rx-14, tests/data/risc/msa, from lab/msa_demo.c). The .xlsb step uses lab/demo_files/xlm/xlm-basic.xlsb as it is."""
    import base64
    sys.path.insert(0, str(HERE.parent.parent))
    from forensicsre.engines import ciphers as c
    note, key, iv = b"the meeting is moved to friday, bring the blue folder and tell nobody", b"cfb8-falcon-key!", bytes.fromhex("5d6cf4722d0e21f1d9ced53a0e36c342")
    secret = base64.b64encode(iv + c.cfb8_encrypt(c.AES(key), iv, note))
    (out / "hidden_cfb8.bin").write_bytes(b"\0\0\0\0".join([b"Usage: tool [options]", secret, key, b"Error: cannot open file %s", b"done"]) + bytes(8))
    shutil.copyfile(HERE.parent.parent / "tests" / "data" / "risc" / "msa", out / "calc_msa")


def run_22(out: Path) -> None:
    """Files of the tour steps added in run 2026-12-22 (tour-2): one per new item. Our own harmless files; most are copied from the tests."""
    import base64
    import importlib.util
    import marshal
    sys.path.insert(0, str(HERE.parent.parent))
    from forensicsre.engines import ciphers as c
    import builders
    tests = HERE.parent.parent / "tests" / "data"
    note, key, iv = b"the meeting is moved to friday, bring the blue folder and tell nobody", b"cfb1-heron-key!!", bytes.fromhex("9a0f3c11d27e45b8a6c1e0f27b3d5c48")
    secret = base64.b64encode(iv + c.cfb1_encrypt(c.AES(key), iv, note))                             # rx-15
    (out / "hidden_cfb1.bin").write_bytes(b"\0\0\0\0".join([b"Usage: tool [options]", secret, key, b"Error: cannot open file %s", b"done"]) + bytes(8))
    sve = [0x2518e3e0, 0xa40a4021, 0x04804441, 0xe40a4001, 0x0431e3ea, 0xd65f03c0]                    # rx-17: ptrue, ld1b, mla, st1b, incb, ret
    (out / "sve_demo").write_bytes(builders.build_elf(machine=183, interp=None, needed=(), imports=(), exports=[("sve_loop", 0)],
                                                       text=b"".join(w.to_bytes(4, "little") for w in sve), dynamic=False, pie_flag=False))
    code = bytes.fromhex("31c0 66480f38f6ca f3480f38f6ca 0f92c0 8fe87ca2c120 660f7ec0 c3".replace(" ", ""))   # rx-18: adcx, adox, setc, vpcmov
    (out / "adx_xop.exe").write_bytes(builders.build_pe(bits=64, sections=[{"name": ".text", "data": code.ljust(0x200, b"\xcc"), "chars": 0x60000020}], entry=0x1000))
    for name, to in (("rx19/mips32-musl-stripped", "musl_mips_stripped"), ("rx20/inno-password.exe", "inno_locked.exe"),
                     ("rx21/attrs-opt.dll", "attrs.dll"), ("rx22/upx402-lzma-lib32.so", "upx_lib32.so")):
        shutil.copyfile(tests / name, out / to)
    shutil.copyfile(HERE / "ppmd_program.zip", out / "ppmd.zip")         # rx-20: hello_puzzle.bin packed by 7-Zip 16.02 in the VM (7z a -tzip -mm=PPMd)
    (out / "inno_password.txt").write_text("rx20-lab-password\n", encoding="utf-8", newline="\n")
    source = ("def f(a, b=1, c=None):\n    try:\n        a = b\n    finally:\n        try:\n            raise KeyError(2)\n"        # rx-23: a finally part
              "        except KeyError:\n            c = a\n    return c\n")                                                  # with a try of its own
    code = compile(source, "finally_demo.py", "exec")                                                  # made in memory: no source file is written
    (out / "finally_demo.pyc").write_bytes(importlib.util.MAGIC_NUMBER + bytes(12) + marshal.dumps(code))
    root = out / "linux_copy2"                                                                         # vx-13, vx-14, vx-15
    for name, text in LINUX.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8", newline="\n")
    weak = (tests / "vx15" / "keys.txt").read_text(encoding="utf-8").splitlines()[0]
    (root / "etc/ssh/ssh_host_rsa_key.pub").write_text(weak + "\n", encoding="utf-8", newline="\n")
    for kind, ident, fixture, commit in (("app", "org.test.Hello", "hello-stable.deploy", "1" * 64), ("app", "org.test.Old", "old-eol.deploy", "2" * 64),
                                         ("runtime", "org.test.Platform", "platform.deploy", "b" * 64)):
        place = root / "var/lib/flatpak" / kind / ident / "x86_64" / "stable" / commit
        place.mkdir(parents=True)
        shutil.copyfile(tests / "vx14" / fixture, place / "deploy")
        (place.parent / "active").write_text(commit + "\n", encoding="utf-8", newline="\n")
    for name, to in (("rx28/xlm-biff5.xls", "xlm_excel95.xls"), ("rx29/aes128cbc-keycode-O2", "aes_key_by_code"), ("rx31/arm64-xor-O2", "arm64_xor_loop")):   # tour-3
        shutil.copyfile(tests / name, out / to)
    root = out / "linux_copy3"                                                                         # vx-19: weak Debian TLS and OpenVPN keys
    for rel, name in (("etc/ssl/private/server.key", "bad_rsa.key"), ("etc/openvpn/static.key", "bad.key"), ("etc/nginx/site.crt", "good_x509.pem")):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(tests / "vx19" / name, root / rel)
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8", newline="\n")


def more(out: Path) -> None:
    """Files of the tour steps added on 2026-12-21 (run 5 features). Our own harmless files, most of them copied from the tests."""
    import base64
    import zipfile as zf
    sys.path.insert(0, str(HERE.parent.parent))
    from forensicsre.engines import ciphers as c
    tests = HERE.parent.parent / "tests" / "data"
    note, key, iv = b"the meeting is moved to friday, bring the blue folder and tell nobody", b"falcon-demo-key!", bytes.fromhex("01e37a9b5cd2448fb06e1d77c985a2f3")
    padded = note + bytes([16 - len(note) % 16]) * (16 - len(note) % 16)
    secret = base64.b64encode(c.cbc_encrypt(c.AES(key), iv, padded))
    (out / "hidden_aes.bin").write_bytes(b"\0\0\0\0".join([b"Usage: tool [options]", secret, key, base64.b64encode(iv), b"Error: cannot open file %s", b"done"]) + bytes(8))
    for name, to in (("risc/arm", "calc_arm"), ("risc/mips", "calc_mips"), ("dotnet_source/state-roslyn-debug.bin", "async_demo.bin")):
        shutil.copyfile(tests / name, out / to)
    with zf.ZipFile(tests / "python_code" / "samples.zip") as z:
        (out / "sample-3.12.pyc").write_bytes(z.read("sample-3.12.pyc"))
    with zf.ZipFile(tests / "android_set" / "samples.zip") as z:
        (out / "lantern.apk").write_bytes(z.read("whole.apk"))


def locked_zip(out: Path, password: bytes = b"tour-password-2026") -> None:
    """A ZIP with the classic PKWARE password method (lab only, to make a test file) holding our own harmless hello_puzzle.bin."""
    import struct
    import zlib
    keys = [0x12345678, 0x23456789, 0x34567890]

    def step(c):
        keys[0] = ~zlib.crc32(bytes([c]), ~keys[0] & 0xFFFFFFFF) & 0xFFFFFFFF
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = ~zlib.crc32(bytes([keys[1] >> 24]), ~keys[2] & 0xFFFFFFFF) & 0xFFFFFFFF
    for c in password:
        step(c)
    data = (HERE / "hello_puzzle.bin").read_bytes()
    crc = zlib.crc32(data)
    plain, sealed = bytes(range(7, 18)) + bytes([crc >> 24]) + data, bytearray()
    for c in plain:
        t = keys[2] | 2
        sealed.append(c ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        step(c)
    name = b"hello_puzzle.bin"
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 0, 0, 0x5994, crc, len(sealed), len(data), len(name), 0) + name + sealed
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 0, 0, 0x5994, crc, len(sealed), len(data), len(name), 0, 0, 0, 0, 0, 0) + name
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0)
    (out / "locked_program.zip").write_bytes(local + central + end)
    (out / "zip_password.txt").write_text(password.decode() + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
