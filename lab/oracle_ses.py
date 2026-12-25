"""LAB ONLY (reva-final-03, G63), in the Ubuntu VM: PKWARE's strong encryption (ZIP) with every cipher.
    python3 lab/oracle_ses.py WORKDIR
No program in the lab makes such files, so they are made by tests/ses_zip.py after PKWARE's description (APPNOTE.TXT), with OpenSSL's ciphers, not ours.
Answer key 1: 7-Zip opens the AES files of this maker, so the container and the keys are right. Answer key 2: OpenSSL locked every file; ours must give back the original."""
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import ses_zip  # noqa: E402
from forensicsre.engines.binary import locked  # noqa: E402

NAMES = {"DES": "des-cbc", "3DES-168": "des-ede3-cbc", "3DES-112": "des-ede-cbc", "RC2-40": "rc2-cbc", "RC2-64": "rc2-cbc", "RC2-128": "rc2-cbc", "RC4-40": "rc4", "RC4-128": "rc4",
         "AES-128": "aes-128-cbc", "AES-192": "aes-192-cbc", "AES-256": "aes-256-cbc"}


def openssl(name, key, iv, data):
    extra = {"RC2-40": ["rc2-40-cbc"], "RC2-64": ["rc2-64-cbc"], "RC4-40": ["rc4-40"]}.get(name, [NAMES[name]])
    done = subprocess.run(["openssl", "enc", "-e", "-" + extra[0], "-provider", "legacy", "-provider", "default", "-nopad", "-K", key.hex(), *(["-iv", iv.hex()] if iv else [])], input=data, capture_output=True)
    if done.returncode:
        raise SystemExit(f"openssl {name}: {done.stderr.decode()[:300]}")
    return done.stdout


work = Path(sys.argv[1])
work.mkdir(parents=True, exist_ok=True)
r = random.Random(3)
total = good = seven = seven_good = 0
for name in ses_zip.ALGORITHMS:
    for triple in (False, True):
        for size in (0, 1, 7, 8, 15, 16, 17, 100, 4097, 70000):
            plain = bytes(r.randrange(65, 91) for _ in range(size))
            password = r.choice([b"tr0ub4dor", b"x", "p\u00e4ss".encode("cp437"), b"a long password with spaces"])
            file = work / f"{name}{'-3' if triple else ''}-{size}.zip"
            file.write_bytes(ses_zip.archive([("stored.txt", plain, False), ("packed.txt", plain, True)], name, password, openssl, r.randbytes(64), triple))
            data, at = file.read_bytes(), 0
            import zipfile, zlib, struct
            for info in zipfile.ZipFile(file).infolist():
                n, m = struct.unpack_from("<HH", data, info.header_offset + 26)
                raw = data[info.header_offset + 30 + n + m:][:info.compress_size]
                total += 1
                try:
                    text = password.decode("cp437")
                    got, method, _ = next(locked.strong_zip(raw, info.compress_type, info.CRC, info.file_size, locked.Secrets([text])))
                    if method == 8:
                        got = zlib.decompressobj(-15).decompress(got)
                    good += got == plain
                    if got != plain:
                        print("DIFFERENT", file.name, info.filename)
                except Exception as exc:  # noqa: BLE001
                    print("NOT OPENED", file.name, info.filename, type(exc).__name__, exc)
                if name.startswith("AES") and not triple and password.isascii():
                    seven += 1
                    out = subprocess.run(["7z", "e", "-so", f"-p{password.decode()}", str(file), info.filename], capture_output=True)
                    seven_good += out.returncode == 0 and out.stdout == plain
print(f"ours: {good} of {total} files equal to the original; 7-Zip opens the AES files of the same maker: {seven_good} of {seven}")
