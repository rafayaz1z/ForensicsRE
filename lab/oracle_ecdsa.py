"""LAB ONLY (G3, re-21, in the VM): our elliptic curve check against openssl.   python3 lab/oracle_ecdsa.py FOLDER"""
import random
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import ecdsa  # noqa: E402

box = Path(sys.argv[1])
box.mkdir(parents=True, exist_ok=True)
rng, same, total = random.Random(21), 0, 0
run = lambda *a: subprocess.run(["openssl", *a], capture_output=True)  # noqa: E731
for curve, oid in (("prime256v1", "2a8648ce3d030107"), ("secp384r1", "2b81040022"), ("secp521r1", "2b81040023")):
    for n in range(4):
        pem = box / f"{curve}-{n}.pem"
        if not pem.exists():
            run("ecparam", "-name", curve, "-genkey", "-noout", "-out", str(pem))
        run("pkey", "-in", str(pem), "-pubout", "-out", f"{pem}.pub")
        text = run("ec", "-in", str(pem), "-noout", "-text").stdout.decode()
        point = bytes.fromhex(re.sub(r"[\s:]", "", text.split("pub:")[1].split("ASN1")[0]))
        key = ecdsa.key(bytes.fromhex(oid), point)
        for name in ("sha1", "sha256", "sha384", "sha512"):
            message = rng.randbytes(rng.randrange(1, 300))
            (box / "m").write_bytes(message)
            run("dgst", f"-{name}", "-sign", str(pem), "-out", str(box / "s"), str(box / "m"))
            good = (box / "s").read_bytes()
            for turn in range(6):
                sig, msg = bytearray(good), bytearray(message)
                if turn in (1, 2, 3):
                    sig[rng.randrange(len(sig))] ^= 1 << rng.randrange(8)
                if turn == 4:
                    msg[rng.randrange(len(msg))] ^= 1
                if turn == 5:
                    sig = sig[:-1]
                (box / "s2").write_bytes(sig)
                (box / "m2").write_bytes(msg)
                theirs = run("dgst", f"-{name}", "-verify", f"{pem}.pub", "-signature", str(box / "s2"), str(box / "m2")).returncode == 0
                ours = ecdsa.verify(key, name, bytes(sig), bytes(msg))
                total += 1
                same += ours == theirs
                if ours != theirs:
                    print("DIFFERENT", curve, name, turn, "ours", ours, "openssl", theirs, bytes(sig).hex())
                if turn == 0 and not ours:
                    print("good one refused", curve, name)
print(f"{same} of {total} answers equal")
