"""LAB ONLY (reva-more-07, G71): our DESX (engines/ciphers.py) against OpenSSL's DESX-CBC (legacy provider). python3 -I lab/oracle_desx.py COUNT
OpenSSL keeps the key parts in the order DES key, XOR key in, XOR key out: our order 1. Order 0 (IETF draft) is the same cipher with the parts moved."""
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines import ciphers  # noqa: E402

r, same, n = random.Random(7), 0, int(sys.argv[1])
for i in range(n):
    key, iv, data = r.randbytes(24), r.randbytes(8), r.randbytes(8 * r.randrange(1, 200))
    theirs = subprocess.run(["openssl", "enc", "-desx-cbc", "-provider", "legacy", "-provider", "default", "-nopad", "-K", key.hex(), "-iv", iv.hex()],
                            input=data, capture_output=True, check=True).stdout
    ours1 = ciphers.cbc_encrypt(ciphers.DESX(key, 1), iv, data)
    ours0 = ciphers.cbc_encrypt(ciphers.DESX(key[8:16] + key[:8] + key[16:], 0), iv, data)
    back = ciphers.cbc_decrypt(ciphers.DESX(key, 1), iv, theirs)
    ok = theirs == ours1 == ours0 and back == data
    same += ok
    if not ok:
        print("DIFFERENT", i, key.hex(), iv.hex(), len(data))
print(f"DESX-CBC the same as OpenSSL: {same} of {n}")
print(subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip())
