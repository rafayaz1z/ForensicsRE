"""LAB ONLY (vx-17): our 3DES-EDE in CBC (as SNMP's 3DES privacy uses it) against OpenSSL des-ede3-cbc, on random keys and texts.
    python3 lab/oracle_snmp_privacy.py N   (Ubuntu VM: openssl on the PATH)"""
import os
import subprocess
import sys

sys.path.insert(0, ".")
from forensicsre.engines.ciphers import DES, cbc_decrypt, cbc_encrypt  # noqa: E402

same = 0
n = int(sys.argv[1])
for i in range(n):
    key, iv, text = os.urandom(24), os.urandom(8), os.urandom(8 * (1 + i % 40))
    theirs = subprocess.run(["openssl", "enc", "-des-ede3-cbc", "-nopad", "-K", key.hex(), "-iv", iv.hex()], input=text, capture_output=True, check=True).stdout
    ours = cbc_encrypt(DES(key), iv, text)
    same += ours == theirs and cbc_decrypt(DES(key), iv, theirs) == text
print(f"3DES-EDE-CBC: {same} of {n} equal with OpenSSL ({subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip()})")
