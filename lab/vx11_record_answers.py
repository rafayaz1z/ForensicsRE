"""vx-11 (lab only): records encrypted answers of our own snmpd (lab/vx11_snmpd.sh) for tests/data/snmpv3-priv.json.
Usage: py -3.14 lab/vx11_record_answers.py ADDRESS PORT   (made-up test passwords of vx11_snmpd.sh)"""
import json, sys
sys.path.insert(0, ".")
from forensicsre.engines.scan import snmpask
real, rows = snmpask._send, []
def keep(address, port, question, seconds):
    answer = real(address, port, question, seconds)
    keep.last = answer
    return answer
snmpask._send = keep
for name, auth, privacy in (("fretestdes", "SHA", "DES"), ("fretestmd5", "MD5", "DES"), ("fretestaes", "SHA", "AES"), ("fretestaes192", "SHA", "AES-192"), ("fretestaes256", "SHA-256", "AES-256"), ("fretestaes256b", "SHA-512", "AES-256")):
    got = snmpask.user(sys.argv[1], int(sys.argv[2]), name, "vx11-auth-pass", auth, 2, privacy, "vx11-priv-pass")
    rows.append({"user": name, "auth": auth, "privacy": privacy, "answer": keep.last.hex(), "place": got["system"]["place"]})
    print(name, got["state"], got["system"]["place"])
open("tests/data/snmpv3-priv.json", "w", encoding="utf-8", newline="\n").write(json.dumps({"made_by": "lab/vx11_record_answers.py against net-snmp 5.9.4.pre2 snmpd, 2026-12-21", "auth_password": "vx11-auth-pass", "privacy_password": "vx11-priv-pass", "rows": rows}, indent=1) + "\n")
