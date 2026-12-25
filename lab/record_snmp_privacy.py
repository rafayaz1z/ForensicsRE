"""LAB ONLY (vx-17): records real encrypted SNMP version 3 answers from another program (net-snmp snmpd or the pysnmp agent)
for tests/data/vx17/answers.json. Each record keeps the engine id and the raw encrypted answer; the test decrypts it with our code.
    python3 lab/record_snmp_privacy.py PORT USER AUTH PRIVACY MADE_BY >> list.jsonl"""
import json
import sys

sys.path.insert(0, ".")
from forensicsre.engines.scan import snmpask  # noqa: E402

port, name, auth, privacy, made_by = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
seen, real = [], snmpask._send


def keep(address, p, question, seconds):
    raw = real(address, p, question, seconds)
    seen.append(raw)
    return raw


snmpask._send = keep
result = snmpask.user("127.0.0.1", port, name, "authpass123", auth, 2, privacy, "privpass123")
engine = snmpask._open(seen[0])[0]
print(json.dumps({"made_by": made_by, "user": name, "auth": auth, "privacy": privacy, "engine": engine.hex(),
                  "answer": seen[1].hex(), "description": result["system"]["description"]}))
