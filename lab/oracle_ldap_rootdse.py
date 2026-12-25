"""LAB ONLY (vx-16): our LDAP root entry against nmap's ldap-rootdse on the same server.
    python3 lab/oracle_ldap_rootdse.py HOST PORT NMAP-OUTPUT.txt"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import moreask, services  # noqa: E402

facts = moreask.read_ldap(services._ask(sys.argv[1], int(sys.argv[2]), moreask.LDAP_QUESTION, 3))["ldap"]
theirs = {}
for line in Path(sys.argv[3]).read_text().splitlines():
    m = re.match(r"\|_?\s+(\w+): (.*)$", line)
    if m:
        theirs.setdefault(m[1], []).append(m[2].strip())
pairs = {"namingContexts": "naming", "supportedLDAPVersion": "versions", "supportedSASLMechanisms": "sasl", "supportedExtension": "extensions", "supportedControl": "controls"}
equal = 0
for name, key in pairs.items():
    same = theirs.get(name, []) == facts[key]
    equal += same
    print(f"{'equal    ' if same else 'DIFFERENT'} {name}: nmap {len(theirs.get(name, []))} values, ours {len(facts[key])}")
print(f"{equal} of {len(pairs)} attributes equal, values and order; nmap also shows: {sorted(set(theirs) - set(pairs))}")
print("ours in addition: StartTLS offered:", facts["starttls"], "; weak SASL:", facts["weak_sasl"])
