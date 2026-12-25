"""LAB ONLY (va-02, in the VM): our service check against nmap -sV on the same ports.   python3 lab/oracle_services.py SCAN.xml"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import nmap, services  # noqa: E402

host = nmap.read(Path(sys.argv[1]).read_bytes()).hosts[0]
theirs = {p.number: (p.service, p.product, p.version, p.extra) for p in host.ports}
ports = [int(p) for p in sys.argv[2].split(",")] if len(sys.argv) > 2 else sorted(theirs) + [int(n[0]) for n in host.not_open]
for row in services.scan(host.address, ports):
    n = theirs.get(row["port"])
    print(row["port"], row["state"], "| ours:", row["service"], "|", row["product"], "|", row["version"], "|", row["extra"], "|", row["tls"], "| nmap:", n)
