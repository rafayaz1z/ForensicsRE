"""LAB ONLY (va-14): Nmap files of scans that were really stopped, against the text output of a full scan.    python3 lab/oracle_scan_files.py FULL.nmap STOPPED.xml...
Also cuts and damages the last file at many places: no host, port, program or id may appear that the whole file does not hold."""
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import nmap  # noqa: E402


def facts(scan):
    # a port whose service was cut off has empty fields: missing, not wrong; so every field that is filled counts for itself
    return {(h.address, p.number, kind, value) for h in scan.hosts for p in h.ports for kind, value in (("port", "open"), ("service", p.service), ("product", p.product), ("version", p.version)) if value} | {(h.address, p.number, e.id) for h in scan.hosts for p in h.ports for e in p.cves + p.exploits + p.others}


full = {}
for part in Path(sys.argv[1]).read_text().split("Nmap scan report for ")[1:]:
    address = re.search(r"\d+\.\d+\.\d+\.\d+", part.splitlines()[0])[0]
    full[address] = sorted(int(n) for n in re.findall(r"^(\d+)/tcp\s+open", part, re.M))
for name in sys.argv[2:]:
    data = Path(name).read_bytes()
    scan = nmap.read(data)
    print(f"{Path(name).name}: {len(data)} bytes, ends with </nmaprun>: {data.rstrip().endswith(b'</nmaprun>')}; hosts read {len(scan.hosts)}; their open ports equal to the full scan: "
          f"{sum(sorted(p.number for p in h.ports) == full[h.address] for h in scan.hosts)} of {len(scan.hosts)}; notes {scan.notes}")
truth, rng, wrong, kept = facts(nmap.read(data)), random.Random(1), 0, []
for _ in range(1500):
    cut = rng.randrange(data.index(b">", data.index(b"<nmaprun")) + 1, len(data))          # inside the first element nothing is readable yet
    found = facts(nmap.read(data[:cut]))
    wrong += not found <= truth
    kept.append(len(found))
print(f"1500 cuts of {Path(name).name}: {wrong} with something the whole file does not hold; facts {min(kept)} to {max(kept)} of {len(truth)}")
