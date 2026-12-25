"""LAB ONLY (va-16): our port search against nmap -sT, on this computer (run in the lab VM).   python3 lab/oracle_ports.py ADDRESS FIRST LAST"""
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import discover, nmap, services  # noqa: E402

address, first, last = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
services.allowed(address)
start = time.monotonic()
ours = discover.ports(discover.Scope([address]), list(range(first, last + 1)), discover.Pace(1000))[address]
took = time.monotonic() - start
out = Path("/tmp/va16.xml")
subprocess.run(["nmap", *(["-6"] if ":" in address else []), "-sT", "-Pn", "-n", "-p", f"{first}-{last}", "-oX", str(out), address], check=True, stdout=subprocess.DEVNULL)
theirs = sorted(p.number if hasattr(p, "number") else int(p.port) for h in nmap.read(out.read_bytes()).hosts for p in h.ports if p.state == "open" and p.protocol == "tcp")
print(address, "ports", last - first + 1, "ours", ours["open"], "closed", ours["closed"], "no answer", len(ours["no answer"]), f"{took:.1f} s; nmap", theirs, "EQUAL" if theirs == ours["open"] else "DIFFERENT")
