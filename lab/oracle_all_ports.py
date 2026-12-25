"""LAB ONLY (vx-02): all 65,535 ports of one computer of our own lab with our port search; the list is compared with nmap -sT -p- by hand.
   py -3.14 lab/oracle_all_ports.py ADDRESS [PORTS PER SECOND]"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import discover  # noqa: E402

rate = float(sys.argv[2]) if len(sys.argv) > 2 else 100.0
start = time.monotonic()
row = discover.ports(discover.Scope([sys.argv[1]]), list(range(1, 65536)), discover.Pace(rate))[sys.argv[1]]
print(f"{rate:.0f} per second, {time.monotonic() - start:.0f} seconds, closed {row['closed']}, no answer {row['no answer'][:20]}, other {row['other']}")
print(len(row["open"]), "open:", ",".join(map(str, row["open"])))
