"""LAB ONLY (vx-03): the guess for computers of our own lab, next to what nmap -O says.   sudo python3 lab/oracle_os_guess.py ADDRESS ...   (no sudo: without raw packets)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre import scanner  # noqa: E402
from forensicsre.engines.scan import discover  # noqa: E402

raw = None
if sys.platform.startswith("linux"):
    import os
    if os.geteuid() == 0:
        from forensicsre.platform.linux import syn as raw
for address in sys.argv[1:]:
    scope, pace = discover.Scope([address]), discover.Pace(200)
    rows = discover.names(scope, discover.ports(scope, discover.USUAL, pace), pace)
    for label, use in (("everything", rows), ("without any greeting", [{"port": r["port"], "state": r["state"]} for r in rows])):
        got = scanner.os_signs(address, use, 2.0, raw)
        print(address, label, "| ping", got["ping"], "| connection", got["connection"], "| packets", got["packets"])
        print("   ", "\n    ".join(got["lines"]))
