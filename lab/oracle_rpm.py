"""LAB ONLY (va-22): our order of RPM versions against rpm's own rpm.vercmp, in the official Fedora image unpacked in the lab VM.   python3 lab/oracle_rpm.py ~/va22/fedora"""
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import rpmlists  # noqa: E402

rng = random.Random(22)
PIECES = ["1", "2", "10", "01", "0", "a", "rc", "el9", "fc43", ".", ".", "_", "+", "~", "^", "~rc1", "^git", "p1"]
words = sorted({"1" + "".join(rng.choice(PIECES) for _ in range(rng.randint(0, 5))) for _ in range(300)} | {w for l in open(Path(sys.argv[1] + ".rpmqa")) for w in l.split("|")[2:4]})
pairs = [(rng.choice(words), rng.choice(words)) for _ in range(20000)]
lua = "for a, b in io.read('a'):gmatch('([^ %c]+) ([^ %c]+)') do print(rpm.vercmp(a, b) .. ' ') end"
run = subprocess.run(["sudo", "chroot", sys.argv[1], "rpm", "--eval", "%{lua:" + lua + "}"], input="\n".join(f"{a} {b}" for a, b in pairs), capture_output=True, text=True)
theirs = [int(x) for x in run.stdout.split()]
print(len(theirs), "answers", run.stderr[:300])
if len(theirs) != len(pairs):
    sys.exit("rpm did not answer every pair; nothing was compared")
bad = [(p, rpmlists.compare(*p), t) for p, t in zip(pairs, theirs) if rpmlists.compare(*p) != t]
print(len(pairs), "pairs, different:", len(bad), bad[:8])
