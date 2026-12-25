"""LAB ONLY (va-21): our npm and Ruby version order against node's semver module and Ruby's Gem::Version (in the lab VM).   python3 lab/oracle_versions.py"""
import itertools
import json
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import secondlists as s  # noqa: E402

rng = random.Random(21)
TAGS = ["", "", "-alpha", "-alpha.1", "-alpha.beta", "-beta", "-beta.2", "-beta.11", "-rc.1", "-0", "-1a", "+build"]
npm = list({f"{rng.choice([0, 1, 2, 10])}.{rng.choice([0, 1, 9, 11])}.{rng.choice([0, 3, 20])}{rng.choice(TAGS)}" for _ in range(400)})[:120]
gem = list({".".join(str(rng.choice([0, 0, 1, 2, 10])) for _ in range(rng.randint(1, 4))) + rng.choice(["", "", ".a", ".b1", ".pre", ".pre.1", ".rc1", ".rc.2", "-java", ".0.b"]) for _ in range(400)})[:120]
for name, versions, key, command in (
        ("npm", npm, s.semver, ["node", "-e", "const s=require('/usr/share/nodejs/semver');const p=JSON.parse(require('fs').readFileSync(0));console.log(JSON.stringify(p.map(([a,b])=>s.compare(a,b))))"]),
        ("gem", gem, s.gem, ["ruby", "-rjson", "-e", "puts JSON.generate(JSON.parse(STDIN.read).map{|a,b| Gem::Version.new(a) <=> Gem::Version.new(b)})"])):
    pairs = list(itertools.product(versions, versions))
    theirs = json.loads(subprocess.run(command, input=json.dumps(pairs), capture_output=True, text=True, check=True).stdout)
    ours = [(key(a) > key(b)) - (key(a) < key(b)) for a, b in pairs]
    bad = [(p, o, t) for p, o, t in zip(pairs, ours, theirs) if o != t]
    print(name, len(pairs), "pairs, different:", len(bad), bad[:6])
