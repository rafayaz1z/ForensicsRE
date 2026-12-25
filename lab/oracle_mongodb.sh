#!/bin/bash
# LAB ONLY (reva-more-10, Ubuntu VM): our MongoDB questions against official mongod 8.0.4, 4.0.28 and 3.4.24 (lab/get_lab_targets_more10.py), on 127.0.0.1 only,
# each without and with --auth (no user made). Judge: nmap -sV and its script mongodb-info. Raw answers go to OUT/answers.json for the tests.
#    bash lab/oracle_mongodb.sh TARGETS-FOLDER OUT [VERSION-FOLDERS...]
T=$1; OUT=$2; shift 2; LIST=${*:-mongodb-linux-x86_64-ubuntu2404-8.0.4 mongodb-linux-x86_64-4.0.28 mongodb-linux-x86_64-3.4.24}; HERE=$(cd "$(dirname "$0")/.." && pwd); mkdir -p "$OUT"
n=0
for v in $LIST; do for auth in "" "--auth"; do
  n=$((n + 1)); port=$((27100 + n)); mkdir -p "$OUT/db$n"
  store=""; case $v in *3.4.*) store="--storageEngine mmapv1 --smallfiles --nopreallocj";; esac      # WiredTiger of 3.4 stops on this kernel
  "$T/$v/bin/mongod" --bind_ip 127.0.0.1 --port $port --dbpath "$OUT/db$n" $auth $store > "$OUT/mongod$n.log" 2>&1 & pid=$!; sleep 6
  if [ -n "$auth" ]; then   # one user, so that the localhost exception (open until the first user exists) no longer applies; its password is random and never shown
    (cd "$HERE" && python3 -I -c "
import os, socket, sys
sys.path.insert(0, '.')
from forensicsre.engines.scan import mongoask
with mongoask._Link('127.0.0.1', $port, 3) as link:
    print('user made:', link.talk({'createUser': 'labuser', 'pwd': os.urandom(12).hex(), 'roles': []}).get('ok'))")
  fi
  echo "== $v ${auth:-without --auth} port $port"
  (cd "$HERE" && python3 -I - $port "$OUT/answers.json" "$v${auth}" <<'P'
import json, os, socket, sys
sys.path.insert(0, ".")
from forensicsre.engines.scan import defaults, mongoask, services
port, keep, name = int(sys.argv[1]), sys.argv[2], sys.argv[3]
row = services.look("127.0.0.1", port, 3.0)
print("ours:", row["service"], "|", row["product"], "|", row["version"], "|", row["extra"], "|", row["asked"])
print("login check:", defaults.read({"address": "127.0.0.1", "port": port, "service": "mongodb"}, 3.0, 0.0))
raw = {}
with socket.create_connection(("127.0.0.1", port), 3) as link:
    def get(msg):
        link.sendall(msg); got = b""
        while len(got) < 4 or len(got) < int.from_bytes(got[:4], "little"):
            got += link.recv(65536)
        return got
    raw["isMaster"] = get(mongoask.query({"isMaster": 1}, 7)).hex()
    new = mongoask.reply(bytes.fromhex(raw["isMaster"]))["maxWireVersion"] >= 6
    for doc in ({"buildInfo": 1}, {"listDatabases": 1, "nameOnly": True}):
        raw[next(iter(doc))] = get(mongoask.message(doc, 8) if new else mongoask.query(doc, 8)).hex()
old = json.load(open(keep)) if os.path.exists(keep) else {}
old[name] = raw
json.dump(old, open(keep, "w"), indent=1)
P
  )
  nmap -sV -Pn -p $port --script mongodb-info 127.0.0.1 2>&1 | grep -E "^$port|version|Version|maxWire|ok:" | head -6
  kill $pid; wait $pid
done; done
