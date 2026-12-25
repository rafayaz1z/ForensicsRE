"""LAB ONLY (G3, re-12): our reading of time stamps and roots for a sample of ordinary signed programs, then compared with Windows.
    py -3.14 lab/oracle_stamps.py ours OUT.json COUNT SEED LIST.jsonl [LIST.jsonl ...]
    powershell -NoProfile -ExecutionPolicy Bypass -File lab\\oracle_stamps.ps1 OUT.json WIN.json
    py -3.14 lab/oracle_stamps.py compare OUT.json WIN.json"""
import json
import random
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import certchain, pe, stamps  # noqa: E402

STORE = None


def one(path):
    global STORE
    STORE = STORE or stamps.from_this_computer()
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    parsed = pe.parse(data)
    if not (parsed.get("certificate") or {}).get("structure_valid"):
        return None
    res = stamps.attach(data, parsed, certchain.read(data, parsed), STORE)
    if not res.get("ok"):
        return {"path": path, "unread": res.get("error")}
    s = res["timestamp"]
    return {"path": path, **{k: s[k] for k in ("kind", "time", "ok", "by", "problem", "wrong", "root")}, "signer_root": res["root"] and res["root"]["subject"],
            "broken": certchain.state(res)["broken"], "expired": bool(res["expired_now"]), "title": certchain.finding(res)["title"]}


def main():
    if sys.argv[1] == "ours":
        paths = []
        for name in sys.argv[5:]:
            rows = [json.loads(line) for line in open(name, encoding="utf-8")]
            paths += [r["path"] for r in rows if "path" in r and r.get("size", 1 << 30) < 8 << 20]
        random.Random(int(sys.argv[4])).shuffle(paths)
        out = []
        with ProcessPoolExecutor(5) as pool:
            for at in range(0, len(paths), 400):
                out += [r for r in pool.map(one, paths[at:at + 400], chunksize=20) if r]
                if len(out) >= int(sys.argv[3]):
                    break
        Path(sys.argv[2]).write_text(json.dumps(out[:int(sys.argv[3])]), encoding="utf-8")
        print(len(out), "signed programs read")
        return
    ours = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    windows = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8-sig"))
    theirs = {w["path"]: w for w in windows["files"]}
    print("not read by us:", sum("unread" in o for o in ours))
    rows = [(o, theirs[o["path"]]) for o in ours if "unread" not in o]
    print("kinds:", dict(Counter(str(o["kind"]) for o, _ in rows)))
    print("name of the stamping certificate equal:", sum(o["by"] == w["stamper"] for o, w in rows), "of", len(rows))
    print("Windows status, our stamp ok, our root found:", {str(k): n for k, n in Counter((w["status"], o["ok"], bool(o["signer_root"])) for o, w in rows).most_common()})
    for o, w in rows:
        if o["by"] != w["stamper"] or o["wrong"] or (w["status"] == "Valid" and o["broken"]):
            print("  LOOK", w["status"], "| Windows:", w["stamper"], "| ours:", o["by"], o["kind"], o["problem"], "broken" if o["broken"] else "", o["path"])


if __name__ == "__main__":
    main()
