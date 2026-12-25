"""LAB ONLY (Ubuntu VM, rx-10): native methods of real apps compared with dexdump, names in their libraries with readelf, lists for RegisterNatives with the pointers readelf shows.
   python3 lab/oracle_android_native.py APP.apk ..."""
import io
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forensicsre.engines.binary import android_set, apksig, dex, elf  # noqa: E402


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace").stdout


for path in map(Path, sys.argv[1:]):
    data, counts = path.read_bytes(), {}
    for _, d in dex.open_file(data)["files"]:
        c = {}
        list(dex.listing(d, c))
        counts.setdefault("n", []).extend(c.get("native_parts", []))
    natives, theirs, limit = set(counts["n"]), set(), False
    fits = 0
    with tempfile.TemporaryDirectory() as t, zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in z.namelist():
            if re.fullmatch(r"classes\d*\.dex", n):
                p = Path(t) / n
                p.write_bytes(z.read(n))
                text = run("dexdump", str(p))
                for m in re.finditer(r"\(in (L[^\n]+;)\)\n\s+name\s+: '([^'\n]+)'\n\s+type\s+: '([^'\n]+)'\n\s+access\s+: 0x[0-9a-f]+ \(([^)]*)\)", text):
                    if "NATIVE" in m[4].split():
                        theirs.add((m[1], m[2], m[3]))
        same = other = lists = points = 0
        exports, tables = {}, {}
        libs = android_set.read(data)["pieces"][0]["libraries"]
        for x in libs:
            p = Path(t) / "lib.so"
            p.write_bytes(z.read(x["path"]))
            blob = p.read_bytes()
            e = elf.parse(blob)
            mine = {s["name"] for s in e["exports"] if s["name"].startswith("Java_")}
            want = set(re.findall(r"\s(Java_\w+)$", "\n".join(s for s in run("readelf", "-W", "--dyn-syms", str(p)).splitlines() if " UND " not in s), re.M))
            same, other = same + (mine == want), other + (mine != want)
            if mine != want:
                print("DIFFERENT", x["path"], sorted(mine ^ want)[:3])
            rows = android_set.registered(blob, e)
            lists += len(rows)
            points += sum(any(s["executable"] and s["vaddr"] <= (a & ~1) < s["vaddr"] + s["filesz"] for s in e["segments"]) for _, _, a in rows)
            exports.setdefault(x["abi"], {})[x["path"]] = {s["name"] for s in e["exports"]}
            tables.setdefault(x["abi"], {})[x["path"]] = rows
        result = {a: {k: len(v) for k, v in android_set.matches(sorted(natives), exports[a], tables[a]).items()} for a in exports}
    print(f"{path.name}: native methods {len(natives)}, dexdump {len(theirs)}, {'the same' if natives == theirs else 'DIFFERENT ' + str(sorted(natives ^ theirs)[:3])}; "
          f"libraries: Java names as readelf {same} of {same + other}; list entries {lists}, pointing into code {points}; {result}; signature {apksig.finding(apksig.read(data))['title']}; "
          f"apksigner {'Verifies' if subprocess.run(['apksigner', 'verify', str(path)], capture_output=True).returncode == 0 else 'DOES NOT VERIFY'}")
