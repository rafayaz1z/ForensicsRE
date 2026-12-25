"""LAB ONLY (va-18): what the local checks say. On the lab VM itself (folder /), and on the copy made over SSH:   python3 lab/oracle_login.py SYSTEM OUT.json [LOGIN-STEM]"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import benchmark, installed, morepackages, remote, settings  # noqa: E402

base, more = Path(sys.argv[1]), {}
if len(sys.argv) > 3:
    text = remote.sections(Path(sys.argv[3] + "-read.txt").read_text(encoding="utf-8"))
    rows = {"/" + k: 0 for k in ()}
    import types
    for line in text["rights"].splitlines():
        mode, uid, gid, name = line.split(" ", 3)
        rows[name] = types.SimpleNamespace(st_mode=int(mode, 16), st_uid=int(uid), st_gid=int(gid))

    def lstat(path):
        name = "/" + Path(path).relative_to(base).as_posix()
        if name not in rows:
            raise FileNotFoundError(name)
        return rows[name]
    more = {"lstat": lstat}
status = (base / "var/lib/dpkg/status").read_bytes()
out = {"ssh": settings.check_ssh(base)[0], "files": settings.check_files(base, **more)[0], "accounts": settings.check_accounts(base)[0], "kernel": benchmark.check_kernel(base)[0], "texts": benchmark.check_texts(base)[0],
       "passwords": benchmark.check_passwords(base)[0], "groups": benchmark.check_groups(base)[0], "dpkg": hashlib.sha256(status).hexdigest(), "packages": len(installed.read_status(status.decode("utf-8", "replace"))),
       "python": sorted((p["name"], p["version"], p["where"]) for p in morepackages.python(base)[0]), "snaps": sorted((s["name"], s["version"], s["revision"]) for s in morepackages.snaps(base)[0])}
Path(sys.argv[2]).write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
