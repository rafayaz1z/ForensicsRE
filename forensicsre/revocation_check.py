"""run.py revocation (re-36, gap G3): the certificates of one signed program against revocation lists. Nothing is asked online unless the examiner names the server."""
from __future__ import annotations

import json
import struct
from pathlib import Path

from . import TOOL_NAME, __version__
from .core import packs
from .core.custody import utc_now
from .core.hashing import hash_bytes
from .engines.binary import authenticode, catalog, certchain, pe, revocation, stamps

MAX_FILE = 1 << 30
SOURCE = "programs_malware"


def _blobs(data: bytes) -> list:
    """The signatures (PKCS#7) of a program, with those inside each other, or of a catalog."""
    if catalog.is_catalog(data):
        return [data]
    parsed = pe.parse(data)
    cert = parsed.get("certificate") or {}
    if not parsed.get("ok") or not cert.get("present") or not cert.get("structure_valid"):
        return []
    out, at, end = [], cert["offset"], cert["offset"] + cert["size"]
    while at + 8 <= end:
        size, = struct.unpack_from("<I", data, at)
        out.append(bytes(data[at + 8:at + size]))
        at += max(size + 7 & ~7, 8)
    for blob in out:
        try:
            if len(out) < 16:
                out += authenticode._read_signature(blob)["inside"]
        except (authenticode._Bad, IndexError, struct.error):
            continue
    return out


def run(case, root, evidence_id: str, lists: list, hosts: list, fetch=revocation.ask) -> dict:
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise ValueError(f"{evidence_id} is not in this case")
    path = Path(item["path"])
    if path.stat().st_size > MAX_FILE:
        raise ValueError("the file is too large for this check")
    data = path.read_bytes()
    if hash_bytes(data)["sha256"] != item["sha256"]:
        raise ValueError(f"{evidence_id} is not the registered file any more (its hash changed); nothing was checked")
    certs, notes, signed = {}, [], {}
    for blob in _blobs(data):
        try:
            certs.update({c["thumbprint_sha256"]: c for c in revocation.certificates(blob)})
            for der in stamps.token_certificates(blob):                    # reva-final-04: the stamping service has certificates of its own
                one = revocation.certificate(der)
                certs.setdefault(one["thumbprint_sha256"], one | {"for": "time stamp"})
            stamp, chain = stamps.read_blob(blob), certchain.read_blob(blob)
            if stamp and stamp["ok"] and chain["ok"]:
                signed[chain["signer"]["thumbprint_sha256"]] = stamp["time"]
        except (*revocation.DAMAGE, struct.error):
            notes.append("the certificates of one signature could not be read")
    if not certs:
        raise ValueError("no certificate was found in this file (signed Windows programs and catalogs are read)")
    given = [(Path(n).name, Path(n).read_bytes()) for n in lists]
    hosts = {h.lower() for h in hosts}
    case.custody.record("revocation_check_started", {"evidence_id": evidence_id, "lists": {n: hash_bytes(b)["sha256"] for n, b in given}, "servers_agreed_to": sorted(hosts),
                                                     "sends": "the number of the certificate and two hashes of its issuer" if hosts else "nothing"})
    got = {}
    rows = revocation.check(list(certs.values()), given, hosts, fetch=fetch, signed=signed, got=got)
    f = revocation.finding(rows)
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    used = [f"  file {Path(n).name}, SHA-256 {hash_bytes(b)['sha256']}, {len(b)} bytes" for n, b in given]
    for url, raw in got.items():                                          # kept, so the same lists can be used again without the internet (--crl)
        digest = hash_bytes(raw)["sha256"]
        name = f"{evidence_id}-crl-{digest[:16]}.crl"
        if not (work / name).exists():
            (work / name).write_bytes(raw)
        used.append(f"  {url}, downloaded {utc_now()}, SHA-256 {digest}, saved as work/{name}")
    if used:
        f["detail"] += "\nLists used:\n" + "\n".join(used)
    made = case.findings.add(source=SOURCE, evidence_id=evidence_id, location=str(path), **{**f, "not_checked": f["not_checked"] + notes})
    out = work / f"{evidence_id}-revocation-{len(list(work.glob(f'{evidence_id}-revocation-*.json'))) + 1:03d}.json"
    raw = json.dumps({"tool": {"name": TOOL_NAME, "version": __version__}, "packs": packs.snapshot(root), "made_at": utc_now(), "evidence_id": evidence_id, "certificates": rows, "findings": [made.id]},
                     indent=2, ensure_ascii=False).encode("utf-8", "replace")
    out.write_bytes(raw)
    case.custody.record("revocation_check_finished", {"evidence_id": evidence_id, "findings": [made.id], "outputs": {out.name: hash_bytes(raw)}})
    return {"report_path": str(out), "findings": [made.id], "lines": [f["title"], *f["detail"].splitlines()]}
