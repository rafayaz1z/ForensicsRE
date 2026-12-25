"""LAB ONLY (va-17): our TLS reader against nmap ssl-enum-ciphers and openssl x509.   python3 lab/oracle_tls.py PORT..."""
import re
import ssl
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import tlslook  # noqa: E402


def one(port):
    ours = tlslook.read("127.0.0.1", port, 3.0)
    text = subprocess.run(["nmap", "-Pn", "-n", "-p", str(port), "--script", "ssl-enum-ciphers", "127.0.0.1"], capture_output=True, text=True).stdout
    theirs, version = {}, None
    for line in text.splitlines():
        if head := re.match(r"\|\s+(SSLv3|TLSv1\.\d):", line):
            version = head[1].replace("SSLv3", "SSL 3.0").replace("TLSv", "TLS ")
        elif (hit := re.match(r"\|\s+(TLS_\w+)", line)) and version:
            theirs.setdefault(version, set()).add(hit[1].replace("TLS_AKE_WITH_", "TLS_"))
    mine = {v: set(c) for v, c in ours["ciphers_of"].items()}
    lines = [f"{port}: versions and ciphers {'EQUAL' if mine == theirs else 'DIFFERENT'}: " + ", ".join(f"{v} {len(c)}" for v, c in mine.items()) + f"; {ours['asked']} questions"]
    for v in sorted(set(mine) | set(theirs)):
        if mine.get(v) != theirs.get(v):
            lines.append(f"   {v}: only ours {sorted(mine.get(v, set()) - theirs.get(v, set()))} only nmap {sorted(theirs.get(v, set()) - mine.get(v, set()))}")
    cert = ours["certificate"]
    pem = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-cipher", "ALL:!aNULL:@SECLEVEL=0", "-min_protocol", "TLSv1"], input="", capture_output=True, text=True).stdout
    pem = pem[pem.index("-----BEGIN"):pem.index("-----END CERTIFICATE-----") + 26]
    out = subprocess.run(["openssl", "x509", "-noout", "-text", "-enddate", "-fingerprint", "-sha256", "-dateopt", "iso_8601"], input=pem, capture_output=True, text=True).stdout
    bits, after = int(re.search(r"Public-Key: \((\d+)", out)[1]), re.search(r"notAfter=(.+)Z", out)[1].replace(" ", "T")
    same = (cert["sha256"] == re.search(r"Fingerprint=(.+)", out)[1].replace(":", "").lower(), cert["key_bits"] == bits, cert["not_after"][:19] == after, (cert["hash"] or "") in re.search(r"Signature Algorithm: (.+)", out)[1].lower())
    lines.append(f"   certificate {'EQUAL' if all(same) else 'DIFFERENT ' + str(same)}: {cert['subject']}, {cert['key_kind']} {bits}, {cert['hash']}, {cert['days']} days; dh {ours.get('dh_bits')}; safe renegotiation {ours.get('renegotiation_safe')}; chain {len(cert['chain'])}, links {cert['links_fit']}, trusted {cert.get('trusted')}")
    return lines


with ThreadPoolExecutor(4) as pool:
    for lines in pool.map(one, map(int, sys.argv[1:])):
        print("\n".join(lines))
