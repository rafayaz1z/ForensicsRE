"""Oracle for the network reader (lab only, Linux with tshark): our flows, times, DNS, HTTP and TLS names against tshark.
Usage: python3 lab/net_oracle.py FILE...     The recordings come from lab/net_oracle_make.py and editcap."""
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.net import apps, flows  # noqa: E402
from forensicsre.engines.net.decode import PROTO  # noqa: E402


def tshark(path, fields, show=None, every=False):
    cmd = ["tshark", "-n", "-r", "-", "-T", "fields", "-E", "separator=/t", "-E", f"occurrence={'a' if every else 'f'}",
           "-E", "aggregator=|", "-o", "ip.defragment:FALSE", "-o", "ipv6.defragment:FALSE"]
    cmd += ["-Y", show] if show else []
    with open(path, "rb") as handle:                      # through stdin: Ubuntu's AppArmor profile lets tshark open few folders
        p = subprocess.run(cmd + [x for f in fields for x in ("-e", f)], stdin=handle, capture_output=True, text=True)
    if p.returncode:
        print(f"  tshark ended with {p.returncode}: {p.stderr.strip()[-200:]}")
    return [r.split("\t") for r in p.stdout[:-1].split("\n")] if p.stdout else []


def compare(name, ours, theirs, out):
    ours, theirs = Counter(ours), Counter(theirs)
    same = sum((ours & theirs).values())
    a, b = ours - theirs, theirs - ours
    out.append(f"  {name}: tshark {sum(theirs.values())}, ours {sum(ours.values())}, equal {same}, only ours "
               f"{sum(a.values())}, only tshark {sum(b.values())}")
    out += [f"      ours   {k}" for k in list(a)[:3]] + [f"      tshark {k}" for k in list(b)[:3]]
    return sum(theirs.values()), sum(a.values()) + sum(b.values())


def one(path):
    out, total = [], [0, 0]

    def check(*a):
        n, bad = compare(*a, out)
        total[0] += n
        total[1] += bad
    t = flows.Traffic(path)
    base = tshark(path, ["frame.len", "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "ip.proto",
                         "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "ip.id", "tcp.len", "udp.length"])
    http, tls, dns = ThreadPoolExecutor(3).map(lambda a: tshark(path, *a), [
        (["http.request.method", "http.host", "http.request.uri"], "http.request", True),
        (["tls.handshake.extensions_server_name"], "tls.handshake.type==1", True),
        (["dns.id", "dns.flags.response", "dns.qry.name", "dns.qry.type", "dns.a", "dns.aaaa"], "dns", True)])
    pair, pieces = {}, {}
    for r in base:
        r += [""] * (14 - len(r))
        src, dst = r[2] or r[4], r[3] or r[5]
        if not src:
            continue
        proto = PROTO.get(int(r[6]), f"IP protocol {r[6]}") if r[6] else "TCP" if r[7] else "UDP" if r[9] else "other6"
        ports = (r[7], r[8]) if proto == "TCP" else (r[9], r[10]) if proto == "UDP" else ("", "")   # not the packet quoted in ICMP
        if ports[0] and r[11]:
            pieces[src, dst, r[11]] = ports
        elif r[11] and proto in ("TCP", "UDP"):
            ports = pieces.get((src, dst, r[11]), ports)
        a, b = (src, ports[0]), (dst, ports[1])
        f = pair.setdefault((proto, min(a, b), max(a, b)), [0, 0, set()])
        f[0] += 1
        f[1] += int(r[0])
        f[2].add(int(Decimal(r[1]) * 10 ** 9))
    mine = []
    for f in t.flows.values():
        a, b = ((x[0], "" if x[1] is None else str(x[1])) for x in (f["client"], f["server"]))
        proto = f["proto"] if f["proto"] in ("TCP", "UDP") or "." in a[0] else "other6"
        mine.append((proto, min(a, b), max(a, b), f["packets_out"] + f["packets_in"], f["bytes_out"] + f["bytes_in"],
                     f["first"], f["last"]))
    check("packets and bytes", [(t.packets, t.bytes)], [(len(base), sum(int(r[0]) for r in base))])
    check("connections (packets, bytes, first and last time)", mine,
          [(*k, v[0], v[1], min(v[2]), max(v[2])) for k, v in pair.items()])
    rows = []
    for m, h, u in (r + [""] * (3 - len(r)) for r in http):
        for i, method in enumerate(m.split("|")):
            hosts, uris = h.split("|"), u.split("|")
            rows.append((method, hosts[i] if i < len(hosts) else "", apps.hide_path(uris[i].encode())))
    mine = [(r["method"], r["host"] or "", r["path"]) for r in t.http]
    if t.gaps:                                             # after lost bytes we hide every value: compare without values
        rows, mine = ([(m, h, re.sub(r"=[^&;]*", "=", u)) for m, h, u in x] for x in (rows, mine))
        real = [r for r in mine if r[2] != "/no"]
        out.append(f"  (requests of our client: 180 in the full recording; found here: ours {len(real)}, tshark "
                   f"{sum(r[2] != '/no' for r in rows)}; '/no' is text inside uploaded files: ours {len(mine) - len(real)}, "
                   f"tshark {sum(r[2] == '/no' for r in rows)})")
    check("HTTP requests (method, host, path)", mine, rows)
    check("TLS server names", [r["name"] or "" for r in t.tls], [r[0] for r in tls] if tls else [])
    kinds = {v: str(k) for k, v in apps.QTYPES.items()}
    ours = [(m["id"], m["response"], ",".join(q[0] for q in m["questions"]),
             ",".join(kinds.get(q[1], q[1][5:]) for q in m["questions"]),
             ",".join(a[2] for a in m["answers"] if a[1] == "A"), ",".join(a[2] for a in m["answers"] if a[1] == "AAAA"))
            for m in t.dns if m["complete"]]
    theirs = []
    for r in dns:
        r += [""] * (6 - len(r))
        if r[0]:
            theirs.append((int(r[0].split("|")[0], 16), r[1].split("|")[0] in ("1", "True"),
                           *(x.replace("|", ",") for x in r[2:6])))
    check("DNS messages (id, kind, name, type, addresses)", ours, theirs)
    leak = "GEHEIM" in str((t.http, t.tls, t.dns, [f["names"] for f in t.flows.values()]))
    if leak:
        out += [f"      shown: {r}" for r in t.http if "GEHEIM" in str(r)][:4]
    out.append(f"  secrets in our output: {'FOUND' if leak else 'none'}; TCP gaps {t.gaps}, cut packets {t.cut}, bad "
               f"{sum(t.bad.values())}, fragments {t.fragments}, dns not read {t.dns_bad}, tls not read {t.tls_incomplete}, "
               f"problems {t.problems}")
    return path, out, total


def main():
    for path, out, total in map(one, sys.argv[1:]):
        print(f"{Path(path).name}: {total[0]} compared, {total[1]} different", *out, sep="\n")


if __name__ == "__main__":
    main()
