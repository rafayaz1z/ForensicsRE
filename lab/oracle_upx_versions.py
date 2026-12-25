"""every sample: as it is, and with the label wiped (all UPX! words and the two labels' fields)"""
import sys,re,time; sys.path[:0]=['.']
from pathlib import Path
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from forensicsre.engines.binary import upx,upx_unpack as u
def one(a):
    p,how=a; d=bytearray(Path(p).read_bytes()); n=Path(p).name; src=n.split("-",3)[3] if "--" in n else n
    src=re.sub(r"^v[0-9.]+--[a-z0-9]+-","",n); orig=Path(p).with_name(src).read_bytes(); key=Path(p+".k"); key=key if key.exists() else Path(p+".d")
    want=key.read_bytes() if key.exists() and key.stat().st_size else orig; h=upx.find(bytes(d))
    if how!="plain":
        if how=="pinfo":
            q=d.find(b"UPX!")-4; d[q:q+24]=bytes(24) if d[:4]==b"\x7fELF" else d[q:q+24]
            for m in re.finditer(b"UPX!",bytes(d)): d[m.start():m.start()+(4 if m.start()!=h["offset"] else 32)]=bytes(4 if m.start()!=h["offset"] else 32)
        elif how=="names": 
            for m in re.finditer(b"UPX!",bytes(d)): d[m.start():m.end()]=b"abcd"
        else:
            for m in re.finditer(b"UPX!",bytes(d)): d[m.start():m.start()+(4 if m.start()!=h["offset"] else 32)]=bytes(4 if m.start()!=h["offset"] else 32)
        h=upx.find(bytes(d))
    d=bytes(d); t=time.time(); ok=bool(h) or u.looks_packed(d); r=u.unpack(d,h) if ok else {"status":"no","reason":"not recognised"}; t=time.time()-t
    got=r.get("data"); same="identical" if got==want else "original" if got==orig else "DIFFERENT" if got else "no"
    lost=r.get("not_restored") or []
    if same=="DIFFERENT" and lost and len(got)==len(orig):       # rx-22: equal to the original outside the bytes the result names as lost
        keep=bytearray(orig)
        for a,b in lost: keep[a:b]=bytes(b-a)
        if bytes(keep)==got: same="original-except-%d-lost"%sum(b-a for a,b in lost)
    det=""
    if same=="DIFFERENT":
        df=[i for i in range(min(len(got),len(want))) if got[i]!=want[i]]; det=f"{len(got)}/{len(want)} {len(df)} {[hex(x) for x in df[:3]]}"
    return src,how,same,(r.get("reason") or det)[:100],n.split("--")[0][1:],t
if __name__=="__main__":
    S=Path(sys.argv[1]); fs=[str(S/l.split()[0]) for l in (S/"log.txt").read_text().splitlines() if "refused" not in l]; c={}; s=[]
    with ProcessPoolExecutor(6) as ex:
        for src,how,same,why,v,t in ex.map(one,[(f,h) for f in fs for h in sys.argv[2:]],chunksize=4): c.setdefault((how,same,src,why),Counter())[v]+=1; s.append(t)
    tot=Counter()
    for (how,same,src,why),v in sorted(c.items()):
        tot[how,same]+=sum(v.values())
        if same not in("identical","original"): print(how,same,src,why,dict(v))

    print(dict(tot),"slowest",round(max(s),1))
