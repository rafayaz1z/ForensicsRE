"""LAB ONLY (rx-07): our Inno Setup reader on official old releases of Inno Setup (files.jrsoftware.org/is); answer key: fingerprints of what innoextract takes out
(NAME.sha beside NAME.exe).   py -3.14 lab/oracle_inno_old.py FOLDER"""
import sys,glob,hashlib,os
sys.path.insert(0,".")
from forensicsre.engines.binary import installers as I
T=[0,0,0]
for f in sorted(glob.glob(sys.argv[1]+"/*.exe"),key=lambda f:f.replace("innosetup","isetup")):
    d=open(f,"rb").read(); r=I.inno(d); n=os.path.basename(f)[:-4]
    want={}
    for l in open(f[:-4]+".sha",encoding="utf-8"): h,p=l.rstrip("\n").split(None,1); want[p.lstrip("*./").lower()]=h
    if r is None: print(n,"not seen at all; they",len(want)); T[1]+=len(want); continue
    pairs=[(k.lower(),hashlib.sha256(b).hexdigest()) for k,b in r["members"]]      # one name can come twice, with other content
    hs={h for _,h in pairs}; same=sum(h in hs for h in want.values())
    names=sum(any(k.endswith(p.split("/",1)[-1]) and h==want[p] for k,h in pairs) for p in want)
    T[0]+=same; T[1]+=len(want); T[2]+=names
    print(n,r["about"].split(": ",1)[-1][:60],"| theirs",len(want),"same content",same,"same name too",names,"ours",len(pairs),"|",(r["notes"][-1][:110] if same<len(want) else ""))
print(T)
