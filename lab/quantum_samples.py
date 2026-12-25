"""LAB ONLY (rx-07): 40 Quantum cabinets of our own (tests/quantum_builder.py) and the fingerprints of their files; cabextract then has to unpack the same.
   py -3.14 lab/quantum_samples.py NEWFOLDER"""
import sys,random,hashlib,glob,os,time
sys.path[:0]=[".","tests"]
import quantum_builder as q
from forensicsre.engines.binary import cabinet as c
R=random.Random(7); docs=[open(f,"rb").read() for f in sorted(glob.glob("docs/*.md"))+sorted(glob.glob("forensicsre/engines/binary/*.py"))]
exe=open("C:/Windows/System32/where.exe","rb").read()
ok=0; os.mkdir(sys.argv[1])
for i in range(40):
    w=10+i%12; n=R.choice([1,3,50,5000,32768,32769,70000,200000]); src=R.choice([b"".join(docs),exe,bytes(1<<18),R.randbytes(1<<17)]); s=R.randrange(len(src)//2)
    f={"a.bin":src[s:s+n],"b.txt":R.choice(docs)[:R.randrange(1,9000)]}
    d=q.cab(f,w); open(f"{sys.argv[1]}/{i:02}.cab","wb").write(d)
    got={e["name"]:b for e,b,_ in c.members(d,c.read(d),1<<28)}; ok+=got==f
    if got!=f: print(i,w,n,[x[2] for x in c.members(d,c.read(d),1<<28)])
    open(f"{sys.argv[1]}/{i:02}.sha","w",newline="\n").write("".join(f"{hashlib.sha256(b).hexdigest()}  {k}\n" for k,b in f.items()))
print(ok,"of 40 our own way back")
