"""LAB ONLY (G20, re-22): recompute the content hash that the .NET compiler stores in the date field and in the module id (SHA-256 or SHA-1 over the
file with date, checksum, module id and strong name signature set to zero). Reads only.   py -3.14 lab/dotnet_date_hash.py"""
import sys,struct,hashlib,glob,os,itertools,time
sys.path.insert(0, '.')  # run from the project folder
from pathlib import Path
from forensicsre.engines.binary import pe
def off(p,rva):
    for s in p['sections']:
        a=s['virtual_address']; 
        if a<=rva<a+max(s['raw_size'],s.get('virtual_size',0)): return s['raw_offset']+rva-a
def fields(d):
    o=struct.unpack_from('<I',d,0x3c)[0]; opt=o+24; pl=struct.unpack_from('<H',d,opt)[0]==0x20b
    n=struct.unpack_from('<H',d,o+6)[0]; so=opt+struct.unpack_from('<H',d,o+20)[0]
    S=[struct.unpack_from('<IIII',d,so+40*i+8) for i in range(n)]
    def r(v):
        for vs,va,rs,ro in S:
            if va<=v<va+max(vs,rs): return ro+v-va
    dd=opt+(112 if pl else 96)
    return o,opt,dd,r
def guid(d,r,dd):
    c=r(struct.unpack_from('<I',d,dd+14*8)[0]); mv,ms=struct.unpack_from('<II',d,c+8); m=r(mv); sn=struct.unpack_from('<II',d,c+32)
    vl=struct.unpack_from('<I',d,m+12)[0]; q=m+16+vl; n=struct.unpack_from('<H',d,q+2)[0]; q+=4; g=None
    for _ in range(n):
        a,s=struct.unpack_from('<II',d,q); e=d.index(b'\0',q+8); nm=d[q+8:e]
        if nm==b'#GUID': g=m+a
        q=q+8+((e-q-8)//4+1)*4
    return g,(r(sn[0]),sn[1]) if sn[1] else None,c
def test(path):
    d=bytearray(Path(path).read_bytes()); o,opt,dd,r=fields(d); ts=struct.unpack_from('<I',d,o+8)[0]
    g,sn,c=guid(d,r,dd); mv=bytes(d[g:g+16]); ct,cs=struct.unpack_from('<II',d,dd+32)
    if ct: d=d[:ct]
    d[dd+32:dd+40]=bytes(8); d[o+8:o+12]=bytes(4); d[opt+64:opt+68]=bytes(4); d[g:g+16]=bytes(16)
    flags=struct.unpack_from('<I',d,c+16)[0]
    for sname in ('zero','keep'):
        e=bytearray(d)
        if sn and sname=='zero': e[sn[0]:sn[0]+sn[1]]=bytes(sn[1])
        for fl in (flags,flags&~8):
            struct.pack_into('<I',e,c+16,fl)
            for h in ('sha256','sha1'):
                x=hashlib.new(h,e).digest()
                if (struct.unpack_from('<I',x,16)[0]|0x80000000)==ts: return 'STAMP',h,sname,fl==flags, x[:6]==mv[:6]
                if x[:6]==mv[:6]: return 'MVID',h,sname
    return None
if __name__=="__main__":
    t0=time.time(); from collections import Counter; C=Counter(); ex={}
    for root in (r'C:\Program Files\dotnet',r'C:\Program Files\PowerShell',r'C:\Program Files',r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319'):
        for f in itertools.islice(glob.iglob(root+r'\**\*.dll',recursive=True),6000):
            if time.time()-t0>70: break
            try:
                if os.path.getsize(f)>8e6: continue
                d=Path(f).read_bytes(); p=pe.parse(d)
                if not p.get('ok') or not p.get('dotnet') and not (p.get('clr') or p.get('is_dotnet')): continue
                k=(bool(p.get('debug',{}).get('reproducible')),p['coff']['timestamp']>2145916800, str(test(f)))
                C[k]+=1; ex.setdefault(k,f)
            except Exception as e: C[type(e).__name__+str(e)[:50]]+=1
    for k,n in C.most_common(): print(n,k,ex.get(k,'') if isinstance(k,tuple) else '')
