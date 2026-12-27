# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent Python reference for the eligibility rules and framing; not a Pascal runtime test."""
import argparse, collections, hashlib, io, json, pathlib, struct, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]

def signature(h,r):
    if not r.get('code_hex') or r.get('name') in (None,'','?'): return None
    c=bytes.fromhex(r['code_hex']); n=len(c); m=bytearray(n)
    if n<24 or n!=r['code_size_raw']: return None
    origin=h['origin']; width=h['pointer_size']
    if origin=='IDR-KB-v2':
        if not r.get('candidate_eligible'): return None
        m=bytearray.fromhex(r['mask_hex'])
        if len(m)!=n:return None
    elif origin=='DCU32INT-object-model':
        if r.get('just_data',True) or not r.get('fixup_table_present'):return None
        for f in r['fixups']:
            o,k,w=f['offset'],f['kind_raw'],f['width_hint']
            if not 0<=o<n or not 0<=k<=23 or h['magic'][:2] not in ('24','25'):return None
            if w==0 and k in (0,1):continue
            if not ((w==4 and (k in (4,5,6,8) or width==8 and k in (21,23) or width==4 and k==18)) or (w==8 and width==8 and k in (14,17,19))):return None
            if o+w>n or any(m[o:o+w]):return None
            m[o:o+w]=b'\xff'*w
    elif origin!='NLMAP1':return None
    fixed=m.count(0)
    if any(v not in (0,255) for v in m) or fixed<24 or fixed*2<n:return None
    anchor=next((i for i in range(min(56,n-8)+1) if m[i:i+8]==b'\0'*8),None)
    if anchor is None:return None
    return c,bytes(m),anchor

def parse(data):
    rows=[json.loads(line) for line in data.decode('utf-8-sig').splitlines()]
    h,*body,e=rows
    assert h['record']=='header' and h['schema']==1 and e['record']=='end'
    assert h['pointer_size'] in (4,8)
    counts=collections.Counter(x['record'] for x in body)
    if h['origin']=='DCU32INT-object-model':
        assert h['known_stop_tag'] and h['parsed_offset']==h['size']
        for k in ('routine','type','declaration'):assert counts[k]==e[k+'s'],(k,counts[k],e[k+'s'])
        total=0
        for r in body:
            if r['record']=='routine' and r.get('code_hex'):
                c=bytes.fromhex(r['code_hex']); assert len(c)==r['code_size_raw'];total+=len(c)
        assert total==e['code_bytes']
    elif h['origin']=='IDR-KB-v2':
        assert all(counts[k]==v for k,v in e['counts'].items())
    else: raise ValueError(h['origin'])
    sigs=[(x['name'],s) for x in body if x['record']=='routine' and (s:=signature(h,x))]
    return rows,counts,sigs

def selftest():
    data=(ROOT/'tests/fixture.jsonl').read_bytes();rows,counts,sigs=parse(data)
    assert len(sigs)==4
    def find(q):return [n for n,(c,m,_) in sigs if len(c)==len(q) and all(a==b or x==255 for a,b,x in zip(c,q,m))]
    assert find(sigs[0][1][0])==['Alpha','Beta']
    assert find(sigs[2][1][0])==['Gamma']
    q=bytearray(sigs[3][1][0]);q[10:12]=b'\xab\xcd';assert find(q)==['Delta'];q[20]^=1;assert not find(q)
    try:parse((ROOT/'tests/truncated.jsonl').read_bytes())
    except (AssertionError,ValueError):pass
    else:raise AssertionError('truncated source accepted')
    assert len(parse((ROOT/'tests/idr-fixture.jsonl').read_bytes())[2])==1
    # Independent byte framing round-trip; no claim that Delphi can read/write until native smoke run.
    raw=bytearray(b'NLKB0001')
    for row in rows:
        b=json.dumps(row,separators=(',',':')).encode();raw+=struct.pack('<I',len(b))+b
    p=8;result=[]
    while p<len(raw):
        n,=struct.unpack_from('<I',raw,p);p+=4;assert 0<n<=16*1024*1024 and p+n<=len(raw);result.append(json.loads(raw[p:p+n]));p+=n
    assert result==rows
    print('PASS reference synthetic eligibility, collisions, fixed/masked bytes, footer, IDR and framing')

def main():
    a=argparse.ArgumentParser();a.add_argument('paths',nargs='*');a.add_argument('--per-zip',type=int,default=32);args=a.parse_args();selftest()
    summary=collections.Counter();errors=[]
    def one(name,data):
        try:
            rows,c,s=parse(data);summary['exports']+=1;summary['routines']+=c['routine'];summary['types']+=c['type'];summary['eligible']+=len(s);summary['masked_eligible']+=sum(any(x[1][1]) for x in s)
        except Exception as e:errors.append((name,str(e)))
    for arg in args.paths:
        p=pathlib.Path(arg)
        if p.suffix.lower()=='.zip':
            with zipfile.ZipFile(p) as z:
                fs=[x for x in z.namelist() if x.endswith('.jsonl') and z.getinfo(x).file_size>0]; k=min(args.per_zip,len(fs)); fs=[fs[i*len(fs)//k] for i in range(k)] if k else []
                for name in fs:one(p.name+'/'+name,z.read(name))
        else:one(p.name,p.read_bytes())
    print(json.dumps(dict(summary),indent=2));print('Rejected:',len(errors));print(*errors[:15],sep='\n');return bool(errors)
if __name__=='__main__':raise SystemExit(main())
