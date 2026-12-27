#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independently verify ModernizeCorpus outputs without executing target PEs.

Uses Python's standard library, a separate PE/resource reader and a DWORD-based
checksum calculation. Production Pascal uses WORD folding. Checks source hashes,
byte-limited checksum/header edits, resource identities, code pages, unchanged
payloads, selected version edits and executable bytes. Only independently
validated DEBUG_DIRECTORY file pointers may differ inside executable sections.
This is an output comparator, not a general-purpose hardened PE parser.
"""
from pathlib import Path
from collections import Counter
import argparse
import array
import hashlib
import json
import struct
import subprocess
import sys

class PE:
 def __init__(self,b):
  self.b=b;self.pe=self.u32(60);assert b[self.pe:self.pe+4]==b'PE\0\0';self.opt=self.pe+24
  self.magic=self.u16(self.opt);self.dirs=self.opt+(112 if self.magic==0x20b else 96)
  self.table=self.opt+self.u16(self.pe+20);self.sections=[]
  for i in range(self.u16(self.pe+6)):
   p=self.table+i*40
   self.sections.append(dict(name=b[p:p+8].rstrip(b'\0'),vsize=self.u32(p+8),rva=self.u32(p+12),size=self.u32(p+16),raw=self.u32(p+20),flags=self.u32(p+36)))
 def u16(self,p):return struct.unpack_from('<H',self.b,p)[0]
 def u32(self,p):return struct.unpack_from('<I',self.b,p)[0]
 def off(self,r,n=1):
  if r<self.u32(self.opt+60):assert r+n<=self.u32(self.opt+60);return r
  for s in self.sections:
   if s['rva']<=r<s['rva']+max(s['size'],s['vsize']):
    p=s['raw']+r-s['rva'];assert r+n<=s['rva']+s['size'] and p+n<=len(self.b);return p
  raise ValueError(f'Unmapped {r:x}')
 def resources(self):
  base,size=struct.unpack_from('<II',self.b,self.dirs+16)
  if not base:return {}
  rows={};visited=set()
  def walk(rel,depth,path):
   assert rel not in visited;visited.add(rel);p=self.off(base+rel,16);named,ids=struct.unpack_from('<HH',self.b,p+12)
   keys=[]
   for i in range(named+ids):
    k,c=struct.unpack_from('<II',self.b,p+16+i*8)
    if k&0x80000000:
     q=self.off(base+(k&0x7fffffff),2);n=self.u16(q);key='name:'+self.b[q+2:q+2+2*n].decode('utf-16le')
    else:key='#'+str(k)
    keys.append(key)
    if depth<2:assert c&0x80000000;walk(c&0x7fffffff,depth+1,path+(key,))
    else:
     assert not(c&0x80000000);q=self.off(base+c,16);r,n,cp,res=struct.unpack_from('<IIII',self.b,q)
     dat=self.b[self.off(r,n):self.off(r,n)+n] if n else b''
     assert path+(key,) not in rows, f'dup {path+(key,)}';rows[path+(key,)]=(cp,res,dat)
   assert len(keys)==len(set(keys)),f'dup directory {path}: {keys}'
  walk(0,0,())
  return rows

def version_walk(b,o=0,limit=None,path=()):
 if limit is None:limit=len(b)
 sz,vl,typ=struct.unpack_from('<HHH',b,o);i=o+6;key=[]
 while i+2<=len(b):
  c=struct.unpack_from('<H',b,i)[0];i+=2
  if not c:break
  key.append(chr(c))
 k=''.join(key);i=(i+3)&~3;vs=vl*(2 if typ==1 else 1)
 yield path+(k,),o,sz,vl,typ,i,vs,b[i:i+vs]
 j=(i+vs+3)&~3
 while j<o+sz and j+6<=len(b):
  cs=struct.unpack_from('<H',b,j)[0]
  if cs<6:break
  yield from version_walk(b,j,o+sz,path+(k,));j=(j+cs+3)&~3

def verify(args: argparse.Namespace) -> None:
    rows=[line.split('\t',2) for line in args.run_log.read_text(encoding='utf-8').splitlines() if '\t' in line]
    status={}
    for name,phase,text in rows:
     status.setdefault(name,{})[phase]=text
    paths=[Path(line) for line in args.sample_list.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    if len({p.name for p in paths})!=len(paths):
     raise ValueError('Sample basenames must be unique (use numbered extraction names).')
    metadata={}
    if args.inventory:
     for item in json.loads(args.inventory.read_text(encoding='utf-8')):
      metadata[Path(item['path']).name]={k:v for k,v in item.items() if k!='path'}
    inventory=[dict(metadata.get(p.name, {}), path=str(p)) for p in paths]
    folder=args.outputs
    report=[]; totals=Counter();objdump=[]
    def checksum(p):
     b=bytearray(p.b);b[p.opt+64:p.opt+68]=bytes(4)
     # Independent 32-bit folding implementation (production folds 16-bit words).
     b+=bytes((-len(b))%4);words=array.array('I',b)
     if sys.byteorder!='little':words.byteswap()
     acc=sum(words)
     while acc>>32:acc=(acc&0xffffffff)+(acc>>32)
     acc=(acc&0xffff)+(acc>>16);acc=(acc&0xffff)+(acc>>16)
     return (acc&0xffff)+len(p.b)
    def compare_structure(a,b):
     assert a.u16(a.pe+4)==b.u16(b.pe+4)
     assert a.magic==b.magic
     assert a.u32(a.opt+16)==b.u32(b.opt+16),'entrypoint changed'
     for i in [1,3,5,6,9,10,11,12,13,14]:
      assert a.b[a.dirs+i*8:a.dirs+i*8+8]==b.b[b.dirs+i*8:b.dirs+i*8+8],f'directory {i} changed'
     debug_fixups={}
     dr,ds=struct.unpack_from('<II',a.b,a.dirs+6*8)
     if dr:
      assert ds%28==0
      for i in range(ds//28):
       ao=a.off(dr+i*28,28);bo=b.off(dr+i*28,28)
       assert a.b[ao:ao+24]==b.b[bo:bo+24],'non-pointer debug metadata changed'
       n=a.u32(ao+16);r=a.u32(ao+20);old=a.u32(ao+24);new=b.u32(bo+24)
       if old:
        assert a.b[old:old+n]==b.b[new:new+n],'debug payload changed'
        if r:assert new==b.off(r,n),'debug pointer differs from payload RVA'
       debug_fixups[bo+24]=a.b[ao+24:ao+28]
     for s in a.sections:
      if s['flags']&0x20000000:
       t=next(t for t in b.sections if s['rva']==t['rva'])
       normalized=bytearray(b.b[t['raw']:t['raw']+s['size']])
       for off,old in debug_fixups.items():
        if t['raw']<=off and off+4<=t['raw']+s['size']:normalized[off-t['raw']:off-t['raw']+4]=old
       assert a.b[s['raw']:s['raw']+s['size']]==bytes(normalized),(name,'executable-section bytes changed outside verified debug pointer fields')
     for i in [4]:
      ao,sz=struct.unpack_from('<II',a.b,a.dirs+i*8);bo,bs=struct.unpack_from('<II',b.b,b.dirs+i*8)
      assert sz==bs
      if ao and sz: assert a.b[ao:ao+sz]==b.b[bo:bo+bs],'certificate bytes changed'
    for item in inventory:
     source=Path(item['path']);name=source.name;st=status[name];entry={k:v for k,v in item.items() if k!='path'};entry['inputFile']=name
     entry['sha256']=hashlib.sha256(source.read_bytes()).hexdigest();entry['results']=st;report.append(entry)
     if st.get('checksum')=='ok':
      a=PE(source.read_bytes());b=PE((folder/(name+'.checksum.bin')).read_bytes());x=bytearray(b.b);x[b.opt+64:b.opt+68]=a.b[a.opt+64:a.opt+68]
      assert bytes(x)==a.b,('non-checksum changes',name)
      assert checksum(b)==b.u32(b.opt+64),(name,'checksum')
      totals['independent_checksums']+=1
     if st.get('header-optins')=='ok':
      a=PE(source.read_bytes());b=PE((folder/(name+'.headers.bin')).read_bytes());x=bytearray(b.b)
      assert b.u16(b.opt+70)==(a.u16(a.opt+70)|0x140),(name,'header flag value')
      x[b.opt+70:b.opt+72]=a.b[a.opt+70:a.opt+72]
      x[b.opt+64:b.opt+68]=a.b[a.opt+64:a.opt+68]
      assert bytes(x)==a.b,(name,'header operation changed unrelated bytes')
      assert checksum(b)==b.u32(b.opt+64),(name,'header checksum')
      totals['independent_header_optins']+=1
     if st.get('version','').startswith('ok '):
      a=PE(source.read_bytes());b=PE((folder/(name+'.resources.bin')).read_bytes());before=a.resources();after=b.resources()
      assert before.keys()==after.keys(),name
      compare_structure(a,b);assert checksum(b)==b.u32(b.opt+64)
      for k,(cp,res,data) in before.items():
       ncp,nres,new=after[k];assert (cp,res)==(ncp,nres),(name,k,'metadata')
       if k[0]!='#16':
        assert data==new,(name,k,'unselected payload');totals['unchanged_resource_payloads']+=1
       else:
        oldnodes={v[0]:v for v in version_walk(data)};newnodes={v[0]:v for v in version_walk(new)}
        fixed=newnodes[('VS_VERSION_INFO',)][-1]
        assert struct.unpack_from('<IIII',fixed,8)==(0x00020007,0xffff0004,0x00030002,0x00010000),(name,'fixed version')
        assert struct.unpack_from('<I',fixed,28)[0]&4
        for path,node in oldnodes.items():
         assert path in newnodes,(name,'missing version node',path)
         if path==('VS_VERSION_INFO',) or path[-1] in ('Comments','FileVersion','ProductVersion'):continue
         assert node[-1]==newnodes[path][-1],(name,path,'unselected value')
        totals['independent_version_resources']+=1
      totals['independent_resource_images']+=1
      if args.objdump and (len(objdump)<10 or (b.magic==0x20b and not any(x['pe64'] for x in objdump))):
       out=folder/(name+'.resources.bin');r=subprocess.run([args.objdump,'-p',str(out)],capture_output=True,text=True,timeout=15)
       assert r.returncode==0,(name,r.stderr)
       objdump.append({'name':name,'pe64':b.magic==0x20b,'exit_code':r.returncode})
       if args.objdump_logs:
        args.objdump_logs.mkdir(parents=True,exist_ok=True)
        (args.objdump_logs/('objdump-'+name+'.txt')).write_text(r.stdout,encoding='utf-8')
    result={'scope':'Static portable-core byte transformations; not Windows MSXML, session, GUI, signature verification or target execution.',
            'counts':{f'{k[0]}:{k[1]}':v for k,v in Counter((r[1],r[2].split(':')[0].split(' ')[0]) for r in rows).items()},
            'independent':dict(totals),'objdump':objdump,'samples':report}
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
    print(json.dumps({'counts':result['counts'],'independent':result['independent'],'objdump_files':len(objdump)},indent=2))

def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sample-list',type=Path,required=True,help='Same path list used by ModernizeCorpus')
    parser.add_argument('--run-log',type=Path,required=True)
    parser.add_argument('--outputs',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True,help='New JSON report path')
    parser.add_argument('--inventory',type=Path,help='Optional [{path,archive,name,...}] extraction metadata')
    parser.add_argument('--objdump',help='Optional objdump executable for a ten-file additional reader check')
    parser.add_argument('--objdump-logs',type=Path)
    args=parser.parse_args()
    if not __debug__:
        parser.error('Do not use python -O: assertions are required for verification.')
    if args.report.exists():
        parser.error('Refusing to overwrite an existing report.')
    verify(args)
    return 0

if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,AssertionError,KeyError,struct.error,subprocess.SubprocessError) as error:
        raise SystemExit(f'Independent verification failed: {error}') from error
