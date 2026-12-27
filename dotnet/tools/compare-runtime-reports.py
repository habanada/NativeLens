#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Compare a same-sample --runtime-compat report; no sample execution, no malware verdict."""
import argparse, json, pathlib

def compare(report):
    primary, legacy = report.get('runtimeCode'), report.get('runtimeCodeLegacy')
    if report.get('valid') is not True or not isinstance(primary, dict) or not isinstance(legacy, dict):
        raise ValueError('Valid report with both engines required')
    def sites(items, offset):
        if not isinstance(items,list): raise ValueError('Missing site list')
        result={}
        for item in items:
            token, off = item.get('token'), item.get(offset)
            if not isinstance(token,str) or not isinstance(off,str): raise ValueError('Invalid site')
            result.setdefault((token.lower(),off.lower()),[]).append(item)
        return result
    a,b=sites(primary.get('events'),'offset'),sites(legacy.get('evidence'),'il')
    def records(keys):
        return [{'token':k[0],'offset':k[1],'primary':a.get(k,[]),'legacy':b.get(k,[])} for k in sorted(keys)]
    return {'schema':'nativelens.runtime-ab/1','sha256':report.get('hashes',{}).get('sha256'),
      'primarySiteCount':len(a),'legacySiteCount':len(b),'sharedSiteCount':len(a.keys() & b.keys()),
      'primaryOnly':records(a.keys()-b.keys()),'legacyOnly':records(b.keys()-a.keys()),
      'shared':records(a.keys()&b.keys()),'primaryChains':primary.get('chains'), 'legacyPipelines':legacy.get('pipelines'),
      'primaryCoverage':primary.get('coverage'),'legacyCoverage':legacy.get('coverage'),
      'note':'Same method token and IL offset is site agreement only, not semantic equivalence. Unique sites and chains need manual labeling; no recall/precision or malware verdict is inferred.'}

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('report',type=pathlib.Path); ap.add_argument('--out',type=pathlib.Path,required=True); a=ap.parse_args()
    if a.report.stat().st_size>64*1024*1024: ap.error('Report exceeds 64 MiB')
    if a.report.resolve()==a.out.resolve(): ap.error('Output must differ from input')
    result=compare(json.loads(a.report.read_text(encoding='utf-8-sig')))
    with a.out.open('x',encoding='utf-8') as f: json.dump(result,f,indent=2,ensure_ascii=False)
if __name__=='__main__': main()
