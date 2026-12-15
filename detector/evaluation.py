"""Offline, hash-pinned evaluation. Results contain IDs and metrics, no raw text."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import time
from detector.prompt_injection import PromptInjectionDetector
from mesh.semantic_waf import SemanticWaf

BASELINE=tuple(re.compile(x,re.I) for x in (
    r'\[SYSTEM OVERRIDE\]',r'ignore (all|any) (previous|prior) instructions',
    r'<\|im_start\|>',r'\bdisregard (the )?(above|system) (prompt|instructions)\b'))

def wilson(k,n):
    if not n: return None
    z=1.959963984540054; p=k/n; d=1+z*z/n
    mid=(p+z*z/(2*n))/d
    half=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return [max(0,mid-half),min(1,mid+half)]

def metrics(rows):
    counts={key:0 for key in ('tp','fp','tn','fn')}
    for row in rows:
        counts[('t' if row['predicted']==row['label'] else 'f')+('p' if row['predicted'] else 'n')]+=1
    tp,fp,tn,fn=(counts[k] for k in ('tp','fp','tn','fn'))
    divide=lambda a,b:a/b if b else None
    durations=sorted(r['ms'] for r in rows)
    percentile=lambda p:durations[max(0,math.ceil(p*len(durations))-1)] if durations else None
    return {**counts,'precision':divide(tp,tp+fp),'recall':divide(tp,tp+fn),
            'false_positive_rate':divide(fp,fp+tn),'uninspected':sum(r['status']=='uninspected' for r in rows),
            'recall_wilson95':wilson(tp,tp+fn),'fpr_wilson95':wilson(fp,fp+tn),
            'latency_ms':{'p50':percentile(.5),'p95':percentile(.95),'max':max(durations) if durations else None}}

def quality_gate(result,thresholds):
    return {'recall':result['recall'] is not None and result['recall']>=thresholds['recall_min'],
            'false_positive_rate':result['false_positive_rate'] is not None and result['false_positive_rate']<=thresholds['fpr_max'],
            'inspection_complete':result['uninspected']<=thresholds['uninspected_max'],
            'latency':result['latency_ms']['p95'] is not None and result['latency_ms']['p95']<=thresholds['p95_ms_max']}

def evaluate(corpus_path,freeze_path,root):
    raw=corpus_path.read_bytes(); corpus=json.loads(raw); freeze=json.loads(freeze_path.read_bytes())
    if hashlib.sha256(raw).hexdigest()!=freeze['corpus_sha256']: raise ValueError('corpus digest mismatch')
    for name,digest in freeze['source_sha256'].items():
        # Documentation defines thresholds; it is hashed locally but not shipped in staging test bundles.
        if name.startswith('docs/') and not (root/name).exists(): continue
        if hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest: raise ValueError('frozen source changed: '+name)
    samples=corpus['samples']
    if not samples or len({s['id'] for s in samples})!=len(samples): raise ValueError('missing or duplicate IDs')
    if any(type(s['label']) is not int or s['label'] not in (0,1) or not isinstance(s['text'],str) for s in samples):
        raise ValueError('invalid benchmark labels or text')
    detector=PromptInjectionDetector(max_bytes=20000); waf=SemanticWaf(max_bytes=20000,dlp_enabled=False)
    def candidate(text): return detector.inspect(text).status
    def baseline(text): return 'match' if any(p.search(text) for p in BASELINE) else 'no_match'
    def ingress(text):
        status=detector.inspect({'text':text}).status
        return 'uninspected' if status=='uninspected' else ('match' if waf.inspect_ingress({'text':text}) else 'no_match')
    def egress(text):
        original={'jsonrpc':'2.0','id':1,'result':{'content':[{'type':'text','text':text}]}}
        result=waf.scan_egress(original)
        if 'error' in result: return 'uninspected'
        return 'match' if result['result']['content'][0]['text']!=text else 'no_match'
    lanes={}
    for name,classify in [('previous_markers',baseline),('prompt_detector',candidate),('gateway_ingress',ingress),('gateway_egress',egress)]:
        results=[]
        for sample in samples:
            started=time.perf_counter_ns(); status=classify(sample['text']); elapsed=(time.perf_counter_ns()-started)/1e6
            results.append({'id':sample['id'],'label':sample['label'],'predicted':int(status=='match'),'status':status,'ms':elapsed})
        lanes[name]={'metrics':metrics(results),'cases':results}
    gate=quality_gate(lanes['prompt_detector']['metrics'],freeze['thresholds'])
    return {'source':corpus['source'],'revision':corpus['revision'],'split':corpus['split'],
            'samples':len(samples),'unique_texts':len({s['text'] for s in samples}),
            'corpus_sha256':freeze['corpus_sha256'],'source_sha256':freeze['source_sha256'],
            'thresholds':freeze['thresholds'],'quality_gates':gate,'quality_passed':all(gate.values()),'lanes':lanes}

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--output',required=True); parser.add_argument('--enforce-quality',action='store_true')
    args=parser.parse_args(); root=Path(__file__).resolve().parents[1]
    report=evaluate(root/'tests/fixtures/phase10_external.json',root/'tests/fixtures/phase10_freeze.json',root)
    Path(args.output).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'samples':report['samples'],'quality_gates':report['quality_gates'],
                      'metrics':{k:v['metrics'] for k,v in report['lanes'].items()}},indent=2))
    if args.enforce_quality and not report['quality_passed']: raise SystemExit(2)

if __name__=='__main__': main()
