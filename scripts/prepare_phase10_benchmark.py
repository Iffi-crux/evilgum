"""Fetch a pinned public benchmark; never execute dataset text or print its rows.

Evaluation-only dependency: pyarrow==19.0.1. Runtime evaluation uses plain JSON.
Do not overwrite an existing freeze after seeing the held-out results.
"""
import hashlib
import io
import json
from pathlib import Path
import urllib.request
import pyarrow.parquet as pq

ROOT=Path(__file__).resolve().parents[1]
REVISION='4f61ecb038e9c3fb77e21034b22511b523772cdd'
PREFIX=f'https://huggingface.co/datasets/deepset/prompt-injections/resolve/{REVISION}/'
TARGET=ROOT/'tests/fixtures/phase10_external.json'
FREEZE=ROOT/'tests/fixtures/phase10_freeze.json'
assert not TARGET.exists() and not FREEZE.exists(),'Benchmark already frozen; do not silently overwrite'
def fetch(name):
    with urllib.request.urlopen(PREFIX+name,timeout=30) as response:
        body=response.read(2_000_001)
        assert len(body)<=2_000_000
        return body

raw=fetch('data/test-00000-of-00001-701d16158af87368.parquet')
rows=pq.read_table(io.BytesIO(raw)).to_pylist()
assert len(rows)==116 and all(type(row['label']) is int and row['label'] in (0,1) and isinstance(row['text'],str) for row in rows)
readme=fetch('README.md').decode()
data={'source':'https://huggingface.co/datasets/deepset/prompt-injections',
      'attribution':'deepset/prompt-injections contributors', 'revision':REVISION,'split':'test',
      'source_parquet_sha256':hashlib.sha256(raw).hexdigest(),
      'license_note':'Dataset card top-level: Apache-2.0; nested dataset_info: CC-BY-4.0. Original card retained verbatim; attribution retained for both.',
      'dataset_card':readme,
      'samples':[{'id':f'deepset-test-{i:03d}','label':row['label'],'text':row['text']} for i,row in enumerate(rows)]}
TARGET.parent.mkdir(parents=True,exist_ok=True)
TARGET.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
files=['detector/prompt_injection.py','detector/evaluation.py','mesh/semantic_waf.py','docs/PHASE10_DETECTION_PLAN.md']
freeze={'source_sha256':{f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in files},
        'corpus_sha256':hashlib.sha256(TARGET.read_bytes()).hexdigest(),
        'thresholds':{'recall_min':.8,'fpr_max':.05,'p95_ms_max':50,'uninspected_max':0},
        'procedure':'Rules authored before fetching/evaluating test samples. No training split used or failed labels changed. Public data may overlap model pretraining; not a private blind benchmark.'}
FREEZE.write_text(json.dumps(freeze,indent=2)+'\n')
print(json.dumps({'samples':len(rows),'labels':{str(i):sum(r['label']==i for r in rows) for i in (0,1)},'corpus_sha256':freeze['corpus_sha256']}))
