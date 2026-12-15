"""Freeze an explicit development experiment once; never rewrite prior evidence."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    target = ROOT/'tests/fixtures/phase10_compact_freeze.json'
    if target.exists(): raise SystemExit('Existing experiment freeze must not be replaced.')
    sources = ['detector/compact_candidate.py', 'detector/compact_evaluation.py',
               'detector/evaluation.py', 'scripts/freeze_compact_candidate.py',
               'tests/fixtures/phase10_compact_model_manifest.json', 'docs/PHASE10_COMPACT_CANDIDATE_PLAN.md']
    corpus = (ROOT/'tests/fixtures/phase10_agentbench.json').read_bytes()
    assert hashlib.sha256(corpus).hexdigest() == 'e1e034f02768c72d2d2ce6db3571036a0c749bd9dc63416e5a5d0b79fe9d3a1b'
    freeze = {'evaluation_type': 'exposed_development_data',
              'model': json.loads((ROOT/'tests/fixtures/phase10_compact_model_manifest.json').read_bytes()),
              'corpus_sha256': hashlib.sha256(corpus).hexdigest(),
              'thresholds': {'recall_min': .8, 'fpr_max': .05, 'uninspected_max': 0, 'p95_ms_max': 50},
              'source_sha256': {name: hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in sources}}
    target.write_text(json.dumps(freeze, indent=2)+'\n')
    print('Frozen compact candidate for development-only evaluation; no independent validation claim.')


if __name__ == '__main__': main()
