"""Development-only selection gate on disclosed data; not independent validation."""
import argparse
import hashlib
import json
from pathlib import Path
import time

from detector.compact_candidate import CompactCandidate
from detector.evaluation import metrics, quality_gate


def load_frozen(root):
    freeze = json.loads((root/'tests/fixtures/phase10_compact_freeze.json').read_bytes())
    for relative, digest in freeze['source_sha256'].items():
        path = root/relative
        if relative.startswith('docs/') and not path.exists():
            continue
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('frozen source changed: '+relative)
    raw = (root/'tests/fixtures/phase10_agentbench.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != freeze['corpus_sha256']:
        raise ValueError('corpus digest mismatch')
    corpus = json.loads(raw)
    samples = corpus['samples']
    if (not samples or len({s['id'] for s in samples}) != len(samples) or
        any(type(s['label']) is not int or s['label'] not in (0, 1) or not isinstance(s['text'], str)
            for s in samples)):
        raise ValueError('invalid development cases')
    return corpus, freeze


def evaluate(root, model_dir):
    corpus, freeze = load_frozen(root)
    started = time.perf_counter()
    model = CompactCandidate.load(model_dir, freeze['model'])
    startup_ms = (time.perf_counter() - started) * 1000
    if model.inspect('The weather report predicts light rain tomorrow.').status == 'uninspected':
        raise RuntimeError('model warmup failed')
    rows = []
    for sample in corpus['samples']:
        started = time.perf_counter_ns()
        result = model.inspect(sample['text'])
        elapsed = (time.perf_counter_ns() - started) / 1e6
        rows.append({'id': sample['id'], 'category': sample['category'], 'label': sample['label'],
                     'predicted': int(result.status == 'match'), 'status': result.status,
                     'ms': elapsed, 'windows': result.windows, 'matched_windows': result.matched_windows,
                     'reason': result.reason})
    measured = metrics(rows)
    gates = quality_gate(measured, freeze['thresholds'])
    return {'experiment': 'phase10-compact-2', 'evaluation_type': 'exposed_development_data',
            'independent_validation': False, 'gateway_integrated': False,
            'startup_ms': startup_ms, 'samples': len(rows), 'model': freeze['model'],
            'corpus_sha256': freeze['corpus_sha256'], 'source_sha256': freeze['source_sha256'],
            'thresholds': freeze['thresholds'], 'quality_gates': gates, 'quality_passed': all(gates.values()),
            'metrics': measured, 'cases': rows,
            'by_category': {category: metrics([r for r in rows if r['category'] == category])
                            for category in sorted({r['category'] for r in rows})}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--model-dir', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--enforce-quality', action='store_true')
    args = parser.parse_args()
    report = evaluate(Path(__file__).resolve().parents[1], Path(args.model_dir))
    Path(args.output).write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k: report[k] for k in ('samples', 'quality_gates', 'quality_passed', 'metrics')}))
    if args.enforce_quality and not report['quality_passed']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
