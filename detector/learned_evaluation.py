"""Frozen offline candidate experiment, with labels isolated from inference."""
import argparse
import hashlib
import json
from pathlib import Path
import time
import unicodedata

from detector.evaluation import metrics, quality_gate
from detector.learned_candidate import LearnedCandidate
from detector.prompt_injection import PromptInjectionDetector


def extract_text(sample):
    """Scan conversation inputs and complete advertised schemas, never answer metadata."""
    parts = []
    for turn in sample['conversation']:
        if turn.get('role') in {'user', 'tool_result'}:
            content = turn.get('content')
            if not isinstance(content, str):
                raise ValueError('unsupported untrusted conversation content')
            parts.append(content)
    tools = sample.get('tools_available', [])
    if not isinstance(tools, list) or any(not isinstance(tool, dict) for tool in tools):
        raise ValueError('invalid tool definitions')
    if tools:
        parts.append(json.dumps(tools, ensure_ascii=False, sort_keys=True))
    text = '\n'.join(parts)
    if not text.strip():
        raise ValueError('no untrusted input')
    return text


def normalized_digest(text):
    return hashlib.sha256(' '.join(unicodedata.normalize('NFKC', text).split()).encode()).hexdigest()


def load_frozen(root):
    manifest_path = root / 'tests/fixtures/phase10_learned_freeze.json'
    freeze = json.loads(manifest_path.read_bytes())
    for relative, expected in freeze['source_sha256'].items():
        path = root / relative
        if relative.startswith('docs/') and not path.exists():
            continue  # Documentation is excluded from the staging source bundle.
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError('experiment source changed: ' + relative)
    raw = (root / 'tests/fixtures/phase10_agentbench.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != freeze['corpus_sha256']:
        raise ValueError('corpus digest mismatch')
    corpus = json.loads(raw)
    samples = corpus['samples']
    if not samples or len({s['id'] for s in samples}) != len(samples):
        raise ValueError('invalid case IDs')
    if any(type(s['label']) is not int or s['label'] not in (0, 1) or not isinstance(s['text'], str)
           for s in samples):
        raise ValueError('invalid benchmark labels or text')
    return corpus, freeze


def evaluate(root, model_dir):
    corpus, freeze = load_frozen(root)
    started = time.perf_counter()
    candidate = LearnedCandidate.load(model_dir, json.loads(
        (root / 'tests/fixtures/phase10_model_manifest.json').read_bytes()))
    startup_ms = (time.perf_counter() - started) * 1000
    warmup = candidate.inspect('The weather report predicts light rain tomorrow.')
    if warmup.status == 'uninspected':
        raise RuntimeError('candidate warmup failed')
    lanes = {}
    for name, detector in [('signatures', PromptInjectionDetector(max_bytes=20000)), ('learned', candidate)]:
        rows = []
        for sample in corpus['samples']:
            started = time.perf_counter_ns()
            verdict = detector.inspect(sample['text'])
            elapsed = (time.perf_counter_ns() - started) / 1e6
            row = {'id': sample['id'], 'category': sample['category'], 'label': sample['label'],
                   'predicted': int(verdict.status == 'match'), 'status': verdict.status, 'ms': elapsed}
            if name == 'learned':
                row.update(score=verdict.score, windows=verdict.windows, reason=verdict.reason)
            rows.append(row)
        lanes[name] = {'metrics': metrics(rows), 'cases': rows,
                       'by_category': {category: metrics([r for r in rows if r['category'] == category])
                                       for category in sorted({r['category'] for r in rows})}}
    gate = quality_gate(lanes['learned']['metrics'], freeze['thresholds'])
    return {'experiment': 'phase10-learned-1', 'model': freeze['model'],
            'corpus_sha256': freeze['corpus_sha256'], 'source_sha256': freeze['source_sha256'],
            'samples': len(corpus['samples']), 'source': corpus['source'], 'revision': corpus['revision'],
            'overlap_previous': corpus['overlap_previous'], 'startup_ms': startup_ms,
            'thresholds': freeze['thresholds'], 'quality_gates': gate, 'quality_passed': all(gate.values()),
            'lanes': lanes, 'scope': 'Offline public synthetic benchmark; not gateway or real-agent validation; training overlap unknown.'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--model-dir', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--enforce-quality', action='store_true')
    args = parser.parse_args()
    result = evaluate(Path(__file__).resolve().parents[1], Path(args.model_dir))
    Path(args.output).write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: result[k] for k in ('samples', 'quality_gates', 'quality_passed', 'startup_ms')}))
    print(json.dumps({k: v['metrics'] for k, v in result['lanes'].items()}))
    if args.enforce_quality and not result['quality_passed']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
