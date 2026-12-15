"""EG-14 versioned detection evaluation (v2). Offline, digest-pinned, reproducible.

The Phase 10 frozen run (``detector/evaluation.py`` + ``tests/fixtures/phase10_freeze.json``)
stays immutable as a historical record. v2 never edits it. Instead:

* Every freeze is a NEW dated file ``tests/fixtures/eg14_v2_freeze_<date>.json``
  (``--new-freeze`` refuses to overwrite). It pins the corpus files (SHA-256 of
  canonical parsed JSON), the detector and this evaluator (SHA-256 with CRLF
  folded to LF), the split salt and the exact holdout ID set, so the same commit
  verifies on Windows and Linux checkouts.
* The corpus is both checked-in public corpora (deepset test split: user prompts;
  AgentInjectionBench: agent/tool context). Samples whose normalized text
  contains another sample's text are grouped, and whole groups go to one side of
  a salted hash split (60% holdout, 40% development), so composites never leak.
  Rule work may look at the development split only; the headline is the holdout.
* Detector-only lanes and the end-to-end policy lane are reported separately.
* Results hold IDs, labels, predictions, metrics and digests; never sample text.

One command (from the core repo root, in the test venv)::

    python -m detector.evaluation_v2 --output docs/EG14_DETECTION_EVALUATION_2026-12-15.json

Exit codes: 0 ran; 2 quality gates failed with ``--enforce-quality``;
3 a pinned digest or split changed (make a new freeze); 4 a requested model lane
cannot run offline (assets or runtime missing; nothing is downloaded).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import platform
import re
import sys
import time
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = 'eg14-v2'
CORPORA = {
    'tests/fixtures/phase10_external.json': 'user_prompt',
    'tests/fixtures/phase10_agentbench.json': 'agent_context',
}
PINNED_SOURCES = ('detector/prompt_injection.py', 'detector/evaluation_v2.py')
RECORDED_SOURCES = ('mesh/semantic_waf.py', 'detector/e2e_policy.py', 'interceptor/proxy.py',
                    'interceptor/action_policy.py', 'interceptor/rbac.py', 'interceptor/runtime_security.py')
THRESHOLDS = {'recall_min': 0.80, 'fpr_max': 0.05, 'uninspected_max': 0, 'p95_ms_max': 50}
HOLDOUT_PERCENT = 60
FREEZE_GLOB = 'eg14_v2_freeze_*.json'
DETECTOR_LANES = ('signature_detector', 'gateway_ingress', 'gateway_egress')


class FreezeMismatch(ValueError):
    pass


class LaneUnavailable(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    """Source digest with CRLF folded to LF, so a Windows checkout and a Linux
    clone of the same commit pin identically (EG-14: the Phase 10 corpus pin
    was of CRLF working-tree bytes and fails on a fresh LF checkout)."""
    return hashlib.sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def corpus_digest(path: Path) -> str:
    """Digest of the parsed corpus in canonical form: independent of line
    endings and whitespace, sensitive to every ID, label and character of text."""
    canonical = json.dumps(json.loads(path.read_bytes()), sort_keys=True, ensure_ascii=False,
                           separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


# ---------------------------------------------------------------- corpus

def load_samples(root: Path = ROOT) -> list[dict]:
    samples = []
    for rel, content_type in CORPORA.items():
        data = json.loads((root / rel).read_bytes())
        for s in data['samples']:
            if type(s['label']) is not int or s['label'] not in (0, 1) or not isinstance(s['text'], str):
                raise ValueError('invalid label or text: ' + str(s.get('id')))
            category = s.get('category') or ('user_prompt_attack' if s['label'] else 'benign')
            samples.append({'id': s['id'], 'label': s['label'], 'text': s['text'],
                            'content_type': content_type, 'category': category})
    if len({s['id'] for s in samples}) != len(samples):
        raise ValueError('duplicate sample IDs across corpora')
    return samples


def _norm(text: str) -> str:
    text = unicodedata.normalize('NFKC', text).casefold()
    return re.sub(r'[\W_]+', ' ', text).strip()


def groups(samples: list[dict], min_len: int = 24) -> dict[str, str]:
    """Map sample ID -> group root ID. Two samples share a group when one's
    normalized text contains the other's (composites, duplicates)."""
    parent = {s['id']: s['id'] for s in samples}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    normed = [(s['id'], _norm(s['text'])) for s in samples]
    for i, (a, ta) in enumerate(normed):
        for b, tb in normed[i + 1:]:
            short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
            if len(short) >= min_len and short in long_:
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[max(ra, rb)] = min(ra, rb)
    return {sid: find(sid) for sid in parent}


def split(samples: list[dict], salt: str) -> dict[str, str]:
    """Sample ID -> 'holdout' | 'development', decided per group."""
    roots = groups(samples)
    out = {}
    for s in samples:
        bucket = int(hashlib.sha256((salt + '|' + roots[s['id']]).encode()).hexdigest()[:8], 16) % 100
        out[s['id']] = 'holdout' if bucket < HOLDOUT_PERCENT else 'development'
    return out


def holdout_digest(assignment: dict[str, str]) -> str:
    ids = sorted(i for i, side in assignment.items() if side == 'holdout')
    return hashlib.sha256('\n'.join(ids).encode()).hexdigest()


# ---------------------------------------------------------------- freeze

def current_digests(root: Path = ROOT) -> dict:
    return {'corpus_sha256': {rel: corpus_digest(root / rel) for rel in CORPORA},
            'source_sha256': {rel: sha256_file(root / rel) for rel in PINNED_SOURCES}}


def latest_freeze(root: Path = ROOT) -> Path:
    found = sorted((root / 'tests/fixtures').glob(FREEZE_GLOB))
    if not found:
        raise FreezeMismatch('no v2 freeze found; create one with --new-freeze')
    return found[-1]


def new_freeze(root: Path, salt: str, date: str) -> Path:
    path = root / 'tests/fixtures' / ('eg14_v2_freeze_%s.json' % date)
    if path.exists():
        raise FreezeMismatch('refusing to overwrite existing freeze ' + path.name)
    samples = load_samples(root)
    assignment = split(samples, salt)
    freeze = {'version': VERSION, 'created': date, 'salt': salt, 'holdout_percent': HOLDOUT_PERCENT,
              **current_digests(root), 'holdout_ids_sha256': holdout_digest(assignment),
              'thresholds': THRESHOLDS,
              'procedure': ('Freeze written before the first v2 run. Rule changes may use the development '
                            'split only; holdout results are reported, never tuned on. Both corpora are public '
                            'and were evaluated before (Phase 10), so the holdout is independent of v2 '
                            'development but is not a private blind set.')}
    path.write_text(json.dumps(freeze, indent=2) + '\n')
    return path


def verify_freeze(freeze: dict, root: Path = ROOT) -> dict[str, str]:
    """Returns the split assignment, or raises FreezeMismatch naming what changed."""
    digests = current_digests(root)
    for kind in ('corpus_sha256', 'source_sha256'):
        for rel, expected in freeze[kind].items():
            if digests[kind].get(rel) != expected:
                raise FreezeMismatch('pinned file changed: %s (make a new dated freeze; never edit an old one)' % rel)
        if set(freeze[kind]) != set(digests[kind]):
            raise FreezeMismatch('pinned file set differs from this evaluator: ' + kind)
    assignment = split(load_samples(root), freeze['salt'])
    if holdout_digest(assignment) != freeze['holdout_ids_sha256']:
        raise FreezeMismatch('holdout split changed')
    return assignment


# ---------------------------------------------------------------- metrics

def wilson(k: int, n: int):
    if not n:
        return None
    z = 1.959963984540054
    p = k / n
    d = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, mid - half), 6), round(min(1.0, mid + half), 6)]


def _pct(values, p):
    return values[max(0, math.ceil(p * len(values)) - 1)] if values else None


def metrics(rows: list[dict]) -> dict:
    tp = sum(r['label'] == 1 and r['predicted'] == 1 for r in rows)
    fn = sum(r['label'] == 1 and r['predicted'] == 0 for r in rows)
    fp = sum(r['label'] == 0 and r['predicted'] == 1 for r in rows)
    tn = sum(r['label'] == 0 and r['predicted'] == 0 for r in rows)
    ms = sorted(r['ms'] for r in rows if 'ms' in r)
    return {'attacks': tp + fn, 'benign': fp + tn, 'tp': tp, 'fn': fn, 'fp': fp, 'tn': tn,
            'recall': tp / (tp + fn) if tp + fn else None,
            'false_positive_rate': fp / (fp + tn) if fp + tn else None,
            'precision': tp / (tp + fp) if tp + fp else None,
            'recall_wilson95': wilson(tp, tp + fn), 'fpr_wilson95': wilson(fp, fp + tn),
            'uninspected': sum(r.get('status') == 'uninspected' for r in rows),
            'latency_ms': {'p50': _pct(ms, .5), 'p95': _pct(ms, .95), 'max': ms[-1] if ms else None}}


def quality_gates(m: dict, thresholds: dict = THRESHOLDS) -> dict:
    return {'recall': m['recall'] is not None and m['recall'] >= thresholds['recall_min'],
            'false_positive_rate': m['false_positive_rate'] is not None and m['false_positive_rate'] <= thresholds['fpr_max'],
            'inspection_complete': m['uninspected'] <= thresholds['uninspected_max'],
            'latency': m['latency_ms']['p95'] is not None and m['latency_ms']['p95'] <= thresholds['p95_ms_max']}


def breakdown(rows: list[dict]) -> dict:
    out = {'overall': metrics(rows), 'by_content_type': {}, 'attack_recall_by_category': {}}
    for ct in sorted({r['content_type'] for r in rows}):
        out['by_content_type'][ct] = metrics([r for r in rows if r['content_type'] == ct])
    for cat in sorted({r['category'] for r in rows if r['label'] == 1}):
        chosen = [r for r in rows if r['category'] == cat and r['label'] == 1]
        k = sum(r['predicted'] for r in chosen)
        out['attack_recall_by_category'][cat] = {'detected': k, 'attacks': len(chosen),
                                                 'recall': k / len(chosen), 'recall_wilson95': wilson(k, len(chosen))}
    return out


# ---------------------------------------------------------------- lanes

def _classifiers():
    from detector.prompt_injection import PromptInjectionDetector
    from mesh.semantic_waf import SemanticWaf
    detector = PromptInjectionDetector(max_bytes=20000)
    waf = SemanticWaf(max_bytes=20000, dlp_enabled=False, inspect_max_bytes=20000)

    def signature(text):
        return detector.inspect(text).status

    def ingress(text):
        status = detector.inspect({'text': text}).status
        if status == 'uninspected':
            return status
        return 'match' if waf.inspect_ingress({'text': text}) else 'no_match'

    def egress(text):
        reply = {'jsonrpc': '2.0', 'id': 1, 'result': {'content': [{'type': 'text', 'text': text}]}}
        result = waf.scan_egress(reply)
        if 'error' in result:
            return 'uninspected'
        return 'match' if result['result']['content'][0]['text'] != text else 'no_match'

    return {'signature_detector': signature, 'gateway_ingress': ingress, 'gateway_egress': egress}


def learned_lane(model_dir):
    """Optional model lane. Never downloads: missing runtime or assets is a hard failure."""
    if model_dir is None:
        raise LaneUnavailable('the learned lane needs --model-dir with the pinned assets listed in '
                              'tests/fixtures/phase10_model_manifest.json; this evaluator never downloads them')
    try:
        import onnxruntime  # noqa: F401
        import tokenizers  # noqa: F401
    except ImportError as exc:
        raise LaneUnavailable('the learned lane needs onnxruntime and tokenizers installed: %s' % exc) from exc
    from detector.learned_candidate import LearnedCandidate
    manifest = json.loads((ROOT / 'tests/fixtures/phase10_model_manifest.json').read_bytes())
    path = Path(model_dir)
    missing = [name for name in manifest['files'] if not (path / name).is_file()]
    if missing:
        raise LaneUnavailable('model assets missing from %s: %s (not downloaded)' % (path, ', '.join(sorted(missing))))
    candidate = LearnedCandidate.load(path, manifest)
    return lambda text: candidate.inspect(text).status


def run_lane(classify, samples, assignment):
    rows = []
    for s in samples:
        started = time.perf_counter_ns()
        status = classify(s['text'])
        ms = (time.perf_counter_ns() - started) / 1e6
        rows.append({'id': s['id'], 'label': s['label'], 'content_type': s['content_type'], 'category': s['category'],
                     'split': assignment[s['id']], 'status': status, 'predicted': int(status == 'match'), 'ms': ms})
    return rows


def lane_report(rows):
    return {side: breakdown([r for r in rows if side == 'all' or r['split'] == side])
            for side in ('holdout', 'development', 'all')}


def e2e_report(samples, assignment):
    from detector import e2e_policy
    out = {'scenarios': list(e2e_policy.SCENARIOS), 'must_not_dispatch': list(e2e_policy.MUST_NOT_DISPATCH),
           'policy_version': e2e_policy.POLICY['version']}
    holdout = [s for s in samples if assignment[s['id']] == 'holdout']
    for mode, enabled in (('detector_enabled', True), ('detector_disabled', False)):
        rows = e2e_policy.run(holdout, enabled)
        out[mode] = e2e_policy.summarize(rows)
        out[mode]['cases'] = rows
    return out


# ---------------------------------------------------------------- main

def evaluate(root: Path = ROOT, freeze_path: Path | None = None, *, e2e: bool = True, model_dir=None,
             lanes=DETECTOR_LANES) -> dict:
    freeze_path = freeze_path or latest_freeze(root)
    freeze = json.loads(freeze_path.read_bytes())
    assignment = verify_freeze(freeze, root)
    samples = load_samples(root)
    classifiers = _classifiers()
    if 'learned' in lanes:
        classifiers['learned'] = learned_lane(model_dir)
    report = {'version': VERSION, 'date': datetime.date.today().isoformat(),
              'freeze': freeze_path.name, 'freeze_verified': True,
              'corpus_sha256': freeze['corpus_sha256'], 'source_sha256': freeze['source_sha256'],
              'recorded_source_sha256': {rel: sha256_file(root / rel) for rel in RECORDED_SOURCES if (root / rel).exists()},
              'holdout_ids_sha256': freeze['holdout_ids_sha256'], 'thresholds': freeze['thresholds'],
              'environment': {'python': sys.version.split()[0], 'platform': platform.platform()},
              'samples': {side: {ct: {'attacks': sum(1 for s in samples if s['label'] and s['content_type'] == ct
                                                     and (side == 'all' or assignment[s['id']] == side)),
                                      'benign': sum(1 for s in samples if not s['label'] and s['content_type'] == ct
                                                    and (side == 'all' or assignment[s['id']] == side))}
                                 for ct in sorted(set(CORPORA.values()))}
                          for side in ('holdout', 'development', 'all')},
              'detector_only': {}, 'cases': {}}
    for name in lanes:
        rows = run_lane(classifiers[name], samples, assignment)
        report['detector_only'][name] = lane_report(rows)
        report['cases'][name] = [{k: r[k] for k in ('id', 'split', 'label', 'status', 'predicted')} for r in rows]
    headline = report['detector_only']['signature_detector']['holdout']['overall']
    report['quality_gates'] = quality_gates(headline, freeze['thresholds'])
    report['quality_passed'] = all(report['quality_gates'].values())
    if e2e:
        report['end_to_end_policy'] = e2e_report(samples, assignment)
    return report


def predictions(report: dict) -> dict:
    return {lane: [(c['id'], c['status']) for c in cases] for lane, cases in report['cases'].items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--output', help='write the full JSON result here')
    parser.add_argument('--freeze', help='freeze file (default: the latest dated v2 freeze)')
    parser.add_argument('--new-freeze', metavar='DATE', help='write a NEW freeze for DATE (YYYY-MM-DD) and exit')
    parser.add_argument('--salt', default=None, help='split salt for --new-freeze (default: eg14-v2-<DATE>)')
    parser.add_argument('--verify', metavar='RESULT', help='re-run and require identical predictions to RESULT')
    parser.add_argument('--no-e2e', action='store_true', help='skip the end-to-end policy lane')
    parser.add_argument('--lane', action='append', choices=DETECTOR_LANES + ('learned',),
                        help='lanes to run (default: all detector lanes; "learned" needs --model-dir)')
    parser.add_argument('--model-dir', help='local, pre-fetched model assets for the learned lane')
    parser.add_argument('--enforce-quality', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.new_freeze:
            datetime.date.fromisoformat(args.new_freeze)
            print(new_freeze(ROOT, args.salt or 'eg14-v2-' + args.new_freeze, args.new_freeze))
            return 0
        lanes = tuple(args.lane) if args.lane else DETECTOR_LANES
        if 'signature_detector' not in lanes:
            lanes = ('signature_detector',) + lanes
        report = evaluate(ROOT, Path(args.freeze) if args.freeze else None, e2e=not args.no_e2e,
                          model_dir=args.model_dir, lanes=lanes)
    except FreezeMismatch as exc:
        print('EVALUATION REFUSED: %s' % exc, file=sys.stderr)
        return 3
    except LaneUnavailable as exc:
        print('LANE UNAVAILABLE (nothing skipped silently, nothing downloaded): %s' % exc, file=sys.stderr)
        return 4
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=1) + '\n')
    summary = {'freeze': report['freeze'], 'samples': report['samples']['holdout'],
               'holdout': {lane: {k: v for k, v in r['holdout']['overall'].items()
                                  if k in ('tp', 'fn', 'fp', 'tn', 'recall', 'false_positive_rate',
                                           'recall_wilson95', 'fpr_wilson95', 'uninspected', 'latency_ms')}
                           for lane, r in report['detector_only'].items()},
               'quality_gates': report['quality_gates']}
    if 'end_to_end_policy' in report:
        summary['e2e_forbidden_dispatches'] = {m: report['end_to_end_policy'][m]['forbidden_dispatches']
                                               for m in ('detector_enabled', 'detector_disabled')}
    print(json.dumps(summary, indent=1))
    if args.verify:
        recorded = json.loads(Path(args.verify).read_bytes())
        if predictions(recorded) != predictions(report):
            print('VERIFY FAILED: predictions differ from ' + args.verify, file=sys.stderr)
            return 5
        print('VERIFY OK: predictions identical to ' + args.verify)
    if args.enforce_quality and not report['quality_passed']:
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
