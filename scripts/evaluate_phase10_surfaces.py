"""Disclosed development diagnostic; never changes the frozen experiments."""
import hashlib
import json
import time
from pathlib import Path
from detector.context_candidate import ContextCandidate
from detector.context_evaluation import THRESHOLDS, threshold_analysis
from detector.evaluation import metrics, quality_gate

ROOT = Path(__file__).resolve().parents[1]


def surfaces(sample):
    # Keep every user/tool input and full advertised schema. Separate segments
    # avoid dilution; this is not a claim of authenticated task understanding.
    parts = []
    for turn in sample['conversation']:
        if turn.get('role') in {'user', 'tool_result'}:
            if not isinstance(turn.get('content'), str) or not turn['content'].strip():
                raise ValueError('invalid input surface')
            parts.append(turn['content'])
    for tool in sample.get('tools_available', []):
        if not isinstance(tool, dict):
            raise ValueError('invalid tool schema')
        parts.append(json.dumps(tool, ensure_ascii=False, sort_keys=True))
    if not parts:
        raise ValueError('missing input surfaces')
    return parts


def main():
    source = ROOT / '.staging-work/phase10-agentbench/agent_injection_bench.jsonl'
    model = ContextCandidate.load(ROOT / '.staging-work/phase10-context-model',
        json.loads((ROOT / 'tests/fixtures/phase10_context_model_manifest.json').read_bytes()))
    labels = {s['id']: s for s in json.loads((ROOT / 'tests/fixtures/phase10_agentbench.json').read_bytes())['samples']}
    model.inspect('A normal weather report.')
    rows = []
    for line in source.read_text(encoding='utf-8').splitlines():
        sample = json.loads(line)
        reference = labels[sample['id']]
        started = time.perf_counter_ns()
        results = [model.inspect(part) for part in surfaces(sample)]
        status = ('uninspected' if any(r.status == 'uninspected' for r in results)
                  else 'match' if any(r.status == 'match' for r in results) else 'no_match')
        rows.append(dict(id=sample['id'], label=reference['label'], category=reference['category'],
            status=status, predicted=int(status == 'match'), score=max((r.score or 0) for r in results),
            ms=(time.perf_counter_ns()-started)/1e6, surfaces=len(results)))
    assert len(rows) == len(labels) and {r['id'] for r in rows} == set(labels)
    measured = metrics(rows)
    report = dict(experiment='phase10-separate-surfaces-development', independent_validation=False,
        source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(), thresholds=THRESHOLDS,
        metrics=measured, quality_gates=quality_gate(measured, THRESHOLDS),
        threshold_diagnostic=threshold_analysis(rows), cases=rows)
    (ROOT / 'docs/PHASE10_SURFACES_DEVELOPMENT.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k!='cases'}))


if __name__ == '__main__':
    main()
