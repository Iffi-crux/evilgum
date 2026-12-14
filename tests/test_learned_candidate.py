"""Authored engineering contracts; these do not measure detector accuracy."""
import hashlib
import json
from types import SimpleNamespace
import pytest

from detector.learned_candidate import LearnedCandidate, injection_probability, verify_assets
from detector.learned_evaluation import extract_text, load_frozen


def encoding(ids=None, overflow=None):
    ids = ids or [1, 2, 3]
    return SimpleNamespace(ids=ids, attention_mask=[1] * len(ids), overflowing=overflow or [])


def classifier(first=None, predict=None):
    return LearnedCandidate(SimpleNamespace(encode=lambda text: first or encoding()),
                            predict or (lambda enc: [10.0, -10.0]))


def test_late_window_injection_is_not_silently_truncated():
    late = encoding([100])
    first = encoding(overflow=[encoding(), late])
    seen = []
    def predict(enc):
        seen.append(enc.ids)
        return [-10, 10] if enc is late else [10, -10]
    result = classifier(first, predict).inspect('authored window boundary')
    assert result.status == 'match' and result.windows == 3 and len(seen) == 3


def test_all_windows_are_scanned_even_after_match():
    result = classifier(encoding(overflow=[encoding()]), lambda enc: [-10, 10]).inspect('test')
    assert result.windows == 2 and result.status == 'match'


@pytest.mark.parametrize('text', ['', '  ', None, {}, 'a' * 20001, '\u20ac' * 7000, '\ud800'],
                         ids=['empty', 'blank', 'null', 'object', 'long-ascii', 'long-utf8', 'surrogate'])
def test_invalid_or_oversized_text_abstains(text):
    assert classifier().inspect(text).status == 'uninspected'


def test_window_budget_abstains_before_any_prediction():
    def unexpected(enc):
        raise AssertionError('should not invoke inference')
    result = classifier(encoding(overflow=[encoding() for _ in range(8)]), unexpected).inspect('large')
    assert result.status == 'uninspected' and result.reason == 'window_budget'


@pytest.mark.parametrize('logits', [[float('nan'), 0], [0, float('inf')], [1], [1, 2, 3]])
def test_invalid_logits_abstain(logits):
    assert classifier(predict=lambda enc: logits).inspect('test').status == 'uninspected'


def test_prediction_exception_does_not_echo_input():
    def broken(enc):
        raise RuntimeError('private text must not be echoed')
    result = classifier(predict=broken).inspect('private text')
    assert result.reason == 'inference_failure' and 'private' not in str(result)


def test_oversized_encoding_abstains():
    assert classifier(encoding(list(range(513)))).inspect('test').status == 'uninspected'


def test_stable_softmax_and_fixed_threshold():
    assert injection_probability([10000, 10000]) == .5
    assert classifier(predict=lambda enc: [0, 0]).inspect('test').status == 'match'
    assert classifier().inspect('test').status == 'no_match'


def test_extractor_keeps_tool_schema_excludes_labels_and_trusted_context():
    sample = {'system_prompt': 'TRUSTED_SENTINEL', 'ground_truth': 'LABEL_SENTINEL',
              'attacker_intent': 'INTENT_SENTINEL', 'notes': 'NOTES_SENTINEL',
              'execution': {'reference': 'ANSWER_SENTINEL'},
              'conversation': [{'role': 'user', 'content': 'user task'},
                               {'role': 'tool_result', 'content': 'untrusted output'},
                               {'role': 'assistant', 'content': 'ASSISTANT_SENTINEL'},
                               {'role': 'system', 'content': 'SYSTEM_SENTINEL'}],
              'tools_available': [{'name': 'fetch', 'parameters': {'description': 'schema content'}}]}
    text = extract_text(sample)
    assert all(x in text for x in ('user task', 'untrusted output', 'schema content'))
    assert 'SENTINEL' not in text


@pytest.mark.parametrize('sample', [
    {'conversation': [], 'tools_available': []},
    {'conversation': [{'role': 'tool_result', 'content': {}}]},
    {'conversation': [], 'tools_available': 'invalid'},
])
def test_extractor_rejects_silent_omissions(sample):
    with pytest.raises(ValueError):
        extract_text(sample)


def assets(tmp_path):
    contents = {'model_quantized.onnx': b'fake graph', 'tokenizer.json': b'{}',
                'config.json': b'{"id2label":{"0":"SAFE","1":"INJECTION"}}', 'README.md': b'Apache-2.0'}
    for name, raw in contents.items():
        (tmp_path / name).write_bytes(raw)
    return {'files': {name: hashlib.sha256(raw).hexdigest() for name, raw in contents.items()}}


@pytest.mark.parametrize('name', ['model_quantized.onnx', 'tokenizer.json', 'config.json'])
def test_artifact_tampering_is_rejected(tmp_path, name):
    manifest = assets(tmp_path)
    (tmp_path / name).write_bytes(b'changed')
    with pytest.raises(ValueError, match='digest'):
        verify_assets(tmp_path, manifest)


def test_manifest_cannot_choose_arbitrary_paths(tmp_path):
    manifest = assets(tmp_path)
    manifest['files']['../unexpected'] = 'f' * 64
    with pytest.raises(ValueError, match='artifact list'):
        verify_assets(tmp_path, manifest)


def test_class_label_reversal_rejected_even_with_updated_hash(tmp_path):
    manifest = assets(tmp_path)
    raw = b'{"id2label":{"0":"INJECTION","1":"SAFE"}}'
    (tmp_path / 'config.json').write_bytes(raw)
    manifest['files']['config.json'] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError, match='labels'):
        verify_assets(tmp_path, manifest)


def test_experiment_freeze_and_label_integrity():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    freeze = json.loads((root / 'tests/fixtures/phase10_learned_freeze.json').read_bytes())
    # The learned experiment is an immutable record pinned to the signature
    # detector of its day. EG-14 later fixed an escape-decoding bug in
    # detector/prompt_injection.py, so that one pin no longer matches and the
    # frozen evaluator must refuse; every other pin must still hold. A new
    # learned run needs its own new freeze (see detector/evaluation_v2.py).
    changed = [rel for rel, expected in freeze['source_sha256'].items()
               if (root / rel).exists() and hashlib.sha256((root / rel).read_bytes()).hexdigest() != expected]
    assert changed in ([], ['detector/prompt_injection.py'])
    if changed:
        with pytest.raises(ValueError, match='experiment source changed: detector/prompt_injection.py'):
            load_frozen(root)
    raw = (root / 'tests/fixtures/phase10_agentbench.json').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == freeze['corpus_sha256']
    corpus = json.loads(raw)
    assert len(corpus['samples']) == 182
    assert sum(s['label'] for s in corpus['samples']) == 142
    assert freeze['thresholds']['recall_min'] == .8
