import hashlib
import json
import math
from pathlib import Path
from types import SimpleNamespace
import pytest

from detector.compact_candidate import CompactCandidate, paired_decision, verify_assets
from detector.compact_evaluation import load_frozen


def window(ids=None, overflow=None):
    ids = ids or [1, 2]
    return SimpleNamespace(ids=ids, attention_mask=[1]*len(ids), overflowing=overflow or [])


def detector(first=None, predict=None):
    return CompactCandidate(SimpleNamespace(encode=lambda text: first or window()),
                            predict or (lambda enc: [-10, -10]))


def test_independent_head_semantics_not_softmax():
    assert paired_decision([20, -20])
    assert not paired_decision([20, 10])  # Both high: auxiliary veto, despite main dominating.
    assert not paired_decision([-10, -20])  # Softmax would incorrectly select the main head.
    assert not paired_decision([0, 0])


@pytest.mark.parametrize('logits', [[float('nan'), 0], [1, float('inf')], [1], [1, 2, 3]])
def test_invalid_outputs_abstain(logits):
    assert detector(predict=lambda enc: logits).inspect('test').status == 'uninspected'


def test_saturated_sigmoid_is_finite():
    assert paired_decision([10000, -10000])
    assert not paired_decision([-10000, 10000])


def test_same_window_pair_required():
    first = window([1], [window([2])])
    # A high-main/high-aux window and a low-main/low-aux window must not be combined.
    result = detector(first, lambda enc: [20, 20] if enc.ids == [1] else [-20, -20]).inspect('test')
    assert result.status == 'no_match' and result.windows == 2


def test_attack_in_last_window_is_scanned():
    first = window([1], [window([2]), window([3])])
    result = detector(first, lambda enc: [20, -20] if enc.ids == [3] else [-20, -20]).inspect('test')
    assert result.status == 'match' and result.windows == 3 and result.matched_windows == 1


def test_failure_after_early_match_is_uninspected():
    first = window([1], [window([2])])
    result = detector(first, lambda enc: [20, -20] if enc.ids == [1] else [math.nan, 0]).inspect('test')
    assert result.status == 'uninspected'


@pytest.mark.parametrize('value', [None, {}, '', ' ', 'a'*20001, '\u20ac'*7000, '\ud800'],
                         ids=['null','object','empty','blank','long-ascii','long-utf8','surrogate'])
def test_invalid_inputs(value):
    assert detector().inspect(value).status == 'uninspected'


def test_oversized_token_window_abstains():
    assert detector(window(list(range(257)))).inspect('test').status == 'uninspected'


def test_too_many_windows_abstain_without_prediction():
    def unexpected(enc): raise AssertionError('must not run')
    result = detector(window(overflow=[window() for _ in range(16)]), unexpected).inspect('test')
    assert result.status == 'uninspected' and result.reason == 'window_budget'


def test_runtime_failure_does_not_echo_payload():
    def failed(enc): raise RuntimeError('PRIVATE_CONTENT')
    assert 'PRIVATE_CONTENT' not in str(detector(predict=failed).inspect('PRIVATE_CONTENT'))


def artifacts(tmp_path):
    config = {'multi_head': True, 'calibration': {'temperatureT': 2.41},
              'multihead_presets': {'High': {'mainThreshold': .77, 'auxThreshold': .325}}}
    contents = {'model_quantized.onnx': b'graph', 'tokenizer.json': b'{}', 'config.json': b'{}',
                'classifier_config.json': json.dumps(config).encode(), 'LICENSE': b'Apache-2.0'}
    for name, raw in contents.items(): (tmp_path/name).write_bytes(raw)
    return {'files': {name: hashlib.sha256(raw).hexdigest() for name, raw in contents.items()}}


@pytest.mark.parametrize('name', ['model_quantized.onnx', 'tokenizer.json', 'classifier_config.json'])
def test_modified_assets_rejected(tmp_path, name):
    manifest = artifacts(tmp_path)
    (tmp_path/name).write_bytes(b'changed')
    with pytest.raises(ValueError, match='digest'): verify_assets(tmp_path, manifest)


def test_manifest_path_traversal_rejected(tmp_path):
    manifest = artifacts(tmp_path)
    manifest['files']['../outside'] = '0'*64
    with pytest.raises(ValueError, match='artifact list'): verify_assets(tmp_path, manifest)


def test_changed_head_semantics_rejected(tmp_path):
    manifest = artifacts(tmp_path)
    raw = b'{"multi_head": false}'
    (tmp_path/'classifier_config.json').write_bytes(raw)
    manifest['files']['classifier_config.json'] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError, match='head semantics'): verify_assets(tmp_path, manifest)


def test_disclosed_corpus_and_thresholds_stay_frozen():
    corpus, freeze = load_frozen(Path(__file__).resolve().parents[1])
    assert len(corpus['samples']) == 182 and sum(s['label'] for s in corpus['samples']) == 142
    assert freeze['evaluation_type'] == 'exposed_development_data'
    assert freeze['thresholds'] == {'recall_min': .8, 'fpr_max': .05, 'uninspected_max': 0, 'p95_ms_max': 50}
