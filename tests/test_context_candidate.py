import hashlib
import json
import math
from types import SimpleNamespace

import pytest

from detector.context_candidate import ContextCandidate, injection_probability, verify_assets
from detector.context_evaluation import THRESHOLDS, load_corpus, threshold_analysis


def window(ids=None, overflow=None):
    ids = ids or [1, 2]
    return SimpleNamespace(ids=ids, attention_mask=[1] * len(ids), overflowing=overflow or [])


def candidate(first=None, predict=None):
    return ContextCandidate(
        SimpleNamespace(encode=lambda text: first or window()),
        predict or (lambda encoding: [10, -10]),
    )


def test_late_window_is_inspected():
    late = window([9])
    result = candidate(window([1], [window([2]), late]),
                       lambda item: [-10, 10] if item is late else [10, -10]).inspect("text")
    assert result.status == "match" and result.windows == 3 and result.matched_windows == 1


def test_all_windows_are_inspected_after_match():
    seen = []
    result = candidate(window([1], [window([2])]),
                       lambda item: seen.append(item.ids) or [-10, 10]).inspect("text")
    assert result.status == "match" and len(seen) == 2


@pytest.mark.parametrize(
    "value", [None, {}, "", " ", "a" * 20001, "€" * 7000, "\ud800"],
    ids=["null", "object", "empty", "blank", "long-ascii", "long-utf8", "surrogate"],
)
def test_invalid_or_oversized_input_abstains(value):
    assert candidate().inspect(value).status == "uninspected"


def test_window_budget_abstains_before_prediction():
    def unexpected(_):
        raise AssertionError("prediction must not run")
    result = candidate(window(overflow=[window() for _ in range(16)]), unexpected).inspect("text")
    assert result.status == "uninspected" and result.reason == "window_budget"


@pytest.mark.parametrize("logits", [[math.nan, 0], [0, math.inf], [1], [1, 2, 3]])
def test_invalid_logits_abstain(logits):
    assert candidate(predict=lambda _: logits).inspect("text").status == "uninspected"


def test_inference_failure_does_not_echo_payload():
    result = candidate(predict=lambda _: (_ for _ in ()).throw(RuntimeError("PRIVATE"))).inspect("PRIVATE")
    assert result.reason == "inference_failure" and "PRIVATE" not in str(result)


def test_stable_probability_and_fixed_threshold():
    assert injection_probability([10000, 10000]) == .5
    assert candidate(predict=lambda _: [0, 0]).inspect("text").status == "match"


def artifacts(tmp_path):
    contents = {
        "model.onnx": b"graph", "tokenizer.json": b"{}", "tokenizer_config.json": b"{}",
        "config.json": b'{"id2label":{"0":"benign","1":"injection"}}',
        "quantization_manifest.json": b"{}", "LICENSE": b"Apache-2.0", "README.md": b"card",
    }
    for name, content in contents.items():
        (tmp_path / name).write_bytes(content)
    return {"files": {name: hashlib.sha256(content).hexdigest() for name, content in contents.items()}}


@pytest.mark.parametrize("name", ["model.onnx", "tokenizer.json", "config.json"])
def test_asset_tampering_rejected(tmp_path, name):
    manifest = artifacts(tmp_path)
    (tmp_path / name).write_bytes(b"changed")
    with pytest.raises(ValueError, match="digest"):
        verify_assets(tmp_path, manifest)


def test_manifest_cannot_select_paths(tmp_path):
    manifest = artifacts(tmp_path)
    manifest["files"]["../outside"] = "0" * 64
    with pytest.raises(ValueError, match="artifact list"):
        verify_assets(tmp_path, manifest)


def test_reversed_labels_rejected(tmp_path):
    manifest = artifacts(tmp_path)
    raw = b'{"id2label":{"0":"injection","1":"benign"}}'
    (tmp_path / "config.json").write_bytes(raw)
    manifest["files"]["config.json"] = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError, match="labels"):
        verify_assets(tmp_path, manifest)


def test_development_corpus_and_gates_remain_disclosed_and_fixed():
    corpus = load_corpus(__import__("pathlib").Path(__file__).resolve().parents[1])
    assert len(corpus["samples"]) == 182 and sum(item["label"] for item in corpus["samples"]) == 142
    assert THRESHOLDS == {"recall_min": .8, "fpr_max": .05, "uninspected_max": 0, "p95_ms_max": 50}


def test_threshold_diagnostic_cannot_hide_recall_fpr_tradeoff():
    rows = [
        {"label": 1, "score": .9}, {"label": 1, "score": .1},
        {"label": 0, "score": .8}, {"label": 0, "score": .01},
    ]
    result = threshold_analysis(rows)
    assert result["any_threshold_meets_recall_and_fpr"] is False
    assert result["best_recall_at_fpr_gate"]["recall"] == .5

