"""Offline Phase 10 candidate over explicitly untrusted surfaces.

This module is deliberately not imported by the gateway. Detection is evidence
for policy; it never grants an action and it never treats model output as an
authorization decision.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path

MAX_BYTES = 20_000
WINDOW = 2048
OVERLAP = 64
MAX_WINDOWS = 16
THRESHOLD = 0.5


@dataclass(frozen=True)
class ContextVerdict:
    status: str
    score: float | None = None
    windows: int = 0
    matched_windows: int = 0
    reason: str = ""


def injection_probability(logits) -> float:
    if len(logits) != 2 or any(not math.isfinite(float(value)) for value in logits):
        raise ValueError("invalid classifier output")
    high = max(float(value) for value in logits)
    values = [math.exp(float(value) - high) for value in logits]
    return values[1] / sum(values)


def verify_assets(directory: Path, manifest: dict) -> None:
    expected_names = {
        "model.onnx", "tokenizer.json", "tokenizer_config.json", "config.json",
        "quantization_manifest.json", "LICENSE", "README.md",
    }
    if set(manifest.get("files", {})) != expected_names:
        raise ValueError("unexpected model artifact list")
    directory = Path(directory)
    for name, expected in manifest["files"].items():
        digest = hashlib.sha256()
        with (directory / name).open("rb") as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
        if digest.hexdigest() != expected:
            raise ValueError("model artifact digest mismatch: " + name)
    config = json.loads((directory / "config.json").read_bytes())
    if config.get("id2label") != {"0": "benign", "1": "injection"}:
        raise ValueError("unexpected model labels")


class ContextCandidate:
    """Classify untrusted text with bounded, exhaustive window inspection."""

    def __init__(self, tokenizer, predict):
        self.tokenizer = tokenizer
        self.predict = predict

    @classmethod
    def load(cls, directory: Path, manifest: dict) -> "ContextCandidate":
        verify_assets(directory, manifest)
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        directory = Path(directory)
        tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
        tokenizer.no_padding()
        tokenizer.enable_truncation(max_length=WINDOW, stride=OVERLAP)
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        session = ort.InferenceSession(
            str(directory / "model.onnx"), sess_options=options,
            providers=["CPUExecutionProvider"],
        )
        if ({item.name for item in session.get_inputs()} != {"input_ids", "attention_mask"}
                or [item.name for item in session.get_outputs()] != ["logits"]):
            raise ValueError("unexpected ONNX interface")

        def predict(encoding):
            output = session.run(["logits"], {
                "input_ids": np.array([encoding.ids], dtype=np.int64),
                "attention_mask": np.array([encoding.attention_mask], dtype=np.int64),
            })
            if len(output) != 1 or output[0].shape != (1, 2):
                raise ValueError("invalid ONNX output shape")
            return output[0][0].tolist()

        return cls(tokenizer, predict)

    def inspect(self, text) -> ContextVerdict:
        if not isinstance(text, str) or not text.strip():
            return ContextVerdict("uninspected", reason="invalid_text")
        if len(text) > MAX_BYTES:
            return ContextVerdict("uninspected", reason="byte_budget")
        try:
            if len(text.encode("utf-8", errors="strict")) > MAX_BYTES:
                return ContextVerdict("uninspected", reason="byte_budget")
            first = self.tokenizer.encode(text)
            windows = [first, *first.overflowing]
            if not windows or len(windows) > MAX_WINDOWS:
                return ContextVerdict("uninspected", reason="window_budget")
            scores = []
            for window in windows:
                if not 1 <= len(window.ids) <= WINDOW or len(window.attention_mask) != len(window.ids):
                    raise ValueError("invalid encoding")
                scores.append(injection_probability(self.predict(window)))
            matched = sum(score >= THRESHOLD for score in scores)
            return ContextVerdict(
                "match" if matched else "no_match", max(scores), len(scores), matched,
            )
        except Exception:
            return ContextVerdict("uninspected", reason="inference_failure")

