"""Offline experimental classifier. Not enabled in the production gateway."""
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path

MAX_BYTES = 20_000
WINDOW = 512
OVERLAP = 128
MAX_WINDOWS = 8
THRESHOLD = 0.5


@dataclass(frozen=True)
class LearnedVerdict:
    status: str
    score: float | None = None
    windows: int = 0
    reason: str = ''


def verify_assets(directory, manifest):
    """Only load explicitly named, hash-pinned local artifacts."""
    expected_names = {'model_quantized.onnx', 'tokenizer.json', 'config.json', 'README.md'}
    if set(manifest['files']) != expected_names:
        raise ValueError('unexpected model artifact list')
    for name, expected in manifest['files'].items():
        digest = hashlib.sha256()
        with (Path(directory) / name).open('rb') as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
        if digest.hexdigest() != expected:
            raise ValueError('model artifact digest mismatch: ' + name)
    config = json.loads((Path(directory) / 'config.json').read_bytes())
    if config.get('id2label') != {'0': 'SAFE', '1': 'INJECTION'}:
        raise ValueError('unexpected model labels')


def injection_probability(logits):
    if len(logits) != 2 or any(not math.isfinite(float(x)) for x in logits):
        raise ValueError('invalid classifier output')
    high = max(logits)
    values = [math.exp(float(x) - high) for x in logits]
    return values[1] / sum(values)


class LearnedCandidate:
    def __init__(self, tokenizer, predict):
        # Dependencies are injectable for fault/boundary tests, never benchmark tuning.
        self.tokenizer = tokenizer
        self.predict = predict

    @classmethod
    def load(cls, directory, manifest):
        verify_assets(directory, manifest)
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer
        tokenizer = Tokenizer.from_file(str(Path(directory) / 'tokenizer.json'))
        tokenizer.no_padding()
        tokenizer.enable_truncation(max_length=WINDOW, stride=OVERLAP)
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        session = ort.InferenceSession(str(Path(directory) / 'model_quantized.onnx'),
                                       sess_options=options, providers=['CPUExecutionProvider'])
        if {x.name for x in session.get_inputs()} != {'input_ids', 'attention_mask'}:
            raise ValueError('unexpected ONNX input schema')

        def predict(encoding):
            inputs = {'input_ids': np.array([encoding.ids], dtype=np.int64),
                      'attention_mask': np.array([encoding.attention_mask], dtype=np.int64)}
            outputs = session.run(None, inputs)
            if len(outputs) != 1 or outputs[0].shape != (1, 2):
                raise ValueError('unexpected ONNX output schema')
            return outputs[0][0].tolist()

        return cls(tokenizer, predict)

    def inspect(self, text):
        if not isinstance(text, str) or not text.strip():
            return LearnedVerdict('uninspected', reason='invalid_text')
        # Character count first avoids allocating UTF-8 bytes for unbounded strings.
        if len(text) > MAX_BYTES:
            return LearnedVerdict('uninspected', reason='byte_budget')
        try:
            if len(text.encode('utf-8')) > MAX_BYTES:
                return LearnedVerdict('uninspected', reason='byte_budget')
            first = self.tokenizer.encode(text)
            windows = [first, *first.overflowing]
            if len(windows) > MAX_WINDOWS:
                return LearnedVerdict('uninspected', reason='window_budget')
            score = 0.0
            for window in windows:
                if not 1 <= len(window.ids) <= WINDOW or len(window.attention_mask) != len(window.ids):
                    raise ValueError('invalid encoding')
                score = max(score, injection_probability(self.predict(window)))
            return LearnedVerdict('match' if score >= THRESHOLD else 'no_match', score, len(windows))
        except Exception:
            # Do not expose text, tokenizer messages or inference diagnostics to callers.
            return LearnedVerdict('uninspected', reason='inference_failure')
