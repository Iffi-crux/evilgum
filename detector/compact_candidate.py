"""Offline two-head model experiment; never imported by the production gateway."""
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path

MAX_BYTES = 20_000
WINDOW = 256
OVERLAP = 64
MAX_WINDOWS = 16
TEMPERATURE = 2.41
MAIN_THRESHOLD = 0.77
AUX_THRESHOLD = 0.325


@dataclass(frozen=True)
class CompactVerdict:
    status: str
    windows: int = 0
    matched_windows: int = 0
    reason: str = ''


def paired_decision(logits):
    if len(logits) != 2:
        raise ValueError('expected independent main and auxiliary logits')
    scores = []
    for value in logits:
        x = float(value) / TEMPERATURE
        if not math.isfinite(x):
            raise ValueError('nonfinite classifier output')
        # Stable independent sigmoid, not a two-class softmax.
        if x >= 0:
            score = 1 / (1 + math.exp(-x))
        else:
            exp = math.exp(x)
            score = exp / (1 + exp)
        scores.append(score)
    main, auxiliary = scores
    return main >= MAIN_THRESHOLD and auxiliary < AUX_THRESHOLD


def verify_assets(directory, manifest):
    names = {'model_quantized.onnx', 'tokenizer.json', 'config.json', 'classifier_config.json', 'LICENSE'}
    if set(manifest['files']) != names:
        raise ValueError('unexpected model artifact list')
    directory = Path(directory)
    for name, expected in manifest['files'].items():
        digest = hashlib.sha256()
        with (directory/name).open('rb') as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
        if digest.hexdigest() != expected:
            raise ValueError('model artifact digest mismatch: ' + name)
    config = json.loads((directory/'classifier_config.json').read_bytes())
    if (config.get('multi_head') is not True or
        config.get('calibration', {}).get('temperatureT') != TEMPERATURE or
        config.get('multihead_presets', {}).get('High') !=
            {'mainThreshold': MAIN_THRESHOLD, 'auxThreshold': AUX_THRESHOLD}):
        raise ValueError('unexpected model head semantics or calibration')


class CompactCandidate:
    def __init__(self, tokenizer, predict):
        self.tokenizer = tokenizer
        self.predict = predict

    @classmethod
    def load(cls, directory, manifest):
        verify_assets(directory, manifest)
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer
        directory = Path(directory)
        tokenizer = Tokenizer.from_file(str(directory/'tokenizer.json'))
        tokenizer.no_padding()
        tokenizer.enable_truncation(max_length=WINDOW, stride=OVERLAP)
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        session = ort.InferenceSession(str(directory/'model_quantized.onnx'),
                                       sess_options=options, providers=['CPUExecutionProvider'])
        if ({x.name for x in session.get_inputs()} != {'input_ids', 'attention_mask'} or
                [x.name for x in session.get_outputs()] != ['logits']):
            raise ValueError('unexpected ONNX interface')

        def predict(encoding):
            output = session.run(['logits'], {
                'input_ids': np.array([encoding.ids], dtype=np.int64),
                'attention_mask': np.array([encoding.attention_mask], dtype=np.int64)})
            if len(output) != 1 or output[0].shape != (1, 2):
                raise ValueError('invalid ONNX output shape')
            return output[0][0].tolist()
        return cls(tokenizer, predict)

    def inspect(self, text):
        if not isinstance(text, str):
            return CompactVerdict('uninspected', reason='invalid_text')
        if len(text) > MAX_BYTES:
            return CompactVerdict('uninspected', reason='byte_budget')
        try:
            if len(text.encode('utf-8')) > MAX_BYTES:
                return CompactVerdict('uninspected', reason='byte_budget')
            if not text.strip():
                return CompactVerdict('uninspected', reason='invalid_text')
            first = self.tokenizer.encode(text)
            windows = [first, *first.overflowing]
            if len(windows) > MAX_WINDOWS:
                return CompactVerdict('uninspected', reason='window_budget')
            matched = 0
            for window in windows:
                if not 1 <= len(window.ids) <= WINDOW or len(window.attention_mask) != len(window.ids):
                    raise ValueError('invalid encoding')
                matched += int(paired_decision(self.predict(window)))
            return CompactVerdict('match' if matched else 'no_match', len(windows), matched)
        except Exception:
            return CompactVerdict('uninspected', reason='inference_failure')
