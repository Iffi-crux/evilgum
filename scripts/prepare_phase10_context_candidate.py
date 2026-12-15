"""Fetch a pinned public classifier artifact; never execute upstream code."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from scripts.prepare_learned_candidate import fetch

ROOT = Path(__file__).resolve().parents[1]
MODEL = "patronus-studio/wolf-defender-prompt-injection-small"
REVISION = "a6b3bb2697cb69cca88f866e45c0f33f1d2793bc"
GRAPH_SHA256 = "a6c77496152e458c072e4787f872192af0449a427359d1afbfa1d4d6b116a305"
ASSETS = ROOT / ".staging-work/phase10-context-model"
FILES = {
    "model.onnx": "onnx/int8_int4_embeddings/model.onnx",
    "tokenizer.json": "tokenizer.json",
    "tokenizer_config.json": "tokenizer_config.json",
    "config.json": "config.json",
    "quantization_manifest.json": "onnx/quantization_manifest.json",
    "LICENSE": "LICENSE",
    "README.md": "README.md",
}


def main() -> None:
    hashes = {}
    for local_name, remote_name in FILES.items():
        hashes[local_name] = fetch(
            f"https://huggingface.co/{MODEL}/resolve/{REVISION}/{remote_name}",
            ASSETS / local_name,
            GRAPH_SHA256 if local_name == "model.onnx" else None,
            max_bytes=120_000_000,
        )
    manifest = {
        "model": MODEL,
        "revision": REVISION,
        "license": "Apache-2.0",
        "format": "ONNX INT8 linear weights with INT4 embeddings",
        "files": hashes,
    }
    target = ROOT / "tests/fixtures/phase10_context_model_manifest.json"
    if target.exists():
        if json.loads(target.read_text(encoding="utf-8")) != manifest:
            raise RuntimeError("refusing to overwrite a different model manifest")
    else:
        target.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"model": MODEL, "revision": REVISION, "files": len(hashes)}))


if __name__ == "__main__":
    main()
