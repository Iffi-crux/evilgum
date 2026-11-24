"""Download a pinned public ONNX graph and data; do not execute upstream code."""
import json
from pathlib import Path
from prepare_learned_candidate import fetch

ROOT = Path(__file__).resolve().parents[1]
REV = 'f417df6d906931351bfc31a1b58665cd3057d4c5'
PREFIX = 'src/classifiers/models/minilm-multihead-v5/'
GRAPH_SHA = '3d4a1ba798c395c140202992c50e6c8de02fb1b9bd5aba6540848705b9c1e92c'


def main():
    manifest_path = ROOT/'tests/fixtures/phase10_compact_model_manifest.json'
    if manifest_path.exists():
        raise SystemExit('Manifest exists; preserve the experiment and its artifacts.')
    directory = ROOT/'.staging-work/phase10-compact-model'
    hashes = {}
    for name in ['model_quantized.onnx', 'tokenizer.json', 'config.json', 'classifier_config.json', 'LICENSE']:
        relative = name if name == 'LICENSE' else PREFIX+name
        host = 'media.githubusercontent.com/media' if name.endswith('.onnx') else 'raw.githubusercontent.com'
        url = f'https://{host}/StackOneHQ/defender/{REV}/{relative}'
        hashes[name] = fetch(url, directory/name, GRAPH_SHA if name.endswith('.onnx') else None, max_bytes=25_000_000)
    manifest = {'repository': 'https://github.com/StackOneHQ/defender', 'revision': REV,
                'model_path': PREFIX, 'license': 'Apache-2.0', 'files': hashes}
    manifest_path.write_text(json.dumps(manifest, indent=2)+'\n')
    (ROOT/'tests/fixtures/STACKONE_DEFENDER_LICENSE.txt').write_bytes((directory/'LICENSE').read_bytes())


if __name__ == '__main__':
    main()
