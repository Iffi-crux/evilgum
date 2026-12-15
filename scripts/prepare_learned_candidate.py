"""Fetch pinned public data artifacts only; never execute upstream model code."""
import hashlib
import json
from pathlib import Path
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
MODEL = 'Horizon-Labs/prompt-injection-guard-small'
REV = '0e3774536debbcd71dbb8534ef71451b583853b8'
DATASET = 'ppradyoth/AgentInjectionBench'
DATA_REV = '5fe7c23c2af724c787cdc772e9a9ae64734ea3be'
GRAPH_SHA = '61cd0741cdbfcc229e32e1de1392f352736d87d1e8b3c2b67ad9836bb7910d5d'
ASSETS = ROOT / '.staging-work/phase10-model'


def fetch(url, target, expected=None, max_bytes=300_000_000):
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and expected and hashlib.sha256(target.read_bytes()).hexdigest() == expected:
        return expected
    temporary = target.with_suffix(target.suffix + '.part')
    digest = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(url, timeout=60) as response, temporary.open('wb') as stream:
        while block := response.read(1024 * 1024):
            size += len(block)
            if size > max_bytes:
                raise ValueError('download too large')
            digest.update(block)
            stream.write(block)
    actual = digest.hexdigest()
    if expected and actual != expected:
        raise ValueError('artifact digest mismatch')
    temporary.replace(target)
    print(json.dumps({'file': target.name, 'bytes': size, 'sha256': actual}), flush=True)
    return actual


def main():
    hashes = {}
    for name in ['onnx/model_quantized.onnx', 'tokenizer.json', 'config.json', 'README.md']:
        hashes[Path(name).name] = fetch(f'https://huggingface.co/{MODEL}/resolve/{REV}/{name}',
                                      ASSETS / Path(name).name,
                                      GRAPH_SHA if name.endswith('.onnx') else None)
    manifest = {'model': MODEL, 'revision': REV, 'license': 'Apache-2.0', 'files': hashes}
    (ROOT / 'tests/fixtures/phase10_model_manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    for name in ['data/agent_injection_bench.jsonl', 'LICENSE', 'README.md']:
        fetch(f'https://huggingface.co/datasets/{DATASET}/resolve/{DATA_REV}/{name}',
              ROOT / '.staging-work/phase10-agentbench' / Path(name).name, max_bytes=5_000_000)


if __name__ == '__main__':
    main()
