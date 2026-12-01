"""Run only reviewed local scenarios; never connect to AWS or customer providers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from interceptor.threat_model import load_model,evaluate


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output-dir',default=str(ROOT/'.staging-work/phase14'))
    args=parser.parse_args()
    manifest=ROOT/'tests/fixtures/phase14_threat_model.json'
    model=load_model(manifest,ROOT)
    nodes=sorted({n for r in model['risks'] for n in r['tests']})
    output=Path(args.output_dir);output.mkdir(parents=True,exist_ok=True)
    # A unique report path prevents an interrupted run from reusing old results.
    import uuid
    junit=output/('threat-model-'+str(uuid.uuid4())+'.xml')
    environment={**os.environ,'PYTEST_DISABLE_PLUGIN_AUTOLOAD':'1','GATEWAY_SKIP_AUTOBUILD':'1'}
    for key in ('PYTEST_ADDOPTS', 'PYTEST_PLUGINS'):
        environment.pop(key, None)
    result=subprocess.run([sys.executable,'-m','pytest','-q','-p','pytest_asyncio.plugin',*nodes,
        '--tb=short','--junitxml='+str(junit)],cwd=ROOT,env=environment,timeout=600)
    report=evaluate(model,junit,result.returncode)
    report['manifest_sha256']=hashlib.sha256(manifest.read_bytes()).hexdigest()
    paths=set(nodespec.split('::')[0] for nodespec in nodes)
    paths.update(str(p.relative_to(ROOT)).replace('\\','/') for directory in ('interceptor','mesh') for p in (ROOT/directory).rglob('*.py'))
    report['source_sha256']={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in sorted(paths)}
    (output/'evidence.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'local_controls_passed':report['local_controls_passed'],'risk_groups':len(report['risks']),'tests':report['test_cases']}))
    return 0 if report['local_controls_passed'] else 1


if __name__=='__main__':raise SystemExit(main())
