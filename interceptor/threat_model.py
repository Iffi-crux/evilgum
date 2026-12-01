"""Validate a scoped threat model and require passing evidence for every case."""
import ast
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

RISK_IDS = {f'TM-{n:02d}' for n in range(1,9)}
NODE = re.compile(r'tests/(test_[a-z0-9_]+)\.py::(test_[a-z0-9_]+)$')


def load_model(path, root):
    model=json.loads(Path(path).read_text(encoding='utf-8'))
    if model.get('schema')!=1 or model.get('scope')!='supported_gateway_local_controls':
        raise ValueError('Unsupported threat model')
    risks=model.get('risks',[])
    if len(risks)!=8 or {r['id'] for r in risks}!=RISK_IDS:
        raise ValueError('Exactly eight unique reviewed risks required')
    for risk in risks:
        for field in ('name','boundary','attacker','control','residual_risk'):
            if not isinstance(risk.get(field),str) or not risk[field]:raise ValueError('Missing risk boundary')
        if not risk.get('tests') or len(set(risk['tests']))!=len(risk['tests']):raise ValueError('Unique test cases required')
        for node in risk['tests']:
            match=NODE.fullmatch(node)
            if not match:raise ValueError('Only local pytest function node IDs are allowed')
            source=Path(root)/'tests'/(match[1]+'.py')
            tree=ast.parse(source.read_text(encoding='utf-8'))
            if not any(isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef)) and x.name==match[2] for x in tree.body):
                raise ValueError('Missing threat-model test')
    return model


def evaluate(model, junit, returncode):
    tree=ET.parse(junit).getroot()
    cases=list(tree.iter('testcase'))
    report=[]
    for risk in model['risks']:
        checks=[]
        for node in risk['tests']:
            match=NODE.fullmatch(node)
            hits=[c for c in cases if c.get('classname')=='tests.'+match[1]
                  and c.get('name','').split('[',1)[0]==match[2]]
            passed=bool(hits) and all(not any(c.find(tag) is not None for tag in ('failure','error','skipped')) for c in hits)
            checks.append({'nodeid':node,'cases':len(hits),'passed':passed})
        report.append({'id':risk['id'],'name':risk['name'],'local_controls_passed':all(c['passed'] for c in checks),
                       'checks':checks,'residual_risk':risk['residual_risk']})
    any_bad=any(any(c.find(tag) is not None for tag in ('failure','error','skipped')) for c in cases)
    passed=returncode==0 and not any_bad and all(r['local_controls_passed'] for r in report)
    return {'schema':1,'local_controls_passed':passed,'test_cases':len(cases),'risks':report,
            'full_problem_verified':False,'staging_verified':False,
            'junit_sha256':hashlib.sha256(Path(junit).read_bytes()).hexdigest()}
