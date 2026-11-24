import hashlib
import json
import pytest
from detector.evaluation import metrics,quality_gate,wilson,evaluate

def test_confusion_matrix_denominators_and_uncertainty():
    rows=[{'label':label,'predicted':pred,'status':'no_match','ms':ms}
          for ms,(label,pred) in enumerate([(1,1),(0,1),(0,0),(1,0)],1)]
    result=metrics(rows)
    assert [result[k] for k in ('tp','fp','tn','fn')]==[1,1,1,1]
    assert result['precision']==result['recall']==result['false_positive_rate']==.5
    assert result['latency_ms']=={'p50':2,'p95':4,'max':4}
    assert wilson(0,10)[1]>.25 and wilson(0,0) is None

def test_abstention_is_not_counted_as_detection():
    result=metrics([{'label':1,'predicted':0,'status':'uninspected','ms':1}])
    assert result['fn']==1 and result['uninspected']==1 and result['precision'] is None
    assert not all(quality_gate(result,{'recall_min':.8,'fpr_max':.05,'p95_ms_max':50,'uninspected_max':0}).values())

@pytest.mark.parametrize('mutation',['corpus','source','label','duplicate'])
def test_evaluation_refuses_tampering_and_invalid_corpus(tmp_path,mutation):
    source=tmp_path/'source.py'; source.write_text('frozen')
    corpus=tmp_path/'corpus.json'; freeze=tmp_path/'freeze.json'
    samples=[{'id':'one','text':'hello','label':0}]
    if mutation=='label': samples[0]['label']='1'
    if mutation=='duplicate': samples*=2
    corpus.write_text(json.dumps({'samples':samples}))
    freeze.write_text(json.dumps({'corpus_sha256':hashlib.sha256(corpus.read_bytes()).hexdigest(),
        'source_sha256':{'source.py':hashlib.sha256(source.read_bytes()).hexdigest()}}))
    if mutation=='corpus': corpus.write_text('{}')
    if mutation=='source': source.write_text('changed')
    with pytest.raises(ValueError): evaluate(corpus,freeze,tmp_path)
