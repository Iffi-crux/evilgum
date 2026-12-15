from interceptor.outcomes import OutcomeLedger

def test_normal_success_and_provider_receipt(tmp_path):
    l=OutcomeLedger(tmp_path/'o.db'); l.intend('i1','acme','github:create:repo')
    assert l.apply('e1','i1','ACCEPTED',provider_receipt='r1')=='ACCEPTED'
    assert l.apply('e2','i1','COMPLETED')=='COMPLETED'
    assert l.get('i1')['state']=='COMPLETED' and l.get('i1')['provider_receipt']=='r1'

def test_timeout_after_possible_side_effect_becomes_unknown_then_reconciles(tmp_path):
    now=[100]; l=OutcomeLedger(tmp_path/'o.db',clock=lambda:now[0]); l.intend('i1','acme','x'); now[0]=200
    assert l.mark_stale_unknown(60)==['i1'] and l.get('i1')['state']=='UNKNOWN'
    assert l.apply('provider-late','i1','COMPLETED',provider_receipt='receipt')=='COMPLETED'

def test_duplicate_event_is_idempotent(tmp_path):
    l=OutcomeLedger(tmp_path/'o.db'); l.intend('i','t','x')
    assert l.apply('e','i','ACCEPTED')=='ACCEPTED'
    assert l.apply('e','i','ACCEPTED')=='DUPLICATE'
    assert l.apply('e','i','COMPLETED')=='CONFLICT'
    assert l.get('i')['state']=='ACCEPTED'

def test_completed_action_can_be_rolled_back(tmp_path):
    l=OutcomeLedger(tmp_path/'o.db'); l.intend('i','t','x'); l.apply('e1','i','COMPLETED'); assert l.apply('e2','i','ROLLED_BACK')=='ROLLED_BACK'

def test_impossible_transition_and_orphan_rejected(tmp_path):
    l=OutcomeLedger(tmp_path/'o.db'); l.intend('i','t','x'); l.apply('e1','i','REJECTED'); assert l.apply('e2','i','COMPLETED')=='INVALID_TRANSITION'; assert l.apply('e3','missing','COMPLETED')=='ORPHAN'

