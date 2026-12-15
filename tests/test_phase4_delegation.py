import pytest
from interceptor.delegation import DelegationAuthority

def authority(now=100): return DelegationAuthority(b'phase-4-local-delegation-secret!!!',clock=lambda:now)

def test_valid_attenuation_and_chain():
    a=authority(); root=a.issue_root(tenant='acme',subject='orchestrator',capabilities={'github:read:repo-a','github:write:repo-a'})
    child=a.delegate(root,subject='reviewer',capabilities={'github:read:repo-a'})
    leaf=a.verify(child); assert leaf['sub']=='reviewer' and leaf['capabilities']==['github:read:repo-a'] and leaf['depth']==1

def test_privilege_expansion_rejected():
    a=authority(); root=a.issue_root(tenant='acme',subject='o',capabilities={'github:read:repo-a'})
    with pytest.raises(ValueError,match='expansion'): a.delegate(root,subject='x',capabilities={'github:write:repo-a'})

def test_forged_and_expired_tokens_rejected():
    a=authority(); root=a.issue_root(tenant='acme',subject='o',capabilities={'x'},ttl_seconds=1)
    with pytest.raises(ValueError): a.verify(root[:-1]+('B' if root[-1]=='A' else 'A'))
    late=DelegationAuthority(a.secret,clock=lambda:102); late.issued=a.issued
    with pytest.raises(ValueError,match='expired'): late.verify(root)

def test_ancestor_revocation_invalidates_descendants():
    a=authority(); root=a.issue_root(tenant='acme',subject='o',capabilities={'x','y'}); child=a.delegate(root,subject='c',capabilities={'x'}); leaf=a.delegate(child,subject='l',capabilities={'x'})
    a.revoke(root)
    with pytest.raises(ValueError,match='revoked'): a.verify(leaf)

def test_parent_removal_and_tenant_tamper_fail():
    a=authority(); root=a.issue_root(tenant='acme',subject='o',capabilities={'x'}); child=a.delegate(root,subject='c',capabilities={'x'})
    parent=a.verify(root); del a.issued[parent['id']]
    with pytest.raises(ValueError,match='parent unavailable'): a.verify(child)

