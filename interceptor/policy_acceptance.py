"""Bounded declarative authorization cases embedded in the signed artifact.

No scripts execute. Passing cases are release evidence, not proof that a policy
is safe for all inputs. Do not include production secrets or personal data.
"""
def evaluate_policy(policy, cases):
    if not isinstance(cases,list) or not 2<=len(cases)<=256:
        raise ValueError('Policy acceptance requires 2..256 cases')
    seen=set(); outcomes=set()
    for case in cases:
        if not isinstance(case,dict) or set(case)!={'id','tenant','agent','tool','arguments','allowed'}:
            raise ValueError('Invalid policy acceptance case')
        if any(not isinstance(case[k],str) or not 1<=len(case[k])<=128 for k in ('id','tenant','agent','tool')):
            raise ValueError('Invalid acceptance coordinates')
        if case['id'] in seen or not isinstance(case['arguments'],dict) or type(case['allowed']) is not bool:
            raise ValueError('Invalid or duplicate acceptance case')
        seen.add(case['id']);outcomes.add(case['allowed'])
        actual=policy.authorize(case['tenant'],case['agent'],case['tool'],case['arguments'])
        if actual.allowed!=case['allowed']:
            # Never echo supplied arguments or tenant data into startup logs.
            raise ValueError('Policy acceptance decision mismatch')
    if outcomes!={True,False}:
        raise ValueError('Policy acceptance requires allow and deny cases')
    return {'passed':len(cases),'allow':sum(c['allowed'] for c in cases),
            'deny':sum(not c['allowed'] for c in cases)}
