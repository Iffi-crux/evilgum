"""ERP transaction constraints and a mandatory conditional-write contract.

The backend must atomically compare trusted persisted state and apply the change.
No read-then-write fallback is permitted. This is not a vendor ERP connector.
"""
import copy
from typing import Protocol

FIELDS = {'transaction_id', 'company', 'currency', 'amount_minor',
          'expected_version', 'from_state', 'to_state'}


def validate_transaction_policy(policy):
    if not isinstance(policy, dict) or set(policy) != {'companies','currencies','max_amount_minor','transitions'}:
        raise ValueError('invalid transaction policy fields')
    for key in ('companies','currencies'):
        values=policy[key]
        if (not isinstance(values,list) or not values or len(values)>100
                or any(not isinstance(v,str) or not v or len(v)>128 or '*' in v for v in values)):
            raise ValueError('transaction allowlists must be explicit')
    if any(len(v)!=3 or not v.isascii() or not v.isalpha() or not v.isupper() for v in policy['currencies']):
        raise ValueError('invalid currency code')
    if type(policy['max_amount_minor']) is not int or not 0<policy['max_amount_minor']<=10**15:
        raise ValueError('invalid transaction amount limit')
    transitions=policy['transitions']
    if (not isinstance(transitions,list) or not transitions or len(transitions)>100
            or any(not isinstance(t,list) or len(t)!=2 or t[0]==t[1]
                   or any(not isinstance(s,str) or not s or len(s)>128 or '*' in s for s in t)
                   for t in transitions)):
        raise ValueError('invalid transaction transitions')


def validate_transaction(arguments, policy):
    validate_transaction_policy(policy)
    if not isinstance(arguments,dict) or set(arguments)!=FIELDS:
        raise ValueError('transaction requires exact fields')
    for key in FIELDS-{'amount_minor','expected_version'}:
        if not isinstance(arguments[key],str) or not 1<=len(arguments[key])<=128:
            raise ValueError('invalid transaction coordinate')
    if (type(arguments['amount_minor']) is not int
            or not 0<arguments['amount_minor']<=policy['max_amount_minor']):
        raise ValueError('transaction amount denied')
    if type(arguments['expected_version']) is not int or not 0<=arguments['expected_version']<=2**63-2:
        raise ValueError('invalid transaction version')
    if (arguments['company'] not in policy['companies'] or arguments['currency'] not in policy['currencies']
            or [arguments['from_state'],arguments['to_state']] not in policy['transitions']):
        raise ValueError('transaction workflow denied')


class ConditionalERPBackend(Protocol):
    def compare_and_apply(self, *, tenant, agent, intent_id, transaction):
        """Atomically require persisted tenant/company/id/currency/amount/state/version
        to match transaction, then change state and increment version once.
        Deduplicate intent_id durably. Return id/state/version; fail on conflict.
        Never trust caller from_state as evidence of persisted state.
        """
        ...


class ERPWorkflowAdapter:
    def __init__(self, boundary, policy, backend: ConditionalERPBackend):
        from interceptor.mediation import MediationBoundary
        if not isinstance(boundary,MediationBoundary) or not policy.enabled:
            raise ValueError('ERP adapter requires signed mediation and enabled policy')
        self.boundary,self.policy,self.backend=boundary,policy,backend

    def execute(self, token, tool, arguments):
        arguments=copy.deepcopy(arguments)
        binding=self.policy.bindings.get(tool,{})
        if 'transaction_policy' not in binding:
            raise ValueError('ERP transaction binding required')
        validate_transaction(arguments,binding['transaction_policy'])
        principal=self.boundary.verifier.verify(token)
        decision=self.policy.authorize(principal.tenant,principal.agent,tool,arguments)
        if not decision.allowed or principal.policy_version!=self.policy.version:
            raise ValueError('ERP action denied')
        intent,_=self.boundary.reserve(token,tool,decision.action,dict(decision.resources),arguments)
        self.boundary.verifier.verify(token)
        result=self.backend.compare_and_apply(tenant=intent.tenant,agent=intent.agent,
            intent_id=intent.intent_id,transaction=arguments)
        if (not isinstance(result,dict) or result.get('transaction_id')!=arguments['transaction_id']
                or result.get('state')!=arguments['to_state']
                or type(result.get('version')) is not int or result['version']!=arguments['expected_version']+1):
            raise ValueError('ERP outcome uncertain; reconcile before retrying action')
        return {key:result[key] for key in ('transaction_id','state','version')}
