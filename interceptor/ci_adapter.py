"""Exact CI target grants and signed mediation; no vendor credentials or API client."""
import copy
import re
from typing import Protocol

FIELDS={'organization','project','pipeline','ref'}
ACTIONS={'pipeline.read','pipeline.trigger'}


def ci_delegation_capability(provider,tool,action,target):
    """Exact target capability usable with the existing attenuated token chain."""
    from interceptor.approvals import argument_digest
    _target(target)
    if action not in ACTIONS or not isinstance(provider,str) or not provider or not isinstance(tool,str) or not tool:
        raise ValueError('CI delegation requires explicit provider/tool/action')
    return 'ci-target-v1:'+argument_digest({'provider':provider,'tool':tool,'action':action,'target':target})


def _target(value):
    if not isinstance(value,dict) or set(value)!=FIELDS:
        raise ValueError('CI target requires exact fields')
    for name,item in value.items():
        pattern=r'[A-Za-z0-9][A-Za-z0-9._/-]{0,127}' if name=='ref' else r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}'
        if not isinstance(item,str) or not re.fullmatch(pattern,item) or '..' in item:
            raise ValueError('Invalid CI target coordinate')


def validate_ci_scope(scope):
    if not isinstance(scope,dict) or set(scope)!={'action','targets'}:
        raise ValueError('Invalid CI scope')
    if not isinstance(scope['action'],str) or scope['action'] not in ACTIONS:
        raise ValueError('Unsupported CI action')
    if not isinstance(scope['targets'],list) or not 1<=len(scope['targets'])<=100:
        raise ValueError('CI scope requires 1..100 exact targets')
    for target in scope['targets']:_target(target)


def validate_ci_arguments(arguments,scope):
    validate_ci_scope(scope);_target(arguments)
    if arguments not in scope['targets']:
        raise ValueError('CI target not granted')


class CIBackend(Protocol):
    def read_pipeline(self,*,tenant,target):
        """Read only the exact target through credentials owned by the adapter."""
        ...
    def trigger_pipeline(self,*,tenant,target,intent_id):
        """Trigger only this target. Persist intent_id for deduplication/reconciliation.
        Do not accept agent-provided API URLs, tokens, commands or CI config.
        """
        ...


class CIAdapter:
    def __init__(self,boundary,policy,backend: CIBackend):
        from interceptor.mediation import MediationBoundary
        if not isinstance(boundary,MediationBoundary) or not policy.enabled:
            raise ValueError('CI requires signed mediation and enabled policy')
        self.boundary,self.policy,self.backend=boundary,policy,backend

    def execute(self,token,tool,arguments):
        arguments=copy.deepcopy(arguments)
        scope=self.policy.bindings.get(tool,{}).get('ci_scope')
        validate_ci_arguments(arguments,scope)
        principal=self.boundary.verifier.verify(token)
        decision=self.policy.authorize(principal.tenant,principal.agent,tool,arguments)
        if (not decision.allowed or decision.action!=scope['action']
                or principal.policy_version!=self.policy.version
                or dict(decision.resources)!=arguments):
            raise ValueError('CI action or exact resource binding denied')
        intent,_=self.boundary.reserve(token,tool,decision.action,arguments,arguments)
        self.boundary.verifier.verify(token)
        if decision.action=='pipeline.read':
            return self.backend.read_pipeline(tenant=intent.tenant,target=arguments)
        return self.backend.trigger_pipeline(tenant=intent.tenant,target=arguments,intent_id=intent.intent_id)
