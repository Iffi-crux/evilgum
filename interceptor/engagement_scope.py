"""Explicit IP/port engagement boundaries; never launches a scanner itself."""
import copy
import ipaddress
import time

FIELDS={'engagement_id','address','port'}

def target(address,port):
    if not isinstance(address,str) or '%' in address:
        raise ValueError('Literal canonical IP required')
    ip=ipaddress.ip_address(address)
    if str(ip)!=address or ip.is_multicast or ip.is_unspecified or getattr(ip,'ipv4_mapped',None):
        raise ValueError('Unsupported target address')
    if type(port) is not int or not 1<=port<=65535:raise ValueError('Invalid target port')

def validate_scope(scope):
    if not isinstance(scope,dict) or set(scope)!={'id','tenant','starts_at','expires_at','targets'}:
        raise ValueError('Invalid engagement scope fields')
    for name in ('id','tenant'):
        if not isinstance(scope[name],str) or not 1<=len(scope[name])<=128 or '*' in scope[name]:
            raise ValueError('Exact engagement identity required')
    if (type(scope['starts_at']) is not int or type(scope['expires_at']) is not int
            or not 0<scope['expires_at']-scope['starts_at']<=30*86400):
        raise ValueError('Engagement window must be positive and at most 30 days')
    if not isinstance(scope['targets'],list) or not 1<=len(scope['targets'])<=256:
        raise ValueError('Explicit engagement targets required')
    for entry in scope['targets']:
        if not isinstance(entry,dict) or set(entry)!={'address','port'}:raise ValueError('Invalid scope target')
        target(entry['address'],entry['port'])

def enforce_scope(arguments,scope,tenant):
    validate_scope(scope)
    if not isinstance(arguments,dict) or set(arguments)!=FIELDS:raise ValueError('Exact scoped arguments required')
    target(arguments['address'],arguments['port'])
    if (tenant!=scope['tenant'] or arguments['engagement_id']!=scope['id']
            or not scope['starts_at']<=time.time()<scope['expires_at']
            or {'address':arguments['address'],'port':arguments['port']} not in scope['targets']):
        raise ValueError('Outside engagement scope')

class ScopedTestAdapter:
    """Trusted backend must act only on supplied literal target; no redirect/fanout."""
    def __init__(self,boundary,policy,backend):
        from interceptor.mediation import MediationBoundary
        if not isinstance(boundary,MediationBoundary) or not policy.enabled:
            raise ValueError('Signed mediation and enabled policy required')
        self.boundary,self.policy,self.backend=boundary,policy,backend

    def execute(self,token,tool,arguments):
        args=copy.deepcopy(arguments)
        intent=self.boundary.verifier.verify(token)
        scope=self.policy.bindings.get(tool,{}).get('engagement_scope')
        enforce_scope(args,scope,intent.tenant)
        decision=self.policy.authorize(intent.tenant,intent.agent,tool,args)
        if not decision.allowed or intent.policy_version!=self.policy.version:
            raise ValueError('Scoped action denied')
        intent,_=self.boundary.reserve(token,tool,decision.action,dict(decision.resources),args)
        self.boundary.verifier.verify(token)
        enforce_scope(args,scope,intent.tenant)
        return self.backend.run_exact(tenant=intent.tenant,intent_id=intent.intent_id,
            action=decision.action,engagement_id=args['engagement_id'],address=args['address'],port=args['port'])
