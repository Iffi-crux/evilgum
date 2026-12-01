"""Narrow MCP adapter: list/create issues only in operator-approved repositories.

Run separately from the gateway. Tokens stay adapter-side. Receipts are statements
by this adapter about its GitHub API result, not signatures made by GitHub itself.
"""
import asyncio
import base64
import json
import re
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from interceptor.coverage import CoverageLedger
from interceptor.pinned_https import PinnedHTTPSJSON
from interceptor.provider_receipts import DOMAIN, canonical_receipt


TOOLS = [
    {"name":"github_list_issues","description":"List open issues in an approved repository (first 30 only).",
     "inputSchema":{"type":"object","properties":{"owner":{"type":"string"},"repo":{"type":"string"}},"required":["owner","repo"],"additionalProperties":False}},
    {"name":"github_create_issue","description":"Create an issue in an approved repository.",
     "inputSchema":{"type":"object","properties":{"owner":{"type":"string"},"repo":{"type":"string"},"title":{"type":"string","maxLength":256},"body":{"type":"string","maxLength":8192}},"required":["owner","repo","title"],"additionalProperties":False}}
]
ACTIONS={"github_list_issues":"issues.list","github_create_issue":"issues.create"}


class GitHubCredentialSet:
    """Separate adapter-held credentials for read and write operations."""
    def __init__(self, read_token, write_token):
        for name, token in (("read", read_token), ("write", write_token)):
            if not isinstance(token, str) or not token or any(c in token for c in "\r\n"):
                raise ValueError(f"GitHub {name} credential required")
        if read_token == write_token:
            raise ValueError("Read and write credentials must be distinct")
        self._tokens = {"issues.list": read_token, "issues.create": write_token}

    def for_action(self, action):
        try:
            return self._tokens[action]
        except KeyError as exc:
            raise ValueError("No credential is scoped to this action") from exc


class GitHubIssues:
    def __init__(self,credentials,allowed_repositories,api_version,transport=None):
        if not isinstance(credentials, GitHubCredentialSet):
            raise ValueError("Scoped GitHub credential set required")
        if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',api_version): raise ValueError("Explicit GitHub API version required")
        if not isinstance(allowed_repositories,(list,tuple,set)) or not allowed_repositories or not all(isinstance(r,str) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}',r) for r in allowed_repositories):
            raise ValueError("Explicit repository allowlist required")
        self.credentials,self.repositories,self.api_version=credentials,set(allowed_repositories),api_version
        self.transport=transport or PinnedHTTPSJSON(['api.github.com'])

    def validate(self,tool,args):
        if tool not in ACTIONS or not isinstance(args,dict): raise ValueError("Unsupported tool")
        allowed={'owner','repo'} | ({'title','body'} if tool=='github_create_issue' else set())
        if set(args)-allowed: raise ValueError("Unsupported arguments")
        for name in ('owner','repo'):
            if not isinstance(args.get(name),str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}',args[name]):
                raise ValueError("Invalid repository coordinate")
        if args['owner']+'/'+args['repo'] not in self.repositories: raise ValueError("Repository not approved")
        if tool=='github_create_issue':
            if not isinstance(args.get('title'),str) or not 1<=len(args['title'])<=256: raise ValueError("Invalid issue title")
            if not isinstance(args.get('body',''),str) or len(args.get('body',''))>8192: raise ValueError("Invalid issue body")

    def execute(self,tool,args):
        self.validate(tool,args)
        url='https://api.github.com/repos/'+args['owner']+'/'+args['repo']+'/issues'
        headers={'Authorization':'Bearer '+self.credentials.for_action(ACTIONS[tool]),'Accept':'application/vnd.github+json',
                 'X-GitHub-Api-Version':self.api_version,'User-Agent':'EvilGum-issues-adapter'}
        if tool=='github_list_issues':
            result=self.transport.request('GET',url+'?state=open&per_page=30',headers=headers)
            if not isinstance(result,list): raise ValueError("Unexpected provider response")
            return [{k:item.get(k) for k in ('number','title','state','html_url')} for item in result if isinstance(item,dict) and 'pull_request' not in item]
        result=self.transport.request('POST',url,headers=headers,body={'title':args['title'],'body':args.get('body','')})
        if not isinstance(result,dict) or type(result.get('number')) is not int: raise ValueError("Unexpected provider response")
        return {k:result.get(k) for k in ('number','title','state','html_url')}


def create_github_adapter(service,attestor,provider_identity,coverage_path,*,receipt_key=None,receipt_key_id=None,
                          mediation_policy_versions=None):
    if receipt_key is not None and not receipt_key_id: raise ValueError("Receipt key id required")
    ledger=CoverageLedger(attestor,coverage_path)
    boundary=None
    if mediation_policy_versions is not None:
        from interceptor.mediation import MediationBoundary
        try:
            boundary=MediationBoundary(attestor,ledger,provider_identity,mediation_policy_versions)
        except Exception:
            ledger.close()
            raise
    @asynccontextmanager
    async def lifespan(app):
        try: yield
        finally: ledger.close()
    app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None,lifespan=lifespan)
    app.state.coverage=ledger
    app.state.mediation=boundary

    @app.post('/mcp')
    async def rpc(request: Request):
        raw=bytearray(); message={}
        def response(value,status=200,headers=None):
            return JSONResponse(value,status_code=status,headers=headers)
        try:
            async for chunk in request.stream():
                raw.extend(chunk)
                if len(raw)>32768: raise ValueError("Request too large")
            message=json.loads(raw)
            if not isinstance(message,dict) or message.get('jsonrpc')!='2.0': raise ValueError("Invalid request")
            method=message.get('method'); request_id=message.get('id')
            if method=='notifications/initialized': return response(None,202)
            if method=='initialize': result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'evilgum-github-issues','version':'local-beta'}}
            elif method=='tools/list': result={'tools':TOOLS}
            elif method=='ping': result={}
            elif method=='tools/call':
                if type(request_id) not in {str,int}: raise ValueError("Tool calls require a request id")
                params=message.get('params',{}); tool=params.get('name'); args=params.get('arguments',{})
                service.validate(tool,args)
                # Parse-owned JSON is copied before proof verification and dispatch;
                # later code cannot substitute an unverified argument object.
                args=json.loads(json.dumps(args,allow_nan=False))
                marker=request.headers.get('x-evilgum-attestation','')
                if boundary is not None:
                    intent,event=boundary.reserve(marker,tool,ACTIONS[tool],
                        {'owner':args['owner'],'repo':args['repo']},args)
                else:
                    intent=attestor.verify(marker)
                    event=ledger.observe_provider_call(provider=provider_identity,event_id=str(uuid.uuid4()),tenant=intent.tenant,
                        agent=intent.agent,tool=tool,action=ACTIONS[tool],resources={'owner':args['owner'],'repo':args['repo']},
                        arguments=args,attestation=marker)
                    if event['coverage']!='PROTECTED': raise ValueError("Invalid or replayed intent")
                def dispatch():
                    # Thread-pool queueing must not extend a proof's expiry.
                    if boundary is not None:
                        boundary.verifier.verify(marker)
                    return service.execute(tool,args)
                value=await asyncio.to_thread(dispatch)
                result={'content':[{'type':'text','text':json.dumps(value,separators=(',',':'))}],'isError':False}
                headers={}
                if receipt_key is not None:
                    now=int(time.time())
                    receipt={**asdict(intent),'version':1,'event_id':event['event_id'],'state':'COMPLETED','issued_at':now,'expires_at':now+60}
                    envelope={'key_id':receipt_key_id,'payload':receipt,'signature':base64.urlsafe_b64encode(receipt_key.sign(DOMAIN+canonical_receipt(receipt))).decode()}
                    headers['X-EvilGum-Receipt']=base64.urlsafe_b64encode(canonical_receipt(envelope)).decode()
                return response({'jsonrpc':'2.0','id':request_id,'result':result},headers=headers)
            else: raise ValueError("Unsupported method")
            return response({'jsonrpc':'2.0','id':request_id,'result':result})
        except Exception:
            # Even provider errors may follow a side effect: never manufacture a
            # signed rejection or retry a write after an ambiguous failure.
            return response({'jsonrpc':'2.0','id':message.get('id') if isinstance(message,dict) else None,
                'error':{'code':-32006,'message':'Adapter rejected request or provider outcome is unknown.'}},400)
    return app


def build_github_adapter():
    """Explicit uvicorn factory; importing this module never contacts GitHub."""
    import os
    from pathlib import Path
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from interceptor.mediation import GatewayIntentVerifier
    required=('GITHUB_READ_TOKEN_FILE','GITHUB_WRITE_TOKEN_FILE','GITHUB_ALLOWED_REPOSITORIES','GITHUB_API_VERSION',
              'GATEWAY_MEDIATION_TRUST_FILE','ADAPTER_MEDIATION_POLICY_VERSIONS_JSON',
              'ADAPTER_PROVIDER_ID','ADAPTER_STATE_DIR')
    if any(not os.environ.get(name) for name in required):
        raise RuntimeError('GitHub adapter configuration is incomplete; see ADAPTER_LOCAL_RUNBOOK.md')
    credentials=GitHubCredentialSet(
        Path(os.environ['GITHUB_READ_TOKEN_FILE']).read_text(encoding='utf-8').strip(),
        Path(os.environ['GITHUB_WRITE_TOKEN_FILE']).read_text(encoding='utf-8').strip())
    repositories=json.loads(os.environ['GITHUB_ALLOWED_REPOSITORIES'])
    service=GitHubIssues(credentials,repositories,os.environ['GITHUB_API_VERSION'])
    attestor=GatewayIntentVerifier.from_file(os.environ['GATEWAY_MEDIATION_TRUST_FILE'])
    policy_versions=json.loads(os.environ['ADAPTER_MEDIATION_POLICY_VERSIONS_JSON'])
    key_path=os.environ.get('ADAPTER_RECEIPT_KEY_FILE'); key_id=os.environ.get('ADAPTER_RECEIPT_KEY_ID')
    if bool(key_path)!=bool(key_id): raise RuntimeError('Receipt key file and key ID must be configured together')
    receipt_key=Ed25519PrivateKey.from_private_bytes(Path(key_path).read_bytes()) if key_path else None
    state=Path(os.environ['ADAPTER_STATE_DIR']).resolve(); state.mkdir(parents=True,exist_ok=True)
    return create_github_adapter(service,attestor,os.environ['ADAPTER_PROVIDER_ID'],state/'coverage.db',
        receipt_key=receipt_key,receipt_key_id=key_id,mediation_policy_versions=policy_versions)
