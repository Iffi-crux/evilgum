"""Owner-controlled localhost UI for the isolated real-GitHub staging demo."""
import hashlib
import json
import re
import secrets
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/'.staging-work'
BUCKET='s3://evilgum-staging-183863150750-eu-north-1/'
INSTANCE='i-0cd9d294751160b6d'
CSRF=secrets.token_urlsafe(32)
LOCK=threading.Lock()
PORT=8148

PAGE='''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>EvilGum | Live GitHub demonstration</title><style>
:root{color-scheme:dark;font-family:system-ui;background:#090b12;color:#f4f3ff}body{max-width:1050px;margin:auto;padding:36px 24px}
.brand{color:#bdadff;letter-spacing:.18em;font-weight:800;font-size:14px}.tag{color:#a7f3c6;font-size:13px;letter-spacing:.13em;font-weight:700}
h1{font-size:clamp(34px,5vw,58px);letter-spacing:-.04em;margin:18px 0}p{color:#b9bbca;line-height:1.65}
.flow{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:28px 0}.flow span{background:#171725;border:1px solid #333248;padding:12px 15px;border-radius:9px}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}.card,.result{background:#14151f;border:1px solid #323345;border-radius:16px;padding:22px}
.card h2{font-size:19px}.card p{min-height:76px;font-size:14px}button{padding:13px 16px;background:#b9aaff;color:#171025;border:0;border-radius:8px;font-weight:750;cursor:pointer;width:100%}
button:disabled{opacity:.55}.result{margin-top:20px}pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#e4ddff}a{color:#b9aaff}small{color:#aaaabd}
@media(max-width:760px){.grid{grid-template-columns:1fr}.card p{min-height:0}}
</style></head><body><div class="brand">EVILGUM / FASEEL</div><h1>AI agents need boundaries.</h1>
<p>Watch a real MCP client request GitHub actions through EvilGum on our isolated staging server. The repository is private and disposable.</p>
<div class="flow"><span>MCP client</span>→<span>EvilGum gateway</span>→<span>GitHub adapter</span>→<span>Test repository</span></div>
<div class="grid"><section class="card"><div class="tag">01 / ALLOWED</div><h2>Read issues</h2><p>List real GitHub issues through the authorized gateway connection.</p><button data-action="read">Run allowed read</button></section>
<section class="card"><div class="tag">02 / BLOCKED</div><h2>Write without approval</h2><p>Attempt to create an issue without approval. EvilGum should deny it before GitHub.</p><button data-action="blocked">Run blocked write</button></section>
<section class="card"><div class="tag">03 / APPROVED</div><h2>Approve a write</h2><p>Issue an exact one-use approval and create one real test issue in the disposable repository.</p><button data-action="approved">Create approved test issue</button></section></div>
<section class="result" aria-live="polite"><div class="tag">LIVE RESULT</div><pre id="result">Choose a scenario. Each run starts a temporary process on staging.</pre><a id="issue" target="_blank" rel="noopener noreferrer" hidden>Open created GitHub issue ↗</a></section>
<p><small>Local presentation only. This staging demo uses temporary test identities, simulated Redis and an in-memory audit sink; it is not a production deployment. Never automatically retry an uncertain write.</small></p>
<script>const csrf="__CSRF__";const out=document.querySelector('#result');const link=document.querySelector('#issue');
document.querySelectorAll('button[data-action]').forEach(button=>button.onclick=async()=>{const buttons=[...document.querySelectorAll('button')];buttons.forEach(x=>x.disabled=true);link.hidden=true;out.textContent='Running on staging… This may take 20–90 seconds. Do not close this page or retry an uncertain write.';
try{const response=await fetch('/run',{method:'POST',headers:{'Content-Type':'application/json','X-Demo-CSRF':csrf},body:JSON.stringify({action:button.dataset.action})});const data=await response.json();out.textContent=JSON.stringify(data,null,2);if(data.issue_url&&data.issue_url.startsWith('https://github.com/Iffi-crux/evilgum-workflow-validation-20261011/issues/')){link.href=data.issue_url;link.hidden=false;}}
catch{out.textContent='Connection interrupted. The outcome may be unknown; check GitHub before retrying a write.';}finally{buttons.forEach(x=>x.disabled=false);}});</script></body></html>'''


def command(args, *, timeout=60, stdin=None):
    result=subprocess.run(['wsl.exe','-d','Ubuntu','--','env','AWS_PROFILE=faseel-prod',
        'AWS_DEFAULT_REGION=eu-north-1','aws',*args,'--cli-connect-timeout','8','--cli-read-timeout','20'],
        stdin=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if result.returncode:
        raise RuntimeError('AWS operation failed; check staging connectivity and credentials.')
    return result.stdout.decode('utf-8').strip()


def upload_private(name):
    source=subprocess.Popen(['wsl.exe','-d','kali-linux','--','cat',
        '/home/iffi0x/.config/evilgum-demo/github-'+name],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        command(['s3','cp','-',BUCKET+'demo-private-20261029/github-'+name,'--sse','AES256','--only-show-errors'],
                stdin=source.stdout)
    finally:
        source.stdout.close()
        code=source.wait(timeout=15)
    if code:raise RuntimeError('Private token file unavailable in Kali WSL.')


def run_action(action):
    if action not in {'read','blocked','approved'}:raise ValueError('Invalid scenario')
    if not LOCK.acquire(blocking=False):raise RuntimeError('Another demo scenario is already running.')
    uploaded=[]
    try:
        account=json.loads(command(['sts','get-caller-identity','--output','json']))
        if account.get('Account')!='183863150750':raise RuntimeError('Unexpected AWS account.')
        stack=json.loads(command(['cloudformation','describe-stacks','--stack-name','evilgum-staging','--output','json']))
        outputs={x['OutputKey']:x['OutputValue'] for x in stack['Stacks'][0]['Outputs']}
        if outputs.get('InstanceId')!=INSTANCE or outputs.get('SecurityGroupId')!='sg-0a18c181f872fce2f':
            raise RuntimeError('Staging stack identity changed.')
        instance=json.loads(command(['ec2','describe-instances','--instance-ids',INSTANCE,'--output','json']))['Reservations'][0]['Instances'][0]
        if instance['State']['Name']!='running' or {t['Key']:t['Value'] for t in instance['Tags']}.get('Project')!='evilgum-staging':
            raise RuntimeError('Staging instance is unavailable.')
        group=json.loads(command(['ec2','describe-security-groups','--group-ids',outputs['SecurityGroupId'],'--output','json']))
        if group['SecurityGroups'][0]['IpPermissions']:raise RuntimeError('Staging inbound firewall changed.')
        for name in ('read','write'):
            upload_private(name);uploaded.append(name)
        test=ROOT/'staging/test_interactive_github.py'
        proxy=ROOT/'interceptor/proxy.py'
        test_path=subprocess.check_output(['wsl.exe','-d','Ubuntu','--','wslpath','-a',str(test)],timeout=10).decode().strip()
        proxy_path=subprocess.check_output(['wsl.exe','-d','Ubuntu','--','wslpath','-a',str(proxy)],timeout=10).decode().strip()
        command(['s3','cp',test_path,BUCKET+'demo-validation-20261029-test.py','--only-show-errors'])
        command(['s3','cp',proxy_path,BUCKET+'demo-validation-20261029-proxy.py','--only-show-errors'])
        spec=json.loads((WORK/'demo-live-fixed-ssm.json').read_text(encoding='utf-8'))
        script=spec['commands'][0]
        hashes=[hashlib.sha256(test.read_bytes()).hexdigest(),hashlib.sha256(proxy.read_bytes()).hexdigest()]
        script=re.sub(r"echo '[0-9a-f]{64}  '\"\$D/test_live_github_demo.py\"",lambda m:"echo '"+hashes[0]+"  '\"$D/test_live_github_demo.py\"",script)
        script=re.sub(r"echo '[0-9a-f]{64}  '\"\$D/proxy.py\"",lambda m:"echo '"+hashes[1]+"  '\"$D/proxy.py\"",script)
        if not all(h in script for h in hashes):raise RuntimeError('Unable to bind staging source checksums.')
        script=script.replace('-e EVILGUM_REAL_GITHUB_DEMO=yes','-e EVILGUM_DEMO_ACTION='+action)
        script=script.replace('tests/test_live_github_demo.py --tb=short','tests/test_live_github_demo.py --tb=short')
        param=WORK/'meeting-demo-ssm.json'
        param.write_text(json.dumps({'commands':[script],'executionTimeout':['600']}),encoding='utf-8')
        param_path=subprocess.check_output(['wsl.exe','-d','Ubuntu','--','wslpath','-a',str(param)],timeout=10).decode().strip()
        started=json.loads(command(['ssm','send-command','--instance-ids',INSTANCE,'--document-name','AWS-RunShellScript',
            '--parameters','file://'+param_path,'--comment','EvilGum owner-triggered interactive demo','--output','json']))
        ident=started['Command']['CommandId']
        for _ in range(90):
            time.sleep(2)
            try:state=json.loads(command(['ssm','get-command-invocation','--command-id',ident,'--instance-id',INSTANCE,'--output','json']))
            except RuntimeError:continue
            if state['Status'] in {'Pending','InProgress','Delayed'}:continue
            if state['Status']!='Success':
                raise RuntimeError('Staging run failed. A write may have occurred; check GitHub before retrying.')
            match=re.search(r'^DEMO_RESULT=(\{.*\})$',state.get('StandardOutputContent',''),re.MULTILINE)
            if not match:raise RuntimeError('Result missing. A write may have occurred; check GitHub before retrying.')
            result=json.loads(match.group(1))
            if result.get('action')!=action:raise RuntimeError('Unexpected staging result.')
            return result
        raise RuntimeError('Staging timed out. A write may have occurred; check GitHub before retrying.')
    finally:
        for name in uploaded:
            try:command(['s3','rm',BUCKET+'demo-private-20261029/github-'+name,'--only-show-errors'],timeout=30)
            except Exception:pass
        LOCK.release()


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def send_json(self,status,obj):
        body=json.dumps(obj).encode();self.send_response(status);self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(body)
    def allowed_host(self):return self.headers.get('Host')==f'127.0.0.1:{PORT}'
    def do_GET(self):
        if self.path!='/' or not self.allowed_host():self.send_error(404);return
        data=PAGE.replace('__CSRF__',CSRF).encode()
        self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Cache-Control','no-store');self.send_header('X-Frame-Options','DENY')
        self.end_headers();self.wfile.write(data)
    def do_POST(self):
        if (self.path!='/run' or not self.allowed_host() or self.headers.get('Origin')!=f'http://127.0.0.1:{PORT}'
                or not secrets.compare_digest(self.headers.get('X-Demo-CSRF',''),CSRF)):
            self.send_json(403,{'error':'Request rejected'});return
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 1<=length<=1024:raise ValueError('Invalid request')
            body=json.loads(self.rfile.read(length))
            if not isinstance(body,dict) or set(body)!={'action'}:raise ValueError('Invalid request')
            self.send_json(200,run_action(body['action']))
        except Exception as exc:
            self.send_json(503,{'error':str(exc)})


if __name__=='__main__':
    print(f'Open http://127.0.0.1:{PORT}/ — keep this window open during the demo.',flush=True)
    ThreadingHTTPServer(('127.0.0.1',PORT),Handler).serve_forever()
