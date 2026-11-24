"""Disposable test-only destination with an independently queryable effect DB."""
import json
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import sqlite3
import sys
import time
import uuid
from interceptor.coverage import CoverageLedger, GatewayAttestor


def main():
    directory=Path(sys.argv[1])
    with sqlite3.connect(directory/'effects.db') as db:
        db.execute('CREATE TABLE effects(intent TEXT PRIMARY KEY, value INTEGER)')
    ledger=CoverageLedger(GatewayAttestor(b'y'*32),path=directory/'coverage.db')
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_POST(self):
            payload=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            args=payload['params']['arguments']
            event=ledger.observe_provider_call(provider='local-provider',event_id=str(uuid.uuid4()),tenant='default',agent='agent-1',
                tool='calculate_math',action='calculate',resources={'workspace':args.get('workspace')},arguments=args,
                attestation=self.headers.get('X-EvilGum-Attestation'))
            if event['coverage']!='PROTECTED':
                self.send_response(403); self.end_headers(); return
            with sqlite3.connect(directory/'effects.db') as db:
                db.execute('INSERT INTO effects VALUES(?,?)',(event['intent_id'],args['a']))
            if args.get('delay'): time.sleep(.6)  # effect committed before transport timeout
            self.send_response(200); self.send_header('Content-Type','application/json'); self.end_headers()
            try: self.wfile.write(json.dumps({'jsonrpc':'2.0','id':payload['id'],'result':{'content':[]}}).encode())
            except (BrokenPipeError,ConnectionResetError): pass
    server=HTTPServer(('127.0.0.1',0),Handler)
    (directory/'port').write_text(str(server.server_port))
    server.serve_forever()


if __name__=='__main__': main()
