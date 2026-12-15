"""Exercise the configured gateway transport against a real TLS MCP fixture."""
import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import ssl
import threading
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx
import pytest

from interceptor.mcp_transport import forward_json
from tests.test_v6_enterprise import _boot_env


@pytest.mark.asyncio
async def test_gateway_bearer_over_verified_tls(monkeypatch, rsa_keys, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'synthetic fixture')])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-datetime.timedelta(minutes=1))
        .not_valid_after(now+datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
        .sign(key, hashes.SHA256()))
    cert_path = tmp_path/'fixture.pem'; key_path = tmp_path/'fixture.key'
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            message = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            seen.append((self.path, self.headers.get('Authorization'), message['method']))
            if self.headers.get('Authorization') != 'Bearer synthetic-private-token':
                self.send_response(401); self.end_headers(); return
            body = json.dumps({'jsonrpc':'2.0','id':message['id'],'result':{'tools':[]}}).encode()
            self.send_response(200); self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)

    server = HTTPServer(('127.0.0.1',0),Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path,key_path)
    server.socket = context.wrap_socket(server.socket,server_side=True)
    thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    client = None
    try:
        endpoint = f'https://127.0.0.1:{server.server_port}/mcp'
        token = tmp_path/'upstream-token'; token.write_text('synthetic-private-token'); token.chmod(0o600)
        monkeypatch.setenv('EVILGUM_DATA_DIR',str(tmp_path/'data'))
        monkeypatch.delenv('DATABASE_URL',raising=False)
        _, pub = rsa_keys
        app = _boot_env(monkeypatch,pub,UPSTREAM_BEARER_TOKEN_FILE=str(token),
                        UPSTREAM_MCP_URL=endpoint,UPSTREAM_CA_BUNDLE=str(cert_path)).build_production_app()
        client = app.state.deps.http_client
        cfg = SimpleNamespace(upstream_url=endpoint,mcp_upstream_protocol_version='2025-11-25',
                              mcp_max_response_bytes=1024*1024,mcp_upstream_timeout_seconds=5)
        result = await forward_json(client,cfg,
            {'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}})
        assert result['result']['tools'] == []
        assert seen == [('/mcp','Bearer synthetic-private-token','tools/list')]
        with pytest.raises(ValueError):
            await client.post(endpoint+'?other=1')
        assert len(seen) == 1
        with pytest.raises(httpx.ConnectError):
            async with httpx.AsyncClient(trust_env=False) as untrusted:
                await untrusted.post(endpoint,json={})
        assert len(seen) == 1
    finally:
        if client is not None:
            await client.aclose()
        server.shutdown(); server.server_close(); thread.join(timeout=5)
