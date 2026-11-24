"""HTTPS JSON transport that connects to the address approved by OutboundPolicy.

No environment proxy, redirects, automatic retries, or caller-selected host.
This is a public-network transport; private Kubernetes endpoints need a separate
explicit network policy rather than weakening this boundary.
"""
import http.client
import json
import socket
import ssl
import threading
from dataclasses import dataclass
from urllib.parse import urlsplit
from interceptor.adapter_security import OutboundPolicy


def resolve_public(host):
    return [row[4][0] for row in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)]


class _PinnedConnection(http.client.HTTPSConnection):
    def __init__(self,lease,policy,timeout,context):
        super().__init__(lease.hostname,lease.port,timeout=timeout,context=context)
        self.lease,self.policy=lease,policy

    def connect(self):
        # Recheck all A/AAAA answers and the lease before opening any socket.
        # There is no hostname fallback or Happy Eyeballs race after approval.
        self.policy.authorize_connect(self.lease)
        # Pass a numeric address, never the hostname, to the TCP connector.
        self.sock=socket.create_connection((self.lease.addresses[0],self.lease.port),timeout=self.timeout)
        try:
            self.policy.verify_peer(self.lease,self.sock.getpeername()[0])
            self.sock=self._context.wrap_socket(self.sock,server_hostname=self.lease.hostname)
        except Exception:
            self.close()
            raise


@dataclass(frozen=True)
class PreparedHTTPSRequest:
    lease: object
    target: str


@dataclass(frozen=True)
class PinnedResponse:
    body: bytes
    media_type: str
    content_type: str


class PinnedHTTPSContent:
    """A fixed GET-only transport for untrusted external documents.

    The caller cannot select headers, follow redirects, use a proxy, or make the
    TCP connector resolve a hostname after policy approval. A prepared request
    pins the approved address set; connect-time DNS and the actual peer must
    still match it.
    """
    DEFAULT_TYPES = frozenset({
        'text/plain', 'text/html', 'application/json', 'application/pdf',
    })

    def __init__(self,allowed_hosts,*,timeout=10,max_bytes=1024*1024,
                 allowed_types=None,resolver=resolve_public,context=None):
        if not allowed_hosts: raise ValueError("Explicit outbound hosts required")
        if not 0<timeout<=30 or not 1<=max_bytes<=8*1024*1024:
            raise ValueError("Invalid transport bounds")
        self.policy=OutboundPolicy(resolver,allowed_hosts=allowed_hosts)
        self.timeout,self.max_bytes=timeout,max_bytes
        self.allowed_types=frozenset(allowed_types or self.DEFAULT_TYPES)
        if not self.allowed_types: raise ValueError("Explicit response types required")
        self.context=context or ssl.create_default_context()
        if not self.context.check_hostname or self.context.verify_mode!=ssl.CERT_REQUIRED:
            raise ValueError("Verified TLS with hostname checking is required")

    def prepare(self,url):
        lease=self.policy.resolve(url)
        parts=urlsplit(url)
        target=parts.path or '/'
        if parts.query: target+='?'+parts.query
        return PreparedHTTPSRequest(lease,target)

    def request(self,url):
        return self.request_prepared(self.prepare(url))

    def request_prepared(self,prepared):
        connection=_PinnedConnection(prepared.lease,self.policy,self.timeout,self.context)
        expired=threading.Event()
        def abort():
            expired.set()
            if connection.sock is not None:
                try: connection.sock.shutdown(socket.SHUT_RDWR)
                except OSError: pass
            connection.close()
        timer=threading.Timer(self.timeout,abort); timer.daemon=True; timer.start()
        try:
            connection.connect()
            if expired.is_set(): raise TimeoutError("Outbound deadline exceeded")
            connection.request('GET',prepared.target,headers={
                'Accept':', '.join(sorted(self.allowed_types)),
                'Connection':'close',
            })
            response=connection.getresponse()
            if 300<=response.status<400: raise ValueError("Outbound redirect refused")
            if not 200<=response.status<300: raise ValueError("Provider returned an unsuccessful status")
            if response.getheader('Content-Encoding','identity').strip().lower()!='identity':
                raise ValueError("Compressed provider response unsupported")
            content_type=response.getheader('Content-Type','')
            media_type=content_type.split(';',1)[0].strip().lower()
            if media_type not in self.allowed_types:
                raise ValueError("Provider response type refused")
            length=response.getheader('Content-Length')
            if length is not None:
                try: declared=int(length)
                except (TypeError,ValueError): raise ValueError("Invalid provider content length")
                if declared<0 or declared>self.max_bytes:
                    raise ValueError("Provider response too large")
            raw=response.read(self.max_bytes+1)
            if expired.is_set(): raise TimeoutError("Outbound deadline exceeded")
            if len(raw)>self.max_bytes: raise ValueError("Provider response too large")
            return PinnedResponse(raw,media_type,content_type)
        finally:
            timer.cancel(); connection.close()


class PinnedHTTPSJSON:
    def __init__(self,allowed_hosts,*,timeout=10,max_bytes=1024*1024,resolver=resolve_public,context=None):
        if not allowed_hosts: raise ValueError("Explicit outbound hosts required")
        if not 0<timeout<=30 or not 1<=max_bytes<=1024*1024: raise ValueError("Invalid transport bounds")
        self.policy=OutboundPolicy(resolver,allowed_hosts=allowed_hosts)
        self.timeout,self.max_bytes=timeout,max_bytes
        self.context=context or ssl.create_default_context()
        if not self.context.check_hostname or self.context.verify_mode!=ssl.CERT_REQUIRED:
            raise ValueError("Verified TLS with hostname checking is required")

    def request(self,method,url,*,headers=None,body=None):
        if method not in {"GET","POST"}: raise ValueError("Unsupported HTTP method")
        lease=self.policy.resolve(url)
        supplied=dict(headers or {})
        if any(k.lower() in {"host","content-length","transfer-encoding","connection","proxy-authorization"} for k in supplied):
            raise ValueError("Caller cannot override transport headers")
        data=None if body is None else json.dumps(body,separators=(',',':')).encode()
        if data is not None and len(data)>self.max_bytes: raise ValueError("Request too large")
        parts=urlsplit(url); target=parts.path or '/'
        if parts.query: target+='?'+parts.query
        connection=_PinnedConnection(lease,self.policy,self.timeout,self.context)
        expired=threading.Event()
        def abort():
            expired.set()
            if connection.sock is not None:
                try: connection.sock.shutdown(socket.SHUT_RDWR)
                except OSError: pass
            connection.close()
        timer=threading.Timer(self.timeout,abort); timer.daemon=True; timer.start()
        try:
            connection.connect()
            if expired.is_set(): raise TimeoutError("Outbound deadline exceeded")
            connection.request(method,target,body=data,headers={"Accept":"application/json","Content-Type":"application/json","Connection":"close",**supplied})
            response=connection.getresponse()
            if 300<=response.status<400: raise ValueError("Outbound redirect refused")
            if not 200<=response.status<300: raise ValueError("Provider returned an unsuccessful status")
            if response.getheader('Content-Encoding','identity')!='identity': raise ValueError("Compressed provider response unsupported")
            if response.getheader('Content-Type','').split(';')[0]!='application/json': raise ValueError("Provider response must be JSON")
            raw=response.read(self.max_bytes+1)
            if expired.is_set(): raise TimeoutError("Outbound deadline exceeded")
            if len(raw)>self.max_bytes: raise ValueError("Provider response too large")
            return json.loads(raw)
        finally:
            timer.cancel(); connection.close()
