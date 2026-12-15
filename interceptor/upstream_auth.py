"""Bearer authentication restricted to one configured HTTPS MCP endpoint."""
from __future__ import annotations

import logging
import os
from pathlib import Path
import stat
import threading
import time
from urllib.parse import urlsplit

import httpx


def load_bearer_file(path):
    """Load a narrowly permissioned token file without following a symlink."""
    if not isinstance(path,(str,Path)) or not Path(path).is_absolute():
        raise ValueError('An absolute upstream token file is required')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid not in (0,os.geteuid())
                or before.st_nlink!=1 or before.st_mode&0o027 or not 1<=before.st_size<=4097):
            raise ValueError('Unsafe upstream token file')
        raw=os.read(fd,4098);after=os.fstat(fd);current=os.lstat(path)
        identity=lambda item:(item.st_dev,item.st_ino,item.st_size,item.st_mtime_ns,item.st_ctime_ns)
        if len(raw)!=before.st_size or identity(before)!=identity(after) or identity(after)!=identity(current):
            raise ValueError('Upstream token file changed')
    finally:os.close(fd)
    if raw.endswith(b'\n'):raw=raw[:-1]
    if not 1<=len(raw)<=4096 or any(byte<33 or byte>126 for byte in raw):
        raise ValueError('Invalid upstream bearer token')
    return raw.decode('ascii')


def _file_identity(path):
    item=os.lstat(path)
    return (item.st_dev,item.st_ino,item.st_size,item.st_mtime_ns,item.st_ctime_ns)


class FixedEndpointBearer(httpx.Auth):
    """Authenticate the exact endpoint; callers must also disable redirects.

    With token_file, the token is re-read when the file is atomically replaced
    (a host-side OAuth refresher rotates it). At most one stat per
    RELOAD_INTERVAL seconds; only the current token is cached. A replacement
    that fails validation keeps the last good token and is retried later; the
    token itself is never logged.
    """
    RELOAD_INTERVAL=1.0

    def __init__(self,endpoint,token,*,token_file=None):
        try:parts=urlsplit(endpoint)
        except (TypeError,ValueError):raise ValueError('Invalid upstream endpoint') from None
        if (parts.scheme!='https' or not parts.hostname or parts.username is not None or parts.password is not None
                or parts.query or parts.fragment or '\\' in endpoint or any(ord(c)<33 for c in endpoint)):
            raise ValueError('A credential-free HTTPS upstream is required')
        if (not isinstance(token,str) or not 1<=len(token)<=4096 or any(not 33<=ord(c)<=126 for c in token)):
            raise ValueError('Invalid upstream bearer token')
        self._endpoint=httpx.URL(endpoint);self._token=token
        self._file=None;self._identity=None;self._checked=0.0;self._lock=threading.Lock()
        if token_file is not None:
            if not isinstance(token_file,(str,Path)) or not Path(token_file).is_absolute():
                raise ValueError('An absolute upstream token file is required')
            self._file=str(token_file);self._identity=_file_identity(self._file);self._checked=time.monotonic()

    def current_token(self):
        if self._file is None:return self._token
        with self._lock:
            now=time.monotonic()
            if now-self._checked<self.RELOAD_INTERVAL:return self._token
            self._checked=now
            try:
                identity=_file_identity(self._file)
                if identity!=self._identity:
                    self._token=load_bearer_file(self._file);self._identity=identity
            except (OSError,ValueError):
                logging.getLogger(__name__).warning('Upstream token file reload failed; keeping the current token')
            return self._token

    def auth_flow(self,request):
        if request.url!=self._endpoint or 'authorization' in request.headers:
            raise ValueError('Upstream request does not match configured endpoint')
        request.headers['Authorization']='Bearer '+self.current_token()
        yield request


class FixedEndpointTransport(httpx.AsyncBaseTransport):
    """Fail closed if any request, including a redirect, targets another URL."""
    def __init__(self,endpoint,transport):
        self._endpoint=httpx.URL(endpoint);self._transport=transport

    async def handle_async_request(self,request):
        if request.url!=self._endpoint:
            raise ValueError('Upstream request does not match configured endpoint')
        return await self._transport.handle_async_request(request)

    async def aclose(self):
        await self._transport.aclose()
