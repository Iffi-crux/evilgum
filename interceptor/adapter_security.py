"""Provider adapter contracts, OAuth redirect checks, and DNS-pinned SSRF policy."""
from __future__ import annotations
import ipaddress
import math
import re
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

# Conservative public-web profile: no translation, tunnelling, protocol-only,
# or documentation ranges, including special-use registry version differences.
_IPV6_EXCLUDED=tuple(map(ipaddress.ip_network,(
    '64:ff9b::/96','64:ff9b:1::/48','2002::/16','2001::/23','3fff::/20',
)))
_IPV4_PROTOCOL=ipaddress.ip_network('192.0.0.0/24')

def _unsafe(ip):
    x=ipaddress.ip_address(ip)
    if (not x.is_global or x.is_loopback or x.is_link_local or x.is_multicast
            or x.is_reserved or x.is_unspecified):
        return True
    if x.version == 6:
        # Translation/tunnel destinations can hide an IPv4 destination. This
        # public fetch profile deliberately supports native addresses only.
        return (x.scope_id is not None or x.is_site_local or x.ipv4_mapped is not None
                or any(x in network for network in _IPV6_EXCLUDED))
    # Conservative across Python versions whose special-use registries differ.
    return x in _IPV4_PROTOCOL

@dataclass(frozen=True)
class ResolutionLease:
    scheme:str; hostname:str; port:int; addresses:tuple[str,...]
    issued_at:float

class OutboundPolicy:
    def __init__(self,resolver,allowed_hosts=(),allowed_ports=(443,),*,clock=time.monotonic,lease_seconds=30):
        self.resolver=resolver
        self.allowed_hosts={self._canonical_host(host) for host in allowed_hosts}
        self.allowed_ports=set(allowed_ports)
        if not math.isfinite(lease_seconds) or not 0 < lease_seconds <= 30:
            raise ValueError('invalid outbound lease lifetime')
        self.clock,self.lease_seconds=clock,lease_seconds

    @staticmethod
    def _canonical_host(host):
        if not isinstance(host,str) or not host or any(ord(ch)<=32 or ord(ch)==127 for ch in host):
            raise ValueError('invalid outbound hostname')
        if '\\' in host or '%' in host:
            raise ValueError('invalid outbound hostname')
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        try:
            result=host.removesuffix('.').lower().encode('idna').decode('ascii')
        except UnicodeError as exc:
            raise ValueError('invalid outbound hostname') from exc
        if len(result)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                     for label in result.split('.')):
            raise ValueError('invalid outbound hostname')
        return result

    def _addresses(self,host):
        addresses=set()
        for index,value in enumerate(self.resolver(host)):
            if index>=64 or not isinstance(value,str) or '%' in value or _unsafe(value):
                raise ValueError('private or unsafe resolution refused')
            addresses.add(str(ipaddress.ip_address(value)))
        if not addresses:
            raise ValueError('private or unsafe resolution refused')
        return tuple(sorted(addresses))

    def resolve(self,url):
        if (not isinstance(url,str) or not 1<=len(url)<=4096
                or any(ord(ch)<=32 or ord(ch)==127 for ch in url) or '\\' in url):
            raise ValueError('invalid outbound URL')
        u=urlsplit(url)
        if u.scheme!='https' or not u.hostname or u.username is not None or u.password is not None or u.fragment:
            raise ValueError('outbound URL must be credential-free HTTPS')
        port=443 if u.port is None else u.port
        if port not in self.allowed_ports: raise ValueError('outbound port not allowed')
        host=self._canonical_host(u.hostname)
        if self.allowed_hosts and host not in self.allowed_hosts: raise ValueError('outbound host not allowlisted')
        started=self.clock()
        addresses=self._addresses(host)
        lease=ResolutionLease(u.scheme,host,port,addresses,started)
        self.validate_lease(lease)
        return lease

    def validate_lease(self,lease):
        if (not isinstance(lease,ResolutionLease) or lease.scheme!='https'
                or lease.port not in self.allowed_ports
                or self._canonical_host(lease.hostname)!=lease.hostname
                or (self.allowed_hosts and lease.hostname not in self.allowed_hosts)
                or not lease.addresses or len(lease.addresses)>64
                or any(not isinstance(ip,str) or '%' in ip or _unsafe(ip)
                       or str(ipaddress.ip_address(ip))!=ip for ip in lease.addresses)):
            raise ValueError('invalid outbound resolution lease')
        age=self.clock()-lease.issued_at
        if not math.isfinite(age) or not 0<=age<self.lease_seconds:
            raise ValueError('outbound resolution lease expired')

    def authorize_connect(self,lease):
        self.validate_lease(lease)
        try:
            current=self._addresses(lease.hostname)
        except ValueError as exc:
            raise ValueError('DNS rebinding or address mismatch refused') from exc
        self.validate_lease(lease)
        if current!=lease.addresses:
            raise ValueError('DNS rebinding or address mismatch refused')
        return True

    def verify_peer(self,lease,connected_ip):
        self.validate_lease(lease)
        if (_unsafe(connected_ip) or '%' in connected_ip
                or str(ipaddress.ip_address(connected_ip)) not in lease.addresses):
            raise ValueError('DNS rebinding or address mismatch refused')
        return True

    def verify_connect(self,lease,connected_ip):
        self.authorize_connect(lease)
        return self.verify_peer(lease,connected_ip)

class OAuthBoundary:
    def __init__(self,redirect_uris,resource_origins):
        self.redirects=set(redirect_uris); self.resources=set(resource_origins)
        if any('*' in x for x in self.redirects|self.resources): raise ValueError('OAuth allowlists cannot contain wildcards')
    def validate(self,redirect_uri,resource_url):
        origin=lambda u: (urlsplit(u).scheme,urlsplit(u).hostname,urlsplit(u).port or 443)
        if redirect_uri not in self.redirects: raise ValueError('OAuth redirect not registered exactly')
        if origin(resource_url) not in {origin(x) for x in self.resources}: raise ValueError('OAuth resource origin mismatch')
        return True

@dataclass(frozen=True)
class AdapterSpec:
    name:str; protocol:str; auth_flow:str; operations:frozenset[str]; read_only:bool=False
    def authorize_operation(self,operation):
        if operation not in self.operations: raise ValueError('adapter operation unsupported')
        if self.read_only and any(word in operation.lower() for word in ('write','create','delete','update','apply','exec')):
            raise ValueError('read-only adapter refused mutation')
        return True

