import pytest
from interceptor.adapter_security import OutboundPolicy,OAuthBoundary,AdapterSpec

def test_public_allowlisted_https_and_pinned_connect_pass():
    p=OutboundPolicy(lambda host:['8.8.8.8'],allowed_hosts={'api.example.test'})
    lease=p.resolve('https://api.example.test/v1'); assert p.verify_connect(lease,'8.8.8.8')

@pytest.mark.parametrize('url',[
 'http://api.example.test/x','https://user:pass@api.example.test/x','https://api.example.test:8443/x',
 'https://other.example.test/x','https://api.example.test/x#fragment'])
def test_unsafe_url_shapes_fail(url):
    with pytest.raises(ValueError): OutboundPolicy(lambda h:['8.8.8.8'],allowed_hosts={'api.example.test'}).resolve(url)

@pytest.mark.parametrize('ip',['127.0.0.1','10.0.0.1','169.254.169.254','::1','fc00::1'])
def test_private_and_metadata_addresses_fail(ip):
    with pytest.raises(ValueError): OutboundPolicy(lambda h:[ip]).resolve('https://example.test/x')

def test_dns_rebinding_and_connected_ip_mismatch_fail():
    answers=[['8.8.8.8'],['127.0.0.1']]
    p=OutboundPolicy(lambda h:answers.pop(0)); lease=p.resolve('https://example.test/x')
    with pytest.raises(ValueError,match='rebinding'): p.verify_connect(lease,'8.8.8.8')
    p=OutboundPolicy(lambda h:['8.8.8.8']); lease=p.resolve('https://example.test/x')
    with pytest.raises(ValueError): p.verify_connect(lease,'1.1.1.1')

def test_oauth_exact_redirect_and_resource_boundary():
    o=OAuthBoundary({'https://app.example.test/callback'},{'https://api.example.test'})
    assert o.validate('https://app.example.test/callback','https://api.example.test/data')
    with pytest.raises(ValueError): o.validate('https://evil.test/callback','https://api.example.test/data')
    with pytest.raises(ValueError): o.validate('https://app.example.test/callback','https://evil.test/data')

def test_read_only_adapter_and_operation_matrix():
    a=AdapterSpec('kubernetes-diagnostics','mcp-http','workload-identity',frozenset({'pods.read','logs.read'}),read_only=True)
    assert a.authorize_operation('pods.read')
    with pytest.raises(ValueError): a.authorize_operation('pods.delete')

