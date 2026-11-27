import base64
from urllib.parse import quote
from interceptor.config import PolicyConfig
from interceptor.taint import TaintEngine

class DummyRedis: pass
def engine():
    c=PolicyConfig(env='dev',taint_mode='value'); return TaintEngine(c,redis_client=DummyRedis())

def intersects(source,sink):
    e=engine(); return bool(e._fingerprints(source)&e._fingerprints(sink))

def test_literal_secret_is_tracked(): assert intersects('SECRETTOKEN123','send SECRETTOKEN123 now')
def test_base64_secret_is_tracked(): assert intersects('SECRETTOKEN123',base64.b64encode(b'SECRETTOKEN123').decode())
def test_urlsafe_base64_secret_is_tracked(): assert intersects('SECRET+/TOKEN123',base64.urlsafe_b64encode(b'SECRET+/TOKEN123').decode().rstrip('='))
def test_hex_secret_is_tracked(): assert intersects('SECRETTOKEN123',b'SECRETTOKEN123'.hex())
def test_urlquoted_secret_is_tracked(): assert intersects('SECRET TOKEN 123',quote('SECRET TOKEN 123',safe=''))
def test_chunked_secret_is_tracked(): assert intersects('SECRETTOKEN123',{'chunks':['SECRET','TOKEN123']})
def test_unrelated_legitimate_value_is_allowed(): assert not intersects('SECRETTOKEN123',{'message':'public health ping'})
def test_tracking_is_bounded():
    e=engine(); e.cfg.taint_max_tokens=5; e.cfg.taint_fingerprints_per_byte=0; e.cfg.taint_max_fingerprints=5
    from interceptor.taint import _SATURATED
    assert e._fingerprints(' '.join('tokenvalue'+str(i) for i in range(100)))=={_SATURATED}

