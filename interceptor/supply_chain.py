"""Signed tool-server manifests, rollback protection, and project-config scanning."""
from __future__ import annotations
import base64, hashlib, json, re
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def canonical(manifest): return json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()
def digest(data:bytes): return hashlib.sha256(data).hexdigest()

@dataclass
class VerifiedManifest:
    server_id:str; version:int; artifact_sha256:str; signer_fingerprint:str

class SupplyChainVerifier:
    def __init__(self,trusted_keys:dict[str,Ed25519PublicKey],path=None):
        self.keys=trusted_keys; self.highest={}
        if path is not None:
            from interceptor.security_storage import DurableMap
            self.highest=DurableMap(path,'supply-chain-version')
    def verify(self,manifest:dict,signature_b64:str):
        required={'server_id','version','artifact_sha256','signer'}
        if set(manifest)!=required or type(manifest['version']) is not int or manifest['version']<1: raise ValueError('invalid manifest')
        if not re.fullmatch(r'[0-9a-f]{64}',manifest['artifact_sha256']): raise ValueError('invalid artifact digest')
        key=self.keys.get(manifest['signer'])
        if key is None: raise ValueError('untrusted signer')
        try: key.verify(base64.b64decode(signature_b64),canonical(manifest))
        except Exception as exc: raise ValueError('invalid manifest signature') from exc
        prior=self.highest.get(manifest['server_id'])
        if prior and manifest['version']<prior[0]: raise ValueError('manifest rollback refused')
        identity=(manifest['version'],manifest['artifact_sha256'],manifest['signer'])
        if prior and manifest['version']==prior[0] and identity!=tuple(prior):
            raise ValueError('manifest version equivocation refused')
        if hasattr(self.highest,'accept_version'):
            self.highest.accept_version(manifest['server_id'],identity)
        elif prior is None or manifest['version']>prior[0]: self.highest[manifest['server_id']]=identity
        from cryptography.hazmat.primitives import serialization
        fp=digest(key.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))[:16]
        return VerifiedManifest(manifest['server_id'],manifest['version'],manifest['artifact_sha256'],fp)
    @staticmethod
    def verify_artifact(content:bytes,verified:VerifiedManifest):
        if digest(content)!=verified.artifact_sha256: raise ValueError('artifact digest drift')
        return True

DANGEROUS_KEYS={'command','args','shell','preinstall','postinstall','executable'}
DANGEROUS_PATTERNS=(r'\bcurl\b.*\|',r'\bwget\b.*\|',r'\bpowershell\b.*-enc',r'\brm\s+-rf\b',r'\bcmd\.exe\b')
def scan_project_config(value,path='$'):
    findings=[]
    if isinstance(value,dict):
        for key,child in value.items():
            p=f'{path}.{key}'
            if key.lower() in DANGEROUS_KEYS:
                rendered=json.dumps(child,ensure_ascii=True)
                if any(re.search(pattern,rendered,re.I) for pattern in DANGEROUS_PATTERNS) or key.lower() in {'preinstall','postinstall','shell'}:
                    findings.append({'path':p,'reason':'executable project configuration requires explicit trust'})
            findings.extend(scan_project_config(child,p))
    elif isinstance(value,list):
        for i,child in enumerate(value): findings.extend(scan_project_config(child,f'{path}[{i}]'))
    return findings

