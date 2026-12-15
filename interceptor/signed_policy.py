"""Load the actual policy bytes only after signature and version verification."""
import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from interceptor.action_policy import ActionPolicyEngine
from interceptor.supply_chain import SupplyChainVerifier, digest
from interceptor.policy_acceptance import evaluate_policy


def load_signed_policy(policy_path, manifest_path, signature_path, trust_path, state_path, *, acceptance_required=False):
    if type(acceptance_required) is not bool:
        raise ValueError('acceptance_required must be boolean')
    content=Path(policy_path).read_bytes()
    if len(content)>1024*1024:
        raise ValueError("Policy artifact too large")
    manifest=json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    if manifest.get("server_id")!="evilgum-action-policy":
        raise ValueError("Manifest does not identify the gateway action policy")
    if manifest.get("artifact_sha256")!=digest(content):
        raise ValueError("Policy artifact digest drift")
    document=json.loads(content)
    if not isinstance(document,dict): raise ValueError("Policy must be an object")
    policy=ActionPolicyEngine(document)
    if not policy.enabled: raise ValueError("Signed runtime policy must be enabled")
    trust=json.loads(Path(trust_path).read_text(encoding="utf-8"))
    if not isinstance(trust,dict) or not trust: raise ValueError("Policy trust keys required")
    keys={name:Ed25519PublicKey.from_public_bytes(base64.b64decode(value,validate=True)) for name,value in trust.items()}
    signature=Path(signature_path).read_text(encoding="ascii").strip()
    # Authenticate before evaluating; do not advance durable state until the
    # candidate passes. Reverify with the transactional version store afterwards.
    SupplyChainVerifier(keys).verify(manifest,signature)
    cases=document.get('acceptance_tests')
    if acceptance_required or 'acceptance_tests' in document:
        policy.acceptance_result=evaluate_policy(policy,cases)
    verifier=SupplyChainVerifier(keys,path=state_path)
    verifier.verify(manifest,signature)
    # The parsed object comes from the same immutable bytes that were hashed.
    return policy
