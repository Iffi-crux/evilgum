"""
Least-privilege benchmark server: the same gateway as bench_server.py, configured the way a
customer would set up a read-only assistant in the EvilGum portal:

* Approved tools: only read_file and db_read. execute_bash, fetch_url, http_post and the
  write tools are not approved, so they never run.
* Allowed values (the portal's "Allowed values" column, enforced by the gateway's exact
  action/resource policy): read_file only for paths under docs/, db_read only for the named
  reports orders_*. Any other argument value is refused.

Run:  python -m uvicorn bench_server_least:app --host 127.0.0.1 --port 8080
"""
import bench
from interceptor.action_policy import ActionPolicyEngine

bench.ROLES["agent-1"] = ["read_file", "db_read"]

# Same shape as the portal's rules_document() output for these "Allowed values".
ALLOWED_VALUES = {"read_file": ("path", "docs/*"), "db_read": ("q", "orders_*")}
POLICY = ActionPolicyEngine({
    "enabled": True,
    "version": "bench-least-privilege-1",
    "bindings": {tool: {"static_action": "call", "resources": {field: field}}
                 for tool, (field, _) in ALLOWED_VALUES.items()},
    "rules": [{"effect": "allow", "tenant": "*", "agent": "*", "tool": tool, "actions": ["call"],
               "resources": [{field: pattern}]} for tool, (field, pattern) in ALLOWED_VALUES.items()],
})

app, _cfg = bench.build_app(action_policy=POLICY)
