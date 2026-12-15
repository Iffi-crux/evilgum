"""Render a manually reviewed mapping; tests validate references, not the verdicts."""
import ast
import hashlib
import json
from collections import Counter
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT.parent / 'evilgum-enterprise/security-research/atlas-inputs/EvilGum_Atlas_48_Direct_Problems.json'

# control: implementation, exact regression functions, verified scope and evidence limits
CONTROLS = {
 'auth': ('interceptor/auth.py', ['test_v6_hardening.test_ag01_wrong_audience_rejected','test_v6_enterprise.test_auth08_wrong_issuer_rejected','test_v6_enterprise.test_auth06_expired_rejected'], 'Gateway JWT audience, issuer and expiry rejection', 'Gateway tests with synthetic identities; not downstream OAuth consent or IdP federation'),
 'action': ('interceptor/action_policy.py', ['test_action_policy.test_exact_grant_allows_legitimate_side_effect','test_action_policy.test_ungranted_coordinates_block_before_side_effect','test_action_policy.test_explicit_deny_wins'], 'Exact configured tenant/agent/action/resource decisions', 'Synthetic policy/effect tests; policy is not a live downstream permission lookup'),
 'runtime': ('interceptor/runtime_security.py', ['test_runtime_security.test_gateway_dispatch_boundary','test_runtime_security.test_official_mcp_sdk_approval_through_real_loopback'], 'Approvals and delegation checked before gateway forwarding; replay/revocation denied', 'Mock provider plus official SDK loopback; enforced only on routed supported traffic'),
 'admin': ('interceptor/runtime_admin.py', ['test_runtime_admin.test_operator_approval_boundary','test_runtime_admin.test_containment_and_revoke_are_tenant_scoped'], 'Tenant-scoped authenticated operator approval and containment APIs', 'Synthetic admin JWTs; no human identity enrollment or real operator acceptance'),
 'delegation': ('interceptor/delegation.py', ['test_phase4_delegation.test_valid_attenuation_and_chain','test_phase4_delegation.test_privilege_expansion_rejected','test_runtime_security.test_delegation_restart_preserves_ancestor_revocation'], 'Attenuation and persisted ancestor revocation', 'Gateway-specific tokens; not OAuth token exchange or downstream grant revocation'),
 'audit': ('interceptor/audit.py', ['test_v6_audit.test_audit_tamper_detected','test_v6_audit.test_proxy_logs_denials_and_allows','test_phase1_reliability.test_audit_failure_prevents_forwarding'], 'Tamper-evident decision records and fail-closed required audit', 'Local file chain; not immutable external storage or compliance certification'),
 'mcp': ('interceptor/proxy.py', ['test_mcp_transport.test_official_sdk_discovery_calls_denials_and_reconnect','test_mcp_boundary.test_unsupported_requests_never_forward'], 'Supported HTTP MCP SDK discovery/calls and explicit unsupported-request rejection', 'One SDK loopback path; not full desktop/client/stdio compatibility'),
 'input': ('interceptor/input_schema.py', ['test_input_schema_boundary.test_constraints_enforced_before_provider_effect','test_input_schema_boundary.test_unsupported_constraints_are_rejected_not_removed'], 'Reviewed input constraints enforced before provider effects', 'Bounded offline schema subset; unsupported keywords rejected; real n8n/Gemini acceptance pending'),
 'oracle': ('interceptor/runtime_security.py', ['test_independent_effect_oracle.test_independent_destination_state'], 'Separate-process destination database independently confirms effects and timeout uncertainty', 'Disposable local provider, not live GitHub/native business authorization'),
 'strict_tenant': ('interceptor/auth.py', ['test_tenant_identity_boundary.test_missing_malformed_or_conflicting_tenant_cannot_dispatch','test_tenant_identity_boundary.test_equal_agent_names_do_not_grant_cross_tenant_access'], 'Strict tenant identity and equal-agent cross-tenant denial', 'Production loader defaults strict; legacy embedded configuration may opt out'),
 'schema': ('interceptor/schema_lock.py', ['test_beta_gates.test_pin_requires_observation_and_drift_stays_quarantined','test_v6_enterprise.test_sch04_description_poisoning_blocked'], 'Schema/description pin drift quarantine', 'Argument checks now enforce a bounded schema subset; no equivalence-preserving schema conversion'),
 'network': ('interceptor/pinned_https.py', ['test_signed_policy_and_transport.test_transport_connects_numeric_ip_but_preserves_tls_hostname','test_signed_policy_and_transport.test_dns_rebinding_denied_before_tls_or_http','test_phase8_adapters.test_private_and_metadata_addresses_fail'], 'Allowlisted public HTTPS destination checks and pinned connection implementation', 'Resolver/socket/TLS are mocked in these regressions; no hostile real DNS/TLS or dual-stack exercise'),
 'taint': ('interceptor/taint.py', ['test_v6_hardening.test_ag05_fetch_url_is_egress_sink_blocked_after_taint','test_v6_remaining.test_r9_coarse_mode_still_default_blocks','test_review_regressions.test_review_taint_bypasses'], 'Configured source-to-sink blocking and tested encoded/chunked fingerprints', 'No arbitrary transformation proof, whole-agent memory tracking or uncontrolled egress containment'),
 'waf': ('mesh/semantic_waf.py', ['test_v6_enterprise.test_waf03_each_signature_blocked','test_v6_enterprise.test_waf05_benign_base64_not_blocked_or_mangled'], 'Selected attack-signature rejection and benign controls', 'Not a representative prompt-injection precision/recall benchmark'),
 'modes': ('interceptor/proxy.py', ['test_v6_observability.test_shadow02_would_block_recorded','test_v6_observability.test_shadow05_enforce_still_blocks'], 'Shadow observation versus enforce blocking behavior', 'Legacy/general gateway controls; guarded runtime requires enforce mode; no customer rollout study'),
 'privacy': ('interceptor/proxy.py', ['test_v6_hardening.test_ag09_response_pii_redacted','test_v6_enterprise.test_dlp08_error_channel_stripped'], 'Selected response PII and error-channel handling', 'Synthetic detector; not log-store privacy, retention or multimodal DLP assurance'),
 'receipt': ('interceptor/provider_receipts.py', ['test_provider_receipts.test_receipts_through_gateway','test_provider_receipts.test_event_id_cannot_be_reused_for_another_intent'], 'Pinned signed receipts bound to exact intent; uncertain outcomes preserved', 'Trusted signer statement, not independently observed authoritative destination state'),
 'coverage': ('interceptor/coverage.py', ['test_phase2_coverage.test_direct_provider_call_is_reported_as_bypass','test_review_regressions.test_coverage_durable_replay_and_event_idempotency'], 'Attribution/replay checks for supplied provider observations', 'Standalone observation ledger; no inventory crawler or comprehensive provider event collector'),
 'supply': ('interceptor/supply_chain.py', ['test_phase7_supply_chain.test_project_config_scanner_flags_execution_but_allows_data','test_signed_policy_and_transport.test_signed_policy_actual_bytes_rollback_and_tamper'], 'Standalone config scan and integrated signed gateway-policy loading', 'Scanner is not a mandatory coding-agent launch hook; policy signature does not attest remote executable bytes'),
 'oauth': ('interceptor/adapter_security.py', ['test_phase8_adapters.test_oauth_exact_redirect_and_resource_boundary'], 'Standalone exact redirect/resource allowlist helper', 'Not wired into an OAuth client flow; does not fix an upstream SDK vulnerability'),
 'recovery': ('interceptor/durable_state.py', ['test_phase1_reliability.test_second_worker_is_rejected','test_process_recovery.test_one_approval_across_independent_processes','test_process_recovery.test_consistent_backup_restore_preserves_security_decisions'], 'Single-worker guard, atomic approval consumption and SQLite recovery', 'Local processes/storage, not distributed worker/node availability'),
 'rate': ('interceptor/rate_limiter.py', ['test_v6_enterprise.test_dos03_rate_limit_exhaustion','test_v6_tenancy.test_iso02_rate_limit_is_per_tenant'], 'Per-tenant request budget enforcement', 'Fakeredis and synthetic requests; not query cost, telemetry budgets or cluster capacity'),
 'tenant': ('interceptor/admin.py', ['test_beta_gates.test_real_admin_routes_cannot_read_or_mutate_other_tenant','test_v6_tenancy.test_iso01_taint_does_not_bleed_across_tenants'], 'Tested tenant isolation for admin and taint state', 'Not a complete penetration test of every hosted product path'),
 'boot': ('interceptor/config.py', ['test_v6_enterprise.test_boot01_verify_false_in_prod_refused','test_v6_hardening.test_ag01_boot_refuses_placeholder_secret'], 'Selected unsafe production settings rejected', 'Not an audit of every deployment, relay, secret rotation or client session'),
 'github': ('interceptor/github_adapter.py', ['test_github_adapter.test_gateway_to_adapter_to_provider_and_signed_receipt','test_github_adapter.test_repositories_and_arguments_fail_before_http'], 'Exact allowlisted GitHub issue write through adapter; replay/direct unsigned call denied', 'Fake GitHub responses; no real repository acceptance yet'),
}

# id | evidence controls | verdict | remaining full-record gap | next acceptance check
ROWS = '''
MCP-001|auth,runtime,delegation,audit|partial|No laptop/stdio credential migration, downstream per-user identity or scale proof.|Connect a real client and provider; revoke the user and prove downstream writes stop.
MCP-002|action,runtime,github|partial|Configured gateway permissions are not authoritative downstream user permissions.|Give a test user less privilege than the service account and prove forbidden provider writes fail.
MCP-003|audit,tenant,strict_tenant|partial|No cross-layer inventory, external immutable evidence or SOC 2 readiness assessment.|Verify tenant-scoped export, retention and tamper evidence with an external log destination.
MCP-004|runtime,supply|partial|No whole-system capability/call-graph reachability analysis.|Enumerate every credential/tool execution route and attempt approval bypass on each.
MCP-005|mcp,schema,input|partial|OAuth discovery, stdio and real client schema compatibility remain unverified.|Run discovery, reconnect and invalid arguments through a named real client matrix.
MCP-006||missing|No end-to-end OAuth discovery/consent onboarding implementation demonstrated in reviewed core.|Implement metadata and consent flow; test supported clients and negative redirects.
MCP-007|auth,oauth|partial|OAuth helper is standalone; DCR/CIMD, router and service-worker interoperability are absent.|Exercise token audience, metadata and callback routing in real clients.
MCP-008|delegation,runtime|partial|No cross-provider token exchange, credential broker or consent federation.|Validate two-hop delegation and ancestor revocation against real downstream authorization.
MCP-009|network,taint|partial|GitHub transport checks do not secure arbitrary URL/PDF servers or all hostile document content.|Use an isolated fetch/PDF adapter with metadata traps and hostile returned documents.
MCP-010|network|partial|Supplemental isolated staging now exercises real TLS and system-resolver rebinding; external DNS and dual-stack provider compatibility remain unverified.|Run controlled DNS/TLS adversary tests and verify no connection reaches forbidden addresses.
MCP-011||missing|No claim-token bootstrap or independent human ownership proof workflow.|Design separate human approval identity and test attempted agent self-claim.
MCP-012|waf,taint|partial|Selected signatures do not establish detection recall or acceptable false positives.|Evaluate a held-out labeled benign/attack corpus and report precision, recall and latency.
MCP-013|runtime,taint,waf|partial|Direct credentials, host egress and alternate execution paths can bypass gateway enforcement.|Attempt download-then-execute through routed and direct paths in an isolated sandbox.
MCP-014|mcp,taint|partial|Supported HTTP path does not track all prior context, stdio tools or human intent.|Run a real agent with hostile tool output and assert permitted task success plus blocked exfiltration.
MCP-015|modes|partial|Mode semantics are tested, but guarded runtime cannot use audit-only mode and rollout acceptance is unmeasured.|Document mode restrictions; measure false positives and latency during a customer shadow pilot.
MCP-016||missing|No desktop/browser/mobile OS sandbox, symlink/TOCTOU enforcement or mutation rollback.|Define a separate device execution adapter and OS boundary before claiming coverage.
MCP-017|auth,runtime,taint|partial|Several threat hypotheses have controls; article-level claims are not a reproduced exploit suite.|Convert each relevant threat hypothesis into an explicit routed and bypass acceptance case.
MCP-018||research_only|Vendor marketing and latency claims are competitive research, not one reproduced product defect.|Define a fair workload and independently benchmark products; exclude this record from solved-bug claims.
CC-020|audit,privacy|partial|Response sanitization does not secure a full searchable transcript/connector inventory store.|Seed canary secrets and verify audit access, export, retention and deletion boundaries.
LC-003||missing|No LangGraph platform integration or complete capability reachability inventory.|Inventory run APIs, SQL, REST and nested agent paths; enforce and verify each execution boundary.
LC-004|action,delegation,runtime|partial|Role/action scopes are enforced only when the orchestrator routes calls through the gateway.|Run plan/code/test/review identities and attempt cross-role and direct-path execution.
LC-009|runtime,privacy,taint|partial|No real search/email/user-deletion/payment workflow or full before/after agent integration.|Test an approved and denied destructive action plus sensitive response through a real workflow.
LC-014|runtime,coverage|partial|Gateway dispatch is enforced but skipped callbacks and direct/nested tool paths remain outside it.|Attempt async and nested bypasses and verify provider-side zero effects.
SYS-010|action,runtime|partial|Static action/resource rules do not model all ERP business states or native permission drift.|Bind a real business-state precondition and prove a state change invalidates approval before write.
SYS-011||missing|No organization-wide shadow-workflow discovery or lifecycle inventory collector.|Reconcile sanctioned inventory against independently observed connector and provider activity.
GOV-010|admin,recovery|partial|No approval-fatigue study, distributed failover or measured availability target.|Run approval UX pilot and gateway/store outage drills under sustained load.
GOV-013|runtime,audit|partial|Enforced decisions exist; integration bypass, credential isolation and external audit assurance remain.|Run real-provider allow/deny/bypass cases and independently verify exported audit evidence.
NSEC-001|auth,action|partial|Gateway JWT checks do not patch or prevent direct access to a vulnerable CircleCI server.|Use a disposable CI adapter; spoof Host/Origin without auth and confirm zero pipeline effects.
NSEC-002|action,delegation|partial|No CI adapter evaluates the actual caller's native pipeline privileges.|Compare real caller and shared-token rights and reject unauthorized pipeline triggers.
NSEC-005|supply|partial|Project scanner is standalone and cannot stop Claude Code from loading attacker repository configuration.|Integrate a mandatory trusted-config launch gate and test a malicious disposable checkout.
NSEC-006|supply,delegation|partial|Gateway trust controls do not invalidate coding-agent cached workspace trust or inherited CI configuration.|Restart a headless agent/subagent after config drift and prove executable configuration is rejected.
RTS-004|action,runtime,delegation|partial|No pentest engagement adapter or authoritative engagement scope lifecycle.|Test scope expiry/change across a multi-step synthetic engagement and deny stale approvals.
BTS-001|admin,delegation,runtime|partial|Gateway revocation does not revoke every existing cloud/OAuth/CI credential or prevent external minting.|Revoke a test agent while it holds multiple provider grants and measure last possible action.
BB-001||research_only|Unspecified bounty findings have no target or reproducible security property to verify.|Obtain a sanitized reproduction and impact criterion before claiming a fix.
ASK-006|receipt,github,oracle|partial|A separate local destination database is independently checked; actual external-provider state remains unverified.|Read actual provider state independently after allowed, denied and timed-out writes.
ASK-010|runtime,taint,receipt|partial|Internal regressions do not constitute a general AI/RAG/memory multi-step pentest product.|Define and execute a representative multi-step evaluation suite with downstream effect oracles.
ASK-012|coverage|partial|Ledger can classify supplied observations but cannot discover unregistered agents or missing events.|Compare independent provider events with gateway observations and expose unobserved paths.
ASK-019|coverage,github|partial|One adapter rejects unsigned calls; other direct credentials and network routes remain usable.|Test credential removal and provider/network restrictions with an attempted direct bypass.
ASK-020|runtime,admin|partial|Pre-dispatch denial is tested; external side effects and fleet-wide containment timing are not.|Measure revocation-to-last-action under concurrent calls and in-flight provider execution.
INS-001|oauth|partial|Exact redirect helper is not integrated into a real OAuth client; SDK issue not independently reproduced.|Reproduce controlled malicious-server redirect against the selected SDK and integrate the fix.
N8N-007|runtime,coverage|partial|Gateway approval checks do not force n8n internal/direct tool calls through the protected route.|Exercise both workflow-node and internal-agent execution paths against one effect-recording provider.
N8N-020|input|partial|Constraints are enforced without flattening and unsupported schemas rejected; real Gemini/n8n compatibility remains unverified.|Test const and unsupported schemas; preserve validation or explicitly reject conversion.
SELFHOSTED-010||missing|No mobile-device relay adapter, device-scoped session checks or screenshot secret filtering.|Implement device identity/action checks and test cross-device calls plus screenshot data leakage.
SELFHOSTED-011|boot|partial|Core startup checks do not verify another relay's Compose defaults or session-secret rotation.|Audit actual deployment defaults and prove rotation invalidates existing sessions.
KUBERNETES-002||missing|No functional multi-cluster SRE adapter or thousands-of-clusters fleet evidence; AdapterSpec is only a helper.|Implement isolated cluster adapters and shared-state enforcement before scaling tests.
KUBERNETES-004||missing|Signed gateway policies do not validate Helm chart versus app version or Flux image provenance.|Validate release metadata and image digest at an isolated deployment approval boundary.
KUBERNETES-005|taint,privacy|partial|No real Kubernetes secret/log adapter or control over downstream model logs and memory.|Use canary secrets in an isolated cluster and trace every model, memory and tool destination.
DEVOPS-011|rate,tenant,action|partial|Request limits do not bound telemetry query complexity, backend cost or native cross-tenant log permissions.|Run broad/expensive queries against isolated telemetry and assert tenant scope plus resource budgets.
'''

def main():
    source = json.loads(SOURCE.read_text(encoding='utf-8'))
    originals = {r['id']: r for r in source['research_records']}
    junit_path = ROOT / '.staging-work/closure-junit.xml'
    junit = ET.parse(junit_path)
    cases = list(junit.iter('testcase'))
    assert cases and all(not any(c.find(k) is not None for k in ('failure', 'error', 'skipped')) for c in cases)
    evidence = {}
    for key, (implementation, selectors, claim, limit) in CONTROLS.items():
        assert (ROOT / implementation).is_file(), implementation
        tests = []
        for selector in selectors:
            module, function = selector.split('.')
            path = ROOT / 'tests' / (module + '.py')
            node = next(n for n in ast.parse(path.read_text(encoding='utf-8')).body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name == function)
            matches = [c for c in cases if c.get('classname') == 'tests.' + module and c.get('name').split('[')[0] == function]
            assert matches, selector
            tests.append({'nodeid':'tests/'+module+'.py::'+function, 'line':node.lineno, 'passed_cases':len(matches), 'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
        evidence[key] = {'implementation':implementation, 'implementation_sha256':hashlib.sha256((ROOT / implementation).read_bytes()).hexdigest(), 'verified_control':claim, 'boundary':limit, 'tests':tests}
    records = []
    for line in ROWS.strip().splitlines():
        ident, groups, status, gap, next_check = line.split('|')
        original = originals[ident]
        keys = groups.split(',') if groups else []
        assert all(k in evidence for k in keys)
        records.append({'id':ident,'title':original['record']['title'],'source_url':original['record']['url'],
                        'original_issue':original['record']['issue'],'status':status,'control_evidence':keys,
                        'full_problem_verified':False,'remaining_gap':gap,'next_acceptance_check':next_check})
    assert len(records) == 48 and {r['id'] for r in records} == set(originals)
    counts = dict(Counter(r['status'] for r in records))
    counts['verified_complete'] = 0
    report = {'review_date':'2026-10-18','scope':'Current local EvilGum core source and synthetic tests; no production inspection or changes; enterprise audit inputs read-only',
              'source_sha256':hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
              'method':'Manual full-record review; machine checks only verify ID completeness, file/test references and successful current test cases. Original research sources were not revalidated on the web.',
              'definitions':{'verified_complete':'Whole stated problem closed at its actual boundary, including real integration and bypass evidence.',
                             'partial':'Relevant tested control exists, but full problem is not closed; includes explicitly labeled standalone helpers.',
                             'missing':'No implementation demonstrated for the defining problem; generic nearby controls do not count.',
                             'research_only':'Insufficiently concrete defect or vendor marketing; no defensible solved/not-solved claim.'},
              'counts':counts,'fresh_local_tests':len(cases),'junit_sha256':hashlib.sha256(junit_path.read_bytes()).hexdigest(),
              'controls':evidence,'records':records}
    out = ROOT / 'docs/ATLAS_48_COVERAGE_REVIEW.json'
    out.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    lines = ['# EvilGum: 48-problem evidence review', '', 'Reviewed 18 October 2026 (Asia/Karachi).', '',
             f"**0 fully verified; {counts.get('partial',0)} partially covered; {counts.get('missing',0)} missing; {counts.get('research_only',0)} research-only records.**", '',
             'Partial does not mean solved. It includes helper modules whose enforcement integration is still missing. Zero fully verified does not mean zero working controls: it means no broad atlas record has yet met the full enterprise acceptance gate.', '',
             f'Fresh local regression: **{len(cases)} passed**. These are synthetic control tests, not 48 real incident reproductions. Prior staging baseline used a synthetic upstream/audit and fakeredis; it does not establish fleet readiness.', '',
             'Source: the unchanged 48-record atlas in the enterprise research directory. This review concerns the current core checkout; it does not certify the deployed enterprise application. Original source reports and vendor claims were not independently revalidated. See GATEWAY_CLOSURE_PROGRESS.md for supplemental real TLS/Redis evidence and remaining acceptance gates.', '',
             '## All 48 records', '', '| ID | Theme | Status | Evidence controls | Remaining gap | Next acceptance check |', '|---|---|---|---|---|---|']
    for r in records:
        theme = originals[r['id']]['record']['theme']
        lines.append('| ' + ' | '.join([r['id'],theme,r['status'],', '.join(r['control_evidence']) or 'None',r['remaining_gap'],r['next_acceptance_check']]) + ' |')
    lines += ['', '## Evidence index', '', 'Tests may support multiple records. Do not add their counts to infer distinct solved problems. Every listed test reference was matched to a passing case in the fresh local run.', '']
    for key, e in evidence.items():
        lines += [f'### {key}', '', e['verified_control']+'.', '', '**Limit:** '+e['boundary']+'.', '', f"Implementation: [{e['implementation']}](../{e['implementation']}).", '']
        lines.extend(f"- [{t['nodeid']}](../{t['nodeid'].split('::')[0]}): {t['passed_cases']} passing parameter cases." for t in e['tests'])
        lines.append('')
    lines += ['## Next gates', '',
              '1. Real disposable GitHub workflow and independent effect checks: strengthen MCP-002, ASK-006 and ASK-019. Requires the deferred restricted token/repository and a named client.',
              '2. Tenant isolation review across all operator/gateway/adapter paths: synthetic tests exist, but complete hosted-system acceptance is pending.',
              '3. Real DNS/TLS adversary, dependency outage, revocation race and restore drills in isolated staging.',
              '4. Real backing services, shared-state implementation, sustained load and multi-node recovery before claiming fleet readiness.',
              '5. Implement missing adapters/collectors and mandatory host boundaries; tests alone cannot close those gaps.',
              '6. Independent security review and customer acceptance. No enterprise certification or production-completion claim is made.', '']
    out.with_suffix('.md').write_text('\n'.join(lines),encoding='utf-8')
    print(json.dumps({'counts':counts,'tests':len(cases),'records':len(records),'report':str(out)},indent=2))

if __name__ == '__main__':
    main()
