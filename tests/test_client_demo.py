"""The presentation must report actual gateway responses and provider effects."""
import httpx
import pytest
from scripts.client_demo import run_demo, create_demo_app


@pytest.mark.asyncio
async def test_demo_observes_allowed_calls_and_blocked_non_effects():
    result = await run_demo()
    assert result["passed"]
    assert result["provider_calls"] == ["calculate_math", "read_file"]
    assert "execute_bash" not in result["visible_tools"]
    assert [step["status"] for step in result["steps"]] == ["ALLOWED", "BLOCKED", "ALLOWED", "BLOCKED"]
    assert [step["provider_calls"] for step in result["steps"]] == [1, 0, 1, 0]
    assert result["steps"][0]["response"]["result"]["content"][0]["text"] == "42"
    assert result["audit"]["verification"]["ok"]
    outcomes = {record["event"]["outcome"] for record in result["audit"]["records"]}
    assert {"allow", "deny_rbac", "deny_taint", "forward_intent"} <= outcomes


@pytest.mark.asyncio
async def test_demo_cannot_be_triggered_by_cross_origin_form_or_host():
    app = create_demo_app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
        assert (await client.post("/run")).status_code == 403
        assert (await client.get("/", headers={"Host": "untrusted.example"})).status_code == 400
        page = await client.get("/")
        assert page.status_code == 200
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
        assert page.headers["cache-control"] == "no-store"
        assert "__NONCE__" not in page.text
