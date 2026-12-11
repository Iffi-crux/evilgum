"""Value-level IFC: a realistic file read must not exhaust the fingerprint
budget, while data copied from it (plain, encoded or split) is still blocked,
and oversize replies or sessions still fail closed."""
import base64
import json

import fakeredis.aioredis
import pytest

from interceptor.config import Capability, PolicyConfig
from interceptor.durable_state import MAX_SCOPE_VALUES, DurableState, DurableTaintEngine
from interceptor.taint import _SATURATED, TaintEngine

TOOL = "github_tool"
READ_ARGS = {"owner": "acme-labs", "repo": "ledger-sync", "path": "README.md", "ref": "main"}
WRITE_PARAMETERS = frozenset({"owner", "repo", "path", "content", "message", "branch", "sha"})

FILE_TEXT = """# ledger-sync

Ledger-sync keeps the accounting ledger of a small business aligned with the
transactions recorded by its payment processor. It runs as a nightly batch job,
pulls settled charges and refunds, and posts balanced journal entries to the
general ledger through a narrow, audited interface.

## Why it exists

Finance teams used to reconcile these records by hand at the end of every month.
That process was slow, error prone and hard to audit. Ledger-sync replaces it
with an idempotent pipeline: running the same day twice produces exactly the
same journal, so operators can safely retry after any failure.

## Installation

Clone the repository, create a virtual environment and install the pinned
requirements. The service needs Python 3.12 or newer and a PostgreSQL database
for its checkpoint table. Configuration lives in a single TOML file whose
location is passed with the --config flag.

## Configuration

Every connector declares its credentials by reference to the platform secret
store; plaintext keys are rejected at startup. The legacy migration fixture
still mentions build 7c4e19 a2b5f8 and the placeholder AKIAEXAMPLE7Q2ZX, both
revoked long ago. Rate limits, retry budgets and the reconciliation window are
tunable per connector. Defaults suit most merchants processing fewer than one
hundred thousand payments per day.

## Operation

Each run writes a structured report listing matched, unmatched and adjusted
entries. Unmatched entries never post automatically; they wait in a review queue
until an accountant approves or rejects them. Alerts fire when the unmatched
ratio crosses a configured threshold or when a run exceeds its time budget.

## Contributing

Open an issue describing the problem before sending a pull request. Keep changes
small, include tests for new behaviour and update this document when commands or
options change. All contributions are reviewed by two maintainers.

## License

Ledger-sync is released under the Apache License, version 2.0.
"""

SHA = "3f786850e387550fdab836ed7e6dc881de23001b"
BASE = "https://api.github.com/repos/acme-labs/ledger-sync"
METADATA = {
    "name": "README.md", "path": "README.md", "sha": SHA, "size": len(FILE_TEXT.encode()),
    "url": f"{BASE}/contents/README.md?ref=main",
    "html_url": "https://github.com/acme-labs/ledger-sync/blob/main/README.md",
    "git_url": f"{BASE}/git/blobs/{SHA}",
    "download_url": "https://raw.githubusercontent.com/acme-labs/ledger-sync/main/README.md",
    "type": "file", "encoding": "base64", "content": base64.encodebytes(FILE_TEXT.encode()).decode(),
    "_links": {"self": f"{BASE}/contents/README.md?ref=main", "git": f"{BASE}/git/blobs/{SHA}",
               "html": "https://github.com/acme-labs/ledger-sync/blob/main/README.md"},
}
READ_RESULT = {"content": [
    {"type": "text", "text": json.dumps(METADATA)},
    {"type": "resource", "resource": {"uri": "repo://acme-labs/ledger-sync/refs/heads/main/contents/README.md",
                                      "mimeType": "text/markdown", "text": FILE_TEXT}}]}

UNRELATED_WRITE = {"owner": "acme-labs", "repo": "ledger-sync", "branch": "main", "path": "notes/2026-11-26.md",
                   "content": "Weekly standup: Priya demoed dashboards; Omar fixes flaky CI tomorrow.",
                   "message": "Add standup notes"}


def _cfg():
    cfg = PolicyConfig(taint_mode="value")
    cfg.capabilities = {**cfg.capabilities, TOOL: {Capability.SOURCE, Capability.NET_EGRESS}}
    return cfg


@pytest.fixture(params=["durable", "redis"])
def engine(request, tmp_path):
    if request.param == "durable":
        return DurableTaintEngine(_cfg(), DurableState(tmp_path / "security.db"), fakeredis.aioredis.FakeRedis())
    return TaintEngine(_cfg(), fakeredis.aioredis.FakeRedis(decode_responses=True))


async def _stored(engine, session):
    if isinstance(engine, DurableTaintEngine):
        return engine.state.values(session)
    return {v.decode() if isinstance(v, bytes) else v for v in await engine.redis.smembers(f"tvals:{session}")}


async def _read_then_write(engine, write_args):
    async with engine.get_lock("gh"):
        assert await engine.evaluate_tool_call("gh", TOOL, READ_ARGS)
    captured = await engine.capture_source_output("gh", READ_RESULT, READ_ARGS)
    assert 0 < captured < engine.cfg.taint_max_tokens
    assert _SATURATED not in await _stored(engine, "gh")  # a precise decision, not the fail-closed fallback
    async with engine.get_lock("gh"):
        return await engine.evaluate_tool_call("gh", TOOL, write_args, WRITE_PARAMETERS)


def test_realistic_file_read_stays_far_below_the_budget(engine):
    fps = engine._source_fingerprints(READ_RESULT, READ_ARGS)
    assert _SATURATED not in fps
    # About 4 fingerprints per token; the old rules needed about 21.
    assert len(fps) < engine.cfg.taint_max_tokens // 4


@pytest.mark.asyncio
async def test_unrelated_write_to_the_same_repository_is_allowed_after_reading_a_file(engine):
    assert await _read_then_write(engine, UNRELATED_WRITE)


SENTENCE = "Unmatched entries never post automatically; they wait in a review queue"


@pytest.mark.asyncio
@pytest.mark.parametrize("field,leak", [
    ("content", "Summary: " + SENTENCE),                                     # copied sentence
    ("content", "word " + base64.b64encode(b"idempotent").decode()),         # one file word, base64
    ("content", FILE_TEXT.encode().hex()),                                   # whole file text, hex
    ("content", base64.b64encode(FILE_TEXT.encode()).decode()),              # whole file text, base64
    ("message", "key AKIAEXAMP LE7Q2ZX"),                                    # one source token split in two
    ("content", "build 7c4e19a2b5f8"),                                       # two adjacent source tokens joined
    ("content", SHA),                                                        # blob SHA from metadata
], ids=["sentence", "b64-word", "hex-file", "b64-file", "split-token", "joined-tokens", "sha"])
async def test_data_copied_from_the_file_is_blocked(engine, field, leak):
    assert not await _read_then_write(engine, {**UNRELATED_WRITE, field: leak})


def test_encoded_variants_are_decoded_so_tokens_values_and_windows_all_match(engine):
    fps = engine._fingerprints("alpha-token beta-token")
    assert engine._fingerprints(base64.b64encode(b"alpha-token").decode()) & fps          # single token, encoded
    assert engine._fingerprints(b"alpha-token beta-token".hex()) & fps                    # whole value, encoded
    assert engine._fingerprints("alpha-tokenbeta-token") & fps                            # window, plain
    # Decoding (instead of storing encodings) also catches an encoded window.
    assert engine._fingerprints(b"alpha-tokenbeta-token".hex()) & fps
    assert not (engine._fingerprints(b"unrelated-words here".hex()) & fps)


@pytest.mark.asyncio
async def test_reply_over_the_per_reply_budget_saturates_and_fails_closed(engine):
    engine.cfg.taint_max_tokens = 2_000
    engine.cfg.taint_fingerprints_per_byte = 0.1
    huge = {"content": [{"type": "text", "text": " ".join(f"tokenvalue{i}" for i in range(2_000))}]}
    fps = engine._source_fingerprints(huge)
    assert fps == {_SATURATED}               # the marker alone, never a truncated set
    async with engine.get_lock("big"):
        assert await engine.evaluate_tool_call("big", TOOL, {"q": "x"})
    await engine.capture_source_output("big", huge)
    async with engine.get_lock("big"):
        assert not await engine.evaluate_tool_call("big", TOOL, UNRELATED_WRITE, WRITE_PARAMETERS)


@pytest.mark.asyncio
async def test_session_over_the_durable_cap_saturates_and_fails_closed(tmp_path):
    assert MAX_SCOPE_VALUES == 1_000_000
    cfg = _cfg()
    cfg.taint_max_session_fingerprints = 20_000
    engine = DurableTaintEngine(cfg, DurableState(tmp_path / "security.db"), fakeredis.aioredis.FakeRedis())
    stored = 0
    for batch in range(12):
        # Each reply alone fits the per-reply budget; together they exceed the session cap.
        reply = {"content": [{"type": "text", "text": " ".join(f"r{batch:02d}value{i:05d}" for i in range(900))}]}
        stored += await engine.capture_source_output("s", reply)
        values = engine.state.values("s")
        if stored <= cfg.taint_max_session_fingerprints:
            assert _SATURATED not in values and len(values) == stored == engine.state.count("s")
    assert stored > cfg.taint_max_session_fingerprints
    assert _SATURATED in engine.state.values("s")
    async with engine.get_lock("s"):
        assert not await engine.evaluate_tool_call("s", TOOL, UNRELATED_WRITE, WRITE_PARAMETERS)
