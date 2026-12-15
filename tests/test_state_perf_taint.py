"""Durable value taint: indexed lookups, byte-aware fingerprint budget,
retention pruning and off-loop SQLite, with the security guarantees intact."""
import asyncio
import base64
import random
import statistics
import threading
import time
from urllib.parse import quote

import fakeredis.aioredis
import pytest

from interceptor.config import Capability, PolicyConfig
from interceptor.durable_state import DurableState, DurableTaintEngine
from interceptor.taint import _SATURATED, TaintEngine

SECRET = "sk-live-7f3c9e1b55d2a8"
TOOL = "doc_tool"


def _cfg():
    cfg = PolicyConfig(taint_mode="value")
    cfg.capabilities = {**cfg.capabilities, TOOL: {Capability.SOURCE, Capability.NET_EGRESS}}
    return cfg


def _text(size, seed=7):
    """Deterministic prose-like text with a large vocabulary (little dedupe)."""
    rng = random.Random(seed)
    letters = "abcdefghijklmnopqrstuvwxyz"
    vocab = ["".join(rng.choice(letters) for _ in range(rng.choice((2, 3, 4, 5, 6, 7, 8, 10))))
             for _ in range(5000)]
    words, length = [], 0
    while length < size:
        word = rng.choice(vocab)
        if rng.random() < 0.08:
            word += rng.choice(",.;:")
        words.append(word)
        length += len(word) + 1
    return " ".join(words)[:size]


def _reply(text):
    return {"content": [{"type": "text", "text": text}]}


@pytest.fixture(params=["durable", "redis"])
def engine(request, tmp_path):
    if request.param == "durable":
        return DurableTaintEngine(_cfg(), DurableState(tmp_path / "security.db"), fakeredis.aioredis.FakeRedis())
    return TaintEngine(_cfg(), fakeredis.aioredis.FakeRedis(decode_responses=True))


async def _sink_allowed(engine, session, args):
    async with engine.get_lock(session):
        return await engine.evaluate_tool_call(session, "http_post", args)


# ---- fingerprint budget -------------------------------------------------------

@pytest.mark.parametrize("size", [9_000, 50_000, 100_000])
def test_ordinary_replies_up_to_100kb_are_tracked_precisely(engine, size):
    fps = engine._source_fingerprints(_reply(_text(size)))
    assert _SATURATED not in fps
    assert len(fps) < size          # well inside the byte-aware budget


def test_fingerprinting_100kb_is_fast(engine):
    text = _reply(_text(100_000))
    started = time.perf_counter()
    engine._source_fingerprints(text)
    assert time.perf_counter() - started < 2.0


@pytest.mark.asyncio
async def test_secret_inside_a_100kb_reply_is_still_blocked_in_every_form(engine):
    body = _text(100_000)
    text = body[:50_000] + f" key {SECRET} end " + body[50_000:]
    assert await engine.capture_source_output("s", _reply(text), source_tool="read_file")
    leaks = [
        SECRET,                                                     # verbatim
        "x " + base64.b64encode(SECRET.encode()).decode(),          # base64
        base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip("="),   # URL-safe, unpadded
        SECRET.encode().hex(),                                      # hex
        quote("token " + SECRET, safe=""),                          # percent-encoded value
        base64.b64encode(SECRET.encode().hex().encode()).decode(),  # two nested encodings
        base64.b64encode(f"note: {SECRET} ok".encode()).decode(),   # encoded sentence containing it
        "sk-live- 7f3c9e1b55d2a8",                                  # split in two
        "sk -live- 7f3c9e1b 55d2a8",                                # split in four (the guarantee)
    ]
    for leak in leaks:
        assert not await _sink_allowed(engine, "s", {"body": leak}), leak
    assert await _sink_allowed(engine, "s", {"body": "unrelated-status-report"})


@pytest.mark.asyncio
async def test_value_printed_in_four_groups_is_caught_when_sent_joined(engine):
    await engine.capture_source_output("s", _reply("card 4111 1111 1111 1111 exp"))
    assert not await _sink_allowed(engine, "s", {"body": "4111111111111111"})
    assert not await _sink_allowed(engine, "s", {"body": "4111 1111 1111 1111"})


def test_join_guarantee_is_exactly_the_configured_piece_count(engine):
    fps = engine._fingerprints("acct-7f3c9e1b55d2")
    assert engine._fingerprints(" ".join(["acct", "-7f3c", "9e1b", "55d2"])) & fps       # 4 pieces: caught
    assert engine._fingerprints("ac ct -7f 3c9 e1b 55d2") & fps        # 6 short pieces: caught
    # More than taint_max_join_tokens pieces with one of >= 6 chars: documented gap.
    assert not (engine._fingerprints("ac ct -7f3c9e1b 5 5 d2") & fps)


@pytest.mark.asyncio
async def test_reply_over_its_budget_still_saturates_and_fails_closed(engine):
    engine.cfg.taint_max_fingerprints = 5_000
    engine.cfg.taint_max_tokens = 5_000
    fps = engine._source_fingerprints(_reply(_text(50_000)))
    assert fps == {_SATURATED}
    await engine.capture_source_output("s", _reply(_text(50_000)))
    assert not await _sink_allowed(engine, "s", {"body": "unrelated-status-report"})
    assert await _sink_allowed(engine, "s", {})


# ---- indexed lookups ----------------------------------------------------------

@pytest.fixture
def big_state(tmp_path):
    state = DurableState(tmp_path / "security.db")
    rng = random.Random(1)
    state.add_values("s", {"%016x" % rng.getrandbits(64) for _ in range(200_000)}, source="read_file")
    return state


@pytest.mark.asyncio
async def test_sink_check_with_200k_stored_rows_is_under_20ms(big_state):
    engine = DurableTaintEngine(_cfg(), big_state, fakeredis.aioredis.FakeRedis())
    await engine.capture_source_output("s", _reply(f"id {SECRET}"), source_tool="read_file")
    args = {"body": "Weekly standup notes: dashboards demoed, flaky CI fixed tomorrow.", "to": "team@example.com"}
    timings = []
    for _ in range(15):
        started = time.perf_counter()
        assert await _sink_allowed(engine, "s", args)
        timings.append(time.perf_counter() - started)
    assert statistics.median(timings) < 0.020, timings
    assert not await _sink_allowed(engine, "s", {"body": SECRET})


@pytest.mark.asyncio
async def test_capture_with_200k_stored_rows_uses_the_count_row(big_state):
    engine = DurableTaintEngine(_cfg(), big_state, fakeredis.aioredis.FakeRedis())
    assert big_state.count("s") == 200_000
    started = time.perf_counter()
    added = await engine.capture_source_output("s", _reply(_text(2_000)), source_tool="read_file")
    assert time.perf_counter() - started < 0.5
    assert big_state.count("s") == 200_000 + added


def test_lookup_returns_only_queried_rows_with_provenance(tmp_path):
    state = DurableState(tmp_path / "security.db")
    state.add_values("s", {"aaaa", "bbbb"}, source="read_file")
    state.add_values("s", {"aaaa"})
    look = state.lookup("s", ["aaaa", "cccc"])
    assert look.found == {"aaaa"} and look.sources == {"aaaa": {"read_file", None}}
    assert look.nonempty and not look.saturated
    assert not state.lookup("other", ["aaaa"]).nonempty
    state.add_values("s", {"x"}, limit=1)
    assert state.lookup("s", []).saturated


@pytest.mark.asyncio
async def test_durable_sqlite_runs_off_the_event_loop(tmp_path):
    state = DurableState(tmp_path / "security.db")
    engine = DurableTaintEngine(_cfg(), state, fakeredis.aioredis.FakeRedis())
    threads = []
    original = state.lookup

    def spy(*args):
        threads.append(threading.current_thread())
        return original(*args)
    state.lookup = spy
    await engine.capture_source_output("s", _reply(f"id {SECRET}"))
    assert not await _sink_allowed(engine, "s", {"body": SECRET})
    assert threads and all(t is not threading.main_thread() for t in threads)
    assert len({t.name for t in threads}) == 1          # one dedicated connection thread
    state.close()


@pytest.mark.asyncio
async def test_concurrent_captures_and_checks_stay_consistent(tmp_path):
    state = DurableState(tmp_path / "security.db")
    engine = DurableTaintEngine(_cfg(), state, fakeredis.aioredis.FakeRedis())
    secrets = [f"secret-token-{i:04d}-zz" for i in range(20)]
    await asyncio.gather(*(engine.capture_source_output(f"s{i}", _reply(s)) for i, s in enumerate(secrets)))
    results = await asyncio.gather(*(_sink_allowed(engine, f"s{i}", {"body": s}) for i, s in enumerate(secrets)))
    assert not any(results)
    assert state.count("s3") == len(state.values("s3"))


# ---- retention ----------------------------------------------------------------

def test_prune_removes_only_sessions_idle_beyond_retention(tmp_path):
    state = DurableState(tmp_path / "security.db", touch_interval=60)
    state.add_values("old", {"aaaa"}); state.mark("old")
    state.add_values("busy", {"bbbb"})
    state.add_values("fresh", {"cccc"})
    state.quarantine("tool")
    with state.connect() as db:
        db.execute("UPDATE taint_scopes SET last_seen=? WHERE scope IN ('old','busy')", (time.time() - 90_000,))
    state._touched.clear()                     # as after a restart
    assert state.lookup("busy", ["bbbb"]).found == {"bbbb"}   # activity persists
    removed = state.prune(86_400)
    assert removed["scopes"] == 1 and removed["values"] == 1 and removed["marks"] == 1
    assert not state.values("old") and not state.contains("old")
    assert state.values("busy") == {"bbbb"} and state.values("fresh") == {"cccc"}
    assert state.quarantined() == {"tool"}
    assert state.prune(86_400)["scopes"] == 0


def test_prune_never_removes_a_session_active_within_the_window(tmp_path):
    state = DurableState(tmp_path / "security.db", touch_interval=300)
    state.add_values("s", {"aaaa"})
    now = time.time()
    # Last persisted activity just inside retention + persistence margin.
    with state.connect() as db:
        db.execute("UPDATE taint_scopes SET last_seen=?", (now - 86_400 - 299,))
    assert state.prune(86_400, now=now)["scopes"] == 0
    assert state.prune(86_400, now=now + 2)["scopes"] == 1


@pytest.mark.asyncio
async def test_engine_prunes_in_the_background(tmp_path):
    state = DurableState(tmp_path / "security.db")
    engine = DurableTaintEngine(_cfg(), state, fakeredis.aioredis.FakeRedis(), prune_interval=0.01)
    state.add_values("old", {"aaaa"})
    with state.connect() as db:
        db.execute("UPDATE taint_scopes SET last_seen=?", (time.time() - 200_000,))
    await asyncio.sleep(0.02)
    await engine.get_level("new")
    await engine._prune_task
    assert not state.values("old")
    await engine.close()


def test_scope_rows_are_built_from_existing_data_on_upgrade(tmp_path):
    import sqlite3
    path = tmp_path / "security.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE taint_values (scope TEXT NOT NULL, fp TEXT NOT NULL, source TEXT)")
    db.executemany("INSERT INTO taint_values VALUES (?, ?, NULL)", [("s", "a"), ("s", "b"), ("t", "c")])
    db.execute("CREATE TABLE tainted (scope TEXT PRIMARY KEY)")
    db.execute("INSERT INTO tainted VALUES ('coarse')")
    db.commit(); db.close()
    state = DurableState(path)
    assert (state.count("s"), state.count("t"), state.count("coarse")) == (2, 1, 0)
    DurableState(path)                            # idempotent
    assert state.count("s") == 2
