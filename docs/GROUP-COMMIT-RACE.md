# Group-commit idle-writer race (2026-12-15)

Intermittent failure: `tests/test_group_commit.py::test_idle_writer_closes_its_connection`
failed in the first full EG-20 release-gate run (one run per suite, no retries) and
passed when run alone.

## Root cause

`interceptor/group_commit.py` runs one writer thread per SQLite file. The registry
`_Writer.writers` maps each file to its live writer. When a writer stopped (idle
for `IDLE_SECONDS`, or told to stop by `close_all()`), it did these steps in this order:

1. take the registry lock, remove itself from `_Writer.writers` (`_retire`), release the lock;
2. (stop path only) commit what was still queued;
3. close its connection (`_close`). Closing the last connection is what lets SQLite fold the
   write-ahead log back in and delete `<db>-wal`.

Between 1 and 3, the writer was already gone from the registry but its connection
and `-wal` file were still open. The test polls until the registry is empty, then
asserts that `-wal` is gone. With a busy CPU the writer thread was often descheduled
in that window, so the test saw "writer gone, log still there".

The same window affected real callers, not only the test:

- `close_all()` waits only for writers that are still registered. A writer that had
  just retired itself on idle was skipped, so `close_all()` could return while that
  writer's connection was still open. One example is `app.py` shutdown.
- Any code that treats "no writer for this file" as "file not held open" was exposed in
  the same way: backup, replacing a file, deleting `-wal`/`-shm`.

## Fix (`interceptor/group_commit.py`)

- **Close first, leave the registry second.** When the queue runs dry (idle, or stopping
  with everything queued done), the writer closes its connection *before* it takes the
  registry lock. Then, under the lock, it leaves the registry only if its queue is still
  empty. If a write arrived while it was closing (`run()` still saw it registered), it
  stays and serves that write on a freshly opened connection (`_commit` already reopens
  lazily). Invariant: **a writer absent from the registry never holds an open
  connection.**
- The idle path and the stop path share that one exit. After `_STOP` the writer drains
  its queue without waiting (`get_nowait`) and then takes the same close-then-retire exit.
- **No dead writer stays registered.** The writer now stays registered while it closes, so
  a thread that died unexpectedly (for example `close()` raising) could strand queued
  writes. `_loop` now catches that case: it retires the writer under the lock, fails every
  queued write with the error (`_fail`, so callers get `BatchAborted`, never a hang), and
  re-raises.

No sleeps, retries or longer timeouts were added, in the product or the tests.
`tests/test_group_commit.py` is unchanged.

Durability semantics are unchanged. `run()` still returns only after the commit that
contains its write. Writes still run one savepoint each, and a failed commit fails the
whole batch. `synchronous=FULL` and WAL are unchanged.

Behaviour differences:

- A write that arrives while a writer is closing now reopens that same writer's
  connection. Before, it started a second writer.
- After `close_all()`, writes submitted *concurrently* go to the stopping writer until its
  queue is empty. Before, they started a new writer. `close_all()` still joins with its
  5 s timeout. If callers keep writing without pause, the writer keeps serving them and
  `close_all()` returns at the timeout. The same writes would have kept a new writer alive
  before.

## Tests

New file `tests/test_group_commit_race.py`. The tests are deterministic and do not
depend on load. A hook stops the writer thread at the exact moment it leaves the
registry, and the test thread checks what an outside observer sees at that moment.
`HANG_GUARD` only bounds a hung test and never decides a result.

| Test | Old code | Fixed code |
|---|---|---|
| `test_idle_writer_closes_its_connection_before_leaving_the_registry` | **FAIL** (`writer.db` still an open `sqlite3.Connection`) | pass |
| `test_stopped_writer_closes_its_connection_before_leaving_the_registry` (`close_all` path) | **FAIL** (same) | pass |
| `test_write_submitted_while_the_idle_writer_closes_is_committed` (guard: no write lost in the new reopen path) | pass | pass |

## Evidence

Stress run on Ubuntu WSL (28 cores), venv `/tmp/egtest`. The run executed
`tests/test_group_commit.py` and `tests/test_group_commit_race.py` together (16 tests per run).
It did 100 runs, 16 at a time (`xargs -P 16`), while 28 busy-loop Python processes kept
every core saturated. `pytest-xdist` is not installed.

| Code | Runs passed | Original `test_idle_writer_closes_its_connection` | New regression tests (the 2 that should fail on old code) |
|---|---|---|---|
| Old (`HEAD:interceptor/group_commit.py`) | 0 / 100 | **failed 28 / 100** (the reported flake, reproduced under load) | failed 100 / 100 each |
| Fixed | **100 / 100** | 0 failures | 0 failures |

Full suites, run on the fixed code in a private copy (`/tmp/egsrc-race`), with no CPU hogs:

- Core `tests`, run 2: **1952 passed**. That is the baseline of 1949 plus the 3 new tests.
- Core `tests`, run 1: 1951 passed, 1 failed. The failure was
  `tests/test_phase32_containment_timing.py::test_concurrent_containment_timing_benchmark`, a
  wall-clock latency benchmark (budgets such as `< 200 µs` and `< 50 ms`). It does not use
  group commit. It passed 3/3 alone on both the old and the fixed code, and passed in run 2.
  It is unrelated to this change, but it is another load-sensitive test that the EG-20
  no-retry gate can trip on.
- Security gate (`test_phase14_threat_model`, `test_phase29_adversarial_eval`,
  `test_live_action_policy`, `test_phase38_observability_budgets`): **44 passed**.

## Changed files

- `evilgum/interceptor/group_commit.py`: writer shutdown order, crash guard, docstrings.
- `evilgum/tests/test_group_commit_race.py`: new, 3 tests.
- `evilgum/docs/GROUP-COMMIT-RACE.md`: this report.

Nothing is committed.

## Remaining risk

- If the connection's `close()` raises, that writer's connection may stay half-open. The
  thread then exits through the crash guard: it retires, fails what is queued, and logs
  the exception as an unhandled thread exception. Callers never hang.
- When another connection on the same file is open, SQLite still keeps `-wal` after the
  writer closes. That is expected SQLite behaviour and not a regression. The idle test
  relies on no other connection being open.
- `test_phase32_containment_timing.py::test_concurrent_containment_timing_benchmark` is
  timing-sensitive and failed once in a full-suite run (see Evidence). It is out of scope
  here and not changed.
- The EG-20 gate tests committed HEAD only, so this fix counts in a gate record only once
  it is committed.
