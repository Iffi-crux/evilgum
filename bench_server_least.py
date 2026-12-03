"""
Least-privilege benchmark server: the same gateway as bench_server.py, but agent-1 may
call only the two read tools a customer would approve for a read-only assistant
(read_file, db_read). execute_bash, fetch_url, http_post and the write tools are not
approved, as in a real EvilGum workspace where tools run only after approval.

Run:  python -m uvicorn bench_server_least:app --host 127.0.0.1 --port 8080
"""
import bench

bench.ROLES["agent-1"] = ["read_file", "db_read"]
app, _cfg = bench.build_app()
