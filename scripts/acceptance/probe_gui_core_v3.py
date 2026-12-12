"""Real authenticated HTTP checks over production-created schema3 sources."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import sys
import sqlite3

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agent_mesh.gui_server import MeshGuiServerHandle
from agent_mesh.observer_runtime import PoolObservationPublisher
from agent_mesh.session_pool import AcpSessionPool
from agent_mesh.file_leases import FileLeaseTable
from agent_mesh.memory_store import ProvenanceMemoryStore
from gui_core_v3_fixture import build_fixture


def run(out: Path) -> dict:
    fixture = out / "runtime"
    build_fixture(fixture)
    state = fixture / "state"
    databases = list(state.glob("*.sqlite3"))
    for database in databases:
        conn = sqlite3.connect(database)
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.close()
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in databases}
    server = MeshGuiServerHandle(workspace=fixture / "workspace", state_dir=state, token_file=fixture / "credentials/observer.token")
    server.start_in_background()
    cookie = ""

    def request(route, *, login=False):
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        headers = {"Cookie": cookie}
        body = None
        if login:
            body = json.dumps({"token": "OBSERVER_FIXTURE_CORE_V3"})
            headers.update({"Origin": server.base_url.rstrip("/"), "Content-Type": "application/json"})
        conn.request("POST" if login else "GET", route, body=body, headers=headers)
        response = conn.getresponse()
        data = json.loads(response.read())
        result = response.status, dict(response.getheaders()), data
        conn.close()
        return result

    checks = []
    try:
        status, headers, _ = request("/gui/session", login=True)
        assert status == 200
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        for name, route in [("permissions", "permissions"), ("leases", "leases"), ("memory", "memory/summary"), ("pool", "pool"), ("events", "events?limit=100")]:
            status, _, data = request("/gui/api/" + route)
            assert status == 200 and data.get("supported") is not False, (name, data)
            checks.append({"source": name, "response": data})
        permissions, leases, memory, pool, events = [entry["response"] for entry in checks]
        assert len(permissions["items"]) == 3 and any(p["observed_expired"] for p in permissions["items"])
        assert len(leases["items"]) == 2 and any(p["is_expired"] for p in leases["items"])
        assert memory["total_rows"] == 2 and memory["expired_count"] == 1 and any(p["revision"] == 2 for p in memory["items"])
        assert pool["publication_sequence"] == 2 and pool["slots"][0]["state"] == "IDLE"
        assert events["events"][0]["id"] == "9007199254740993" and events["events"][1]["id"] == "9007199254740994"
        status, _, next_page = request("/gui/api/events?limit=100&after_id=" + events["next_after_id"])
        assert status == 200 and len(next_page["events"]) >= 25
        checks.append({"source": "events-second-page", "response": next_page})
    finally:
        server.close()
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in databases}
    assert before == after, f"GUI changed fixture DB bytes: {[k for k in before if before[k] != after[k]]}"
    # Separate negative-source server: these owner mutations are explicitly outside
    # the immutable fixture hash lane above.
    negative = out / "negative_sources"
    ns = negative / "state"
    ns.mkdir(parents=True)
    nw = negative / "workspace"
    nw.mkdir()
    server = MeshGuiServerHandle(workspace=nw, state_dir=ns, token_file=fixture / "credentials/observer.token")
    server.start_in_background()
    try:
        status, headers, _ = request("/gui/session", login=True)
        assert status == 200
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        assert request("/gui/api/leases")[2]["availability"] == "unavailable"
        FileLeaseTable(ns / "file_leases.sqlite3")
        assert request("/gui/api/leases")[2]["availability"] == "empty"
        with sqlite3.connect(ns / "memory_store.sqlite3") as db:
            db.execute("CREATE TABLE unrelated(x)")
        assert request("/gui/api/memory/summary")[2]["availability"] == "incompatible_schema"
        with sqlite3.connect(ns / "memory_store.sqlite3") as db:
            db.execute("DROP TABLE unrelated")
        ProvenanceMemoryStore(ns / "memory_store.sqlite3")
        assert request("/gui/api/memory/summary")[2]["availability"] == "empty"
        assert request("/gui/api/pool")[2]["availability"] == "unavailable"
        owner = PoolObservationPublisher(AcpSessionPool(ns), ns, instance_id="stale-owner", ttl_s=-1)
        assert owner.publish_once() is not None
        assert request("/gui/api/pool")[2]["availability"] == "stale"
        checks.append({"source": "negative_sources", "missing_empty_incompatible_stale": "PASS", "mutations": "fixture-owner-only, separate from static RO lane"})
    finally:
        server.close()
    report = {"all_passed": True, "schema": "production_core_v3", "checks": checks, "database_hashes_unchanged": True, "database_hashes": before}
    (out / "core_v3_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    run(args.out)
    print("PASS: production core_v3 authenticated HTTP, multi-page wide IDs, sources and RO hashes")
