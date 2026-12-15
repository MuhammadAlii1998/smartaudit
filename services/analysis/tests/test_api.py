"""API behaviour, quotas and the web privacy rules (memory-only content, nothing in logs)."""

import logging
import time

import pytest
from fastapi.testclient import TestClient

from smartaudit_analysis.api import create_app
from smartaudit_analysis.jobs import JobStore
from smartaudit_analysis.schema import CompileResult, Report, ToolResult

CANARY = "CANARY_7f3a9c_do_not_log"
SRC = f"// {CANARY}\npragma solidity ^0.8.20;\ncontract {CANARY}Vault {{ function f() external {{}} }}\n"
H = {"X-Client-Id": "client-test-0001"}


SEEN_DEPTHS: list[str] = []


def fake_analyse(files, tools, on_update=None, depth="full"):
    SEEN_DEPTHS.append(depth)
    for t in tools:
        if on_update:
            on_update(t, ToolResult(tool=t, status="running"))
    time.sleep(0.05)
    return Report(
        compile=CompileResult(ok=True, solc_version="0.8.26"),
        tools={t: ToolResult(tool=t, status="ok") for t in tools},
        merged=[],
    )


@pytest.fixture
def app(tmp_path):
    store = JobStore(str(tmp_path / "jobs.sqlite3"), fake_analyse, workers=1)
    app = create_app(store=store)
    yield app
    store.shutdown()


def wait_done(c, jid, headers=H):
    for _ in range(100):
        r = c.get(f"/api/audits/{jid}", headers=headers)
        if r.json()["status"] in ("done", "error"):
            return r.json()
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_submit_poll_delete(app):
    c = TestClient(app)
    r = c.post("/api/audits", json={"files": [{"path": "V.sol", "content": SRC}]}, headers=H)
    assert r.status_code == 202
    jid = r.json()["id"]
    st = wait_done(c, jid)
    assert st["report"]["compile"]["ok"]
    assert set(st["tools"]) == {"slither", "mythril", "echidna"}
    assert c.delete(f"/api/audits/{jid}", headers=H).status_code == 204
    assert c.get(f"/api/audits/{jid}", headers=H).status_code == 404


def test_other_client_cannot_read(app):
    c = TestClient(app)
    jid = c.post("/api/audits", json={"files": [{"path": "V.sol", "content": SRC}]}, headers=H).json()["id"]
    assert c.get(f"/api/audits/{jid}", headers={"X-Client-Id": "someone-else-01"}).status_code == 404


def test_client_id_required(app):
    c = TestClient(app)
    assert c.post("/api/audits", json={"files": [{"path": "V.sol", "content": SRC}]}).status_code == 400


def test_bad_input_rejected(app):
    c = TestClient(app)
    r = c.post("/api/audits", json={"files": [{"path": "../x.sol", "content": SRC}]}, headers=H)
    assert r.status_code == 422


def test_quota_queued_and_hourly(app, monkeypatch):
    c = TestClient(app)
    hdr = {"X-Client-Id": "quota-client-01"}
    codes = []
    for _ in range(8):
        r = c.post("/api/audits", json={"files": [{"path": "V.sol", "content": SRC}]}, headers=hdr)
        codes.append(r.status_code)
        if r.status_code == 202:
            wait_done(c, r.json()["id"], hdr)
    assert codes[:6] == [202] * 6
    assert codes[6] == 429


def test_contract_text_never_logged_and_dropped_after_run(app, caplog):
    caplog.set_level(logging.DEBUG)
    c = TestClient(app)
    jid = c.post("/api/audits", json={"files": [{"path": f"{CANARY}.sol", "content": SRC}]}, headers=H).json()["id"]
    wait_done(c, jid)
    # the job holds no contract text once the run has finished
    assert app.state.store.held_content() == []
    # neither the content nor the file name reaches any log record
    assert CANARY not in caplog.text
    assert "/api/audits/{job_id}" in caplog.text  # route templates only, not raw paths


def test_sqlite_holds_no_content(app, tmp_path):
    c = TestClient(app)
    jid = c.post("/api/audits", json={"files": [{"path": f"{CANARY}.sol", "content": SRC}]}, headers=H).json()["id"]
    wait_done(c, jid)
    raw = (tmp_path / "jobs.sqlite3").read_bytes()
    assert CANARY.encode() not in raw
    assert b"client-test-0001" not in raw  # client ids are stored only as salted hashes


def test_info_has_privacy_notice(app):
    c = TestClient(app)
    notice = c.get("/api/info").json()["privacy_notice"]
    assert "no network" in notice and "deleted" in notice and "logs" in notice


def test_depth_reaches_the_pipeline_and_is_checked(app):
    c = TestClient(app)
    SEEN_DEPTHS.clear()
    for depth in ("quick", None):
        body = {"files": [{"path": "V.sol", "content": SRC}], **({"depth": depth} if depth else {})}
        wait_done(c, c.post("/api/audits", json=body, headers=H).json()["id"])
    assert SEEN_DEPTHS == ["quick", "full"]  # full stays the default for older clients
    bad = {"files": [{"path": "V.sol", "content": SRC}], "depth": "deep"}
    assert c.post("/api/audits", json=bad, headers=H).status_code == 422


def test_merged_ranking_is_shown_before_the_slow_tools_finish(tmp_path):
    import threading

    from smartaudit_analysis.schema import Finding

    release = threading.Event()
    hit = Finding(title="Reentrancy: reentrancy-eth", vuln_class="reentrancy", file="V.sol", line=4,
                  contract="V", function="f", severity=4, evidence="e", tool="slither", check="reentrancy-eth")  # fmt: skip

    def slow(files, tools, on_update=None, depth="full"):
        on_update("slither", ToolResult(tool="slither", status="ok", findings=[hit]))
        on_update("mythril", ToolResult(tool="mythril", status="running"))
        release.wait(5)
        return Report(compile=CompileResult(ok=True, solc_version="0.8.26"), tools={}, merged=[])

    store = JobStore(str(tmp_path / "j.sqlite3"), slow, workers=1)
    c = TestClient(create_app(store=store))
    jid = c.post("/api/audits", json={"files": [{"path": "V.sol", "content": SRC}]}, headers=H).json()["id"]
    for _ in range(100):
        st = c.get(f"/api/audits/{jid}", headers=H).json()
        if st["merged"]:
            break
        time.sleep(0.02)
    assert st["status"] == "running" and st["report"] is None
    assert [m["tools"] for m in st["merged"]] == [["slither"]]
    release.set()
    assert wait_done(c, jid)["merged"] == []  # the final report carries its own ranking
    store.shutdown()


@pytest.mark.parametrize(
    "setting,cpus,mem,expected",
    [(2, 64, 256, 2), ("auto", 2, 8, 1), ("auto", 12, 64, 4), ("auto", 16, 12, 2), ("auto", 64, 1024, 21)],
)
def test_worker_count(setting, cpus, mem, expected):
    from smartaudit_analysis.jobs import worker_count

    assert worker_count(setting, cpus=cpus, mem_gb=mem) == expected
