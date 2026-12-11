import copy
import json
import sys
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from smartaudit_contrib.app import create_app  # noqa: E402
from smartaudit_contrib.scanner import evidence_backed, scan  # noqa: E402

CANARY = "CANARYsecretVaultX9"
CONTRIB = "a" * 64


def good_package() -> dict:
    return {
        "schema": "smartaudit.knowledge/1",
        "package_id": str(uuid.uuid4()),
        "created_week": "2026-W50",
        "app": "web",
        "app_version": "0.1.0",
        "items": [
            {
                "vuln_class": "reentrancy",
                "code_shape": "external-call-before-state-write",
                "detected_by": ["mythril", "slither"],
                "evidence": ["exploit_trace", "tool_agreement"],
                "fix_type": "checks-effects-interactions",
                "rerun_outcome": "fixed",
                "severity": 4,
            }
        ],
    }


def test_good_package_passes():
    assert scan(good_package()) == []


PLANTED = {
    "notes field with code": lambda p: p.__setitem__("notes", "function withdraw() { msg.sender.call(); }"),
    "item source field": lambda p: p["items"][0].__setitem__("source", "contract X {}"),
    "code in enum field": lambda p: p["items"][0].__setitem__("code_shape", "pragma solidity ^0.8.0; contract X {}"),
    "comment": lambda p: p["items"][0].__setitem__("fix_type", "// TODO"),
    "canary identifier": lambda p: p["items"][0].__setitem__("vuln_class", CANARY),
    "address": lambda p: p.__setitem__("app_version", "0x" + "1" * 40),
    "chat text": lambda p: p["items"][0].__setitem__("evidence", ["the user said the vault holds 2M"]),
    "base64 blob": lambda p: p.__setitem__("created_week", "Y29udHJhY3QgVmF1bHQgeyBmdW5jdGlvbiB3aXRoZHJhdygpIHt9IH0="),
    "url": lambda p: p.__setitem__("app", "https://evil.example/x"),
    "too many items": lambda p: p.__setitem__("items", [copy.deepcopy(p["items"][0]) for _ in range(51)]),
    "bool severity": lambda p: p["items"][0].__setitem__("severity", True),
    "duplicate tools": lambda p: p["items"][0].__setitem__("detected_by", ["slither", "slither"]),
    "code-like key": lambda p: p["items"][0].__setitem__("balances[msg.sender]", 1),
    "not a uuid": lambda p: p.__setitem__("package_id", f"{CANARY}-0000"),
    "oversized": lambda p: p["items"][0].__setitem__("evidence", ["none"] * 3000),
}


@pytest.mark.parametrize("name", list(PLANTED))
def test_planted_content_rejected(name):
    p = good_package()
    PLANTED[name](p)
    assert scan(p), name


def test_ts_and_python_scanners_agree_on_vocabulary():
    """The browser scanner (consent.ts) and this one must use the same enums."""
    ts = (Path(__file__).resolve().parents[3] / "packages/ui/src/consent.ts").read_text()
    from smartaudit_contrib import scanner as s

    for name in ("CODE_SHAPES", "FIX_TYPES", "EVIDENCE", "OUTCOMES"):
        values = getattr(s, name)
        for v in values:
            assert f'"{v}"' in ts, f"{name}: {v} missing from consent.ts"


def test_evidence_rule():
    assert evidence_backed({"evidence": ["exploit_trace"]})
    assert evidence_backed({"evidence": ["user_confirmed"]})
    assert not evidence_backed({"evidence": ["tool_agreement"]})
    assert not evidence_backed({"evidence": ["none"]})


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CONTRIB_ADMIN_TOKEN", "admin-secret")
    app = create_app(f"sqlite:///{tmp_path}/c.sqlite3")
    return TestClient(app), tmp_path / "c.sqlite3"


def post(c, pkg, contributor=CONTRIB):
    return c.post("/v1/contributions", json={"package": pkg, "contributor": contributor, "consent_version": "1"})


def test_submit_and_withdraw(client):
    c, _ = client
    pkg = good_package()
    r = post(c, pkg)
    assert r.status_code == 201
    tok = r.json()["withdraw_token"]
    assert c.get(f"/v1/contributions/{pkg['package_id']}", headers={"x-withdraw-token": tok}).json()["status"] == "pending"
    assert c.delete(f"/v1/contributions/{pkg['package_id']}", headers={"x-withdraw-token": "wrong"}).status_code == 404
    assert c.delete(f"/v1/contributions/{pkg['package_id']}", headers={"x-withdraw-token": tok}).status_code == 204
    assert c.get(f"/v1/contributions/{pkg['package_id']}", headers={"x-withdraw-token": tok}).status_code == 404


def test_rejected_package_not_stored(client):
    c, db = client
    pkg = good_package()
    pkg["items"][0]["code_shape"] = f"contract {CANARY} {{ }}"
    r = post(c, pkg)
    assert r.status_code == 422 and r.json()["detail"]["rejected"]
    assert CANARY.encode() not in db.read_bytes()


def test_no_withdrawal_after_training_snapshot(client):
    c, _ = client
    pkg = good_package()
    tok = post(c, pkg).json()["withdraw_token"]
    assert c.post("/v1/admin/runs").status_code == 401
    run = c.post("/v1/admin/runs", headers={"x-admin-token": "admin-secret"}).json()
    assert run["packages"] == 1
    r = c.delete(f"/v1/contributions/{pkg['package_id']}", headers={"x-withdraw-token": tok})
    assert r.status_code == 409
    exported = c.get(f"/v1/admin/runs/{run['run_id']}", headers={"x-admin-token": "admin-secret"}).json()
    assert exported["packages"][0]["package"] == pkg
    assert exported["packages"][0]["contributor"] == CONTRIB


def test_database_holds_no_ip_or_token(client):
    c, db = client
    tok = post(c, good_package()).json()["withdraw_token"]
    raw = db.read_bytes()
    assert b"testclient" not in raw and b"127.0.0.1" not in raw
    assert tok.encode() not in raw


def test_duplicate_and_bad_consent(client):
    c, _ = client
    pkg = good_package()
    assert post(c, pkg).status_code == 201
    assert post(c, pkg).status_code == 409
    r = c.post("/v1/contributions", json={"package": good_package(), "contributor": CONTRIB, "consent_version": "99"})
    assert r.status_code == 422


def test_rate_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("CONTRIB_PER_HOUR", "3")
    c = TestClient(create_app(f"sqlite:///{tmp_path}/r.sqlite3"))
    codes = [post(c, good_package()).status_code for _ in range(4)]
    assert codes == [201, 201, 201, 429]
