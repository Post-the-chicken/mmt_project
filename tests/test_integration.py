import os
import sys

_TEST_DB = os.path.abspath("./test_ogk_integration.db")
if os.path.exists(_TEST_DB):
    try:
        os.remove(_TEST_DB)
    except OSError:
        pass
os.environ["OGK_DB_PATH"] = _TEST_DB
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "server")))

from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

def _setup_pair(suffix="01"):
    rp = client.post("/api/auth/parent/register", json={"username": f"ph_it_{suffix}", "password": "StrongPassword@123"})
    if rp.status_code == 400:
        rp = client.post("/api/auth/parent/login", json={"username": f"ph_it_{suffix}", "password": "StrongPassword@123"})
    assert rp.status_code == 200
    p_hdr = {"Authorization": f"Bearer {rp.json()['session_token']}"}

    rc = client.post("/api/auth/child/register", json={"username": f"be_it_{suffix}", "password": "StrongPassword@123"})
    if rc.status_code == 400:
        rc = client.post("/api/auth/child/login", json={"username": f"be_it_{suffix}", "password": "StrongPassword@123"})
    assert rc.status_code == 200
    c_id = rc.json()["child_id"]
    c_hdr = {"Authorization": f"Bearer {rc.json()['session_token']}"}

    code_res = client.post("/api/parent/generate-code", headers=p_hdr)
    assert code_res.status_code == 200
    code = code_res.json()["code"]
    client.post("/api/child/link-parent", json={"code": code}, headers=c_hdr)
    return p_hdr, c_hdr, c_id

def test_scenario_1_auth_rbac_and_rules_flow():
    p_hdr, c_hdr, c_id = _setup_pair("01")
    assert client.get(f"/api/child/{c_id}/overview").status_code == 401
    assert client.post(f"/api/child/{c_id}/rules", json={"category": "domain", "target": "demo.test", "allowed": False}, headers=c_hdr).status_code == 403
    r_add = client.post(f"/api/child/{c_id}/rules", json={"category": "domain", "target": "https://sub.demo.test/abc", "allowed": False}, headers=p_hdr)
    assert r_add.status_code == 200 and r_add.json()["target"] == "demo.test"
    assert client.post(f"/api/child/{c_id}/rules", json={"category": "domain", "target": "111.gov.vn", "allowed": False}, headers=p_hdr).status_code == 400

def test_scenario_2_device_token_and_signed_policy():
    p_hdr, _, c_id = _setup_pair("02")
    dt = client.post(f"/api/child/{c_id}/device-token", headers=p_hdr)
    assert dt.status_code == 200
    d_tok = dt.json()["device_token"]
    d_hdr = {"Authorization": f"Bearer {d_tok}"}
    assert client.get(f"/api/child/{c_id}/policy").status_code == 401
    pol = client.get(f"/api/child/{c_id}/policy", headers=d_hdr)
    assert pol.status_code == 200
    assert "policy" in pol.json() and "signature" in pol.json()

def test_scenario_3_events_heartbeat_and_reports():
    p_hdr, _, c_id = _setup_pair("03")
    dt = client.post(f"/api/child/{c_id}/device-token", headers=p_hdr)
    d_uid = dt.json()["device_uid"]
    d_hdr = {"Authorization": f"Bearer {dt.json()['device_token']}"}
    ev = client.post("/api/events", json={
        "idempotency_key": f"it-ev-{c_id}-001",
        "device_id": d_uid,
        "child_id": c_id,
        "type": "domain_query",
        "subject": "https://www.olm.vn/lesson/1",
        "duration_sec": 60,
    }, headers=d_hdr)
    assert ev.status_code == 200 and ev.json()["subject_stored"] == "olm.vn"
    hb = client.post("/api/heartbeat", json={"device_id": d_uid, "used_today_min": 5, "entertainment_used_min": 2}, headers=d_hdr)
    assert hb.status_code == 200
    rep = client.get(f"/api/child/{c_id}/reports", headers=p_hdr)
    assert rep.status_code == 200
    csv_r = client.get(f"/api/child/{c_id}/reports/csv", headers=p_hdr)
    assert csv_r.status_code == 200 and "olm.vn" in csv_r.text

def test_scenario_4_child_request_and_parent_approval():
    p_hdr, c_hdr, c_id = _setup_pair("04")
    req = client.post("/api/requests", json={"type": "more_time", "minutes": 15, "reason": "Em can lam bai tap"}, headers=c_hdr)
    assert req.status_code == 200
    req_id = req.json()["id"]
    dec = client.post(f"/api/requests/{req_id}/decide", json={"status": "approved", "parent_note": "Dong y"}, headers=p_hdr)
    assert dec.status_code == 200
    ov = client.get(f"/api/child/{c_id}/overview", headers=c_hdr)
    assert ov.status_code == 200 and ov.json()["child"]["bonus_today_min"] >= 15

def test_scenario_5_quota_update_and_audit_log():
    p_hdr, c_hdr, c_id = _setup_pair("05")
    q = client.patch(f"/api/child/{c_id}/quota", json={"daily_quota_min": 100, "weekend_quota_min": 180}, headers=p_hdr)
    assert q.status_code == 200
    assert q.json()["daily_quota_min"] == 100 and q.json()["weekend_quota_min"] == 180
    au = client.get(f"/api/audit?child_id={c_id}", headers=c_hdr)
    assert au.status_code == 200 and len(au.json()) >= 1
