from test_integration import client, _setup_pair
from security import make_access_token

def test_enroll_refresh_revoke():
    p, _, cid = _setup_pair("p1")
    code = client.post(f"/api/parent/generate-code?child_id={cid}", headers=p).json()["code"]
    body = {"code": code, "fingerprint": "abc"}
    d = client.post("/api/enroll", json=body).json()
    assert client.post("/api/enroll", json=body).status_code == 400
    ref = {"Authorization": "Bearer " + d["refresh_token"]}
    tok = client.post("/api/device/token/refresh", headers=ref).json()["device_token"]
    url = f"/api/child/{cid}/policy"
    assert client.get(url, headers={"Authorization": "Bearer " + tok}).status_code == 200
    assert client.get(url, headers={"Authorization": "Bearer " + make_access_token(1, -1)}).status_code == 401
    client.delete(f"/api/child/{cid}/devices/{d['device_id']}", headers=p)
    assert client.get(url, headers={"Authorization": "Bearer " + tok}).status_code == 401
    assert client.post("/api/device/token/refresh", headers=ref).status_code == 401

def test_child_cookie_session():
    _, _, cid = _setup_pair("p2")
    client.cookies.clear()
    r = client.post("/api/auth/child/login-cookie", json={"username": "be_it_p2", "password": "StrongPassword@123"})
    assert "session_token" not in r.json()
    assert client.get(f"/api/child/{cid}/reports?days=1", headers={"X-OGK-Role": "child"}).status_code == 200
    assert client.post("/api/requests", json={"reason": "x"}, headers={"X-OGK-Role": "child"}).status_code == 403
    client.cookies.clear()
