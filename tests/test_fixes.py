from test_integration import client, _setup_pair

def _device(p, cid):
    d = client.post(f"/api/child/{cid}/devices", headers=p).json()
    return d["device_uid"], {"Authorization": "Bearer " + d["device_token"]}

def test_multi_device_time_is_summed():
    p, _, cid = _setup_pair("f1")
    for minutes in (30, 20):
        uid, h = _device(p, cid)
        r = client.post("/api/heartbeat", headers=h, json={"device_id": uid, "used_today_min": minutes}).json()
    assert r["used_today_min"] == 50 and r["others_used_min"] == 30

def test_invalid_event_is_rejected():
    p, _, cid = _setup_pair("f2")
    uid, h = _device(p, cid)
    base = {"device_id": uid, "child_id": cid}
    for t, s in (("BAT_KY", "a.exe"), ("app_start", "https://a.com/x?q=1")):
        assert client.post("/api/events", headers=h, json={**base, "type": t, "subject": s}).status_code == 422

def test_unblock_request_really_unblocks():
    p, c, cid = _setup_pair("f3")
    client.post(f"/api/child/{cid}/rules", headers=p, json={"target": "roblox.com"})
    assert client.post("/api/requests", headers=c, json={"type": "unblock", "reason": "can hoc"}).status_code == 400
    rid = client.post("/api/requests", headers=c, json={"type": "unblock", "reason": "can hoc", "domain": "roblox.com"}).json()["id"]
    client.post(f"/api/requests/{rid}/decide", headers=p, json={"status": "approved"})
    rules = client.get(f"/api/child/{cid}/rules", headers=p).json()
    assert [r for r in rules if r["target"] == "roblox.com"][0]["allowed"]
