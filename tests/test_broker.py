import os, sys, json, requests
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
import broker, service_main as sm

def test_broker_keeps_time_when_offline(tmp_path, monkeypatch):
    monkeypatch.setattr(sm, "STATE_FILE", str(tmp_path / "s.json"))
    monkeypatch.setattr(sm, "SERVER_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(sm, "BLOCK_DIR", str(tmp_path))
    srv = broker.start(sm, port=0)
    hdr = {"X-OGK-Local": (tmp_path / "local.token").read_text()}
    assert requests.get(f"http://127.0.0.1:{srv.server_port}/commands", timeout=5).status_code == 401
    url = f"http://127.0.0.1:{srv.server_port}/api/heartbeat"
    requests.post(url, json={"used_today_min": 40}, headers=hdr, timeout=15)
    r = requests.post(url, json={"used_today_min": 0}, headers=hdr, timeout=15).json()
    assert r["own_used_min"] == 40
    assert requests.post(url, data="x", headers=hdr, timeout=5).status_code == 415
    srv.shutdown()

def test_category_table_size():
    from main import FILTER_GROUPS
    all_domains = [d for v in FILTER_GROUPS.values() for d in v]
    assert len(set(all_domains)) >= 200
