"""Thông tin ghép máy và token truy cập 15 phút."""
import json, os, time

PATH = os.path.join(os.environ.get("ProgramData", os.path.dirname(__file__)), "OGK", "secure", "device.json")
_cache = {"token": "", "until": 0.0}

def load():
    try:
        with open(PATH, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return
    os.environ["OGK_CHILD_ID"] = str(d["child_id"])
    os.environ["OGK_DEVICE_ID"] = d["device_id"]
    os.environ["OGK_REFRESH_TOKEN"] = d["refresh_token"]

def access_token(session, server: str) -> str:
    refresh = os.environ.get("OGK_REFRESH_TOKEN", "")
    if refresh and time.monotonic() >= _cache["until"]:
        try:
            r = session.post(f"{server}/api/device/token/refresh", headers={"Authorization": f"Bearer {refresh}"}, timeout=5)
            if r.ok:
                _cache.update(token=r.json()["device_token"], until=time.monotonic() + 840)
        except Exception:
            pass
    return _cache["token"]
