"""Ghép máy (chạy bằng quyền Administrator)"""
import hashlib, json, os, platform, sys, uuid
from credentials import PATH
from service_main import SERVER_URL, _HTTP_SESSION

fp = hashlib.sha256(f"{platform.node()}|{uuid.getnode()}".encode()).hexdigest()
r = _HTTP_SESSION.post(f"{SERVER_URL}/api/enroll", json={"code": sys.argv[1], "fingerprint": fp}, timeout=10)
if not r.ok:
    sys.exit(f"Ghép máy thất bại: {r.text}")
os.makedirs(os.path.dirname(PATH), exist_ok=True)
with open(PATH, "w", encoding="utf-8") as f:
    json.dump(r.json(), f)
print("Đã ghép máy:", r.json()["device_id"])
