"""Gỡ cài đặt hợp pháp (Administrator + mật khẩu phụ huynh): python uninstall.py"""
import getpass, json, shutil, subprocess, sys
import credentials
from service_main import SERVER_URL, _HTTP_SESSION, BLOCK_DIR, reset_dns

with open(credentials.PATH, encoding="utf-8") as f:
    dev = json.load(f)
body = {"username": input("Tài khoản phụ huynh: "), "password": getpass.getpass("Mật khẩu: "),
        "totp_code": input("Mã 2FA (bỏ trống nếu không bật): ") or None}
r = _HTTP_SESSION.post(f"{SERVER_URL}/api/auth/parent/login", json=body, timeout=10)
if not r.ok:
    sys.exit("Sai thông tin, không gỡ.")
hdr = {"Authorization": "Bearer " + r.json()["session_token"]}
r = _HTTP_SESSION.delete(f"{SERVER_URL}/api/child/{dev['child_id']}/devices/{dev['device_id']}", headers=hdr, timeout=10)
if not r.ok:
    sys.exit(f"Không thu hồi được thiết bị: {r.text}")
for cmd in (["sc", "stop", "OGKParentalAgent"], ["sc", "delete", "OGKParentalAgent"]):
    subprocess.run(cmd, check=False)
reset_dns()
shutil.rmtree(BLOCK_DIR, ignore_errors=True)
print("Đã gỡ. Sự kiện gỡ được ghi trong nhật ký phụ huynh.")
