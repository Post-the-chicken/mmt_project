import os
import sys

# --- BỔ SUNG v25: Windows Service Watchdog (CreateProcessAsUser) & icacls ACL cho file của service ---
import subprocess as _subprocess

SERVICE_STATE_FILE = os.path.join(os.path.dirname(__file__), "service_state.json")

def _lock_file_acl(path: str):
    """Khóa quyền đọc/ghi file nhạy cảm của Service (local_cache.json, service_state.json): chỉ SYSTEM và Administrators."""
    if os.name == "nt" and os.path.exists(path):
        try:
            _subprocess.run(
                ["icacls", path, "/inheritance:r", "/grant:r", "SYSTEM:(F)", "Administrators:(F)"],
                check=False,
                stdout=_subprocess.DEVNULL,
                stderr=_subprocess.DEVNULL,
            )
        except Exception:
            pass

def _ensure_user_session_agent():
    """Khởi chạy user_session_agent.py đúng phiên đăng nhập của trẻ bằng CreateProcessAsUser (tránh Session 0)."""
    agent_script = os.path.join(os.path.dirname(__file__), "user_session_agent.py")
    if not os.path.exists(agent_script):
        return None
    if os.name != "nt":
        return None
    try:
        import win32ts
        import win32process
        import win32con
        import win32profile
        session_id = win32ts.WTSGetActiveConsoleSessionId()
        if session_id == 0xFFFFFFFF:
            return None
        user_token = win32ts.WTSQueryUserToken(session_id)
        si = win32process.STARTUPINFO()
        si.lpDesktop = r"winsta0\default"
        exe = os.path.join(sys.exec_prefix, "pythonw.exe")
        if not os.path.exists(exe):
            exe = os.path.join(sys.base_exec_prefix, "pythonw.exe")
        cmd_line = f'"{exe}" "{agent_script}"'
        h_proc, h_thread, pid, tid = win32process.CreateProcessAsUser(
            user_token,
            None,
            cmd_line,
            None,
            None,
            False,
            win32con.CREATE_UNICODE_ENVIRONMENT,
            win32profile.CreateEnvironmentBlock(user_token, False),
            os.path.dirname(agent_script),
            si,
        )
        return pid
    except Exception as e:
        print(f"[OGK-Service] CreateProcessAsUser chưa khởi chạy được user_session_agent: {e}")
        return None

import asyncio
import ctypes
import hashlib
import hmac
import json
import os
import queue
import uuid
import sys
import threading
import time
import webbrowser
from datetime import datetime, timedelta, timezone
import requests

from app_controller import scan_and_enforce
from dns_proxy import start_dns_proxy
from block_page_server import start_block_page_server
import broker
from tls_pinning import create_pinned_session, create_ws_ssl_context, verify_peer_cert_sha256

def _load_service_env(path=r"C:\ProgramData\OGK\service.env"):
    try:
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                k, sep, v = line.strip().partition("=")
                if sep and k.startswith("OGK_"):
                    os.environ.setdefault(k, v)
    except OSError:
        pass

_load_service_env()
import credentials
credentials.load()

_HTTP_SESSION = create_pinned_session()

def notify_child_warning(title: str, message: str):
    print(f"[OGK-Agent] {title}: {message}")
    if sys.platform == "win32":
        def _popup():
            try:
                ctypes.windll.user32.MessageBoxW(0, message, title, 0x40 | 0x40000)
            except Exception:
                pass
        threading.Thread(target=_popup, daemon=True).start()

VN_TZ = timezone(timedelta(hours=7))
BLOCK_DIR = os.path.join(os.environ.get("ProgramData", os.path.dirname(__file__)), "OGK")
BLOCK_LOG = os.path.join(BLOCK_DIR, "blocked.log")

def _short_domain(d: str) -> str:
    p = d.lower().strip(".").split(".")
    n = 3 if len(p) > 2 and p[-2] in ("gov","edu","com","net","org","co","ac") and len(p[-1]) == 2 else 2
    return ".".join(p[-n:])

def _log_block(domain: str):
    try:
        os.makedirs(BLOCK_DIR, exist_ok=True)
        big = os.path.exists(BLOCK_LOG) and os.path.getsize(BLOCK_LOG) > 100_000
        with open(BLOCK_LOG, "w" if big else "a", encoding="utf-8") as f:
            f.write(_short_domain(domain) + "\n")
    except OSError:
        pass

_block_pos = None

def _popup_new_blocks():
    global _block_pos
    try:
        size = os.path.getsize(BLOCK_LOG)
        if _block_pos is None:
            _block_pos = size
            return
        if size < _block_pos:
            _block_pos = 0
        with open(BLOCK_LOG, encoding="utf-8") as f:
            f.seek(_block_pos)
            lines = f.read().split()
            _block_pos = f.tell()
    except OSError:
        _block_pos = 0 if _block_pos is None else _block_pos
        return
    for d in set(lines):
        if time.monotonic() - _BLOCKED_POPUP_COOLDOWN.get(d, -999) >= 30:
            _BLOCKED_POPUP_COOLDOWN[d] = time.monotonic()
            notify_child_warning("Chặn web", f"Đã chặn {d} theo luật {_policy.get('set_by', 'bố mẹ')} đặt. Nếu chặn nhầm, em gửi yêu cầu ở Góc của Trẻ.")
SERVER_URL = os.environ.get("OGK_SERVER_URL", "http://127.0.0.1:8000")
CHILD_ID = int(os.environ.get("OGK_CHILD_ID", "1"))
DEVICE_ID = os.environ.get("OGK_DEVICE_ID", f"device-{CHILD_ID}")
POLICY_SECRET = os.environ.get("OGK_POLICY_SECRET", "")
AGENT_TOKEN = os.environ.get("OGK_AGENT_TOKEN", "")
LOCAL_CACHE = os.path.join(os.path.dirname(__file__), "local_cache.json")
STATE_FILE = os.path.join(os.path.dirname(__file__), "local_state.json")
OFFLINE_EVENTS_FILE = os.path.join(os.path.dirname(__file__), "offline_events.jsonl")

_used_seconds = 0.0
_ent_seconds = 0.0
_others_used_min = 0
_others_ent_min = 0
_current_vn_date = datetime.now(VN_TZ).strftime("%Y-%m-%d")
_start_monotonic = time.monotonic()
_is_locked = False
_force_locked = False
_policy = {}

_grace_started_at = None
_warned_10m = False
_warned_5m = False
_warned_1m = False
_warned_schedule_lock = False


def get_foreground_app_name() -> str:
    """Lấy tên tiến trình (chỉ tên file .exe, KHÔNG lấy tiêu đề cửa sổ) trên Windows."""
    if sys.platform != "win32":
        return "active_session"
    try:
        hwnd = ctypes.windll.user32.GetForegroundWindow()
        if not hwnd:
            return "unknown"
        pid = ctypes.c_ulong(0)
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value == 0:
            return "unknown"
        hproc = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid.value)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not hproc:
            return "unknown"
        try:
            buf = ctypes.create_unicode_buffer(512)
            size = ctypes.c_ulong(512)
            if ctypes.windll.kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(size)):
                return os.path.basename(buf.value).lower()
        finally:
            ctypes.windll.kernel32.CloseHandle(hproc)
    except Exception:
        pass
    return "unknown"

def _save_state():
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "date_vn": _current_vn_date,
                "used_seconds": _used_seconds,
                "ent_seconds": _ent_seconds,
                "last_server_time_vn": _trusted_now_vn().isoformat(),
            }, f, ensure_ascii=False)
    except Exception:
        pass

def _load_state():
    global _current_vn_date, _used_seconds, _ent_seconds, _server_time_anchor_vn, _server_mono_anchor
    if not os.path.exists(STATE_FILE):
        return
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            st = json.load(f)
        saved_date = st.get("date_vn")
        saved_used = float(st.get("used_seconds", 0.0))
        saved_time = st.get("last_server_time_vn")
        if saved_time and _server_time_anchor_vn is None:
            saved_dt = datetime.fromisoformat(saved_time)
            local_dt = datetime.now(VN_TZ)
            _server_time_anchor_vn = max(saved_dt, local_dt)
            _server_mono_anchor = time.monotonic()
        if saved_date and saved_date >= _current_vn_date:
            _current_vn_date = saved_date
            _used_seconds = max(_used_seconds, saved_used)
            _ent_seconds = max(_ent_seconds, float(st.get("ent_seconds", 0)))
    except Exception:
        pass

def get_idle_seconds() -> int:
    """Trả về số giây người dùng không thao tác chuột/bàn phím (Windows)."""
    if sys.platform != "win32":
        return 0
    try:
        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            millis = ctypes.windll.kernel32.GetTickCount() - lii.dwTime
            return max(0, int(millis // 1000))
    except Exception:
        pass
    return 0


_EVENT_QUEUE = queue.Queue(maxsize=500)
_EVENT_WORKER_STARTED = False
_BLOCKED_POPUP_COOLDOWN = {}

def _append_offline_event(ev: dict):
    try:
        with open(OFFLINE_EVENTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except Exception:
        pass

def _flush_offline_events():
    if not os.path.exists(OFFLINE_EVENTS_FILE):
        return
    try:
        with open(OFFLINE_EVENTS_FILE, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        if not lines:
            return
        remaining = []
        for ln in lines:
            try:
                ev = json.loads(ln)
                r = _HTTP_SESSION.post(f"{SERVER_URL}/api/events", json=ev, headers=auth_headers(), timeout=3)
                if not r.ok and r.status_code not in (400, 422):
                    remaining.append(ln)
            except Exception:
                remaining.append(ln)
        if remaining:
            with open(OFFLINE_EVENTS_FILE, "w", encoding="utf-8") as f:
                f.write("\n".join(remaining) + "\n")
        else:
            os.remove(OFFLINE_EVENTS_FILE)
    except Exception:
        pass

def _event_worker():
    last_flush = 0.0
    while True:
        try:
            ev = _EVENT_QUEUE.get(timeout=5)
            try:
                r = _HTTP_SESSION.post(f"{SERVER_URL}/api/events", json=ev, headers=auth_headers(), timeout=3)
                if not r.ok:
                    _append_offline_event(ev)
            except Exception:
                _append_offline_event(ev)
            finally:
                _EVENT_QUEUE.task_done()
        except queue.Empty:
            pass
        if time.monotonic() - last_flush >= 15:
            last_flush = time.monotonic()
            _flush_offline_events()

def _ensure_event_worker():
    global _EVENT_WORKER_STARTED
    if not _EVENT_WORKER_STARTED:
        _EVENT_WORKER_STARTED = True
        threading.Thread(target=_event_worker, daemon=True).start()

def report_event(ev_type: str, subject: str, duration_sec: int = 0):
    _ensure_event_worker()
    try:
        _EVENT_QUEUE.put_nowait({
            "idempotency_key": str(uuid.uuid4()),
            "ts": _trusted_now_vn().isoformat(),
            "device_id": DEVICE_ID,
            "child_id": CHILD_ID,
            "policy_id": _policy.get("policy_version", 1),
            "type": ev_type,
            "subject": subject,
            "duration_sec": max(0, int(duration_sec)),
        })
    except queue.Full:
        pass


def auth_headers() -> dict:
    token = credentials.access_token(_HTTP_SESSION, SERVER_URL)
    return {"Authorization": f"Bearer {token}"} if token else {}

def is_workstation_locked() -> bool:
    """Kiểm tra trạng thái khóa màn hình thật của Windows."""
    if sys.platform != "win32":
        return False
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.OpenInputDesktop(0, False, 0x0100)
        if hwnd == 0:
            return True
        user32.CloseDesktop(hwnd)
        return False
    except Exception:
        return False

def verify_policy_signature(policy_dict: dict, signature: str, secret: str) -> bool:
    """F4: Bắt buộc có OGK_POLICY_SECRET và chữ ký HMAC hợp lệ."""
    if not _VERIFY:
        return True
    if not secret or not signature:
        return False
    canonical = json.dumps(policy_dict, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)

def lock_workstation():
    """F1 & F4: Khóa màn hình Windows thật khi hết giờ hoặc nhận lệnh lock_now."""
    global _is_locked
    if not _is_locked:
        report_event("locked", "screen")
    _is_locked = True
    print("[OGK-Agent] Đang khóa phiên làm việc của trẻ.")
    if sys.platform == "win32":
        try:
            ctypes.windll.user32.LockWorkStation()
        except Exception as e:
            print(f"[OGK-Agent] Không thể gọi LockWorkStation: {e}")

_server_time_anchor_vn = None
_server_mono_anchor = None

def _sync_server_time(pol: dict):
    global _server_time_anchor_vn, _server_mono_anchor
    st = pol.get("server_time_vn") if pol else None
    if st:
        try:
            _server_time_anchor_vn = datetime.fromisoformat(st)
            _server_mono_anchor = time.monotonic()
        except Exception:
            pass

def _trusted_now_vn() -> datetime:
    if _server_time_anchor_vn is not None and _server_mono_anchor is not None:
        return _server_time_anchor_vn + timedelta(seconds=(time.monotonic() - _server_mono_anchor))
    return datetime.now(VN_TZ)

def is_allowed_by_schedule(pol: dict) -> bool:
    sched = pol.get("schedule_7x48")
    if not sched or len(sched) != 7:
        return True
    now_vn = _trusted_now_vn()
    day_idx = now_vn.weekday()
    slot_idx = now_vn.hour * 2 + (1 if now_vn.minute >= 30 else 0)
    try:
        return bool(sched[day_idx][slot_idx])
    except Exception:
        return True

def current_quota_minutes(pol: dict) -> int:
    now_vn = _trusted_now_vn()
    base = pol.get("weekend_quota_min", 150) if now_vn.weekday() >= 5 else pol.get("daily_quota_min", 120)
    # Fail-closed một phần: quá 7 ngày không liên lạc được server thì còn tối đa 30 phút/ngày
    if pol.get("stale") or os.path.exists(LOCAL_CACHE) and _VERIFY and time.time() - os.path.getmtime(LOCAL_CACHE) > 7 * 86400:
        return min(base, 30)
    return base + pol.get("bonus_today_min", 0)

def wipe_local_data():
    global _used_seconds, _ent_seconds
    _used_seconds = 0
    _ent_seconds = 0
    for p in (LOCAL_CACHE, STATE_FILE, OFFLINE_EVENTS_FILE):
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass
    print("[OGK-Agent] Đã xóa sạch dữ liệu cục bộ phía agent.")

def handle_command(cmd: dict):
    global _is_locked, _force_locked
    c = cmd.get("command")
    if c == "wipe_local_data":
        wipe_local_data()
    elif c == "lock_now":
        _force_locked = True
        lock_workstation()
    elif c == "unlock":
        _force_locked = False
        _is_locked = False
        print("[OGK-Agent] Đã mở khóa phiên làm việc.")
    elif c in ("add_15", "add_minutes"):
        _force_locked = False
        _is_locked = False
        print(f"[OGK-Agent] Đã cộng thêm {cmd.get('minutes', 15)} phút hôm nay.")

def fetch_signed_policy():
    global _policy
    try:
        r = _HTTP_SESSION.get(f"{SERVER_URL}/api/child/{CHILD_ID}/policy", headers=auth_headers(), timeout=5)
        if r.ok:
            data = r.json()
            pol = data.get("policy", {})
            sig = data.get("signature", "")
            if verify_policy_signature(pol, sig, POLICY_SECRET):
                _policy = pol
                _sync_server_time(pol)
                with open(LOCAL_CACHE, "w", encoding="utf-8") as f:
                    json.dump({"policy": pol, "signature": sig}, f, ensure_ascii=False)
                return _policy
            print("[OGK-Agent] TỪ CHỐI chính sách: thiếu OGK_POLICY_SECRET hoặc chữ ký HMAC không hợp lệ!")
        else:
            print(f"[OGK-Agent] Lỗi HTTP {r.status_code} khi tải chính sách (kiểm tra OGK_AGENT_TOKEN). Nạp cache cục bộ.")
    except Exception as e:
        print(f"[OGK-Agent] Ngoại tuyến, dùng chính sách cục bộ: {e}")
    if not _policy and os.path.exists(LOCAL_CACHE):
        try:
            with open(LOCAL_CACHE, "r", encoding="utf-8") as f:
                cached = json.load(f)
            c_pol = cached.get("policy", {})
            c_sig = cached.get("signature", "")
            if verify_policy_signature(c_pol, c_sig, POLICY_SECRET):
                _policy = c_pol
            else:
                print("[OGK-Agent] TỪ CHỐI local_cache.json: chữ ký HMAC không hợp lệ hoặc file đã bị sửa!")
        except Exception:
            pass
    return _policy

async def ws_listener():
    try:
        import websockets
        ws_base = SERVER_URL.replace("http://", "ws://").replace("https://", "wss://") + f"/ws/{DEVICE_ID}?token="
        while True:
            try:
                ws_kwargs = {}
                if ws_base.startswith("wss://"):
                    ssl_ctx, _ = create_ws_ssl_context()
                    ws_kwargs["ssl"] = ssl_ctx
                async with websockets.connect(ws_base + credentials.access_token(_HTTP_SESSION, SERVER_URL), **ws_kwargs) as ws:
                    if ws_base.startswith("wss://"):
                        _, expected_pin = create_ws_ssl_context()
                        if expected_pin:
                            ssl_obj = ws.transport.get_extra_info("ssl_object")
                            der = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
                            if not verify_peer_cert_sha256(der, expected_pin):
                                print("[OGK-Agent] TỪ CHỐI WebSocket: chữ ký SHA-256 chứng chỉ không khớp!")
                                await ws.close(code=1008)
                                await asyncio.sleep(5)
                                continue
                    print(f"[OGK-Agent] Đã kết nối WebSocket: {ws_base.split('?')[0]}")
                    while True:
                        msg = await ws.recv()
                        (_on_command or handle_command)(json.loads(msg))
            except Exception:
                await asyncio.sleep(5)
    except ImportError:
        pass

def start_tray_thread():
    """NT1: Chạy biểu tượng khay hệ thống công khai cùng tiến trình với agent (không có nút Thoát)."""
    def _run():
        try:
            import pystray
            from PIL import Image, ImageDraw
            img = Image.new("RGB", (64, 64), color=(27, 77, 62))
            d = ImageDraw.Draw(img)
            d.ellipse((12, 12, 52, 52), fill=(255, 255, 255))
            d.ellipse((22, 22, 42, 42), fill=(27, 77, 62))
            menu = pystray.Menu(
                pystray.MenuItem("Mở Góc của Trẻ", lambda icon, item: webbrowser.open(f"{_policy.get('server_url', '')}/dashboard/child.html")),
            )
            icon = pystray.Icon("ChildCare", img, "Child Care ", menu)
            icon.run()
        except Exception as e:
            print(f" Không hiển thị được biểu tượng khay, agent tự dừng: {e}")
            os._exit(1)
    threading.Thread(target=_run, daemon=True).start()

SECURE_DIR = os.path.join(BLOCK_DIR, "secure")
_VERIFY = True
_on_command = None

def _configure(service_only: bool):
    """Service giữ bí mật và trạng thái; phiên của trẻ chỉ nói chuyện với broker."""
    global SERVER_URL, LOCAL_CACHE, STATE_FILE, OFFLINE_EVENTS_FILE, _VERIFY
    if service_only and os.name == "nt":
        os.makedirs(SECURE_DIR, exist_ok=True)
        for path, extra in ((BLOCK_DIR, ["*S-1-5-32-545:(OI)(CI)RX"]), (SECURE_DIR, [])):
            _subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", *extra], check=False, capture_output=True)
    if service_only:
        folder = SECURE_DIR
    else:
        SERVER_URL, _VERIFY = f"http://127.0.0.1:{broker.PORT}", False
        folder = os.path.join(os.environ.get("LOCALAPPDATA", os.path.dirname(__file__)), "OGK")
    os.makedirs(folder, exist_ok=True)
    LOCAL_CACHE, STATE_FILE, OFFLINE_EVENTS_FILE = (os.path.join(folder, n) for n in ("local_cache.json", "local_state.json", "offline_events.jsonl"))

def _load_local_token():
    try:
        with open(os.path.join(BLOCK_DIR, "local.token")) as f:
            _HTTP_SESSION.headers["X-OGK-Local"] = f.read().strip()
    except OSError:
        pass

def _poll_commands():
    while True:
        _load_local_token()
        try:
            for cmd in _HTTP_SESSION.get(f"{SERVER_URL}/commands", timeout=3).json()["commands"]:
                handle_command(cmd)
        except Exception:
            pass
        time.sleep(1)

def _powershell(script: str):
    if sys.platform == "win32":
        _subprocess.run(["powershell", "-NoProfile", "-Command", script], check=False, capture_output=True)

def enforce_dns():
    _powershell("Get-NetAdapter | ? Status -eq 'Up' | % { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses 127.0.0.1 }")

def reset_dns():
    _powershell("Get-NetAdapter | % { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }")

def main_loop(interval=5, service_only=False):
    _configure(service_only)
    if not service_only:
        _load_local_token()
    global _ent_seconds, _others_used_min, _others_ent_min, _used_seconds, _current_vn_date, _is_locked, _force_locked, _grace_started_at, _warned_10m, _warned_5m, _warned_1m, _warned_schedule_lock
    notify_child_warning("Child Care", "Ứng dụng đang chạy công khai để bảo vệ và đồng hành cùng em .")

    _load_state()
    pol = fetch_signed_policy()
    resolver = None
    skip_dns = os.environ.get("OGK_SKIP_DNS", "0") == "1"
    if service_only and not skip_dns:
        def _on_dns_event(qname: str, blocked: bool, reason: str):
            report_event("blocked_domain" if blocked else "domain_query", _short_domain(qname), 0)
            if blocked and service_only:
                _log_block(qname)
            if blocked and not service_only:
                now_ts = time.monotonic()
                if now_ts - _BLOCKED_POPUP_COOLDOWN.get(qname, 0) >= 30:
                    _BLOCKED_POPUP_COOLDOWN[qname] = now_ts
                    notify_child_warning("Child Care ", f"Đã chặn {qname}. Lý do: {reason}")
        _, resolver, dns_port = start_dns_proxy(blocked_domains=pol.get("blocked_domains", []), port=53, fallback_port=5353, on_event=_on_dns_event)
        start_block_page_server(port=80, fallback_port=8080)

    if service_only:
        # Windows Service (Session 0): chỉ lo DNS proxy và đồng bộ chính sách HMAC
        print(" Chế độ Service : chạy DNS proxy, đồng bộ chính sách, khóa ACL và giám sát user_session_agent.")
        _lock_file_acl(SERVICE_STATE_FILE)
        agent_pid = None
        global _on_command
        _on_command = broker.push
        broker.start(sys.modules[__name__])
        threading.Thread(target=lambda: asyncio.run(ws_listener()), daemon=True).start()
        while True:
            if os.environ.get("OGK_ENFORCE_DNS") == "1" and resolver and dns_port == 53:
                enforce_dns()
            try:
                import psutil
                if agent_pid is None or not psutil.pid_exists(agent_pid):
                    agent_pid = _ensure_user_session_agent()
            except Exception as _e:
                print(f"[OGK-Service] Watchdog kiểm tra agent lỗi: {_e}")
            pol = fetch_signed_policy()
            if resolver and pol:
                resolver.update_rules(
                    pol.get("blocked_domains", []),
                    block_doh=pol.get("doh_blocked", True),
                    safesearch=pol.get("safesearch", True),
                )
            try:
                with open(SERVICE_STATE_FILE, "w", encoding="utf-8") as f:
                    json.dump({"date_vn": _current_vn_date, "last_sync": _trusted_now_vn().isoformat()}, f, ensure_ascii=False)
                _lock_file_acl(SERVICE_STATE_FILE)
            except Exception:
                pass
            time.sleep(interval)

    # Tiến trình trong phiên của trẻ (User Session): tray, ws, đếm giờ, khóa máy, báo chặn (NT4), heartbeat
    start_tray_thread()
    threading.Thread(target=_poll_commands, daemon=True).start()

    last_tick = time.monotonic()
    last_wall = time.time()
    prev_app, prev_since = "", time.monotonic()
    while True:
        today_vn = _trusted_now_vn().strftime("%Y-%m-%d")
        if today_vn > _current_vn_date:
            _current_vn_date = today_vn
            _used_seconds = 0
            _ent_seconds = 0
            _others_used_min = _others_ent_min = 0
            _is_locked = False
            _force_locked = False
            _warned_10m = False
            _warned_5m = False
            _warned_1m = False
            _warned_schedule_lock = False

        now_m = time.monotonic()
        elapsed = max(0.0, now_m - last_tick)
        last_tick = now_m
        wall = time.time()
        if abs((wall - last_wall) - elapsed) > 120:
            report_event("quota_warning", "clock_changed")
        last_wall = wall
        _popup_new_blocks()

        locked_now = is_workstation_locked()
        if _force_locked and not locked_now:
            lock_workstation()
        elif not locked_now:
            _is_locked = False
            if get_idle_seconds() < 300:
                _used_seconds += elapsed
            else:
                print("Tạm dừng tính giờ do không thao tác quá 5 phút.")
        used_min = int(_used_seconds // 60) + _others_used_min

        pol = fetch_signed_policy()
        if resolver and pol:
            resolver.update_rules(pol.get("blocked_domains", []), block_doh=pol.get("doh_blocked", True), safesearch=pol.get("safesearch", True))

        closed_apps = scan_and_enforce(blocked_names=pol.get("blocked_apps", []), blocked_hashes=pol.get("blocked_hashes", []), notify=True, set_by=pol.get("set_by", "bố mẹ"))
        for ca in closed_apps:
            report_event("blocked_app", ca.get("name", "unknown"), 0)
        if not locked_now and get_idle_seconds() < 300:
            if int(_used_seconds) // 60 > int((_used_seconds - elapsed) // 60):
                report_event("app_start", get_foreground_app_name(), 60)

        # Ngân sách nhóm giải trí: bộ đếm riêng, hết giờ thì chỉ đóng app giải trí
        fg = get_foreground_app_name()
        if fg != prev_app:
            if prev_app not in ("", "unknown"):
                report_event("app_stop", prev_app, int(now_m - prev_since))
            prev_app, prev_since = fg, now_m
        if pol and fg.lower() in pol.get("entertainment_apps", []):
            if not locked_now and get_idle_seconds() < 300:
                _ent_seconds += elapsed
            limit = pol.get("entertainment_quota_min", 60) + pol.get("bonus_today_min", 0)
            if int(_ent_seconds // 60) + _others_ent_min >= limit:
                if scan_and_enforce(blocked_names=[fg], notify=False):
                    report_event("blocked_app", fg)
                    notify_child_warning("Hết giờ giải trí", f"Hôm nay em đã dùng hết giờ giải trí nên {fg} được đóng lại (luật {pol.get('set_by', 'bố mẹ')} đặt).")

        if pol:
            quota = current_quota_minutes(pol)
            if not service_only and not is_allowed_by_schedule(pol):
                if not _warned_schedule_lock:
                    _warned_schedule_lock = True
                    notify_child_warning("Child Care", "Đã đến giờ nghỉ theo lịch 7×48. Máy sẽ khóa lại.")
                print("[OGK-Agent] Đang ngoài khung giờ cho phép theo lịch 7×48.")
                lock_workstation()
            elif used_min >= quota:
                _warned_schedule_lock = False
                if _grace_started_at is None:
                    _grace_started_at = time.monotonic()
                    notify_child_warning("Child Care", "Đã hết giờ! Em có 60 giây ân hạn để lưu bài trước khi khóa máy.")
                elif time.monotonic() - _grace_started_at >= 60:
                    print("[OGK-Agent] Hết 60 giây ân hạn. Đang khóa máy.")
                    lock_workstation()
            else:
                _warned_schedule_lock = False
                _grace_started_at = None
                rem = quota - used_min
                if rem <= 10 and not _warned_10m:
                    _warned_10m = True
                    report_event("quota_warning", "con_10m")
                    notify_child_warning("Child Care", "Còn 10 phút nữa là hết giờ dùng máy hôm nay. Em nhớ lưu bài nhé!")
                if rem <= 5 and not _warned_5m:
                    _warned_5m = True
                    report_event("quota_warning", "con_5m")
                    notify_child_warning("Child Care", "Còn 5 phút nữa là hết giờ dùng máy hôm nay.")
                if rem <= 1 and not _warned_1m:
                    _warned_1m = True
                    report_event("quota_warning", "con_1m")
                    notify_child_warning("Child Care", "Còn 1 phút nữa là hết giờ dùng máy hôm nay!")

        try:
            r = _HTTP_SESSION.post(
                f"{SERVER_URL}/api/heartbeat",
                json={
                    "device_id": DEVICE_ID,
                    "used_today_min": int(_used_seconds // 60),
                    "entertainment_used_min": int(_ent_seconds // 60),
                    "policy_version": pol.get("policy_version", 1),
                    "monotonic_sec": int(now_m - _start_monotonic),
                },
                headers=auth_headers(),
                timeout=5,
            )
            if r.ok:
                hb_data = r.json()
                own = hb_data.get("own_used_min", 0)
                own_ent = hb_data.get("own_ent_min", 0)
                _used_seconds = max(_used_seconds, own * 60.0)
                _ent_seconds = max(_ent_seconds, own_ent * 60.0)
                _others_used_min = hb_data.get("others_used_min", 0)
                _others_ent_min = hb_data.get("others_ent_min", 0)
                for cmd in hb_data.get("commands", []):
                    handle_command(cmd)
        except Exception as e:
            print(f"[OGK-Agent] Ngoại tuyến khi gửi heartbeat: {e}")

        _save_state()
        time.sleep(interval)



# --- Windows Service (chạy dưới tài khoản LocalSystem) ---
try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    class OGKAgentService(win32serviceutil.ServiceFramework):
        _svc_name_ = "OGKParentalAgent"
        _svc_display_name_ = "Child Care (OGK Agent)"
        _svc_description_ = "Dịch vụ quản lý máy tính cho trẻ em minh bạch & đồng thuận."

        def __init__(self, args):
            super().__init__(args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self._running = True

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self._running = False
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self):
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            t = threading.Thread(target=main_loop, kwargs={"interval": 5, "service_only": True}, daemon=True)
            t.start()
            win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)

    _HAS_PYWIN32 = True
except ImportError:
    _HAS_PYWIN32 = False

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in ("--startup", "install", "start", "stop", "restart", "remove", "debug") and _HAS_PYWIN32:
        win32serviceutil.HandleCommandLine(OGKAgentService)
        if "install" in sys.argv:
            _subprocess.run(["sc", "failure", "OGKParentalAgent", "reset=", "86400",
                             "actions=", "restart/5000/restart/5000/restart/5000"], check=False)
    elif sys.argv[1:] == ["broker"]:
        main_loop(5, service_only=True)
    else:
        main_loop(5)

