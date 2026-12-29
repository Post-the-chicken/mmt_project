"""Cổng localhost trong service (SYSTEM): giữ token, khóa HMAC, cache, giờ đã dùng.
Tiến trình của trẻ chỉ gọi cổng này nên không cần bí mật nào."""
import json, os, secrets, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 47111
_commands, _lock = [], threading.Lock()

def push(cmd: dict):
    with _lock:
        if cmd.get("command") == "wipe_local_data":
            for p in (_sm.STATE_FILE, _sm.OFFLINE_EVENTS_FILE, _sm.LOCAL_CACHE):
                if os.path.exists(p):
                    os.remove(p)
        _commands.append(cmd)

def policy() -> dict:
    pol = dict(_sm.fetch_signed_policy() or {})
    if pol:
        cache = _sm.LOCAL_CACHE
        pol["stale"] = os.path.exists(cache) and time.time() - os.path.getmtime(cache) > 7 * 86400
    pol["server_url"] = _sm.SERVER_URL
    return {"policy": pol}

def heartbeat(body: dict) -> dict:
    today = _sm._trusted_now_vn().strftime("%Y-%m-%d")
    try:
        with open(_sm.STATE_FILE, encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    if st.get("date") != today:
        st = {"date": today}
    for key, src in (("own", "used_today_min"), ("ent", "entertainment_used_min")):
        st[key] = body[src] = max(st.get(key, 0), int(body.get(src, 0)))
    body["device_id"] = _sm.DEVICE_ID
    reply = {}
    try:
        r = _sm._HTTP_SESSION.post(f"{_sm.SERVER_URL}/api/heartbeat", json=body, headers=_sm.auth_headers(), timeout=4)
        if r.ok:
            reply = r.json()
            for c in reply.pop("commands", []):
                push(c)
            st["others"], st["others_ent"] = reply.get("others_used_min", 0), reply.get("others_ent_min", 0)
    except Exception:
        pass
    with open(_sm.STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(st, f)
    reply.update(own_used_min=max(st["own"], reply.get("own_used_min", 0)), own_ent_min=max(st["ent"], reply.get("own_ent_min", 0)),
                 others_used_min=st.get("others", 0), others_ent_min=st.get("others_ent", 0), commands=[])
    return reply

class _Handler(BaseHTTPRequestHandler):
    def _send(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _denied(self):
        if secrets.compare_digest(self.headers.get("X-OGK-Local", ""), _token):
            return False
        self.send_error(401)
        return True

    def do_GET(self):
        if self._denied():
            return
        if self.path == "/commands":
            with _lock:
                out, _commands[:] = list(_commands), []
            self._send({"commands": out})
        elif self.path.endswith("/policy"):
            self._send(policy())
        else:
            self.send_error(404)

    def do_POST(self):
        if self._denied():
            return
        # Chỉ nhận JSON: trang web bất kỳ không gọi chéo tới localhost được
        if self.headers.get("Content-Type") != "application/json":
            return self.send_error(415)
        body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 4096)) or b"{}")
        if self.path == "/api/heartbeat":
            self._send(heartbeat(body))
        elif self.path == "/api/events":
            body.update(child_id=_sm.CHILD_ID, device_id=_sm.DEVICE_ID)
            _sm._ensure_event_worker()
            _sm._EVENT_QUEUE.put(body)
            self._send({"ok": True})
        else:
            self.send_error(404)

    def log_message(self, *a):
        pass

def start(sm, port=PORT):
    global _sm, _token
    _sm, _token = sm, secrets.token_urlsafe(24)
    os.makedirs(sm.BLOCK_DIR, exist_ok=True)
    with open(os.path.join(sm.BLOCK_DIR, "local.token"), "w") as f:
        f.write(_token)
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
