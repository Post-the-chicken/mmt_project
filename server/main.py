import os
import json
import re
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import Base, SessionLocal, engine, get_db, migrate
from models import AuditLog, Child, ChildRequest, Device, EnrollmentCode, EventLog, Parent, PolicyRule, SessionToken
from security import (
    check_ip_rate_limit,
    create_token,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    extract_sld,
    generate_enrollment_code,
    generate_totp_secret,
    get_totp_uri,
    hash_password,
    hash_token,
    make_access_token,
    read_access_token,
    sign_policy,
    utcnow,
    validate_password,
    verify_password,
    verify_totp,
    vn_today_str,
)

Base.metadata.create_all(bind=engine)
migrate()

ENTERTAINMENT_APPS = ["robloxplayerbeta.exe", "minecraft.exe", "minecraftlauncher.exe", "steam.exe",
                      "epicgameslauncher.exe", "leagueclient.exe", "valorant.exe", "garena.exe", "vlc.exe"]
EVENT_TYPES = {"app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
               "quota_warning", "locked", "unlock_request", "override_granted"}

app = FastAPI(title="Child Care ", version="5.0.0")

# NT6: Danh sách miễn chặn thống nhất giữa server và agent (bao gồm dịch vụ cứu hộ & giáo dục)
ALWAYS_ALLOW = [
    "111.gov.vn",
    "tongdai111.vn",
    "chinhphu.vn",
    "moet.gov.vn",
    "olm.vn",
    "khanacademy.org",
    "wikipedia.org",
    "hocmai.vn",
    "vio.edu.vn",
    "police.gov.vn",
    "bocongan.gov.vn",
    "moh.gov.vn",
    "113.gov.vn",
    "114.gov.vn",
    "115.gov.vn",
]

# F2: 6 nhóm lọc web chuẩn (đã bỏ hoàn toàn exampleadultsite.com và tên sinh tự động vô nghĩa)
FILTER_GROUPS: Dict[str, List[str]] = {
    "Mạng xã hội": [
        "facebook.com", "instagram.com", "tiktok.com", "twitter.com", "x.com",
        "snapchat.com", "reddit.com", "threads.net", "pinterest.com", "tumblr.com",
        "discord.com", "telegram.org", "vk.com", "weibo.com", "line.me",
        "kakaotalk.com", "whatsapp.com", "messenger.com", "linkedin.com", "quora.com",
        "mastodon.social", "bsky.app", "ask.fm", "tagged.com", "hi5.com",
        "meetup.com", "nextdoor.com", "myspace.com", "badoo.com", "tinder.com",
        "bumble.com", "hinge.co", "okcupid.com", "omegle.com", "chatroulette.com",
    ],
    "Trò chơi trực tuyến": [
        "roblox.com", "steampowered.com", "epicgames.com", "garena.vn", "miniclip.com",
        "poki.com", "crazygames.com", "y8.com", "friv.com", "kizi.com",
        "itch.io", "twitch.tv", "leagueoflegends.com", "valorant.com", "riotgames.com",
        "blizzard.com", "battle.net", "ea.com", "ubisoft.com", "playstation.com",
        "xbox.com", "nintendo.com", "minecraft.net", "mojang.com", "supercell.com",
        "brawlstars.com", "clashroyale.com", "clashofclans.com", "pubg.com", "freefire.com",
        "genshin.hoyoverse.com", "hoyolab.com", "nexusmods.com", "curseforge.com", "faceit.com",
    ],
    "Video & Giải trí": [
        "youtube.com", "netflix.com", "vimeo.com", "dailymotion.com", "bilibili.com",
        "iq.com", "wetv.vip", "fptplay.vn", "vieon.vn", "disneyplus.com",
        "hulu.com", "max.com", "primevideo.com", "appletv.com", "paramountplus.com",
        "peacocktv.com", "crunchyroll.com", "funimation.com", "nicovideo.jp", "youku.com",
        "tudou.com", "tiktokcdn.com", "spotify.com", "soundcloud.com", "zingmp3.vn",
        "nhaccuatui.com", "deezer.com", "pandora.com", "kick.com", "rumble.com",
        "odysee.com", "bitchute.com", "plex.tv", "tubi.tv", "pluto.tv",
    ],
    "Cờ bạc & Cá cược": [
        "internetbadguys.com", "bet-test.example.test", "casino-test.example.test",
        "poker-test.example.test", "lottery-test.example.test", "wager-test.example.test",
        "roulette-test.example.test", "blackjack-test.example.test", "slots-test.example.test",
        "sportsbook-test.example.test", "odds-test.example.test", "jackpot-test.example.test",
    ],
    "Không phù hợp lứa tuổi": [
        "violence-test.example.test", "weapon-test.example.test", "gore-test.example.test",
        "fight-test.example.test", "blood-test.example.test", "ammo-test.example.test",
        "gun-test.example.test", "knife-test.example.test", "explosive-test.example.test",
        "brutal-test.example.test", "extremism-test.example.test", "harm-test.example.test",
        "shock1.example.test", "shock2.example.test",
    ],
    "DoH & Vượt rào": [
        "dns.google", "cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com",
        "mozilla.cloudflare-dns.com", "dns.adguard.com", "dns.nextdns.io",
        "1dot1dot1dot1.cloudflare-dns.com", "doh.cleanbrowsing.org", "dns.sb",
        "dns.controld.com", "doh.libredns.gr", "doh.ffmuc.net", "dns.mullvad.net",
        "dns.switch.ch", "dnsforge.de", "doh.dns.sb", "dns.alidns.com",
        "doh.pub", "dns.yandex.net", "dns.bebasid.com", "doh.applied-privacy.net",
        "nordvpn.com", "expressvpn.com", "protonvpn.com", "surfshark.com",
        "windscribe.com", "mullvad.net", "cyberghostvpn.com", "hotspotshield.com",
        "tunnelbear.com", "hidemyass.com", "psiphon.ca", "torproject.org", "ultrasurf.us",
    ],
    "Giáo dục": [
        "olm.vn", "khanacademy.org", "wikipedia.org", "hocmai.vn", "vio.edu.vn",
        "moet.gov.vn", "coursera.org", "edx.org", "duolingo.com", "quizlet.com",
        "britannica.com", "nationalgeographic.com", "nasa.gov", "scratch.mit.edu", "code.org", "vuihoc.vn", "loigiaihay.com", "vietjack.com", "tech12h.com", "mit.edu", "stanford.edu", "brilliant.org", "codecademy.com", "w3schools.com", "freecodecamp.org", "geogebra.org", "desmos.com", "phet.colorado.edu", "ted.com", "openstax.org", "dictionary.cambridge.org", "oxfordlearnersdictionaries.com", "merriam-webster.com", "vdict.com", "tratu.soha.vn", "hus.vnu.edu.vn", "hcmus.edu.vn", "hust.edu.vn", "vnu.edu.vn", "hcmue.edu.vn", "nxbgd.vn", "thuvienhoclieu.com", "vnexpress.net", "tuoitre.vn", "thanhnien.vn", "nhandan.vn", "vtv.vn", "vov.vn", "starfall.com", "abcya.com", "pbskids.org", "bbc.co.uk", "kids.nationalgeographic.com", "timeforkids.com", "commonsense.org", "turtlediary.com", "mathsisfun.com", "ixl.com",
    ],
    "Chưa phân loại": [
        "unknown-site-1.example.test", "unknown-site-2.example.test", "misc-blog.example.test",
        "new-forum.example.test", "unclassified.example.test",
    ],
}

def _default_schedule_7x48() -> List[List[int]]:
    sched = []
    for day in range(7):
        row = []
        for slot in range(48):
            hour = slot * 0.5
            if day < 5:
                row.append(1 if 7.0 <= hour < 21.5 else 0)
            else:
                row.append(1 if 7.5 <= hour < 22.0 else 0)
        sched.append(row)
    return sched

class ConnectionManager:
    def __init__(self):
        self.active: Dict[str, List[WebSocket]] = {}

    async def connect(self, device_uid: str, ws: WebSocket):
        await ws.accept()
        self.active.setdefault(device_uid, []).append(ws)

    def disconnect(self, device_uid: str, ws: WebSocket):
        if device_uid in self.active and ws in self.active[device_uid]:
            self.active[device_uid].remove(ws)

    async def send_command(self, device_uid: str, payload: dict) -> int:
        sent = 0
        for ws in list(self.active.get(device_uid, [])):
            try:
                await ws.send_json(payload)
                sent += 1
            except Exception:
                self.disconnect(device_uid, ws)
        return sent

ws_manager = ConnectionManager()
pending_commands: Dict[str, List[dict]] = defaultdict(list)

async def _broadcast_command_to_child(child_id: int, cmd: dict, db: Session) -> int:
    devs = db.query(Device).filter(Device.child_id == child_id).all()
    uids = [d.device_uid for d in devs] if devs else [f"device-{child_id}"]
    ws_sent = 0
    for uid in uids:
        pending_commands[uid].append(cmd)
        ws_sent += await ws_manager.send_command(uid, cmd)
    return ws_sent

# --- RBAC & Session Helpers ---
def issue_session_token(db: Session, role: str, user_id: int, hours: int = 12) -> str:
    raw = create_token("sess")
    st = SessionToken(
        token_hash=hash_token(raw),
        role=role,
        user_id=user_id,
        expires_at=utcnow() + timedelta(hours=hours),
    )
    db.add(st)
    db.commit()
    return raw

def _cookie_name(request: Request) -> str:
    return "ogk_child_session" if request.headers.get("X-OGK-Role") == "child" else "ogk_session"

def get_current_session(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> SessionToken:
    raw_token = None
    using_cookie = False
    if authorization and authorization.startswith("Bearer "):
        raw_token = authorization.split(" ", 1)[1].strip()
    elif request.cookies.get(_cookie_name(request)):
        raw_token = request.cookies.get(_cookie_name(request))
        using_cookie = True
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            csrf_cookie = request.cookies.get("ogk_csrf", "")
            csrf_header = request.headers.get("X-CSRF-Token", "")
            if not csrf_cookie or csrf_cookie != csrf_header:
                raise HTTPException(status_code=403, detail="CSRF token không hợp lệ hoặc bị thiếu.")
    if not raw_token:
        raise HTTPException(status_code=401, detail="Thiếu token xác thực (Authorization: Bearer ... hoặc cookie ogk_session).")
    th = hash_token(raw_token)
    st = db.query(SessionToken).filter(SessionToken.token_hash == th).first()
    if not st:
        raise HTTPException(status_code=401, detail="Token không hợp lệ hoặc đã đăng xuất.")
    exp = st.expires_at if st.expires_at.tzinfo else st.expires_at.replace(tzinfo=timezone.utc)
    if utcnow() > exp:
        db.delete(st)
        db.commit()
        raise HTTPException(status_code=401, detail="Phiên đăng nhập đã hết hạn.")
    return st


def require_device_token(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> Device:
    """Chỉ chấp nhận device_token hợp lệ và trả về đúng Device (ràng buộc child_id & device_uid)."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Thiếu device token (Authorization: Bearer <device_token>).")
    raw_token = authorization.split(" ", 1)[1].strip()
    pk = read_access_token(raw_token)
    dev = db.get(Device, pk) if pk else None
    if not dev:
        raise HTTPException(status_code=401, detail="Device token không hợp lệ, đã hết hạn hoặc đã thu hồi.")
    return dev

@app.post("/api/auth/logout")
def logout(
    request: Request,
    response: Response,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    raw_token = None
    if authorization and authorization.startswith("Bearer "):
        raw_token = authorization.split(" ", 1)[1].strip()
    elif request.cookies.get(_cookie_name(request)):
        raw_token = request.cookies.get(_cookie_name(request))
    if raw_token:
        th = hash_token(raw_token)
        db.query(SessionToken).filter(SessionToken.token_hash == th).delete()
        db.commit()
    response.delete_cookie(_cookie_name(request))
    return {"ok": True}

def require_parent(st: SessionToken = Depends(get_current_session)) -> SessionToken:
    if st.role != "parent":
        raise HTTPException(status_code=403, detail="Chỉ phụ huynh mới có quyền thực hiện thao tác này.")
    return st

def assert_can_access_child(child_id: int, st: SessionToken, db: Session) -> Child:
    c = db.query(Child).filter(Child.id == child_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Không tìm thấy trẻ.")
    if st.role == "child" and st.user_id != child_id:
        raise HTTPException(status_code=403, detail="Bạn không có quyền truy cập dữ liệu của trẻ khác.")
    if st.role == "parent" and c.parent_id != st.user_id:
        raise HTTPException(status_code=403, detail="Trẻ này chưa liên kết với tài khoản phụ huynh của bạn.")
    return c

def check_rate_limit(request: Request, max_calls: int = 20, window_sec: int = 60):
    ip = request.client.host if request.client else "127.0.0.1"
    if not check_ip_rate_limit(ip, limit=max_calls, window_seconds=window_sec):
        raise HTTPException(
            status_code=429,
            detail="Quá nhiều yêu cầu từ địa chỉ IP này. Vui lòng thử lại sau 1 phút.",
        )

def check_account_lock(account):
    if account.locked_until:
        lu = account.locked_until if account.locked_until.tzinfo else account.locked_until.replace(tzinfo=timezone.utc)
        if utcnow() < lu:
            mins_left = int((lu - utcnow()).total_seconds() // 60) + 1
            raise HTTPException(
                status_code=423,
                detail=f"Tài khoản đang bị khóa tạm do nhập sai nhiều lần. Thử lại sau {mins_left} phút.",
            )
        account.failed_attempts = 0
        account.locked_until = None

def record_failed_login(account, db: Session):
    account.failed_attempts = (account.failed_attempts or 0) + 1
    if account.failed_attempts >= 5:
        account.locked_until = utcnow() + timedelta(minutes=15)
        db.commit()
        raise HTTPException(
            status_code=423,
            detail="Bạn đã nhập sai 5 lần liên tiếp. Tài khoản bị khóa tạm 15 phút.",
        )
    db.commit()

def _ensure_daily_reset(c: Child, db: Session):
    """Đặt lại thời gian đã dùng theo ngày giờ Việt Nam (UTC+7)."""
    today_vn = vn_today_str()
    if c.last_reset_date != today_vn:
        c.used_today_min = 0
        c.entertainment_used_min = 0
        c.bonus_today_min = 0
        c.last_reset_date = today_vn
        db.commit()

def _purge_old_events(db: Session, days: int = 90) -> int:
    cutoff = utcnow() - timedelta(days=days)
    deleted = db.query(EventLog).filter(EventLog.ts < cutoff).delete()
    deleted += db.query(AuditLog).filter(AuditLog.ts < cutoff).delete()
    deleted += db.query(ChildRequest).filter(ChildRequest.created_at < cutoff).delete()
    if deleted:
        db.commit()
    return deleted

def _norm(s: str) -> str:
    return s.strip().lower()

def _build_signed_policy(c: Child, db: Session) -> dict:
    rules = db.query(PolicyRule).filter(PolicyRule.child_id == c.id).all()
    blocked_domains = [r.target for r in rules if r.category == "domain" and not r.allowed]
    blocked_apps = [r.target for r in rules if r.category == "app" and not r.allowed]
    blocked_hashes = [r.sha256_hash for r in rules if r.category == "app" and not r.allowed and r.sha256_hash]
    schedule = json.loads(c.schedule_json) if c.schedule_json else _default_schedule_7x48()
    policy_payload = {
        "child_id": c.id,
        "child_name": c.name,
        "set_by": (db.get(Parent, c.parent_id).full_name if c.parent_id else "gia đình"),
        "age_group": c.age_group or "6-11",
        "policy_version": c.policy_version,
        "daily_quota_min": c.daily_quota_min,
        "weekend_quota_min": c.weekend_quota_min,
        "entertainment_quota_min": c.entertainment_quota_min,
        "bonus_today_min": c.bonus_today_min or 0,
        "schedule_7x48": schedule,
        "always_allow": ALWAYS_ALLOW,
        "blocked_domains": blocked_domains,
        "blocked_apps": blocked_apps,
        "entertainment_apps": sorted(set(ENTERTAINMENT_APPS) | {r.target for r in rules if r.category == "app" and r.group_name in ("Trò chơi", "Giải trí")}),
        "blocked_hashes": blocked_hashes,
        "doh_blocked": True,
        "safesearch": True,
        "server_date_vn": vn_today_str(),
        "server_time_vn": utcnow().astimezone(timezone(timedelta(hours=7))).isoformat(),
    }
    return {"policy": policy_payload, "signature": sign_policy(policy_payload)}

def _server_event(db: Session, c: Child, ev_type: str, subject: str):
    db.add(EventLog(ts=utcnow(), device_id="server", child_id=c.id, type=ev_type, subject=subject[:40], policy_id=c.policy_version))

# --- Schemas ---
class AuthIn(BaseModel):
    username: str
    password: str
    totp_code: Optional[str] = None

class TotpVerifyIn(BaseModel):
    code: str

class LinkCodeIn(BaseModel):
    code: str

class RuleCreateIn(BaseModel):
    category: str = "domain"  # domain | app
    target: str
    group_name: str = "Tùy chỉnh"
    allowed: bool = False
    sha256_hash: str = ""

class GroupBlockIn(BaseModel):
    group_name: str
    allowed: bool = False

class ChildRequestCreate(BaseModel):
    type: str = "more_time"
    minutes: int = 15
    reason: str
    domain: str = ""

class RequestDecision(BaseModel):
    status: str
    parent_note: str = ""

class RemoteCommandCreate(BaseModel):
    child_id: int
    command: str

class RuleToggle(BaseModel):
    allowed: bool

class QuotaUpdateIn(BaseModel):
    daily_quota_min: Optional[int] = None
    weekend_quota_min: Optional[int] = None
    entertainment_quota_min: Optional[int] = None

class HeartbeatIn(BaseModel):
    device_id: str
    used_today_min: int = 0
    entertainment_used_min: int = 0
    policy_version: int = 1
    monotonic_sec: int = 0

class EventIn(BaseModel):
    ts: Optional[datetime] = None
    idempotency_key: Optional[str] = None
    device_id: str
    child_id: int
    type: str
    subject: str
    duration_sec: int = 0
    policy_id: int = 1

def _purge_loop():
    while True:
        time.sleep(24 * 3600)
        db = SessionLocal()
        try:
            _purge_old_events(db, 90)
        finally:
            db.close()

@app.on_event("startup")
def on_startup():
    threading.Thread(target=_purge_loop, daemon=True).start()
    db = SessionLocal()
    try:
        _purge_old_events(db, 90)
    finally:
        db.close()

@app.get("/blocked", response_class=HTMLResponse)
def blocked_page(domain: str = "trang web này", reason: str = "Thuộc danh sách hạn chế của gia đình"):
    """NT4: Trang giải thích thân thiện khi DNS chặn một tên miền."""
    import html
    d_esc = html.escape(domain)
    r_esc = html.escape(reason)
    return f"""<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><title>Trang đã được chặn</title></head>
    <body style="font-family:sans-serif;background:#eef7f3;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0">
      <div style="background:#fff;padding:32px;border-radius:20px;max-width:440px;text-align:center;box-shadow:0 8px 24px rgba(0,0,0,.08)">
        <h2 style="color:#1b4d3e">Trang web tạm thời bị chặn</h2>
        <p><b>{d_esc}</b></p>
        <p style="color:#555;font-size:14px">Lý do: {r_esc}</p>
        <p style="color:#777;font-size:13px">Nếu em cần dùng trang này để học tập, hãy mở Góc của Trẻ để gửi yêu cầu cho bố mẹ nhé.</p>
      </div>
    </body></html>"""

@app.get("/api/health")
def health():
    return {"status": "ok", "ts": utcnow().isoformat(), "vn_date": vn_today_str(), "always_allow": ALWAYS_ALLOW}

@app.get("/api/filter-groups")
def get_filter_groups():
    return {
        "groups": [{"name": k, "count": len(v), "domains": v} for k, v in FILTER_GROUPS.items()],
        "total_entries": sum(len(v) for v in FILTER_GROUPS.values()),
        "always_allow": ALWAYS_ALLOW,
    }

# --- AUTH: PHỤ HUYNH ---
@app.post("/api/auth/parent/register")
def parent_register(payload: AuthIn, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(request)
    u = _norm(payload.username)
    if len(u) < 3:
        raise HTTPException(status_code=400, detail="Tên tài khoản tối thiểu 3 ký tự.")
    try:
        validate_password(payload.password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if db.query(Parent).filter(Parent.username == u).first():
        raise HTTPException(status_code=400, detail="Tên tài khoản phụ huynh đã tồn tại.")
    p = Parent(username=u, full_name=payload.username.strip(), password_hash=hash_password(payload.password))
    db.add(p)
    db.commit()
    db.refresh(p)
    token = issue_session_token(db, "parent", p.id)
    return {"ok": True, "parent_id": p.id, "username": p.username, "totp_enabled": False, "session_token": token}

@app.post("/api/auth/parent/login")
def parent_login(payload: AuthIn, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(request)
    u = _norm(payload.username)
    p = db.query(Parent).filter(Parent.username == u).first()
    if not p:
        raise HTTPException(status_code=401, detail="Sai tên tài khoản hoặc mật khẩu.")
    check_account_lock(p)
    if not verify_password(payload.password, p.password_hash):
        record_failed_login(p, db)
        raise HTTPException(status_code=401, detail=f"Sai mật khẩu ({p.failed_attempts}/5 lần trước khi khóa 15 phút).")
    if p.totp_enabled:
        if not payload.totp_code:
            raise HTTPException(status_code=401, detail="Tài khoản đã bật 2FA. Vui lòng nhập mã OTP 6 số.")
        raw_secret = decrypt_aes_gcm(p.totp_secret)
        if not verify_totp(raw_secret, payload.totp_code):
            record_failed_login(p, db)
            raise HTTPException(status_code=401, detail="Mã TOTP 2FA không đúng.")
    p.failed_attempts = 0
    p.locked_until = None
    db.commit()
    token = issue_session_token(db, "parent", p.id)
    return {"ok": True, "parent_id": p.id, "username": p.username, "totp_enabled": bool(p.totp_enabled), "session_token": token}

@app.post("/api/auth/parent/2fa/setup")
def parent_2fa_setup(st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    p = db.query(Parent).filter(Parent.id == st.user_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Không tìm thấy phụ huynh.")
    secret = generate_totp_secret()
    p.totp_secret = encrypt_aes_gcm(secret)
    p.totp_enabled = False
    db.commit()
    return {"ok": True, "secret": secret, "otpauth_uri": get_totp_uri(secret, p.username)}

@app.post("/api/auth/parent/2fa/enable")
def parent_2fa_enable(body: TotpVerifyIn, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    p = db.query(Parent).filter(Parent.id == st.user_id).first()
    if not p or not p.totp_secret:
        raise HTTPException(status_code=400, detail="Chưa khởi tạo mã 2FA.")
    raw_secret = decrypt_aes_gcm(p.totp_secret)
    if not verify_totp(raw_secret, body.code):
        raise HTTPException(status_code=400, detail="Mã OTP 6 số không đúng.")
    p.totp_enabled = True
    db.commit()
    return {"ok": True, "totp_enabled": True}

# --- AUTH: TRẺ EM ---
@app.post("/api/auth/child/register")
def child_register(payload: AuthIn, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(request)
    u = _norm(payload.username)
    if len(u) < 3:
        raise HTTPException(status_code=400, detail="Tên tài khoản tối thiểu 3 ký tự.")
    try:
        validate_password(payload.password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if db.query(Child).filter(Child.username == u).first():
        raise HTTPException(status_code=400, detail="Tên tài khoản trẻ đã tồn tại.")
    c = Child(
        username=u,
        name=payload.username.strip(),
        password_hash=hash_password(payload.password),
        parent_id=None,
        last_reset_date=vn_today_str(),
        schedule_json=json.dumps(_default_schedule_7x48()),
    )
    db.add(c)
    db.flush()
    dev_token = create_token("dev")
    db.add(Device(
        device_uid=f"device-{c.id}",
        child_id=c.id,
        name=f"Máy của {c.name}",
        access_token_hash=hash_token(dev_token),
    ))
    # Chính sách mặc định cho nhóm tuổi 6-11
    for grp in ("Mạng xã hội", "DoH & Vượt rào", "Cờ bạc & Cá cược", "Không phù hợp lứa tuổi"):
        for dom in FILTER_GROUPS.get(grp, []):
            if dom not in ALWAYS_ALLOW:
                db.add(PolicyRule(child_id=c.id, category="domain", target=dom, group_name=grp, allowed=False))
    db.commit()
    db.refresh(c)
    sess_token = issue_session_token(db, "child", c.id)
    return {"ok": True, "child_id": c.id, "username": c.username, "parent_id": None, "session_token": sess_token}

@app.post("/api/auth/child/login")
def child_login(payload: AuthIn, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(request)
    u = _norm(payload.username)
    c = db.query(Child).filter(Child.username == u).first()
    if not c:
        raise HTTPException(status_code=401, detail="Sai tên tài khoản hoặc mật khẩu.")
    check_account_lock(c)
    if not verify_password(payload.password, c.password_hash):
        record_failed_login(c, db)
        raise HTTPException(status_code=401, detail=f"Sai mật khẩu ({c.failed_attempts}/5 lần trước khi khóa 15 phút).")
    c.failed_attempts = 0
    c.locked_until = None
    db.commit()
    parent_name = None
    if c.parent_id:
        p = db.query(Parent).filter(Parent.id == c.parent_id).first()
        parent_name = p.username if p else None
    sess_token = issue_session_token(db, "child", c.id)
    return {
        "ok": True,
        "child_id": c.id,
        "username": c.username,
        "parent_id": c.parent_id,
        "parent_username": parent_name,
        "session_token": sess_token,
    }

# --- GHÉP ĐÔI BẰNG MÃ NGẪU NHIÊN ---
@app.post("/api/parent/generate-code")
def create_link_code(child_id: Optional[int] = None, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    if child_id is not None:
        assert_can_access_child(child_id, st, db)
    code = generate_enrollment_code(8)
    expires_at = utcnow() + timedelta(minutes=10)
    db.add(EnrollmentCode(code=code, parent_id=st.user_id, expires_at=expires_at, used=False, child_id=child_id))
    db.commit()
    return {"ok": True, "code": code, "expires_at": expires_at.isoformat()}

@app.post("/api/child/link-parent")
def child_link_parent(payload: LinkCodeIn, request: Request, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    if st.role != "child":
        raise HTTPException(status_code=403, detail="Chỉ tài khoản trẻ mới dùng mã ghép đôi.")
    code_str = payload.code.strip().upper()
    row = db.query(EnrollmentCode).filter(EnrollmentCode.code == code_str, EnrollmentCode.used == False).first()
    if not row:
        raise HTTPException(status_code=404, detail="Mã không tồn tại hoặc đã được sử dụng.")
    exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    if utcnow() > exp:
        raise HTTPException(status_code=400, detail="Mã đã hết hạn. Nhờ bố mẹ tạo mã mới nhé!")
    child = db.query(Child).filter(Child.id == st.user_id).first()
    if child.parent_id is not None:
        raise HTTPException(status_code=400, detail="Tài khoản trẻ đã liên kết với một phụ huynh, không thể ghi đè.")
    parent = db.query(Parent).filter(Parent.id == row.parent_id).first()
    child.parent_id = row.parent_id
    row.used = True
    ip = request.client.host if request.client else "127.0.0.1"
    db.add(AuditLog(actor=child.username, action=f"Đã ghép đôi với phụ huynh '{parent.username}'.", ip_address=ip, child_id=child.id))
    db.commit()
    return {"ok": True, "parent_id": parent.id, "parent_username": parent.username, "device_uid": f"device-{child.id}"}

# --- PHỤ HUYNH: DANH SÁCH TRẺ ---
@app.get("/api/parent/children")
def list_parent_children(st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    rows = db.query(Child).filter(Child.parent_id == st.user_id).order_by(Child.id.asc()).all()
    return [
        {
            "id": c.id,
            "username": c.username,
            "name": c.name,
            "pending_requests": db.query(ChildRequest).filter(ChildRequest.child_id == c.id, ChildRequest.status == "pending").count(),
        }
        for c in rows
    ]

# --- CHÍNH SÁCH CÓ CHỮ KÝ HMAC (F4) ---
@app.get("/api/child/{child_id}/policy")
def get_signed_policy(child_id: int, dev: Device = Depends(require_device_token), db: Session = Depends(get_db)):
    if dev.child_id != child_id:
        raise HTTPException(status_code=403, detail="Device token không thuộc trẻ này.")
    c = db.query(Child).filter(Child.id == child_id).first()
    if not c:
        raise HTTPException(status_code=404, detail="Không tìm thấy trẻ.")
    _ensure_daily_reset(c, db)
    return _build_signed_policy(c, db)


def _issue_pair(dev: Device, db: Session) -> dict:
    refresh = create_token("ref")
    dev.refresh_hash = hash_token(refresh)
    db.commit()
    return {"ok": True, "child_id": dev.child_id, "device_id": dev.device_uid, "device_uid": dev.device_uid,
            "device_token": make_access_token(dev.id), "refresh_token": refresh, "expires_in_sec": 900}

@app.post("/api/child/{child_id}/device-token")
def rotate_device_token(child_id: int, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    dev = db.query(Device).filter(Device.child_id == c.id).first()
    if not dev:
        dev = Device(device_uid=f"device-{c.id}", child_id=c.id, name=f"Máy của {c.name}")
        db.add(dev)
        db.flush()
    db.add(AuditLog(actor="Phụ huynh", action="Cấp lại token thiết bị.", old_value="token cũ", new_value="token mới", child_id=c.id))
    return _issue_pair(dev, db)

class EnrollIn(BaseModel):
    code: str
    fingerprint: str

@app.post("/api/enroll")
def enroll(payload: EnrollIn, request: Request, db: Session = Depends(get_db)):
    check_rate_limit(request)
    row = db.query(EnrollmentCode).filter(EnrollmentCode.code == payload.code.strip().upper(), EnrollmentCode.used == False).first()
    exp = row and (row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc))
    if not row or not row.child_id or utcnow() > exp:
        raise HTTPException(status_code=400, detail="Mã ghép máy sai, đã dùng hoặc hết hạn.")
    c = db.get(Child, row.child_id)
    if not c or c.parent_id != row.parent_id:
        raise HTTPException(status_code=403, detail="Trẻ không thuộc phụ huynh này.")
    row.used = True
    dev = Device(device_uid=f"device-{c.id}-{os.urandom(3).hex()}", child_id=c.id, name=f"Máy của {c.name}", fingerprint=payload.fingerprint[:64])
    db.add(dev)
    db.flush()
    db.add(AuditLog(actor="Phụ huynh", action=f"Ghép máy {dev.device_uid} bằng mã.", new_value=dev.device_uid, child_id=c.id,
                    ip_address=request.client.host if request.client else ""))
    return _issue_pair(dev, db)

@app.delete("/api/child/{child_id}/devices/{device_uid}")
def revoke_device(child_id: int, device_uid: str, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    dev = db.query(Device).filter(Device.child_id == c.id, Device.device_uid == device_uid).first()
    if not dev:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
    db.delete(dev)
    db.add(AuditLog(actor="Phụ huynh", action=f"Gỡ và thu hồi thiết bị {device_uid}.", old_value=device_uid, new_value="đã thu hồi", child_id=c.id))
    db.commit()
    return {"ok": True}

# --- TỔNG QUAN THEO TỪNG TRẺ ---
@app.get("/api/child/{child_id}/overview")
def get_child_overview(child_id: int, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    _ensure_daily_reset(c, db)
    parent_name = None
    parent_2fa = False
    if c.parent_id:
        p = db.query(Parent).filter(Parent.id == c.parent_id).first()
        if p:
            parent_name = p.username
            parent_2fa = bool(p.totp_enabled)
    pending_count = db.query(ChildRequest).filter(ChildRequest.child_id == c.id, ChildRequest.status == "pending").count()
    now = utcnow()
    weekly_minutes = [0] * 7
    events = db.query(EventLog).filter(EventLog.child_id == c.id, EventLog.ts >= now - timedelta(days=6), EventLog.type == "app_start").all()
    for e in events:
        if e.ts:
            ets = e.ts if e.ts.tzinfo else e.ts.replace(tzinfo=timezone.utc)
            vn = timezone(timedelta(hours=7))
            delta_days = (now.astimezone(vn).date() - ets.astimezone(vn).date()).days
            if 0 <= delta_days < 7:
                weekly_minutes[6 - delta_days] += max(e.duration_sec // 60, 0)
    if weekly_minutes[6] == 0 and c.used_today_min > 0:
        weekly_minutes[6] = c.used_today_min

    from datetime import datetime as _dt
    _now_vn = _dt.now(timezone(timedelta(hours=7)))
    _base_today = c.weekend_quota_min if _now_vn.weekday() >= 5 else c.daily_quota_min
    total_daily_today = _base_today + (c.bonus_today_min or 0)
    total_ent_today = c.entertainment_quota_min + (c.bonus_today_min or 0)
    return {
        "child": {
            "id": c.id,
            "username": c.username,
            "name": c.name,
            "parent_id": c.parent_id,
            "parent_username": parent_name,
            "parent_2fa": parent_2fa,
            "daily_quota_min": c.daily_quota_min,
            "weekend_quota_min": c.weekend_quota_min,
            "bonus_today_min": c.bonus_today_min or 0,
            "effective_daily_quota_min": total_daily_today,
            "used_today_min": c.used_today_min,
            "entertainment_quota_min": c.entertainment_quota_min,
            "effective_entertainment_quota_min": total_ent_today,
            "entertainment_used_min": c.entertainment_used_min,
        },
        "pending_requests": pending_count,
        "weekly_minutes": weekly_minutes,
        "always_allow": ALWAYS_ALLOW,
    }

# --- QUY TẮC CHẶN (PolicyRule CRUD) ---
@app.get("/api/child/{child_id}/rules")
def list_rules(child_id: int, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    assert_can_access_child(child_id, st, db)
    rows = db.query(PolicyRule).filter(PolicyRule.child_id == child_id).order_by(PolicyRule.id.desc()).all()
    return [
        {
            "id": r.id,
            "category": r.category,
            "target": r.target,
            "group_name": r.group_name,
            "allowed": r.allowed,
            "sha256_hash": r.sha256_hash,
        }
        for r in rows
    ]

@app.post("/api/child/{child_id}/rules")
def create_rule(child_id: int, payload: RuleCreateIn, request: Request, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    target = payload.target.strip().lower()
    if not target:
        raise HTTPException(status_code=400, detail="Mục tiêu chặn không được để trống.")
    if payload.category == "domain":
        target = extract_sld(target)
        if target in ALWAYS_ALLOW:
            raise HTTPException(status_code=400, detail=f"'{target}' nằm trong danh sách miễn chặn vĩnh viễn (NT6).")
    existing = db.query(PolicyRule).filter(PolicyRule.child_id == c.id, PolicyRule.category == payload.category, PolicyRule.target == target).first()
    old_rule = "chưa có" if not existing else ("cho phép" if existing.allowed else "chặn")
    if existing:
        existing.allowed = payload.allowed
        existing.sha256_hash = payload.sha256_hash.strip().lower()
        rule = existing
    else:
        rule = PolicyRule(
            child_id=c.id,
            category=payload.category,
            target=target,
            group_name=payload.group_name,
            allowed=payload.allowed,
            sha256_hash=payload.sha256_hash.strip().lower(),
        )
        db.add(rule)
    c.policy_version += 1
    ip = request.client.host if request.client else "127.0.0.1"
    db.add(AuditLog(actor="Phụ huynh", action=f"Thêm quy tắc {'cho phép' if payload.allowed else 'chặn'} '{target}' ({payload.category})", old_value=old_rule, new_value="cho phép" if payload.allowed else "chặn", ip_address=ip, child_id=c.id))
    db.commit()
    db.refresh(rule)
    return {"ok": True, "id": rule.id, "target": rule.target}

@app.post("/api/child/{child_id}/rules/group")
def apply_filter_group(child_id: int, payload: GroupBlockIn, request: Request, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    domains = FILTER_GROUPS.get(payload.group_name)
    if not domains:
        raise HTTPException(status_code=404, detail="Không tìm thấy nhóm lọc.")
    added = 0
    for d in domains:
        if d in ALWAYS_ALLOW:
            continue
        row = db.query(PolicyRule).filter(PolicyRule.child_id == c.id, PolicyRule.category == "domain", PolicyRule.target == d).first()
        if row:
            row.allowed = payload.allowed
        else:
            db.add(PolicyRule(child_id=c.id, category="domain", target=d, group_name=payload.group_name, allowed=payload.allowed))
            added += 1
    c.policy_version += 1
    ip = request.client.host if request.client else "127.0.0.1"
    db.add(AuditLog(actor="Phụ huynh", action=f"Áp dụng nhóm lọc '{payload.group_name}' ({len(domains)} tên miền)", ip_address=ip, child_id=c.id))
    db.commit()
    return {"ok": True, "group": payload.group_name, "count": len(domains), "added": added}

@app.patch("/api/rules/{rule_id}")
def toggle_rule(rule_id: int, body: RuleToggle, request: Request, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    rule = db.query(PolicyRule).filter(PolicyRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Không tìm thấy quy tắc.")
    c = assert_can_access_child(rule.child_id, st, db)
    old_val = "Cho phép" if rule.allowed else "Chặn"
    rule.allowed = body.allowed
    new_val = "Cho phép" if rule.allowed else "Chặn"
    c.policy_version += 1
    ip = request.client.host if request.client else "127.0.0.1"
    db.add(AuditLog(actor="Phụ huynh", action=f"Thay đổi quy tắc '{rule.target}'", ip_address=ip, old_value=old_val, new_value=new_val, child_id=c.id))
    db.commit()
    return {"ok": True, "id": rule.id, "allowed": rule.allowed}

# --- YÊU CẦU TỪ TRẺ ---
@app.get("/api/child/{child_id}/requests")
def list_requests(child_id: int, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    assert_can_access_child(child_id, st, db)
    rows = db.query(ChildRequest).filter(ChildRequest.child_id == child_id).order_by(ChildRequest.id.desc()).all()
    return [
        {
            "id": r.id,
            "child_name": r.child_name,
            "type": r.type,
            "minutes": r.minutes,
            "reason": r.reason,
            "status": r.status,
            "parent_note": r.parent_note or "",
            "created_at": r.created_at.isoformat() if r.created_at else "",
        }
        for r in rows
    ]

@app.post("/api/requests")
def create_request(payload: ChildRequestCreate, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    if st.role != "child":
        raise HTTPException(status_code=403, detail="Chỉ tài khoản trẻ mới gửi yêu cầu.")
    if not payload.reason.strip():
        raise HTTPException(status_code=400, detail="Em nhớ nhập lý do nhé.")
    c = db.query(Child).filter(Child.id == st.user_id).first()
    if not c or not c.parent_id:
        raise HTTPException(status_code=400, detail="Em chưa liên kết phụ huynh nào.")
    reason = payload.reason.strip()
    if payload.type != "more_time":
        dom = extract_sld(payload.domain)
        if dom:
            reason = f"[{dom}] {reason}"
        if not re.search(r"[a-zA-Z0-9-]+\.[a-zA-Z]{2,}", reason):
            raise HTTPException(status_code=400, detail="Em nhập tên trang bị chặn nhé (ví dụ: olm.vn).")
    item = ChildRequest(
        child_id=c.id,
        child_name=c.name,
        type=payload.type,
        minutes=payload.minutes if payload.type == "more_time" else 0,
        reason=reason,
        status="pending",
    )
    db.add(item)
    _server_event(db, c, "unlock_request", payload.type)
    db.commit()
    return {"ok": True, "id": item.id}

@app.post("/api/requests/{req_id}/decide")
async def decide_request(req_id: int, decision: RequestDecision, request: Request, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    if decision.status not in ("approved", "rejected"):
        raise HTTPException(status_code=400, detail="Trạng thái không hợp lệ.")
    item = db.query(ChildRequest).filter(ChildRequest.id == req_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Không tìm thấy yêu cầu.")
    c = assert_can_access_child(item.child_id, st, db)
    item.status = decision.status
    if decision.status == "approved":
        _server_event(db, c, "override_granted", item.type)
    item.parent_note = decision.parent_note.strip()
    if decision.status == "approved" and item.type == "more_time":
        _ensure_daily_reset(c, db)
        c.bonus_today_min = (c.bonus_today_min or 0) + item.minutes
        c.policy_version += 1
        await _broadcast_command_to_child(c.id, {"command": "add_minutes", "minutes": item.minutes}, db)
    elif decision.status == "approved" and item.type in ("false_positive", "unblock", "wrong_block"):
        import re as _re
        m_dom = _re.search(r"([a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:\.[a-zA-Z]{2,})?)", item.reason or "")
        if m_dom:
            dom = extract_sld(m_dom.group(1).lower())
            rule = db.query(PolicyRule).filter(PolicyRule.child_id == c.id, PolicyRule.category == "domain", PolicyRule.target == dom).first()
            if rule:
                rule.allowed = True
            else:
                db.add(PolicyRule(child_id=c.id, category="domain", target=dom, group_name="Ngoại lệ (Đã duyệt)", allowed=True))
            c.policy_version += 1
    ip = request.client.host if request.client else "127.0.0.1"
    db.add(AuditLog(actor="Phụ huynh", action=f"Đã {'duyệt' if decision.status == 'approved' else 'từ chối'} yêu cầu #{req_id} của {c.name}", ip_address=ip, old_value="pending", new_value=decision.status, child_id=c.id))
    db.commit()
    return {"ok": True}

# --- SỰ KIỆN & HEARTBEAT ---
@app.post("/api/events")
def ingest_event(payload: EventIn, dev: Device = Depends(require_device_token), db: Session = Depends(get_db)):
    if dev.child_id != payload.child_id or dev.device_uid != payload.device_id:
        raise HTTPException(status_code=403, detail="Device token không khớp child_id hoặc device_id.")
    if payload.idempotency_key:
        if db.query(EventLog).filter(EventLog.idempotency_key == payload.idempotency_key).first():
            return {"ok": True, "duplicate": True}
    subject = payload.subject.strip()
    if payload.type in ("domain_query", "blocked_domain"):
        subject = extract_sld(subject)
    if payload.type not in EVENT_TYPES or not re.fullmatch(r"[\w .()+\-]{1,80}", subject):
        raise HTTPException(status_code=422, detail="Sự kiện không đúng lược đồ.")
    ev = EventLog(
        ts=payload.ts.astimezone(timezone.utc) if payload.ts else utcnow(),
        idempotency_key=payload.idempotency_key,
        device_id=payload.device_id,
        child_id=payload.child_id,
        type=payload.type,
        subject=subject,
        duration_sec=max(0, payload.duration_sec),
        policy_id=payload.policy_id,
    )
    db.add(ev)
    db.commit()
    return {"ok": True, "subject_stored": subject}

@app.post("/api/heartbeat")
def heartbeat(payload: HeartbeatIn, dev: Device = Depends(require_device_token), db: Session = Depends(get_db)):
    if dev.device_uid != payload.device_id:
        raise HTTPException(status_code=403, detail="Device token không khớp device_id.")
    c = db.query(Child).filter(Child.id == dev.child_id).first()
    others_used = others_ent = 0
    if c:
        _ensure_daily_reset(c, db)
        today = vn_today_str()
        if dev.used_date != today:
            dev.used_date, dev.used_today_min, dev.ent_used_min = today, 0, 0
        dev.used_today_min = max(dev.used_today_min or 0, payload.used_today_min)
        dev.ent_used_min = max(dev.ent_used_min or 0, payload.entertainment_used_min)
        db.flush()
        rows = db.query(Device).filter(Device.child_id == c.id, Device.used_date == today).all()
        c.used_today_min = sum(d.used_today_min or 0 for d in rows)
        c.entertainment_used_min = sum(d.ent_used_min or 0 for d in rows)
        others_used = c.used_today_min - dev.used_today_min
        others_ent = c.entertainment_used_min - dev.ent_used_min
    dev.is_online = True
    dev.last_heartbeat = utcnow()
    if payload.monotonic_sec >= (dev.last_clock_monotonic or 0):
        dev.last_clock_monotonic = payload.monotonic_sec
    cmds = pending_commands.pop(payload.device_id, [])
    db.commit()
    return {"ok": True, "policy_version": c.policy_version if c else payload.policy_version, "used_today_min": c.used_today_min if c else 0, "server_date_vn": vn_today_str(), "commands": cmds,
            "own_used_min": dev.used_today_min or 0, "own_ent_min": dev.ent_used_min or 0,
            "others_used_min": others_used, "others_ent_min": others_ent}

# --- BÁO CÁO & KIỂM TOÁN ---
@app.get("/api/child/{child_id}/reports")
def get_reports(child_id: int, days: int = 7, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    assert_can_access_child(child_id, st, db)
    _purge_old_events(db, 90)
    since = utcnow() - timedelta(days=7)
    if days == 1:
        since = datetime.now(timezone(timedelta(hours=7))).replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
    events = db.query(EventLog).filter(EventLog.child_id == child_id, EventLog.ts >= since).all()
    apps: Dict[str, int] = {}
    domains: Dict[str, int] = {}
    blocked = 0
    for e in events:
        if e.type == "app_start":
            apps[e.subject] = apps.get(e.subject, 0) + max(e.duration_sec // 60, 1)
        elif e.type == "domain_query":
            sld = extract_sld(e.subject)
            domains[sld] = domains.get(sld, 0) + 1
        elif e.type in ("blocked_domain", "blocked_app"):
            blocked += 1
    top_apps = sorted([{"name": k, "minutes": v} for k, v in apps.items()], key=lambda x: x["minutes"], reverse=True)[:10]
    top_domains = sorted([{"domain": k, "hits": v} for k, v in domains.items()], key=lambda x: x["hits"], reverse=True)[:10]
    return {"top_apps": top_apps, "top_domains": top_domains, "blocked_count": blocked}

@app.get("/api/child/{child_id}/reports/csv", response_class=PlainTextResponse)
def export_reports_csv(child_id: int, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    assert_can_access_child(child_id, st, db)
    events = db.query(EventLog).filter(EventLog.child_id == child_id).order_by(EventLog.id.desc()).all()
    lines = ["ts,device_id,type,subject,duration_sec"]
    for e in events:
        subj = extract_sld(e.subject) if e.type in ("domain_query", "blocked_domain") else e.subject
        lines.append(f"{e.ts.isoformat() if e.ts else ''},{e.device_id},{e.type},{subj},{e.duration_sec}")
    return PlainTextResponse(
        "\n".join(lines) + "\n",
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=bao_cao_tre_{child_id}.csv"},
    )

@app.get("/api/audit")
def get_audit(child_id: Optional[int] = Query(None), st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    q = db.query(AuditLog)
    if child_id is not None:
        assert_can_access_child(child_id, st, db)
        q = q.filter(AuditLog.child_id == child_id)
    elif st.role == "child":
        q = q.filter(AuditLog.child_id == st.user_id)
    elif st.role == "parent":
        my_child_ids = [r.id for r in db.query(Child.id).filter(Child.parent_id == st.user_id).all()]
        q = q.filter(AuditLog.child_id.in_(my_child_ids)) if my_child_ids else q.filter(False)
    rows = q.order_by(AuditLog.id.desc()).limit(50).all()
    return [
        {
            "id": a.id,
            "actor": a.actor,
            "action": a.action,
            "ip_address": "" if st.role == "child" else (a.ip_address or "127.0.0.1"),
            "old_value": a.old_value or "",
            "new_value": a.new_value or "",
            "ts": a.ts.isoformat() if a.ts else "",
        }
        for a in rows
    ]

@app.post("/api/commands")
async def send_command(payload: RemoteCommandCreate, request: Request, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    if payload.command not in ("lock_now", "add_15", "unlock"):
        raise HTTPException(status_code=400, detail="Lệnh không hợp lệ.")
    c = assert_can_access_child(payload.child_id, st, db)
    _ensure_daily_reset(c, db)
    cmd = {"command": payload.command, "ts": utcnow().isoformat()}
    if payload.command == "add_15":
        c.bonus_today_min = (c.bonus_today_min or 0) + 15
        c.policy_version += 1
        cmd["minutes"] = 15
    ws_sent = await _broadcast_command_to_child(c.id, cmd, db)
    ip = request.client.host if request.client else "127.0.0.1"
    db.add(AuditLog(actor="Phụ huynh", action=f"Gửi lệnh '{payload.command}' tới {c.name}.", ip_address=ip, child_id=c.id))
    db.commit()
    return {"ok": True, "ws_delivered": ws_sent}

@app.patch("/api/child/{child_id}/quota")
def update_child_quota(child_id: int, payload: QuotaUpdateIn, request: Request, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    old_snapshot = f"daily={c.daily_quota_min},weekend={c.weekend_quota_min},ent={c.entertainment_quota_min}"
    changes = []
    if payload.daily_quota_min is not None:
        old_d = c.daily_quota_min
        c.daily_quota_min = max(0, payload.daily_quota_min)
        changes.append(f"ngày thường: {old_d}p → {c.daily_quota_min}p")
    if payload.weekend_quota_min is not None:
        old_w = c.weekend_quota_min
        c.weekend_quota_min = max(0, payload.weekend_quota_min)
        changes.append(f"cuối tuần: {old_w}p → {c.weekend_quota_min}p")
    if payload.entertainment_quota_min is not None:
        old_e = c.entertainment_quota_min
        c.entertainment_quota_min = max(0, payload.entertainment_quota_min)
        changes.append(f"giải trí: {old_e}p → {c.entertainment_quota_min}p")
    if changes:
        c.policy_version += 1
        ip = request.client.host if request.client else "127.0.0.1"
        db.add(AuditLog(actor="Phụ huynh", action=f"Điều chỉnh hạn mức ({', '.join(changes)}).", ip_address=ip, old_value=old_snapshot, new_value=", ".join(changes), child_id=c.id))
    db.commit()
    return {"ok": True, "daily_quota_min": c.daily_quota_min, "weekend_quota_min": c.weekend_quota_min, "entertainment_quota_min": c.entertainment_quota_min}

@app.delete("/api/child/{child_id}/data")
async def delete_child_data(child_id: int, request: Request, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    assert_can_access_child(child_id, st, db)
    db.query(EventLog).filter(EventLog.child_id == child_id).delete()
    db.query(ChildRequest).filter(ChildRequest.child_id == child_id).delete()
    wipe_cmd = {"command": "wipe_local_data", "ts": utcnow().isoformat()}
    await _broadcast_command_to_child(child_id, wipe_cmd, db)
    ip = request.client.host if request.client else "127.0.0.1"
    db.add(AuditLog(actor="Phụ huynh", action=f"Đã xóa toàn bộ dữ liệu hoạt động của trẻ #{child_id}.", ip_address=ip, child_id=child_id))
    db.commit()
    return {"ok": True}

@app.websocket("/ws/{device_uid}")
async def websocket_endpoint(ws: WebSocket, device_uid: str, token: Optional[str] = Query(None)):
    db = SessionLocal()
    try:
        if not token:
            await ws.close(code=1008)
            return
        dev = db.get(Device, read_access_token(token) or 0)
        if not dev or dev.device_uid != device_uid:
            await ws.close(code=1008)
            return
    finally:
        db.close()
    await ws_manager.connect(device_uid, ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(device_uid, ws)

dashboard_path = os.path.join(os.path.dirname(__file__), "..", "dashboard")
if os.path.isdir(dashboard_path):
    app.mount("/dashboard", StaticFiles(directory=dashboard_path, html=True), name="dashboard")


class ScheduleUpdateIn(BaseModel):
    schedule_7x48: List[List[int]]

@app.get("/api/child/{child_id}/schedule")
def get_child_schedule(child_id: int, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    sched = json.loads(c.schedule_json) if c.schedule_json else _default_schedule_7x48()
    return {"child_id": c.id, "schedule_7x48": sched}

@app.put("/api/child/{child_id}/schedule")
def update_child_schedule(child_id: int, payload: ScheduleUpdateIn, request: Request, st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    if len(payload.schedule_7x48) != 7 or any(len(r) != 48 for r in payload.schedule_7x48):
        raise HTTPException(status_code=400, detail="Lịch phải có đúng 7 ngày x 48 khung giờ (mỗi khung 30 phút).")
    old_schedule = c.schedule_json or json.dumps(_default_schedule_7x48())
    c.schedule_json = json.dumps(payload.schedule_7x48)
    c.policy_version += 1
    ip = request.client.host if request.client else "127.0.0.1"
    db.add(AuditLog(actor="Phụ huynh", action="Cập nhật lịch 7x48 cho trẻ.", old_value=old_schedule, new_value=c.schedule_json, ip_address=ip, child_id=c.id))
    db.commit()
    return {"ok": True, "policy_version": c.policy_version}


# --- BỔ SUNG v22: Cookie HttpOnly + CSRF, Refresh Device Token, Admin & Multi-device ---
import secrets

@app.post("/api/auth/csrf-token")
def issue_csrf_token(response: Response):
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        key="ogk_csrf",
        value=token,
        httponly=False,
        samesite="lax",
        secure=False,
    )
    return {"csrf_token": token}

@app.post("/api/auth/parent/login-cookie")
def parent_login_cookie(payload: AuthIn, request: Request, response: Response, db: Session = Depends(get_db)):
    data = parent_login(payload, request, db)
    csrf = secrets.token_urlsafe(32)
    is_https = request.url.scheme == "https"
    response.set_cookie(
        key="ogk_session",
        value=data["session_token"],
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=43200,
    )
    response.set_cookie(
        key="ogk_csrf",
        value=csrf,
        httponly=False,
        samesite="lax",
        secure=is_https,
        max_age=43200,
    )
    data["csrf_token"] = csrf
    return data

@app.post("/api/auth/child/login-cookie")
def child_login_cookie(payload: AuthIn, request: Request, response: Response, db: Session = Depends(get_db)):
    data = child_login(payload, request, db)
    https = request.url.scheme == "https"
    response.set_cookie("ogk_child_session", data.pop("session_token"), httponly=True, samesite="lax", secure=https, max_age=43200)
    response.set_cookie("ogk_csrf", secrets.token_urlsafe(32), samesite="lax", secure=https, max_age=43200)
    return data

@app.post("/api/device/token/refresh")
def refresh_device_token(authorization: Optional[str] = Header(default=None), db: Session = Depends(get_db)):
    raw = (authorization or "").removeprefix("Bearer ").strip()
    dev = db.query(Device).filter(Device.refresh_hash == hash_token(raw)).first() if raw else None
    if not dev:
        raise HTTPException(status_code=401, detail="Refresh token không hợp lệ hoặc đã thu hồi.")
    return {"ok": True, "device_token": make_access_token(dev.id), "expires_in_sec": 900}

@app.get("/api/child/{child_id}/devices")
def list_child_devices(child_id: int, st: SessionToken = Depends(get_current_session), db: Session = Depends(get_db)):
    """Hỗ trợ mô hình 1 trẻ nhiều thiết bị."""
    assert_can_access_child(child_id, st, db)
    devs = db.query(Device).filter(Device.child_id == child_id).order_by(Device.id.asc()).all()
    return [
        {
            "id": d.id,
            "device_uid": d.device_uid,
            "name": d.name,
            "is_online": bool(d.is_online),
            "last_heartbeat": d.last_heartbeat.isoformat() if d.last_heartbeat else "",
        }
        for d in devs
    ]

@app.post("/api/child/{child_id}/devices")
def add_child_device(child_id: int, name: str = Query("Thiết bị mới"), st: SessionToken = Depends(require_parent), db: Session = Depends(get_db)):
    c = assert_can_access_child(child_id, st, db)
    raw = create_token("dev")
    uid = f"device-{c.id}-{secrets.token_hex(3)}"
    dev = Device(device_uid=uid, child_id=c.id, name=name.strip() or f"Máy của {c.name}", access_token_hash=hash_token(raw))
    db.add(dev)
    db.commit()
    return _issue_pair(dev, db)

@app.get("/api/admin/overview")
def admin_overview(x_admin_key: Optional[str] = Header(default=None), db: Session = Depends(get_db)):
    """Bảng tổng quan quản trị hệ thống (yêu cầu OGK_ADMIN_KEY)."""
    expected = os.environ.get("OGK_ADMIN_KEY", "")
    if not expected or x_admin_key != expected:
        raise HTTPException(status_code=403, detail="Không có quyền admin (thiếu hoặc sai X-Admin-Key).")
    return {
        "parents": db.query(Parent).count(),
        "children": db.query(Child).count(),
        "devices": db.query(Device).count(),
        "events": db.query(EventLog).count(),
    }
