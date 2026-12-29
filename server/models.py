from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Boolean, Text
from database import Base

def utcnow():
    return datetime.now(timezone.utc)

class Parent(Base):
    __tablename__ = "parents"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, index=True, nullable=False)
    full_name = Column(String(120), default="Phụ huynh")
    password_hash = Column(String(512), nullable=False)
    failed_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    totp_secret = Column(String(256), nullable=True)  # AES-GCM encrypted
    totp_enabled = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

class Child(Base):
    __tablename__ = "children"
    id = Column(Integer, primary_key=True, index=True)
    parent_id = Column(Integer, ForeignKey("parents.id", ondelete="SET NULL"), nullable=True)
    username = Column(String(100), unique=True, index=True, nullable=False)
    password_hash = Column(String(512), nullable=False)
    name = Column(String(100), nullable=False)
    age = Column(Integer, default=10)
    age_group = Column(String(16), default="6-11")
    daily_quota_min = Column(Integer, default=120)
    weekend_quota_min = Column(Integer, default=150)
    entertainment_quota_min = Column(Integer, default=60)
    bonus_today_min = Column(Integer, default=0)
    used_today_min = Column(Integer, default=0)
    entertainment_used_min = Column(Integer, default=0)
    last_reset_date = Column(String(16), default="")
    schedule_json = Column(Text, default="")
    policy_version = Column(Integer, default=1)
    failed_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    totp_secret = Column(String(256), nullable=True)  # AES-GCM encrypted
    totp_enabled = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

class SessionToken(Base):
    __tablename__ = "session_tokens"
    id = Column(Integer, primary_key=True, index=True)
    token_hash = Column(String(128), unique=True, index=True, nullable=False)
    role = Column(String(16), nullable=False)  # parent | child
    user_id = Column(Integer, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    expires_at = Column(DateTime(timezone=True), nullable=False)

class Device(Base):
    __tablename__ = "devices"
    id = Column(Integer, primary_key=True, index=True)
    device_uid = Column(String(100), unique=True, index=True, nullable=False)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(100), default="PC-Phòng-học")
    access_token_hash = Column(String(128), nullable=True)
    is_online = Column(Boolean, default=True)
    last_heartbeat = Column(DateTime(timezone=True), default=utcnow)
    last_policy_version = Column(Integer, default=1)
    used_today_min = Column(Integer, default=0)
    ent_used_min = Column(Integer, default=0)
    used_date = Column(String(16), default="")
    refresh_hash = Column(String(128), nullable=True)
    fingerprint = Column(String(64), default="")
    last_clock_monotonic = Column(Integer, default=0)

class EnrollmentCode(Base):
    __tablename__ = "enrollment_codes"
    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(16), unique=True, index=True, nullable=False)
    parent_id = Column(Integer, ForeignKey("parents.id", ondelete="CASCADE"), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Boolean, default=False)
    child_id = Column(Integer, nullable=True)

class EventLog(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True, index=True)
    idempotency_key = Column(String(128), unique=True, index=True, nullable=True)
    ts = Column(DateTime(timezone=True), default=utcnow, index=True)
    device_id = Column(String(100), nullable=False)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    type = Column(String(40), nullable=False)
    subject = Column(String(255), nullable=False)
    duration_sec = Column(Integer, default=0)
    policy_id = Column(Integer, default=1)

class ChildRequest(Base):
    __tablename__ = "child_requests"
    id = Column(Integer, primary_key=True, index=True)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    child_name = Column(String(100), default="Bé")
    type = Column(String(32), default="more_time")
    minutes = Column(Integer, default=15)
    reason = Column(Text, nullable=False)
    status = Column(String(20), default="pending")
    parent_note = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    actor = Column(String(100), nullable=False)
    action = Column(Text, nullable=False)
    ip_address = Column(String(64), default="127.0.0.1")
    old_value = Column(Text, default="")
    new_value = Column(Text, default="")
    child_id = Column(Integer, nullable=True)
    ts = Column(DateTime(timezone=True), default=utcnow)

class PolicyRule(Base):
    __tablename__ = "policy_rules"
    id = Column(Integer, primary_key=True, index=True)
    child_id = Column(Integer, ForeignKey("children.id", ondelete="CASCADE"), nullable=False)
    category = Column(String(40), nullable=False)
    target = Column(String(255), nullable=False)
    group_name = Column(String(60), default="Giáo dục")
    allowed = Column(Boolean, default=True)
    sha256_hash = Column(String(64), default="")
    schedule_label = Column(String(80), default="Cả ngày")
