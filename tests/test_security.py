import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "server")))

from security import (
    check_ip_rate_limit,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    extract_sld,
    hash_password,
    sign_policy,
    verify_password,
    verify_policy_signature,
)

def test_argon2_password_hashing():
    pw = "StrongPass@2026"
    hashed = hash_password(pw)
    assert verify_password(pw, hashed) is True
    assert verify_password("WrongPass@2026", hashed) is False

def test_password_min_length():
    with pytest.raises(ValueError):
        hash_password("short")

def test_policy_hmac_signing():
    policy = {"daily_quota_weekday_min": 90, "blocked_domains": ["demo.test", "internetbadguys.com"]}
    sig = sign_policy(policy, secret="test-secret")
    assert verify_policy_signature(policy, sig, secret="test-secret") is True
    policy["daily_quota_weekday_min"] = 999
    assert verify_policy_signature(policy, sig, secret="test-secret") is False

def test_aes_gcm_roundtrip():
    secret = "JBSWY3DPEHPK3PXP"
    enc = encrypt_aes_gcm(secret)
    assert enc != secret
    assert decrypt_aes_gcm(enc) == secret

def test_extract_sld():
    assert extract_sld("https://sub.example.com/path?a=1") == "example.com"
    assert extract_sld("https://www.olm.vn/hoc-tap") == "olm.vn"

def test_ip_rate_limit():
    ip = "198.51.100.99"
    assert check_ip_rate_limit(ip, limit=2, window_seconds=60) is True
    assert check_ip_rate_limit(ip, limit=2, window_seconds=60) is True
    assert check_ip_rate_limit(ip, limit=2, window_seconds=60) is False


def test_totp_roundtrip():
    from security import generate_totp_secret, get_totp_uri
    s = generate_totp_secret()
    uri = get_totp_uri(s, "parent_demo")
    assert "otpauth://totp/" in uri
    assert s in uri
