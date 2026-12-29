import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))

from security import hash_password, verify_password, sign_policy, verify_policy_signature, generate_enrollment_code, hash_token, create_token, vn_today_str
from dns_proxy import SafeDNSResolver
from tls_pinning import verify_peer_cert_sha256
import hashlib

def test_password_hash_and_verify():
    pw = "MatKhauAnToan123!"
    h = hash_password(pw)
    assert verify_password(pw, h) is True
    assert verify_password("SaiMatKhau", h) is False

def test_policy_hmac_integrity():
    policy = {"policy_version": 1, "daily_quota_min": 120}
    sig = sign_policy(policy, secret="test-secret")
    assert verify_policy_signature(policy, sig, secret="test-secret") is True
    tampered = {"policy_version": 1, "daily_quota_min": 999}
    assert verify_policy_signature(tampered, sig, secret="test-secret") is False

def test_enrollment_code_format():
    code = generate_enrollment_code(8)
    assert len(code) == 8
    assert code.isalnum() and code.isupper()

def test_token_creation_and_hashing():
    tok = create_token("dev")
    assert tok.startswith("dev_")
    assert hash_token(tok) != tok
    assert len(hash_token(tok)) == 64

def test_vn_today_str_format():
    d = vn_today_str()
    assert len(d) == 10 and d[4] == "-" and d[7] == "-"

def test_dns_resolver_always_allow():
    r = SafeDNSResolver(blocked_domains=["111.gov.vn", "blocked.test"])
    blocked, _ = r.is_blocked("111.gov.vn")
    assert blocked is False
    blocked2, _ = r.is_blocked("sub.111.gov.vn")
    assert blocked2 is False

def test_dns_resolver_blocks_domain_and_doh():
    r = SafeDNSResolver(blocked_domains=["demo.test"], block_doh=True)
    assert r.is_blocked("sub.demo.test")[0] is True
    assert r.is_blocked("dns.google")[0] is True
    assert r.is_blocked("khanacademy.org")[0] is False

def test_tls_pinning_sha256():
    sample_cert = b"fake-der-certificate-bytes"
    fp = hashlib.sha256(sample_cert).hexdigest()
    assert verify_peer_cert_sha256(sample_cert, fp) is True
    assert verify_peer_cert_sha256(sample_cert, "00" * 32) is False
