import hashlib
import os
import ssl
import urllib3
from requests.adapters import HTTPAdapter

class PinnedHTTPAdapter(HTTPAdapter):
    """HTTPAdapter kiểm tra SHA-256 fingerprint của chứng chỉ TLS ."""
    def __init__(self, cert_sha256: str = "", **kwargs):
        self.cert_sha256 = (cert_sha256 or "").replace(":", "").strip().lower()
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self.cert_sha256:
            kwargs["assert_fingerprint"] = self.cert_sha256
        return super().init_poolmanager(*args, **kwargs)

def create_pinned_session(ca_bundle: str = None, cert_sha256: str = None):
    import requests
    s = requests.Session()
    ca = ca_bundle or os.environ.get("OGK_CA_CERT", "")
    pin = cert_sha256 or os.environ.get("OGK_CERT_SHA256", "")
    if pin:
        s.mount("https://", PinnedHTTPAdapter(cert_sha256=pin))
    if ca and os.path.isfile(ca):
        s.verify = ca
        s.trust_env = False  # không để biến môi trường hay proxy thay CA đã ghim
    return s

def create_ws_ssl_context(ca_bundle: str = None, cert_sha256: str = None):
    ca = ca_bundle or os.environ.get("OGK_CA_CERT", "")
    pin = (cert_sha256 or os.environ.get("OGK_CERT_SHA256", "")).replace(":", "").strip().lower()
    if ca and os.path.isfile(ca):
        ctx = ssl.create_default_context(cafile=ca)
    else:
        ctx = ssl.create_default_context()
    return ctx, pin

def verify_peer_cert_sha256(der_bytes: bytes, expected_sha256: str) -> bool:
    if not expected_sha256 or not der_bytes:
        return False
    actual = hashlib.sha256(der_bytes).hexdigest().lower()
    return actual == expected_sha256.replace(":", "").strip().lower()
