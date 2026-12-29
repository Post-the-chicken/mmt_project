"""Tạo chứng chỉ tự ký (nếu chưa có) rồi chạy HTTPS: python run_server.py [IP_cua_may_chu]"""
import datetime as dt, hashlib, ipaddress, os, sys
import uvicorn
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

os.chdir(os.path.dirname(os.path.abspath(__file__)))
ip = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
if not os.path.exists("cert.pem"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)])
    now = dt.datetime.now(dt.timezone.utc)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .add_extension(ski, False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), False)
            .sign(key, hashes.SHA256()))
    with open("key.pem", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with open("cert.pem", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
with open("cert.pem", "rb") as f:
    der = x509.load_pem_x509_certificate(f.read()).public_bytes(serialization.Encoding.DER)
print("OGK_CERT_SHA256 =", hashlib.sha256(der).hexdigest())
uvicorn.run("main:app", host="0.0.0.0", port=8443, ssl_keyfile="key.pem", ssl_certfile="cert.pem")
