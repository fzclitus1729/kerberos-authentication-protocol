"""Các hàm mật mã dùng chung.

Mã hoá đối xứng dùng Fernet (AES-128-CBC + HMAC-SHA256) để đơn giản hoá;
Kerberos thật dùng AES-CTS-HMAC-SHA1/SHA2 (RFC 3962, RFC 8009).
"""
import base64
import hashlib
import json

from cryptography.fernet import Fernet, InvalidToken

from .errors import KerberosError


def string_to_key(password: str, principal: str, realm: str) -> bytes:
    """Sinh khoá dài hạn từ mật khẩu (PBKDF2, salt = realm + principal)."""
    salt = (realm + principal).encode()
    raw = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000, dklen=32)
    return base64.urlsafe_b64encode(raw)


def random_key() -> bytes:
    return Fernet.generate_key()


def encrypt(key: bytes, data: dict) -> bytes:
    return Fernet(key).encrypt(json.dumps(data).encode())


def decrypt(key: bytes, blob: bytes) -> dict:
    try:
        return json.loads(Fernet(key).decrypt(blob))
    except InvalidToken:
        raise KerberosError("KRB_AP_ERR_BAD_INTEGRITY", "giải mã thất bại: sai khoá hoặc dữ liệu bị sửa")
