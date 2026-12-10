import base64
import hashlib
import hmac
import os

from cryptography.fernet import Fernet

SECRET = os.environ.get("ROOTPULSE_SECRET", "")
if len(SECRET) < 16:
    raise SystemExit("ROOTPULSE_SECRET muss gesetzt sein (mindestens 16 Zeichen).")

_fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"fernet:" + SECRET.encode()).digest()))
SESSION_KEY = hashlib.sha256(b"session:" + SECRET.encode()).hexdigest()


def encrypt(text: str) -> str:
    return _fernet.encrypt(text.encode()).decode()


def decrypt(token: str) -> str:
    return _fernet.decrypt(token.encode()).decode()


def _scrypt(pw: str, salt: bytes) -> str:
    return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def hash_pw(pw: str) -> str:
    salt = os.urandom(16)
    return f"scrypt${salt.hex()}${_scrypt(pw, salt)}"


def verify_pw(pw: str, stored: str) -> bool:
    _, salt, digest = stored.split("$")
    return hmac.compare_digest(_scrypt(pw, bytes.fromhex(salt)), digest)
