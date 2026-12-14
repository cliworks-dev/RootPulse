import base64
import hashlib
import hmac
import os
import struct
import time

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


# TOTP (RFC 6238): SHA-1, 6 digits, 30 s – what every authenticator app uses by default.
def totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode()


def totp_at(secret: str, step: int) -> str:
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), "sha1").digest()
    o = mac[-1] & 15
    return f"{(int.from_bytes(mac[o:o + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def totp_verify(secret: str, code: str, last: int = 0, now: float | None = None) -> int | None:
    """The matching time step (±1 step for clock drift) if it is newer than `last`, else None."""
    code = code.replace(" ", "")
    step = int((time.time() if now is None else now) // 30)
    for s in (step - 1, step, step + 1):
        if s > last and hmac.compare_digest(totp_at(secret, s), code):
            return s
    return None
