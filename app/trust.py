"""Additional trusted CA certificates (e.g. a TLS-inspecting proxy like Zscaler), managed in the UI.

They are added on top of the normal certifi bundle for RootPulse's own HTTPS calls (GitHub release check).
"""
import hashlib
import ssl
import time

import certifi
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from . import db

_ctx: ssl.SSLContext | None = None


def parse(data: bytes) -> list[x509.Certificate]:
    """PEM (one or several certificates) or DER. Raises ValueError."""
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            return x509.load_pem_x509_certificates(data)
        return [x509.load_der_x509_certificate(data)]
    except Exception as e:  # cryptography raises several types for garbage input
        raise ValueError("Kein gültiges Zertifikat (PEM oder DER erwartet).") from e


def _is_ca(cert) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def add(data: bytes, username: str) -> list[str]:
    """Store all certificates from data; returns the subjects of the newly added ones."""
    added = []
    for cert in parse(data):
        pem = cert.public_bytes(Encoding.PEM).decode()
        fp = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
        if db.q1("SELECT 1 FROM trusted_cas WHERE fingerprint=?", fp):
            continue
        subject = cert.subject.rfc4514_string()
        db.x("INSERT INTO trusted_cas(subject, issuer, fingerprint, not_after, is_ca, pem, added, added_by) "
             "VALUES (?,?,?,?,?,?,?,?)", subject, cert.issuer.rfc4514_string(), fp,
             cert.not_valid_after_utc.timestamp(), int(_is_ca(cert)), pem, time.time(), username)
        added.append(subject)
    reset()
    return added


def remove(cid: int):
    db.x("DELETE FROM trusted_cas WHERE id=?", cid)
    reset()


def reset():
    global _ctx
    _ctx = None


def ssl_context() -> ssl.SSLContext:
    """certifi bundle plus the CAs trusted in the UI. Cached until the list changes."""
    global _ctx
    if _ctx is None:
        ctx = ssl.create_default_context(cafile=certifi.where())
        pems = "".join(r[0] for r in db.q("SELECT pem FROM trusted_cas"))
        if pems:
            ctx.load_verify_locations(cadata=pems)
        _ctx = ctx
    return _ctx
