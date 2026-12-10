"""Additional trusted CA certificates (e.g. a TLS-inspecting proxy like Zscaler), managed in the UI.

They are added on top of the normal certifi bundle for RootPulse's own HTTPS calls (GitHub release check).
"""
import hashlib
import socket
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


def describe(cert) -> dict:
    return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
            "fingerprint": hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(),
            "not_after": cert.not_valid_after_utc.timestamp(), "is_ca": _is_ca(cert),
            "self_signed": cert.subject == cert.issuer, "pem": cert.public_bytes(Encoding.PEM).decode()}


def add(data: bytes, username: str) -> list[str]:
    """Store all certificates from data; returns the subjects of the newly added ones."""
    added = []
    for cert in parse(data):
        c = describe(cert)
        if db.q1("SELECT 1 FROM trusted_cas WHERE fingerprint=?", c["fingerprint"]):
            continue
        db.x("INSERT INTO trusted_cas(subject, issuer, fingerprint, not_after, is_ca, pem, added, added_by) "
             "VALUES (?,?,?,?,?,?,?,?)", c["subject"], c["issuer"], c["fingerprint"], c["not_after"],
             int(c["is_ca"]), c["pem"], time.time(), username)
        added.append(c["subject"])
    reset()
    return added


def fetch_chain(host: str, port: int = 443, timeout: float = 10) -> list[dict]:
    """The certificate chain a server (or an intercepting proxy) presents, fetched WITHOUT verification so it can
    be offered for import after a verify error. The topmost CA (ideally the self-signed root) is "recommended"."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with (socket.create_connection((host, port), timeout=timeout) as raw,
          ctx.wrap_socket(raw, server_hostname=host) as tls):
        # public API since Python 3.13, private _ssl method before
        chain = tls.get_unverified_chain() if hasattr(tls, "get_unverified_chain") else tls._sslobj.get_unverified_chain()
    certs = [describe(x509.load_der_x509_certificate(c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER)))
             for c in chain or []]
    cas = [i for i, c in enumerate(certs) if c["is_ca"] or (c["self_signed"] and i)]
    if cas:
        roots = [i for i in cas if certs[i]["self_signed"]]
        certs[(roots or cas)[-1]]["recommended"] = True
    return certs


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
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN  # a trusted intermediate is enough (proxy without root)
        pems = "".join(r[0] for r in db.q("SELECT pem FROM trusted_cas"))
        if pems:
            ctx.load_verify_locations(cadata=pems)
        _ctx = ctx
    return _ctx
