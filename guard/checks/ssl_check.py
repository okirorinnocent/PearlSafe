"""Check 1: certificate validity/expiry, HTTPS availability, legacy TLS (active)."""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509

from .. import kb


def _cert_dates(der: bytes):
    c = x509.load_der_x509_certificate(der)
    na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=timezone.utc)
    issuer = c.issuer.rfc4514_string()
    return na, issuer


def _fetch_der(host, port, timeout, verify):
    sctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with sctx.wrap_socket(sock, server_hostname=host) as ss:
            return ss.getpeercert(binary_form=True), ss.version()


def _friendly_reason(msg: str) -> str:
    m = (msg or "").lower()
    if "self-signed" in m or "self signed" in m:
        return "self-signed certificate"
    if "hostname" in m or "doesn't match" in m or "does not match" in m:
        return "certificate is for a different website name"
    if "unable to get local issuer" in m or "unknown ca" in m or "issuer" in m:
        return "issued by a company browsers do not trust, or an incomplete certificate chain"
    return "certificate failed browser verification"


def run(ctx):
    findings = []
    host, port, timeout = ctx.host, ctx.https_port, ctx.timeout
    der, version, verified, verify_msg = None, None, True, ""
    try:
        der, version = _fetch_der(host, port, timeout, verify=True)
    except ssl.SSLCertVerificationError as e:
        verified, verify_msg = False, getattr(e, "verify_message", "") or str(e)
        try:
            der, version = _fetch_der(host, port, timeout, verify=False)
        except Exception:
            pass
    except (ssl.SSLError, ConnectionError, socket.timeout, OSError) as e:
        findings.append(kb.make("SSL-NO-HTTPS", evidence=f"TLS connection to {host}:{port} failed ({e.__class__.__name__})",
                                subject="https"))
        return findings

    if der is None:
        raise RuntimeError("Connected but could not read the certificate.")

    expires, issuer = _cert_dates(der)
    days = (expires - datetime.now(timezone.utc)).days
    expiry_str = expires.strftime("%d %b %Y")
    ctx.tech["TLS version"] = version or "unknown"
    ctx.tech["Certificate expires"] = expiry_str
    ctx.tech["Certificate issuer"] = issuer[:80]
    ev = f"Certificate expires {expires.date()} ({days} days). Issuer: {issuer[:80]}."

    expired = days < 0
    if expired:
        findings.append(kb.make("SSL-EXPIRED", evidence=ev, subject="cert", expiry=expiry_str))
    elif days <= 30:
        sev = "High" if days <= 14 else "Medium"
        findings.append(kb.make("SSL-EXPIRING", evidence=ev, subject="cert", severity=sev,
                                days=days, expiry=expiry_str))
    if not verified and not expired:
        findings.append(kb.make("SSL-INVALID", evidence=f"Verification error: {verify_msg}", subject="cert",
                                reason=_friendly_reason(verify_msg), host=host))
    if verified and days > 30:
        ctx.passed.append(f"Website security certificate is valid for another {days} days.")

    if ctx.authorized:
        bad = _legacy_tls(host, port, timeout)
        if bad:
            findings.append(kb.make("SSL-LEGACY-TLS", evidence=f"Server completed a handshake using {', '.join(bad)}.",
                                    subject="legacy-tls", versions=", ".join(bad)))
        else:
            ctx.passed.append("Server refuses outdated TLS 1.0/1.1 encryption (or the test could not be run).")
    return findings


def _legacy_tls(host, port, timeout):
    accepted = []
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            c.minimum_version = ver
            c.maximum_version = ver
            c.set_ciphers("ALL:@SECLEVEL=0")
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with c.wrap_socket(sock, server_hostname=host):
                    accepted.append(label)
        except Exception:
            # Handshake refused, or this Python/OpenSSL build cannot speak the old protocol.
            continue
    return accepted
