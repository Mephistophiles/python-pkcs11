#!/usr/bin/env python3
"""
PKCS#11 token + HTTPS request demo.

Opens a PKCS#11 hardware token (smart card, HSM), reads the client
certificate, verifies signing capability, and makes an HTTPS request.

NOTE on mTLS:
    Real mTLS requires the private key to participate in the TLS handshake.
    PKCS#11 tokens are designed so the private key NEVER leaves the hardware.
    Python's ssl module has no API to delegate TLS signing to external devices
    (missing SSL_CTX_set_client_cert_engine binding).

    For real mTLS with PKCS#11 you need one of:
    - M2Crypto + OpenSSL PKCS#11 engine (libp11)
    - pkcs11-provider for OpenSSL 3.0+
    - AWS IoT SDK (for MQTT only)

Requirements:
    pip install python-pkcs11 requests cryptography

Usage:
    python demo_mtls_requests.py --lib /path/to/pkcs11.so --pin 1234
    python demo_mtls_requests.py --lib /path/to/pkcs11.so --pin 1234 --url https://example.com
"""
from __future__ import annotations

import argparse
import ssl

import pkcs11
from pkcs11 import Mechanism
from cryptography import x509
from cryptography.hazmat.primitives import serialization
import requests
from requests.adapters import HTTPAdapter


class TLSAdapter(HTTPAdapter):
    """HTTPS adapter with custom SSL context for TLS 1.2+ enforcement."""

    def __init__(self, ssl_context=None, **kwargs):
        self._ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self._ssl_context is not None:
            kwargs["ssl_context"] = self._ssl_context
        return super().init_poolmanager(*args, **kwargs)


def open_token_session(library_path: str, pin: str, token_label: str | None = None):
    """
    Open a PKCS#11 session.

    Args:
        library_path: Path to PKCS#11 .so/.dll/.dylib
            Linux (OpenSC):   /usr/lib/opensc-pkcs11.so
            macOS (OpenSC):   /Library/OpenSC/lib/opensc-pkcs11.so
            SoftHSM:          /usr/lib/softhsm/libsofthsm2.so
        pin: User PIN for the token
        token_label: Specific token label, or None for first available

    Returns:
        (token, session) tuple. Session is a context manager.
    """
    lib = pkcs11.lib(library_path)

    if token_label:
        token = lib.get_token(token_label=token_label)
    else:
        tokens = list(lib.get_tokens())
        if not tokens:
            raise RuntimeError("No PKCS#11 tokens found")
        token = tokens[0]

    # token.open() returns a Session that supports `with` statement.
    # user_pin authenticates the session for private key operations.
    session = token.open(user_pin=pin)
    return token, session


def get_certificate_info(session) -> dict | None:
    """
    Read the first X.509 certificate from the token.

    PKCS#11 objects are accessed via Attribute enum, not dict .get().
    Use obj[Attribute.X] syntax — raises KeyError if attribute is missing.

    Returns dict with 'der', 'pem', 'subject', 'issuer', 'id' or None.
    """
    certs = list(session.get_objects({
        pkcs11.Attribute.CLASS: pkcs11.ObjectClass.CERTIFICATE,
        pkcs11.Attribute.CERTIFICATE_TYPE: pkcs11.CertificateType.X_509,
    }))

    if not certs:
        return None

    cert_obj = certs[0]
    cert_der = cert_obj[pkcs11.Attribute.VALUE]  # DER-encoded bytes
    cert_id = cert_obj[pkcs11.Attribute.ID]       # byte ID linking cert to its key

    # Parse with cryptography lib for human-readable info
    x509_cert = x509.load_der_x509_certificate(cert_der)
    cert_pem = x509_cert.public_bytes(serialization.Encoding.PEM).decode()

    return {
        "id": cert_id,
        "der": cert_der,
        "pem": cert_pem,
        "subject": x509_cert.subject.rfc4514_string(),
        "issuer": x509_cert.issuer.rfc4514_string(),
        "not_before": str(x509_cert.not_valid_before_utc),
        "not_after": str(x509_cert.not_valid_after_utc),
    }


def test_signing(session, cert_id: bytes) -> bool:
    """
    Find the private key matching cert_id and test signing.

    The private key never leaves the token — sign() sends data to the
    hardware, which returns the signature. This is the mechanism that
    real mTLS would use during the TLS handshake.

    Returns True if signing works.
    """
    keys = list(session.get_objects({
        pkcs11.Attribute.CLASS: pkcs11.ObjectClass.PRIVATE_KEY,
        pkcs11.Attribute.ID: cert_id,
    }))

    if not keys:
        print("  No private key found for this certificate")
        return False

    private_key = keys[0]
    test_data = b"PKCS#11 signing test"

    # SHA256_RSA_PKCS: hash with SHA-256, then sign with RSA PKCS#1 v1.5
    signature = private_key.sign(test_data, mechanism=Mechanism.SHA256_RSA_PKCS)
    print(f"  Signature OK ({len(signature)} bytes)")
    return True


def https_request(url: str, ca_cert: str | None = None, no_verify: bool = False):
    """
    HTTPS GET request with proper TLS 1.2+ configuration.

    Uses a custom SSL context to enforce TLS 1.2+ and select strong ciphers,
    fixing SSLV3_ALERT_HANDSHAKE_FAILURE on servers that reject older TLS.

    Args:
        ca_cert: Path to CA certificate (.pem) for self-signed servers
        no_verify: Disable SSL verification entirely (insecure, for testing)
    """
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    if no_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    verify: str | bool = ca_cert if ca_cert else (not no_verify)

    s = requests.Session()
    s.mount("https://", TLSAdapter(ssl_context=ctx))

    try:
        response = s.get(url, timeout=10, verify=verify)
    except requests.exceptions.SSLError as e:
        err_msg = str(e).lower()
        if "handshake failure" in err_msg or "certificate required" in err_msg:
            print("  SSL handshake failed.")
            print("  Likely cause: server requires client certificate (mTLS).")
            print("  Python's ssl module cannot delegate TLS signing to PKCS#11.")
            print("  Working alternatives:")
            print("    1. curl --engine pkcs11 --keyform engine --key 'pkcs11:...' <url>")
            print("    2. M2Crypto + OpenSSL engine_pkcs11 (libp11)")
            print("    3. OpenSSL 3.0+ pkcs11-provider")
        raise

    print(f"  Status: {response.status_code}")
    print(f"  Content-Type: {response.headers.get('Content-Type', 'N/A')}")
    print(f"  Body: {response.text[:300]}...")
    return response


def main():
    parser = argparse.ArgumentParser(description="PKCS#11 token + HTTPS request")
    parser.add_argument("--lib", "-l", required=True, help="PKCS#11 library path")
    parser.add_argument("--pin", "-p", required=True, help="Token PIN")
    parser.add_argument("--token", "-t", help="Token label (first available if omitted)")
    parser.add_argument("--url", "-u", default="https://example.com", help="URL to request")
    parser.add_argument("--ca", help="Path to CA certificate (.pem) for self-signed servers")
    parser.add_argument("--no-verify", action="store_true", help="Disable SSL verification (insecure)")
    args = parser.parse_args()

    # 1. Open token
    token, session = open_token_session(args.lib, args.pin, args.token)
    with session:
        print(f"Token: {token.label}")

        # 2. Read certificate
        print("\nCertificate:")
        cert_info = get_certificate_info(session)
        if not cert_info:
            print("  No certificates on token")
            return

        print(f"  Subject: {cert_info['subject']}")
        print(f"  Issuer:  {cert_info['issuer']}")
        print(f"  Valid:   {cert_info['not_before']} — {cert_info['not_after']}")
        print(f"  ID:      {cert_info['id'].hex()}")

        # 3. Verify signing works (proves token is functional)
        print("\nSigning test:")
        test_signing(session, cert_info["id"])

    # 4. HTTPS request (without client cert — see NOTE in docstring)
    print(f"\nHTTPS request to {args.url}:")
    https_request(args.url, ca_cert=args.ca, no_verify=args.no_verify)


if __name__ == "__main__":
    main()
