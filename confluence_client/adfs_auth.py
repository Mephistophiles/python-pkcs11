"""ADFS WS-Trust authentication via multiple methods.

Supported auth types:
  - certificate: eToken (PKCS#11) → signed WS-Trust RST → certificatemixed endpoint
  - userpass: Username/Password → UsernameToken RST → usernamemixed endpoint
  - cert_file: PEM client cert → mTLS → certificatetransport endpoint
  - kerberos: OS Kerberos ticket → HTTP Negotiate → windowstransport endpoint

Common flow after RST:
  ADFS RSTR → SAML assertion → Confluence SAML consumer → session cookies
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple, Union

import requests

from .exceptions import ADFSError, TokenError

# ── XML namespaces ───────────────────────────────────────────────────

NS = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "a": "http://www.w3.org/2005/08/addressing",
    "u": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
    "wsse": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd",
    "wst": "http://docs.oasis-open.org/ws-sx/ws-trust/200512",
    "wsp": "http://schemas.xmlsoap.org/ws/2004/09/policy",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
}

_BST_VALUE_TYPE = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-x509-token-profile-1.0#X509v3"
)
_BST_ENCODING_TYPE = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-soap-message-security-1.0#Base64Binary"
)
_PASSWORD_TEXT_TYPE = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-username-token-profile-1.0#PasswordText"
)


# ── helpers ──────────────────────────────────────────────────────────

def _qn(prefix: str, local: str) -> str:
    """Qualified name from namespace prefix + local name."""
    return f"{{{NS[prefix]}}}{local}"


def _build_rst_body(envelope: Any, adfs_url: str, realm: str) -> None:
    """Append standard WS-Trust RST body to an envelope (shared across types)."""
    from lxml import etree

    body = etree.SubElement(envelope, _qn("s", "Body"))
    rst = etree.SubElement(body, _qn("wst", "RequestSecurityToken"), nsmap={
        "wst": NS["wst"],
    })
    token_type = etree.SubElement(rst, _qn("wst", "TokenType"))
    token_type.text = "urn:oasis:names:tc:SAML:2.0:assertion"
    key_type = etree.SubElement(rst, _qn("wst", "KeyType"))
    key_type.text = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer"
    request_type = etree.SubElement(rst, _qn("wst", "RequestType"))
    request_type.text = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue"

    applies_to = etree.SubElement(rst, _qn("wsp", "AppliesTo"), nsmap={
        "wsp": NS["wsp"],
    })
    epr = etree.SubElement(applies_to, _qn("a", "EndpointReference"))
    epr_addr = etree.SubElement(epr, _qn("a", "Address"))
    epr_addr.text = realm


def _build_addressing_headers(header: Any, adfs_url: str) -> None:
    """Append WS-Addressing headers (Action, To, MessageID, ReplyTo)."""
    from lxml import etree

    action = etree.SubElement(header, _qn("a", "Action"))
    action.set(f"{{{NS['s']}}}mustUnderstand", "1")
    action.text = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue"

    to = etree.SubElement(header, _qn("a", "To"))
    to.set(f"{{{NS['s']}}}mustUnderstand", "1")
    to.text = adfs_url

    message_id = etree.SubElement(header, _qn("a", "MessageID"))
    message_id.text = f"urn:uuid:{uuid.uuid4()}"

    reply_to = etree.SubElement(header, _qn("a", "ReplyTo"))
    reply_address = etree.SubElement(reply_to, _qn("a", "Address"))
    reply_address.text = "http://www.w3.org/2005/08/addressing/anonymous"


# ── PKCS#11 token wrapper ───────────────────────────────────────────


class PKCS11Token:
    """Wrapper around PyKCS11 for eToken operations."""

    def __init__(self, lib_path: str, pin: str, slot: int = 0) -> None:
        self._lib_path = lib_path
        self._pin = pin
        self._slot = slot
        self._session: Any = None
        self._pkcs11lib: Any = None

    def open(self) -> None:
        try:
            from PyKCS11 import PyKCS11Lib, PyKCS11Error, CKF_RW_SESSION, CKF_SERIAL_SESSION
        except ImportError as exc:
            raise TokenError(
                "PyKCS11 is required for eToken auth. Install with: pip install 'confluence-etoken[adfs]'"
            ) from exc

        try:
            self._pkcs11lib = PyKCS11Lib()
            self._pkcs11lib.load(self._lib_path)
            self._session = self._pkcs11lib.openSession(
                self._slot, CKF_SERIAL_SESSION | CKF_RW_SESSION
            )
            self._session.login(self._pin)
        except PyKCS11Error as exc:
            raise TokenError(f"Failed to open PKCS#11 session: {exc}") from exc

    def close(self) -> None:
        if self._session is not None:
            try:
                self._session.logout()
                self._session.closeSession()
            except Exception:
                pass
            self._session = None

    def __enter__(self) -> PKCS11Token:
        self.open()
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def get_certificate_der(self) -> bytes:
        """Extract X.509 certificate (DER) from the token."""
        from PyKCS11 import PyKCS11Error, CKA_CLASS, CKO_CERTIFICATE, CKA_VALUE

        if self._session is None:
            raise TokenError("PKCS#11 session not open")
        try:
            certs = self._session.findObjects([(CKA_CLASS, CKO_CERTIFICATE)])
            if not certs:
                raise TokenError("No certificate found on eToken")
            attrs = self._session.getAttributeValue(certs[0], [CKA_VALUE])
            return bytes(attrs[0])
        except PyKCS11Error as exc:
            raise TokenError(f"Failed to read certificate: {exc}") from exc

    def sign_sha256_rsa(self, data: bytes) -> bytes:
        """Sign data with the private key on the token (SHA-256 with RSA)."""
        from PyKCS11 import PyKCS11Error, CKA_CLASS, CKO_PRIVATE_KEY, CKM_SHA256_RSA_PKCS, Mechanism

        if self._session is None:
            raise TokenError("PKCS#11 session not open")
        try:
            keys = self._session.findObjects([(CKA_CLASS, CKO_PRIVATE_KEY)])
            if not keys:
                raise TokenError("No private key found on eToken")
            mechanism = Mechanism(CKM_SHA256_RSA_PKCS, None)
            sig = self._session.sign(keys[0], data, mechanism)
            return bytes(sig)
        except PyKCS11Error as exc:
            raise TokenError(f"Signing failed: {exc}") from exc


# ══════════════════════════════════════════════════════════════════════
# RST builders — one per ADFS auth type
# ══════════════════════════════════════════════════════════════════════

# ── 1. Certificate (PKCS#11 message-level signature) ────────────────


def build_wstrust_rst(adfs_url: str, realm: str, cert_der: bytes) -> Any:
    """Build WS-Trust RST with BinarySecurityToken + Signature placeholder.

    Used with certificatemixed endpoint. Returns lxml Element.
    """
    from lxml import etree

    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=5)
    ts_id = "_0"
    bst_id = "X509Token"

    envelope = etree.Element(_qn("s", "Envelope"), nsmap={
        "s": NS["s"], "a": NS["a"], "u": NS["u"],
    })

    header = etree.SubElement(envelope, _qn("s", "Header"))
    _build_addressing_headers(header, adfs_url)

    # Security header
    security = etree.SubElement(header, _qn("wsse", "Security"), nsmap={
        "wsse": NS["wsse"],
    })
    security.set(f"{{{NS['s']}}}mustUnderstand", "1")

    # Timestamp
    timestamp = etree.SubElement(security, _qn("u", "Timestamp"))
    timestamp.set(f"{{{NS['u']}}}Id", ts_id)
    created_el = etree.SubElement(timestamp, _qn("u", "Created"))
    created_el.text = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    expires_el = etree.SubElement(timestamp, _qn("u", "Expires"))
    expires_el.text = expires.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    # BinarySecurityToken (X.509 cert)
    bst = etree.SubElement(security, _qn("wsse", "BinarySecurityToken"))
    bst.set("ValueType", _BST_VALUE_TYPE)
    bst.set("EncodingType", _BST_ENCODING_TYPE)
    bst.set(f"{{{NS['u']}}}Id", bst_id)
    bst.text = base64.b64encode(cert_der).decode("ascii")

    # Signature placeholder
    sig = etree.SubElement(security, _qn("ds", "Signature"), nsmap={"ds": NS["ds"]})
    signed_info = etree.SubElement(sig, _qn("ds", "SignedInfo"))
    c14n_method = etree.SubElement(signed_info, _qn("ds", "CanonicalizationMethod"))
    c14n_method.set("Algorithm", "http://www.w3.org/2001/10/xml-exc-c14n#")
    sig_method = etree.SubElement(signed_info, _qn("ds", "SignatureMethod"))
    sig_method.set("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")

    ref = etree.SubElement(signed_info, _qn("ds", "Reference"))
    ref.set("URI", f"#{ts_id}")
    transforms = etree.SubElement(ref, _qn("ds", "Transforms"))
    transform = etree.SubElement(transforms, _qn("ds", "Transform"))
    transform.set("Algorithm", "http://www.w3.org/2001/10/xml-exc-c14n#")
    digest_method = etree.SubElement(ref, _qn("ds", "DigestMethod"))
    digest_method.set("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256")
    etree.SubElement(ref, _qn("ds", "DigestValue"))  # filled by sign_wstrust_envelope
    etree.SubElement(sig, _qn("ds", "SignatureValue"))  # filled by sign_wstrust_envelope

    key_info = etree.SubElement(sig, _qn("ds", "KeyInfo"))
    str_ref = etree.SubElement(key_info, _qn("wsse", "SecurityTokenReference"))
    wsse_ref = etree.SubElement(str_ref, _qn("wsse", "Reference"))
    wsse_ref.set("URI", f"#{bst_id}")
    wsse_ref.set("ValueType", _BST_VALUE_TYPE)

    _build_rst_body(envelope, adfs_url, realm)
    return envelope


# ── 2. Username/Password (UsernameToken) ────────────────────────────


def build_wstrust_rst_userpass(
    adfs_url: str, realm: str, username: str, password: str
) -> Any:
    """Build WS-Trust RST with UsernameToken in Security header.

    Used with usernamemixed endpoint. Returns lxml Element.
    """
    from lxml import etree

    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=5)

    envelope = etree.Element(_qn("s", "Envelope"), nsmap={
        "s": NS["s"], "a": NS["a"], "u": NS["u"],
    })

    header = etree.SubElement(envelope, _qn("s", "Header"))
    _build_addressing_headers(header, adfs_url)

    # Security header
    security = etree.SubElement(header, _qn("wsse", "Security"), nsmap={
        "wsse": NS["wsse"],
    })
    security.set(f"{{{NS['s']}}}mustUnderstand", "1")

    # Timestamp
    timestamp = etree.SubElement(security, _qn("u", "Timestamp"))
    timestamp.set(f"{{{NS['u']}}}Id", "_0")
    created_el = etree.SubElement(timestamp, _qn("u", "Created"))
    created_el.text = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    expires_el = etree.SubElement(timestamp, _qn("u", "Expires"))
    expires_el.text = expires.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    # UsernameToken
    ut = etree.SubElement(security, _qn("wsse", "UsernameToken"))
    ut.set(f"{{{NS['u']}}}Id", "UsernameToken-1")
    user_el = etree.SubElement(ut, _qn("wsse", "Username"))
    user_el.text = username
    pass_el = etree.SubElement(ut, _qn("wsse", "Password"))
    pass_el.set("Type", _PASSWORD_TEXT_TYPE)
    pass_el.text = password

    _build_rst_body(envelope, adfs_url, realm)
    return envelope


# ── 3. Transport-level (cert_file / kerberos) ───────────────────────


def build_wstrust_rst_transport(adfs_url: str, realm: str) -> Any:
    """Build minimal WS-Trust RST without message-level security.

    Authentication is at transport level (mTLS or HTTP Negotiate).
    Used with certificatetransport / windowstransport endpoints.
    Returns lxml Element.
    """
    from lxml import etree

    envelope = etree.Element(_qn("s", "Envelope"), nsmap={
        "s": NS["s"], "a": NS["a"],
    })

    header = etree.SubElement(envelope, _qn("s", "Header"))
    _build_addressing_headers(header, adfs_url)

    _build_rst_body(envelope, adfs_url, realm)
    return envelope


# ── XML Signature (for certificate type only) ───────────────────────


def sign_wstrust_envelope(envelope: Any, token: PKCS11Token) -> str:
    """Compute XML-DSIG for the WS-Trust envelope and return signed XML string."""
    from lxml import etree

    def _find(el: Any, xpath: str) -> Any:
        return el.find(xpath, namespaces=NS)

    security = _find(envelope, ".//wsse:Security")
    timestamp = _find(security, "u:Timestamp")
    sig = _find(security, "ds:Signature")
    signed_info = _find(sig, "ds:SignedInfo")
    digest_value_el = _find(signed_info, ".//ds:DigestValue")
    sig_value_el = _find(sig, "ds:SignatureValue")

    # 1. Digest of Timestamp
    ts_c14n = etree.tostring(timestamp, method="c14n", exclusive=True)
    digest = hashlib.sha256(ts_c14n).digest()
    digest_value_el.text = base64.b64encode(digest).decode("ascii")

    # 2. Sign SignedInfo
    si_c14n = etree.tostring(signed_info, method="c14n", exclusive=True)
    signature = token.sign_sha256_rsa(si_c14n)
    sig_value_el.text = base64.b64encode(signature).decode("ascii")

    return etree.tostring(envelope, xml_declaration=True, encoding="UTF-8").decode("utf-8")


def _serialize_envelope(envelope: Any) -> str:
    """Serialize lxml envelope to XML string (no signature needed)."""
    from lxml import etree
    return etree.tostring(envelope, xml_declaration=True, encoding="UTF-8").decode("utf-8")


# ── ADFS communication ──────────────────────────────────────────────


def send_rst_to_adfs(
    rst_xml: str,
    adfs_url: str,
    *,
    verify_ssl: bool = True,
    timeout: int = 30,
    client_cert: Optional[Union[str, Tuple[str, str]]] = None,
    http_auth: Any = None,
) -> str:
    """POST the WS-Trust RST to ADFS and return the RSTR XML.

    Args:
        client_cert: PEM cert path, or (cert, key) tuple for mTLS.
        http_auth: requests auth object (e.g., HTTPKerberosAuth).
    """
    kwargs: Dict[str, Any] = {
        "data": rst_xml.encode("utf-8"),
        "headers": {"Content-Type": "application/soap+xml; charset=utf-8"},
        "verify": verify_ssl,
        "timeout": timeout,
    }
    if client_cert is not None:
        kwargs["cert"] = client_cert
    if http_auth is not None:
        kwargs["auth"] = http_auth

    resp = requests.post(adfs_url, **kwargs)
    if not resp.ok:
        raise ADFSError(f"ADFS returned HTTP {resp.status_code}: {resp.text[:500]}")
    return resp.text


def parse_saml_assertion(rstr_xml: str) -> str:
    """Extract the SAML assertion XML from an ADFS RSTR response."""
    from lxml import etree

    doc = etree.fromstring(rstr_xml.encode("utf-8"))
    assertion = doc.find(
        ".//wst:RequestedSecurityToken/saml:Assertion", namespaces=NS,
    )
    if assertion is None:
        assertion = doc.find(".//saml:Assertion", namespaces=NS)
    if assertion is None:
        raise ADFSError("No SAML assertion found in ADFS response")
    return etree.tostring(assertion, encoding="unicode")


# ── Confluence SAML consumer ────────────────────────────────────────


def exchange_saml_for_session(
    saml_assertion: str,
    confluence_base_url: str,
    *,
    verify_ssl: bool = True,
    timeout: int = 30,
) -> Dict[str, str]:
    """POST SAMLResponse to Confluence SAML consumer and return session cookies."""
    saml_b64 = base64.b64encode(saml_assertion.encode("utf-8")).decode("ascii")
    acs_url = f"{confluence_base_url}/plugins/servlet/samlconsumer"

    session = requests.Session()
    resp = session.post(
        acs_url,
        data={"SAMLResponse": saml_b64},
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        verify=verify_ssl,
        timeout=timeout,
        allow_redirects=True,
    )
    if not resp.ok:
        raise ADFSError(
            f"Confluence SAML consumer returned HTTP {resp.status_code}: {resp.text[:500]}"
        )
    cookies = dict(session.cookies)
    if not cookies:
        raise ADFSError("No session cookies received from Confluence SAML consumer")
    return cookies


# ══════════════════════════════════════════════════════════════════════
# Orchestrators — one per auth type, plus unified dispatcher
# ══════════════════════════════════════════════════════════════════════


def _common_exchange(
    rstr_xml: str,
    confluence_base_url: str,
    *,
    verify_ssl: bool,
    timeout: int,
) -> Dict[str, str]:
    """Parse SAML from RSTR and exchange for Confluence session cookies."""
    assertion = parse_saml_assertion(rstr_xml)
    return exchange_saml_for_session(
        assertion, confluence_base_url, verify_ssl=verify_ssl, timeout=timeout,
    )


def _authenticate_certificate(
    pkcs11_lib: str,
    pin: str,
    adfs_url: str,
    realm: str,
    confluence_base_url: str,
    *,
    pkcs11_slot: int = 0,
    verify_ssl: bool = True,
    timeout: int = 30,
) -> Dict[str, str]:
    """ADFS certificate auth via PKCS#11 eToken (message-level signature)."""
    with PKCS11Token(pkcs11_lib, pin, pkcs11_slot) as token:
        cert_der = token.get_certificate_der()
        envelope = build_wstrust_rst(adfs_url, realm, cert_der)
        signed_xml = sign_wstrust_envelope(envelope, token)

    rstr_xml = send_rst_to_adfs(
        signed_xml, adfs_url, verify_ssl=verify_ssl, timeout=timeout,
    )
    return _common_exchange(rstr_xml, confluence_base_url, verify_ssl=verify_ssl, timeout=timeout)


def _authenticate_userpass(
    username: str,
    password: str,
    adfs_url: str,
    realm: str,
    confluence_base_url: str,
    *,
    verify_ssl: bool = True,
    timeout: int = 30,
) -> Dict[str, str]:
    """ADFS username/password auth via UsernameToken (usernamemixed endpoint)."""
    envelope = build_wstrust_rst_userpass(adfs_url, realm, username, password)
    rst_xml = _serialize_envelope(envelope)

    rstr_xml = send_rst_to_adfs(
        rst_xml, adfs_url, verify_ssl=verify_ssl, timeout=timeout,
    )
    return _common_exchange(rstr_xml, confluence_base_url, verify_ssl=verify_ssl, timeout=timeout)


def _authenticate_cert_file(
    cert_file: str,
    adfs_url: str,
    realm: str,
    confluence_base_url: str,
    *,
    cert_key: Optional[str] = None,
    verify_ssl: bool = True,
    timeout: int = 30,
) -> Dict[str, str]:
    """ADFS cert_file auth via mTLS (certificatetransport endpoint)."""
    envelope = build_wstrust_rst_transport(adfs_url, realm)
    rst_xml = _serialize_envelope(envelope)

    client_cert: Union[str, Tuple[str, str]]
    if cert_key:
        client_cert = (cert_file, cert_key)
    else:
        client_cert = cert_file

    rstr_xml = send_rst_to_adfs(
        rst_xml, adfs_url,
        verify_ssl=verify_ssl, timeout=timeout, client_cert=client_cert,
    )
    return _common_exchange(rstr_xml, confluence_base_url, verify_ssl=verify_ssl, timeout=timeout)


def _authenticate_kerberos(
    adfs_url: str,
    realm: str,
    confluence_base_url: str,
    *,
    verify_ssl: bool = True,
    timeout: int = 30,
) -> Dict[str, str]:
    """ADFS Kerberos auth via HTTP Negotiate (windowstransport endpoint)."""
    try:
        from requests_kerberos import HTTPKerberosAuth
    except ImportError as exc:
        raise ADFSError(
            "requests-kerberos is required for Kerberos auth. "
            "Install with: pip install 'confluence-etoken[kerberos]'"
        ) from exc

    envelope = build_wstrust_rst_transport(adfs_url, realm)
    rst_xml = _serialize_envelope(envelope)

    rstr_xml = send_rst_to_adfs(
        rst_xml, adfs_url,
        verify_ssl=verify_ssl, timeout=timeout, http_auth=HTTPKerberosAuth(),
    )
    return _common_exchange(rstr_xml, confluence_base_url, verify_ssl=verify_ssl, timeout=timeout)


# ── Unified dispatcher ──────────────────────────────────────────────


def authenticate_adfs(
    adfs_url: str,
    realm: str,
    confluence_base_url: str,
    *,
    adfs_auth_type: str = "certificate",
    # certificate params
    pkcs11_lib: Optional[str] = None,
    pin: Optional[str] = None,
    pkcs11_slot: int = 0,
    # userpass params
    username: Optional[str] = None,
    password: Optional[str] = None,
    # cert_file params
    cert_file: Optional[str] = None,
    cert_key: Optional[str] = None,
    # common
    verify_ssl: bool = True,
    timeout: int = 30,
) -> Dict[str, str]:
    """Full ADFS authentication flow. Returns session cookies for Confluence.

    Dispatches to the appropriate flow based on adfs_auth_type.
    """
    if adfs_auth_type == "certificate":
        return _authenticate_certificate(
            pkcs11_lib=pkcs11_lib, pin=pin,
            adfs_url=adfs_url, realm=realm,
            confluence_base_url=confluence_base_url,
            pkcs11_slot=pkcs11_slot,
            verify_ssl=verify_ssl, timeout=timeout,
        )
    elif adfs_auth_type == "userpass":
        return _authenticate_userpass(
            username=username, password=password,
            adfs_url=adfs_url, realm=realm,
            confluence_base_url=confluence_base_url,
            verify_ssl=verify_ssl, timeout=timeout,
        )
    elif adfs_auth_type == "cert_file":
        return _authenticate_cert_file(
            cert_file=cert_file,
            adfs_url=adfs_url, realm=realm,
            confluence_base_url=confluence_base_url,
            cert_key=cert_key,
            verify_ssl=verify_ssl, timeout=timeout,
        )
    elif adfs_auth_type == "kerberos":
        return _authenticate_kerberos(
            adfs_url=adfs_url, realm=realm,
            confluence_base_url=confluence_base_url,
            verify_ssl=verify_ssl, timeout=timeout,
        )
    else:
        raise ADFSError(f"Unknown adfs_auth_type: {adfs_auth_type!r}")
