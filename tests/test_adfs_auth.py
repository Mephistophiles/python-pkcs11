"""Tests for ADFS authentication module."""

from __future__ import annotations

import base64
from unittest.mock import MagicMock, patch

import pytest
import responses

from confluence_client.adfs_auth import (
    PKCS11Token,
    authenticate_adfs,
    build_wstrust_rst,
    build_wstrust_rst_userpass,
    build_wstrust_rst_transport,
    exchange_saml_for_session,
    parse_saml_assertion,
    send_rst_to_adfs,
    sign_wstrust_envelope,
    _serialize_envelope,
    NS,
)
from confluence_client.exceptions import ADFSError, TokenError


# ── Sample data ──────────────────────────────────────────────────────

SAMPLE_CERT_DER = b"\x30\x82" + b"\x00" * 100  # Fake DER cert bytes

SAMPLE_RSTR_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://www.w3.org/2005/08/addressing"
            xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
  <s:Body>
    <wst:RequestSecurityTokenResponse xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512">
      <wst:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</wst:TokenType>
      <wst:RequestedSecurityToken>
        <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                        ID="_abc123" IssueInstant="2025-01-01T00:00:00Z" Version="2.0">
          <saml:Issuer>https://adfs.example.com</saml:Issuer>
          <saml:Subject>
            <saml:NameID>user@example.com</saml:NameID>
          </saml:Subject>
        </saml:Assertion>
      </wst:RequestedSecurityToken>
    </wst:RequestSecurityTokenResponse>
  </s:Body>
</s:Envelope>"""

SAMPLE_RSTR_NO_ASSERTION = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <wst:RequestSecurityTokenResponse xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512">
      <wst:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</wst:TokenType>
    </wst:RequestSecurityTokenResponse>
  </s:Body>
</s:Envelope>"""


# ── PKCS11Token ──────────────────────────────────────────────────────


class TestPKCS11Token:
    @patch("confluence_client.adfs_auth.PKCS11Token.open")
    @patch("confluence_client.adfs_auth.PKCS11Token.close")
    def test_context_manager(self, mock_close, mock_open):
        with PKCS11Token("/lib.so", "1234") as token:
            mock_open.assert_called_once()
        mock_close.assert_called_once()

    def test_open_imports_pykcs11(self):
        with patch.dict("sys.modules", {"PyKCS11": None}):
            token = PKCS11Token("/lib.so", "1234")
            with pytest.raises(TokenError, match="PyKCS11 is required"):
                token.open()

    def test_open_pykcs11_error(self):
        mock_pykcs11 = MagicMock()
        mock_pykcs11.PyKCS11Error = type("PyKCS11Error", (Exception,), {})
        mock_pykcs11.CKF_RW_SESSION = 0x02
        mock_pykcs11.CKF_SERIAL_SESSION = 0x04
        mock_lib = MagicMock()
        mock_lib.openSession.side_effect = mock_pykcs11.PyKCS11Error("slot error")
        mock_pykcs11.PyKCS11Lib.return_value = mock_lib

        with patch.dict("sys.modules", {"PyKCS11": mock_pykcs11}):
            token = PKCS11Token("/lib.so", "1234")
            with pytest.raises(TokenError, match="Failed to open"):
                token.open()

    def test_open_success(self):
        mock_pykcs11 = MagicMock()
        mock_pykcs11.PyKCS11Error = type("PyKCS11Error", (Exception,), {})
        mock_pykcs11.CKF_RW_SESSION = 0x02
        mock_pykcs11.CKF_SERIAL_SESSION = 0x04
        mock_session = MagicMock()
        mock_lib = MagicMock()
        mock_lib.openSession.return_value = mock_session
        mock_pykcs11.PyKCS11Lib.return_value = mock_lib

        with patch.dict("sys.modules", {"PyKCS11": mock_pykcs11}):
            token = PKCS11Token("/lib.so", "1234", slot=2)
            token.open()
            mock_lib.load.assert_called_once_with("/lib.so")
            mock_lib.openSession.assert_called_once_with(2, 0x04 | 0x02)
            mock_session.login.assert_called_once_with("1234")
            token.close()

    def test_get_certificate_der_no_session(self):
        token = PKCS11Token("/lib.so", "1234")
        with pytest.raises(TokenError, match="session not open"):
            token.get_certificate_der()

    def test_get_certificate_der_no_certs(self):
        mock_pykcs11 = MagicMock()
        mock_pykcs11.PyKCS11Error = type("PyKCS11Error", (Exception,), {})
        mock_pykcs11.CKA_CLASS = 0
        mock_pykcs11.CKO_CERTIFICATE = 1
        mock_pykcs11.CKA_VALUE = 17
        mock_session = MagicMock()
        mock_session.findObjects.return_value = []

        with patch.dict("sys.modules", {"PyKCS11": mock_pykcs11}):
            token = PKCS11Token("/lib.so", "1234")
            token._session = mock_session
            with pytest.raises(TokenError, match="No certificate found"):
                token.get_certificate_der()

    def test_get_certificate_der_success(self):
        mock_pykcs11 = MagicMock()
        mock_pykcs11.PyKCS11Error = type("PyKCS11Error", (Exception,), {})
        mock_pykcs11.CKA_CLASS = 0
        mock_pykcs11.CKO_CERTIFICATE = 1
        mock_pykcs11.CKA_VALUE = 17
        cert_bytes = list(b"\x30\x82\x01\x00")
        mock_session = MagicMock()
        mock_session.findObjects.return_value = [MagicMock()]
        mock_session.getAttributeValue.return_value = [cert_bytes]

        with patch.dict("sys.modules", {"PyKCS11": mock_pykcs11}):
            token = PKCS11Token("/lib.so", "1234")
            token._session = mock_session
            result = token.get_certificate_der()
            assert result == bytes(cert_bytes)

    def test_sign_sha256_rsa_no_session(self):
        token = PKCS11Token("/lib.so", "1234")
        with pytest.raises(TokenError, match="session not open"):
            token.sign_sha256_rsa(b"data")

    def test_sign_sha256_rsa_no_key(self):
        mock_pykcs11 = MagicMock()
        mock_pykcs11.PyKCS11Error = type("PyKCS11Error", (Exception,), {})
        mock_pykcs11.CKA_CLASS = 0
        mock_pykcs11.CKO_PRIVATE_KEY = 3
        mock_pykcs11.CKM_SHA256_RSA_PKCS = 0x40
        mock_pykcs11.Mechanism = MagicMock()
        mock_session = MagicMock()
        mock_session.findObjects.return_value = []

        with patch.dict("sys.modules", {"PyKCS11": mock_pykcs11}):
            token = PKCS11Token("/lib.so", "1234")
            token._session = mock_session
            with pytest.raises(TokenError, match="No private key"):
                token.sign_sha256_rsa(b"data")

    def test_sign_sha256_rsa_success(self):
        mock_pykcs11 = MagicMock()
        mock_pykcs11.PyKCS11Error = type("PyKCS11Error", (Exception,), {})
        mock_pykcs11.CKA_CLASS = 0
        mock_pykcs11.CKO_PRIVATE_KEY = 3
        mock_pykcs11.CKM_SHA256_RSA_PKCS = 0x40
        mock_pykcs11.Mechanism = MagicMock()
        sig_bytes = list(b"\x01\x02\x03\x04")
        mock_session = MagicMock()
        mock_key = MagicMock()
        mock_session.findObjects.return_value = [mock_key]
        mock_session.sign.return_value = sig_bytes

        with patch.dict("sys.modules", {"PyKCS11": mock_pykcs11}):
            token = PKCS11Token("/lib.so", "1234")
            token._session = mock_session
            result = token.sign_sha256_rsa(b"data")
            assert result == bytes(sig_bytes)

    def test_close_without_open(self):
        token = PKCS11Token("/lib.so", "1234")
        token.close()  # no error


# ── build_wstrust_rst (certificate) ─────────────────────────────────


class TestBuildWsTrustRst:
    def test_structure(self):
        envelope = build_wstrust_rst(
            "https://adfs.example.com/adfs/services/trust/13/certificatemixed",
            "https://confluence.example.com",
            SAMPLE_CERT_DER,
        )
        assert envelope.tag == f"{{{NS['s']}}}Envelope"

        action = envelope.find(".//a:Action", namespaces=NS)
        assert action is not None
        assert "RST/Issue" in action.text

        to = envelope.find(".//a:To", namespaces=NS)
        assert to.text == "https://adfs.example.com/adfs/services/trust/13/certificatemixed"

        security = envelope.find(".//wsse:Security", namespaces=NS)
        assert security is not None

        timestamp = security.find("u:Timestamp", namespaces=NS)
        assert timestamp is not None

        bst = security.find("wsse:BinarySecurityToken", namespaces=NS)
        assert bst is not None
        assert bst.text == base64.b64encode(SAMPLE_CERT_DER).decode("ascii")

        sig = security.find("ds:Signature", namespaces=NS)
        assert sig is not None

        rst = envelope.find(".//wst:RequestSecurityToken", namespaces=NS)
        assert rst is not None
        assert "SAML:2.0:assertion" in rst.find("wst:TokenType", namespaces=NS).text
        assert "Bearer" in rst.find("wst:KeyType", namespaces=NS).text

        addr = rst.find(".//a:Address", namespaces=NS)
        assert addr.text == "https://confluence.example.com"

    def test_cert_encoding(self):
        envelope = build_wstrust_rst("https://adfs/trust", "https://realm", SAMPLE_CERT_DER)
        bst = envelope.find(".//wsse:BinarySecurityToken", namespaces=NS)
        assert base64.b64decode(bst.text) == SAMPLE_CERT_DER

    def test_message_id_unique(self):
        env1 = build_wstrust_rst("https://adfs", "https://realm", SAMPLE_CERT_DER)
        env2 = build_wstrust_rst("https://adfs", "https://realm", SAMPLE_CERT_DER)
        mid1 = env1.find(".//a:MessageID", namespaces=NS).text
        mid2 = env2.find(".//a:MessageID", namespaces=NS).text
        assert mid1 != mid2


# ── build_wstrust_rst_userpass ───────────────────────────────────────


class TestBuildWsTrustRstUserpass:
    def test_structure(self):
        envelope = build_wstrust_rst_userpass(
            "https://adfs/trust/usernamemixed", "https://realm",
            "DOMAIN\\user", "s3cret",
        )
        assert envelope.tag == f"{{{NS['s']}}}Envelope"

        # Check addressing
        action = envelope.find(".//a:Action", namespaces=NS)
        assert "RST/Issue" in action.text

        # Check security header has UsernameToken
        security = envelope.find(".//wsse:Security", namespaces=NS)
        assert security is not None

        ut = security.find("wsse:UsernameToken", namespaces=NS)
        assert ut is not None
        username = ut.find("wsse:Username", namespaces=NS)
        assert username.text == "DOMAIN\\user"
        password = ut.find("wsse:Password", namespaces=NS)
        assert password.text == "s3cret"
        assert "PasswordText" in password.get("Type")

        # Check Timestamp exists
        timestamp = security.find("u:Timestamp", namespaces=NS)
        assert timestamp is not None

        # No BinarySecurityToken or Signature
        bst = security.find("wsse:BinarySecurityToken", namespaces=NS)
        assert bst is None
        sig = security.find("ds:Signature", namespaces=NS)
        assert sig is None

        # Check RST body
        rst = envelope.find(".//wst:RequestSecurityToken", namespaces=NS)
        assert rst is not None
        assert "SAML:2.0:assertion" in rst.find("wst:TokenType", namespaces=NS).text

    def test_realm_in_applies_to(self):
        envelope = build_wstrust_rst_userpass(
            "https://adfs/trust", "https://my-realm", "u", "p",
        )
        addr = envelope.find(".//wsp:AppliesTo//a:Address", namespaces=NS)
        assert addr.text == "https://my-realm"


# ── build_wstrust_rst_transport ──────────────────────────────────────


class TestBuildWsTrustRstTransport:
    def test_structure(self):
        envelope = build_wstrust_rst_transport(
            "https://adfs/trust/certificatetransport", "https://realm",
        )
        assert envelope.tag == f"{{{NS['s']}}}Envelope"

        # Has addressing headers
        action = envelope.find(".//a:Action", namespaces=NS)
        assert "RST/Issue" in action.text

        # No Security header at all
        security = envelope.find(".//wsse:Security", namespaces=NS)
        assert security is None

        # Has RST body
        rst = envelope.find(".//wst:RequestSecurityToken", namespaces=NS)
        assert rst is not None

    def test_realm(self):
        envelope = build_wstrust_rst_transport("https://adfs/trust", "https://my-realm")
        addr = envelope.find(".//wsp:AppliesTo//a:Address", namespaces=NS)
        assert addr.text == "https://my-realm"


# ── sign_wstrust_envelope ────────────────────────────────────────────


class TestSignWsTrustEnvelope:
    def test_digest_and_signature_filled(self):
        envelope = build_wstrust_rst("https://adfs/trust", "https://realm", SAMPLE_CERT_DER)
        mock_token = MagicMock(spec=PKCS11Token)
        mock_token.sign_sha256_rsa.return_value = b"\xaa\xbb\xcc\xdd" * 16

        signed_xml = sign_wstrust_envelope(envelope, mock_token)
        assert isinstance(signed_xml, str)
        assert "<?xml" in signed_xml

        from lxml import etree
        doc = etree.fromstring(signed_xml.encode("utf-8"))
        digest_val = doc.find(".//ds:DigestValue", namespaces=NS)
        sig_val = doc.find(".//ds:SignatureValue", namespaces=NS)

        assert digest_val is not None and digest_val.text
        assert sig_val is not None and sig_val.text
        base64.b64decode(digest_val.text)
        base64.b64decode(sig_val.text)
        mock_token.sign_sha256_rsa.assert_called_once()


# ── _serialize_envelope ──────────────────────────────────────────────


class TestSerializeEnvelope:
    def test_returns_xml_string(self):
        envelope = build_wstrust_rst_transport("https://adfs/trust", "https://realm")
        xml = _serialize_envelope(envelope)
        assert isinstance(xml, str)
        assert "<?xml" in xml
        assert "Envelope" in xml


# ── parse_saml_assertion ─────────────────────────────────────────────


class TestParseSamlAssertion:
    def test_success(self):
        assertion_xml = parse_saml_assertion(SAMPLE_RSTR_XML)
        assert "<saml:Assertion" in assertion_xml or "<Assertion" in assertion_xml
        assert "user@example.com" in assertion_xml

    def test_no_assertion_raises(self):
        with pytest.raises(ADFSError, match="No SAML assertion"):
            parse_saml_assertion(SAMPLE_RSTR_NO_ASSERTION)


# ── send_rst_to_adfs ────────────────────────────────────────────────


class TestSendRstToAdfs:
    @responses.activate
    def test_success(self):
        adfs_url = "https://adfs.example.com/adfs/services/trust/13/certificatemixed"
        responses.add(
            responses.POST, adfs_url, body=SAMPLE_RSTR_XML, status=200,
            content_type="application/soap+xml",
        )
        result = send_rst_to_adfs("<Envelope/>", adfs_url)
        assert "RequestSecurityTokenResponse" in result

    @responses.activate
    def test_http_error(self):
        adfs_url = "https://adfs.example.com/trust"
        responses.add(responses.POST, adfs_url, body="Server Error", status=500)
        with pytest.raises(ADFSError, match="HTTP 500"):
            send_rst_to_adfs("<Envelope/>", adfs_url)

    @responses.activate
    def test_with_client_cert(self):
        adfs_url = "https://adfs.example.com/trust/certificatetransport"
        responses.add(responses.POST, adfs_url, body=SAMPLE_RSTR_XML, status=200)
        result = send_rst_to_adfs(
            "<Envelope/>", adfs_url, client_cert=("/cert.pem", "/key.pem"),
        )
        assert "RequestSecurityTokenResponse" in result

    @responses.activate
    def test_with_http_auth(self):
        adfs_url = "https://adfs.example.com/trust/windowstransport"
        responses.add(responses.POST, adfs_url, body=SAMPLE_RSTR_XML, status=200)
        mock_auth = MagicMock()
        result = send_rst_to_adfs("<Envelope/>", adfs_url, http_auth=mock_auth)
        assert "RequestSecurityTokenResponse" in result


# ── exchange_saml_for_session ────────────────────────────────────────


class TestExchangeSamlForSession:
    def test_success(self):
        with patch("confluence_client.adfs_auth.requests.Session") as MockSession:
            mock_session = MagicMock()
            MockSession.return_value = mock_session
            mock_resp = MagicMock()
            mock_resp.ok = True
            mock_session.post.return_value = mock_resp
            mock_session.cookies = {"JSESSIONID": "abc123"}

            cookies = exchange_saml_for_session(
                "<saml:Assertion/>", "https://confluence.example.com"
            )
            assert cookies == {"JSESSIONID": "abc123"}

    def test_http_error(self):
        with patch("confluence_client.adfs_auth.requests.Session") as MockSession:
            mock_session = MagicMock()
            MockSession.return_value = mock_session
            mock_resp = MagicMock()
            mock_resp.ok = False
            mock_resp.status_code = 403
            mock_resp.text = "Forbidden"
            mock_session.post.return_value = mock_resp

            with pytest.raises(ADFSError, match="HTTP 403"):
                exchange_saml_for_session("<saml:Assertion/>", "https://confluence")

    def test_no_cookies_error(self):
        with patch("confluence_client.adfs_auth.requests.Session") as MockSession:
            mock_session = MagicMock()
            MockSession.return_value = mock_session
            mock_resp = MagicMock()
            mock_resp.ok = True
            mock_session.post.return_value = mock_resp
            mock_session.cookies = {}

            with pytest.raises(ADFSError, match="No session cookies"):
                exchange_saml_for_session("<saml:Assertion/>", "https://confluence")


# ── authenticate_adfs — unified dispatcher ───────────────────────────


class TestAuthenticateAdfs:
    @patch("confluence_client.adfs_auth._authenticate_certificate")
    def test_certificate_dispatch(self, mock_cert):
        mock_cert.return_value = {"JSESSIONID": "cert123"}
        cookies = authenticate_adfs(
            "https://adfs/trust", "https://realm", "https://confluence",
            adfs_auth_type="certificate",
            pkcs11_lib="/lib.so", pin="1234",
        )
        assert cookies == {"JSESSIONID": "cert123"}
        mock_cert.assert_called_once()

    @patch("confluence_client.adfs_auth._authenticate_userpass")
    def test_userpass_dispatch(self, mock_userpass):
        mock_userpass.return_value = {"JSESSIONID": "user123"}
        cookies = authenticate_adfs(
            "https://adfs/trust", "https://realm", "https://confluence",
            adfs_auth_type="userpass",
            username="DOMAIN\\user", password="s3cret",
        )
        assert cookies == {"JSESSIONID": "user123"}
        mock_userpass.assert_called_once()

    @patch("confluence_client.adfs_auth._authenticate_cert_file")
    def test_cert_file_dispatch(self, mock_cf):
        mock_cf.return_value = {"JSESSIONID": "cf123"}
        cookies = authenticate_adfs(
            "https://adfs/trust", "https://realm", "https://confluence",
            adfs_auth_type="cert_file",
            cert_file="/cert.pem", cert_key="/key.pem",
        )
        assert cookies == {"JSESSIONID": "cf123"}
        mock_cf.assert_called_once()

    @patch("confluence_client.adfs_auth._authenticate_kerberos")
    def test_kerberos_dispatch(self, mock_krb):
        mock_krb.return_value = {"JSESSIONID": "krb123"}
        cookies = authenticate_adfs(
            "https://adfs/trust", "https://realm", "https://confluence",
            adfs_auth_type="kerberos",
        )
        assert cookies == {"JSESSIONID": "krb123"}
        mock_krb.assert_called_once()

    def test_unknown_type_raises(self):
        with pytest.raises(ADFSError, match="Unknown adfs_auth_type"):
            authenticate_adfs(
                "https://adfs/trust", "https://realm", "https://confluence",
                adfs_auth_type="magic",
            )

    @patch("confluence_client.adfs_auth.PKCS11Token")
    def test_certificate_token_error_propagates(self, MockToken):
        mock_token_inst = MagicMock()
        MockToken.return_value = mock_token_inst
        mock_token_inst.__enter__ = MagicMock(return_value=mock_token_inst)
        mock_token_inst.__exit__ = MagicMock(return_value=False)
        mock_token_inst.get_certificate_der.side_effect = TokenError("No cert")

        with pytest.raises(TokenError, match="No cert"):
            authenticate_adfs(
                "https://adfs/trust", "https://realm", "https://confluence",
                adfs_auth_type="certificate",
                pkcs11_lib="/lib.so", pin="1234",
            )


# ── kerberos import error ────────────────────────────────────────────


class TestKerberosImportError:
    @patch("confluence_client.adfs_auth.send_rst_to_adfs")
    def test_missing_requests_kerberos(self, _):
        with patch.dict("sys.modules", {"requests_kerberos": None}):
            with pytest.raises(ADFSError, match="requests-kerberos is required"):
                authenticate_adfs(
                    "https://adfs/trust", "https://realm", "https://confluence",
                    adfs_auth_type="kerberos",
                )


# ── _authenticate_userpass full flow ─────────────────────────────────


class TestAuthenticateUserpassFlow:
    @patch("confluence_client.adfs_auth._common_exchange")
    @patch("confluence_client.adfs_auth.send_rst_to_adfs")
    def test_full_flow(self, mock_send, mock_exchange):
        mock_send.return_value = SAMPLE_RSTR_XML
        mock_exchange.return_value = {"JSESSIONID": "up123"}

        cookies = authenticate_adfs(
            "https://adfs/trust/usernamemixed", "https://realm", "https://confluence",
            adfs_auth_type="userpass",
            username="admin", password="pass",
        )
        assert cookies == {"JSESSIONID": "up123"}
        # Verify RST was sent (contains UsernameToken)
        sent_xml = mock_send.call_args[0][0]
        assert "admin" in sent_xml


# ── _authenticate_cert_file full flow ────────────────────────────────


class TestAuthenticateCertFileFlow:
    @patch("confluence_client.adfs_auth._common_exchange")
    @patch("confluence_client.adfs_auth.send_rst_to_adfs")
    def test_with_key(self, mock_send, mock_exchange):
        mock_send.return_value = SAMPLE_RSTR_XML
        mock_exchange.return_value = {"JSESSIONID": "cf123"}

        cookies = authenticate_adfs(
            "https://adfs/trust/certificatetransport", "https://realm", "https://confluence",
            adfs_auth_type="cert_file",
            cert_file="/cert.pem", cert_key="/key.pem",
        )
        assert cookies == {"JSESSIONID": "cf123"}
        # Verify client cert was passed
        call_kwargs = mock_send.call_args[1]
        assert call_kwargs["client_cert"] == ("/cert.pem", "/key.pem")

    @patch("confluence_client.adfs_auth._common_exchange")
    @patch("confluence_client.adfs_auth.send_rst_to_adfs")
    def test_without_key(self, mock_send, mock_exchange):
        mock_send.return_value = SAMPLE_RSTR_XML
        mock_exchange.return_value = {"JSESSIONID": "cf456"}

        cookies = authenticate_adfs(
            "https://adfs/trust", "https://realm", "https://confluence",
            adfs_auth_type="cert_file",
            cert_file="/combined.pem",
        )
        assert cookies == {"JSESSIONID": "cf456"}
        call_kwargs = mock_send.call_args[1]
        assert call_kwargs["client_cert"] == "/combined.pem"
