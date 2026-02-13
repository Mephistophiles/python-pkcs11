# Architecture — Confluence eToken API Client

## Overview

Python CLI + library for Confluence Server/DC REST API with multi-mode authentication: Personal Access Token, ADFS (4 sub-types), OAuth 2.0 client credentials, cookie.

Package: `confluence-etoken` v0.1.0, Python >= 3.9.

Entry point CLI: `confluence` (`confluence_client.cli:main`).

---

## File Structure

```
confluence_client/
    __init__.py          # Public API re-exports (__all__: 15 symbols)
    exceptions.py        # Exception hierarchy (7 classes)
    config.py            # ConfluenceConfig (frozen dataclass) + load_config()
    models.py            # Data models: Page, Space, Attachment, SearchResult, SearchResponse
    connectivity.py      # check_host_reachable() — TCP socket probe
    client.py            # ConfluenceClient — HTTP wrapper + auth dispatcher
    cli.py               # Click CLI (22 options on root group)
    adfs_auth.py         # ADFS WS-Trust: 4 auth types, PKCS#11, XML-DSIG, SAML exchange
    oauth_auth.py        # OAuth 2.0 client_credentials grant
tests/
    conftest.py          # Shared fixtures (config, client)
    test_adfs_auth.py    # 39 tests — PKCS#11, RST builders, sign, SAML, dispatchers
    test_oauth_auth.py   # 4 tests — obtain_oauth_token
    test_client.py       # 16 tests — HTTP wrapper, error mapping, pagination
    test_cli.py          # 19 tests — CLI commands + all auth flag groups
    test_config.py       # 30 tests — load_config: token, ADFS, OAuth, cookie modes
    test_connectivity.py # 2 tests — TCP socket probe
```

Total: **119 tests**, ~89% coverage.

---

## Exception Hierarchy

```
ConfluenceError                      # Base
    ConfigError                      # Missing/invalid config fields
    ConnectivityError                # Host unreachable (VPN down)
    AuthenticationError              # 401/403 or OAuth failure
    NotFoundError                    # 404
    TokenError                       # PKCS#11 hardware token errors (PIN, cert, key)
    ADFSError                        # WS-Trust / SAML exchange errors
    APIError(status_code, message,   # Other non-2xx HTTP responses
             response_body)
```

`client.py` maps HTTP status codes to exceptions:
- 401, 403 -> `AuthenticationError`
- 404 -> `NotFoundError`
- other -> `APIError`

---

## Authentication Modes

### Mode selection (`config.py`)

Priority: `auth_mode` kwarg > `CONFLUENCE_AUTH_MODE` env var > auto-detect.

Auto-detect logic (when no explicit mode):
1. `ADFS_URL` set, no `CONFLUENCE_TOKEN` -> `adfs`
2. `OAUTH_TOKEN_URL` set, no `CONFLUENCE_TOKEN` -> `oauth`
3. `CONFLUENCE_SESSION_COOKIE` set, no `CONFLUENCE_TOKEN` -> `cookie`
4. otherwise -> `token`

Valid modes: `token`, `adfs`, `oauth`, `cookie`.

### 1. Token (default)

Bearer PAT in `Authorization` header. Requires `CONFLUENCE_TOKEN`.

### 2. ADFS (4 sub-types via `adfs_auth_type` / `ADFS_AUTH_TYPE`)

All ADFS types share the same tail: ADFS RSTR -> `parse_saml_assertion()` -> `exchange_saml_for_session()` -> session cookies on `ConfluenceClient._session`.

| Sub-type | ADFS endpoint | Message security | Transport security | Required config |
|---|---|---|---|---|
| `certificate` | `certificatemixed` | BinarySecurityToken + XML-DSIG (SHA-256/RSA) | none | `pkcs11_lib`, `pkcs11_pin` (prompt if missing) |
| `userpass` | `usernamemixed` | UsernameToken (plaintext over TLS) | none | `adfs_username`, `adfs_password` (prompt if missing) |
| `cert_file` | `certificatetransport` | none | mTLS (PEM client cert) | `adfs_cert_file`, `adfs_cert_key` (optional) |
| `kerberos` | `windowstransport` | none | HTTP Negotiate (Kerberos) | OS ticket (`kinit`), `requests-kerberos` |

All ADFS types also require `adfs_url` and `adfs_realm`.

**Certificate flow detail:**
1. `PKCS11Token.open()` — load PKCS#11 lib, open session, login with PIN
2. `get_certificate_der()` — extract X.509 DER from hardware token
3. `build_wstrust_rst()` — SOAP envelope with WS-Addressing, `<wsse:Security>` containing `<u:Timestamp>`, `<wsse:BinarySecurityToken>`, `<ds:Signature>` placeholder
4. `sign_wstrust_envelope()` — exc-c14n of Timestamp -> SHA-256 digest -> DigestValue; exc-c14n of SignedInfo -> RSA sign on token -> SignatureValue
5. `send_rst_to_adfs()` — POST to ADFS
6. `parse_saml_assertion()` — extract `<saml:Assertion>` from RSTR
7. `exchange_saml_for_session()` — base64 SAMLResponse POST to Confluence `/plugins/servlet/samlconsumer`

### 3. OAuth 2.0

`oauth_auth.py`: `obtain_oauth_token()` does client_credentials grant, returns access_token. Set as Bearer header. Requires `oauth_token_url`, `oauth_client_id`, `oauth_client_secret`. Optional: `oauth_scope`.

### 4. Cookie

Direct session cookie. Parses `NAME=VALUE` format (or bare value defaults to `JSESSIONID`). Set on `_session.cookies`. Requires `session_cookie` / `CONFLUENCE_SESSION_COOKIE`.

---

## Config (`config.py`)

`ConfluenceConfig` — frozen dataclass with 19 fields.

`load_config()` — keyword-only function. Priority: explicit kwargs > env vars > `.env` file (python-dotenv). Returns validated `ConfluenceConfig`.

Per-mode validation:
- `token`: requires `token`
- `adfs`: requires `adfs_url`, `adfs_realm`; per sub-type: certificate needs `pkcs11_lib`, userpass needs `adfs_username`, cert_file needs `adfs_cert_file`, kerberos needs nothing extra
- `oauth`: requires `oauth_token_url`, `oauth_client_id`, `oauth_client_secret`
- `cookie`: requires `session_cookie`

### Environment Variables

| Variable | Mode | Required | Default |
|---|---|---|---|
| `CONFLUENCE_BASE_URL` | all | yes | - |
| `CONFLUENCE_AUTH_MODE` | all | no | auto-detect |
| `CONFLUENCE_TOKEN` | token | yes (for token) | - |
| `CONFLUENCE_VERIFY_SSL` | all | no | `true` |
| `CONFLUENCE_TIMEOUT` | all | no | `30` |
| `ADFS_URL` | adfs | yes | - |
| `ADFS_REALM` | adfs | yes | - |
| `ADFS_AUTH_TYPE` | adfs | no | `certificate` |
| `PKCS11_LIB` | adfs/certificate | yes | - |
| `PKCS11_PIN` | adfs/certificate | no (prompt) | - |
| `PKCS11_SLOT` | adfs/certificate | no | `0` |
| `ADFS_USERNAME` | adfs/userpass | yes | - |
| `ADFS_PASSWORD` | adfs/userpass | no (prompt) | - |
| `ADFS_CERT_FILE` | adfs/cert_file | yes | - |
| `ADFS_CERT_KEY` | adfs/cert_file | no | - |
| `OAUTH_TOKEN_URL` | oauth | yes | - |
| `OAUTH_CLIENT_ID` | oauth | yes | - |
| `OAUTH_CLIENT_SECRET` | oauth | yes | - |
| `OAUTH_SCOPE` | oauth | no | - |
| `CONFLUENCE_SESSION_COOKIE` | cookie | yes | - |

---

## Client (`client.py`)

`ConfluenceClient.__init__()`:
1. Creates `requests.Session`, sets Accept, verify_ssl
2. Optional VPN check (`check_host_reachable`)
3. Dispatches auth by mode:
   - `adfs` -> `_authenticate_adfs()` (lazy import `adfs_auth`, prompts for PIN/password if missing)
   - `oauth` -> `_authenticate_oauth()` (lazy import `oauth_auth`)
   - `cookie` -> `_authenticate_cookie()` (parse NAME=VALUE)
   - `token` -> set Bearer header

Internal HTTP helpers:
- `_request(method, path, ...)` — builds URL, sends via session, maps status to exceptions
- `_paginate(path, params, limit)` — generator, auto offset-based pagination via `_links.next`

API methods: `get_page`, `get_page_by_title`, `create_page`, `update_page`, `delete_page`, `search`, `get_spaces`, `get_space`, `get_attachments`, `upload_attachment`, `download_attachment`.

---

## CLI (`cli.py`)

Click-based. Root group `cli()` with 22 options. Subcommands:

```
confluence
    --check-vpn --env-file --verbose
    --auth-mode --adfs-url --adfs-realm --adfs-auth-type
    --pkcs11-lib --pin --pkcs11-slot
    --adfs-username --adfs-password --adfs-cert-file --adfs-cert-key
    --oauth-token-url --oauth-client-id --oauth-client-secret --oauth-scope
    --session-cookie

    page
        get PAGE_ID [-j]
        find -s SPACE -t TITLE [-j]
        create -s SPACE -t TITLE -b BODY [--body-file] [--parent-id]
        update PAGE_ID [-t] [-b] [--body-file] [-m]
        delete PAGE_ID [-y]
    attachment
        list PAGE_ID [-j]
        upload PAGE_ID FILE [-c COMMENT]
        download PAGE_ID FILENAME [-d DEST]
    search CQL [-l LIMIT] [-j]
    spaces [--type global|personal] [-j]
```

`_build_client(ctx)` — reads all options from `ctx.obj`, calls `load_config()`, returns `ConfluenceClient`.

`main()` wraps `cli()` with `ConfluenceError` catch -> red stderr + exit 1.

---

## Models (`models.py`)

All models are dataclasses with `from_api(data)` classmethod and `_raw: Dict` field for full JSON.

| Model | Key fields |
|---|---|
| `Page` | id, title, space_key, version, body, status |
| `Space` | key, name, type |
| `Attachment` | id, title, media_type, file_size, page_id |
| `SearchResult` | title, type, url, excerpt, content_id, space_key |
| `SearchResponse` | results: List[SearchResult], total_size |

---

## ADFS Auth Internals (`adfs_auth.py`)

### XML Namespaces (`NS` dict)

- `s` — SOAP 1.2 envelope
- `a` — WS-Addressing
- `u` — WS-Security Utility
- `wsse` — WS-Security SecExt
- `wst` — WS-Trust
- `wsp` — WS-Policy
- `ds` — XML-DSIG
- `saml` — SAML 2.0 assertion

### Key Classes & Functions

**`PKCS11Token`** — context manager wrapping PyKCS11:
- `open()` / `close()` — session lifecycle (load lib, open slot, login/logout)
- `get_certificate_der()` -> bytes — find first certificate object, return DER
- `sign_sha256_rsa(data)` -> bytes — find private key, sign with CKM_SHA256_RSA_PKCS

**RST builders** (return lxml Element):
- `build_wstrust_rst(adfs_url, realm, cert_der)` — certificate mode, includes BinarySecurityToken + Signature placeholder
- `build_wstrust_rst_userpass(adfs_url, realm, username, password)` — UsernameToken in Security header
- `build_wstrust_rst_transport(adfs_url, realm)` — minimal envelope (no message-level security)

**Shared builders:**
- `_build_addressing_headers(header, adfs_url)` — Action, To, MessageID, ReplyTo
- `_build_rst_body(envelope, adfs_url, realm)` — RequestSecurityToken with TokenType (SAML 2.0), KeyType (Bearer), AppliesTo

**Signing:**
- `sign_wstrust_envelope(envelope, token)` -> str — exc-c14n Timestamp -> SHA-256 digest; exc-c14n SignedInfo -> RSA sign on token; returns serialized XML

**Communication:**
- `send_rst_to_adfs(rst_xml, adfs_url, *, client_cert, http_auth)` -> str — POST, optional mTLS/Kerberos
- `parse_saml_assertion(rstr_xml)` -> str — find `<saml:Assertion>` in RSTR
- `exchange_saml_for_session(saml_assertion, confluence_base_url)` -> dict — POST base64 SAMLResponse to ACS

**Orchestrators:**
- `_authenticate_certificate(...)`, `_authenticate_userpass(...)`, `_authenticate_cert_file(...)`, `_authenticate_kerberos(...)` — per-type flows
- `_common_exchange(rstr_xml, ...)` — shared parse + exchange tail
- `authenticate_adfs(...)` — unified dispatcher by `adfs_auth_type`

---

## Dependencies

### Required

| Package | Purpose |
|---|---|
| `requests>=2.28` | HTTP client |
| `python-dotenv>=1.0` | .env file loading |
| `click>=8.0` | CLI framework |

### Optional

| Extra | Packages | Purpose |
|---|---|---|
| `adfs` | `PyKCS11>=1.5.10`, `lxml>=4.9` | eToken PKCS#11 + XML processing |
| `kerberos` | `requests-kerberos>=0.14`, `lxml>=4.9` | Kerberos HTTP Negotiate |
| `dev` | `pytest>=7.0`, `pytest-cov>=4.0`, `responses>=0.23`, `PyKCS11>=1.5.10`, `lxml>=4.9` | Testing |

All optional imports are lazy (inside functions/methods) so the package works without them in token/oauth/cookie modes.

---

## Testing Conventions

- **HTTP mocking**: `responses` library, `@responses.activate` decorator
- **CLI testing**: `click.testing.CliRunner`, mock `_build_client`
- **PKCS#11 mocking**: `patch.dict("sys.modules", {"PyKCS11": mock_pykcs11})` with mock CKA/CKO/CKM constants
- **Config testing**: `monkeypatch.setenv/delenv`, cleanup all 18 env vars via `_ALL_VARS`
- **Connectivity**: `patch("socket.create_connection")`
- **Fixtures** (`conftest.py`): `config` (token mode, verify_ssl=False), `client` (ConfluenceClient from config)

---

## Design Decisions

1. **Frozen dataclass config** — immutable after creation, forces all validation at `load_config()` time
2. **Lazy imports for optional deps** — `from PyKCS11 import ...` inside methods; `from lxml import etree` inside functions. This allows token/oauth/cookie modes to work without adfs dependencies installed
3. **Session cookies, not tokens, for ADFS** — ADFS returns SAML assertion, Confluence exchanges it for JSESSIONID. All subsequent API calls use that cookie
4. **Message-level vs transport-level security** — certificate type uses XML-DSIG inside SOAP (message-level); cert_file/kerberos use TLS/HTTP auth (transport-level); userpass uses plaintext credentials in SOAP over TLS
5. **Prompting for secrets** — PIN and ADFS password can be left unset in config; `client.py` will `getpass.getpass()` at runtime
6. **`_request()` as single HTTP path** — all API calls go through `_request()` which handles URL building, logging, and error mapping
7. **Offset-based pagination** — `_paginate()` generator follows `_links.next` from Confluence REST API
