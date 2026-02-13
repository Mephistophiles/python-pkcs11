# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

See [architecture.md](architecture.md) for full architectural details.

## Project Overview

Python CLI + library for Confluence Server/DC REST API.
Multi-mode authentication: token (Bearer PAT), ADFS (certificate/userpass/cert_file/kerberos), OAuth 2.0, cookie.

## Architecture

```
confluence_client/
    __init__.py          # Public API re-exports (15 symbols)
    exceptions.py        # Exception hierarchy (7 classes, base: ConfluenceError)
    config.py            # ConfluenceConfig (frozen dataclass, 19 fields) + load_config()
    models.py            # Data models: Page, Space, Attachment, SearchResult, SearchResponse
    connectivity.py      # check_host_reachable() — TCP socket probe
    client.py            # ConfluenceClient — HTTP wrapper + auth dispatcher
    cli.py               # Click CLI entry point (22 root options)
    adfs_auth.py         # ADFS WS-Trust: PKCS#11, XML-DSIG, SAML exchange (4 sub-types)
    oauth_auth.py        # OAuth 2.0 client_credentials grant
```

### Key Design Decisions

- **Config priority**: explicit args > env vars > `.env` file (via `python-dotenv`)
- **Auth mode auto-detect**: ADFS_URL → adfs; OAUTH_TOKEN_URL → oauth; SESSION_COOKIE → cookie; else → token
- **Models**: each has `from_api(data)` classmethod + `_raw` field for full JSON access
- **Client internals**: `_request()` maps HTTP status → exception; `_paginate()` is a generator for automatic offset-based pagination
- **Error mapping**: 401/403 → `AuthenticationError`, 404 → `NotFoundError`, other non-2xx → `APIError`
- **Lazy imports**: PyKCS11, lxml, requests-kerberos are imported inside functions — package works without them in token/oauth/cookie modes
- **CLI**: Click groups — `page`, `attachment` (subcommands), `search`, `spaces` (top-level). Entry point: `confluence_client.cli:main`
- **Secret prompting**: PIN (certificate) and password (userpass) prompted via `getpass` if not set in config

### Exception Hierarchy

```
ConfluenceError
├── ConfigError          # Missing/invalid config
├── ConnectivityError    # Host unreachable (VPN down)
├── AuthenticationError  # 401/403 or OAuth failure
├── NotFoundError        # 404
├── TokenError           # PKCS#11 hardware token errors
├── ADFSError            # WS-Trust / SAML exchange errors
└── APIError             # Other HTTP errors (has status_code, response_body)
```

### Auth Modes

| Mode | Config required | How it authenticates |
|------|----------------|---------------------|
| `token` | `CONFLUENCE_TOKEN` | Bearer header |
| `adfs/certificate` | `ADFS_URL`, `ADFS_REALM`, `PKCS11_LIB` | XML-DSIG signed WS-Trust RST → SAML → session cookie |
| `adfs/userpass` | `ADFS_URL`, `ADFS_REALM`, `ADFS_USERNAME` | UsernameToken WS-Trust RST → SAML → session cookie |
| `adfs/cert_file` | `ADFS_URL`, `ADFS_REALM`, `ADFS_CERT_FILE` | mTLS WS-Trust RST → SAML → session cookie |
| `adfs/kerberos` | `ADFS_URL`, `ADFS_REALM` + kinit | HTTP Negotiate WS-Trust RST → SAML → session cookie |
| `oauth` | `OAUTH_TOKEN_URL`, `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET` | client_credentials → Bearer header |
| `cookie` | `CONFLUENCE_SESSION_COOKIE` | Direct JSESSIONID on session |

## Development Commands

### Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Run Tests

```bash
# All tests with coverage (119 tests, ~89% coverage)
pytest --cov=confluence_client tests/ -v

# Single test file
pytest tests/test_client.py -v

# Single test class/method
pytest tests/test_client.py::TestGetPage::test_success -v
```

### Verify CLI

```bash
confluence --help
confluence page --help
confluence attachment --help
```

## Code Review Checklist

- [ ] All new public methods have type hints
- [ ] New exceptions inherit from `ConfluenceError`
- [ ] Models have `from_api()` classmethod and `_raw` field
- [ ] `_request()` is used for all HTTP calls (never raw `self._session.get()` for API paths)
- [ ] CLI commands pass `ctx` and use `_build_client(ctx)` for client construction
- [ ] Tests use `responses` library for HTTP mocking, `CliRunner` for CLI
- [ ] Optional deps imported lazily (inside functions, not at module top)
- [ ] No secrets in committed files (`.env` is gitignored)

## Testing Conventions

- **HTTP mocking**: `responses` library — decorate test methods with `@responses.activate`
- **CLI testing**: `click.testing.CliRunner` with `cli` group, mock `_build_client`
- **PKCS#11 mocking**: `patch.dict("sys.modules", {"PyKCS11": mock_pykcs11})` with mock constants
- **Config testing**: `monkeypatch` to set/unset env vars; cleanup all 18 vars via `_ALL_VARS`
- **Fixtures**: shared `config` and `client` fixtures in `tests/conftest.py`
- **Connectivity tests**: patch `socket.create_connection`
- Target coverage: **>85%**

## Dependencies

| Package | Purpose | Required |
|---|---|---|
| requests | HTTP client | yes |
| python-dotenv | .env file loading | yes |
| click | CLI framework | yes |
| PyKCS11 | PKCS#11 eToken access | optional (`[adfs]`) |
| lxml | XML processing + exc-c14n | optional (`[adfs]`) |
| requests-kerberos | HTTP Negotiate auth | optional (`[kerberos]`) |
| pytest, pytest-cov, responses | Testing | dev only |
