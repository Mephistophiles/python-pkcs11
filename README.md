# Python-Pkcs11

PKCS#11 hardware token demo: read certificate, test signing, make HTTPS request.

## What it does

1. Opens a PKCS#11 token (smart card, USB token, HSM) with PIN
2. Reads the X.509 client certificate from the token
3. Tests signing capability (RSA SHA-256, signature computed on-device)
4. Makes an HTTPS request to a specified URL

## Requirements

- Python 3.9+
- PKCS#11 hardware token + native library (`.so` / `.dll` / `.dylib`)

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Basic usage
python demo_mtls_requests.py --lib /path/to/pkcs11.so --pin 1234

# Specify target URL
python demo_mtls_requests.py --lib /path/to/pkcs11.so --pin 1234 --url https://myserver.com

# Self-signed server: provide CA certificate
python demo_mtls_requests.py --lib /path/to/pkcs11.so --pin 1234 --url https://myserver.com --ca /path/to/ca.pem

# Self-signed server: skip SSL verification (insecure, for testing only)
python demo_mtls_requests.py --lib /path/to/pkcs11.so --pin 1234 --url https://myserver.com --no-verify

# Select token by label (if multiple tokens connected)
python demo_mtls_requests.py --lib /path/to/pkcs11.so --pin 1234 --token "My Token"
```

### Arguments

| Argument | Required | Description |
|---|---|---|
| `--lib`, `-l` | Yes | Path to PKCS#11 native library |
| `--pin`, `-p` | Yes | Token PIN |
| `--url`, `-u` | No | Target URL (default: `https://example.com`) |
| `--token`, `-t` | No | Token label (uses first available if omitted) |
| `--ca` | No | Path to CA certificate for self-signed servers |
| `--no-verify` | No | Disable SSL verification (insecure) |

### Example output

```
Token: Rutoken ECP

Certificate:
  Subject: CN=User,O=MyOrg
  Issuer:  CN=CA,O=MyOrg
  Valid:   2024-01-01 00:00:00 — 2026-01-01 00:00:00
  ID:      01

Signing test:
  Signature OK (256 bytes)

HTTPS request to https://example.com:
  Status: 200
  Content-Type: text/html; charset=UTF-8
  Body: <!doctype html>...
```

## PKCS#11 library paths

| OS | Vendor | Path |
|---|---|---|
| Linux | OpenSC | `/usr/lib/opensc-pkcs11.so` |
| macOS | OpenSC | `/Library/OpenSC/lib/opensc-pkcs11.so` |
| Windows | OpenSC | `C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll` |
| Linux | SoftHSM | `/usr/lib/softhsm/libsofthsm2.so` |
| Linux | Rutoken | `/usr/lib/librtpkcs11ecp.so` |

## Note on mTLS

This script does **not** perform real mutual TLS (mTLS). Python's `ssl` module cannot delegate TLS handshake signing to a hardware token (missing `SSL_CTX_set_client_cert_engine` binding).

For real mTLS with PKCS#11, see:
- [M2Crypto](https://gitlab.com/m2crypto/m2crypto) + [libp11](https://github.com/OpenSC/libp11) (OpenSSL engine)
- [pkcs11-provider](https://github.com/latchset/pkcs11-provider) (OpenSSL 3.0+)

## Project files

| File | Description |
|---|---|
| `demo_mtls_requests.py` | Main script |
| `requirements.txt` | Python dependencies |
| `FLOW.md` | How it works (detailed flow, architecture, API notes) |
| `CLAUDE.md` | python-pkcs11 API reference for Claude agent |
