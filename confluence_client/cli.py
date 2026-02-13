"""Click CLI for Confluence client."""

from __future__ import annotations

import json
import logging
import sys
from dataclasses import asdict
from typing import Optional

import click

from .client import ConfluenceClient
from .config import load_config
from .exceptions import ConfluenceError


def _build_client(ctx: click.Context) -> ConfluenceClient:
    cfg = load_config(
        env_file=ctx.obj.get("env_file"),
        auth_mode=ctx.obj.get("auth_mode"),
        # ADFS
        adfs_url=ctx.obj.get("adfs_url"),
        adfs_realm=ctx.obj.get("adfs_realm"),
        adfs_auth_type=ctx.obj.get("adfs_auth_type"),
        pkcs11_lib=ctx.obj.get("pkcs11_lib"),
        pkcs11_pin=ctx.obj.get("pkcs11_pin"),
        pkcs11_slot=ctx.obj.get("pkcs11_slot"),
        adfs_username=ctx.obj.get("adfs_username"),
        adfs_password=ctx.obj.get("adfs_password"),
        adfs_cert_file=ctx.obj.get("adfs_cert_file"),
        adfs_cert_key=ctx.obj.get("adfs_cert_key"),
        # OAuth
        oauth_token_url=ctx.obj.get("oauth_token_url"),
        oauth_client_id=ctx.obj.get("oauth_client_id"),
        oauth_client_secret=ctx.obj.get("oauth_client_secret"),
        oauth_scope=ctx.obj.get("oauth_scope"),
        # Cookie
        session_cookie=ctx.obj.get("session_cookie"),
    )
    return ConfluenceClient(cfg, check_vpn=ctx.obj.get("check_vpn", False))


def _output(obj, *, as_json: bool = False) -> None:
    if as_json:
        if hasattr(obj, "_raw"):
            click.echo(json.dumps(obj._raw, indent=2, ensure_ascii=False))
        elif isinstance(obj, list) and obj and hasattr(obj[0], "_raw"):
            click.echo(
                json.dumps([i._raw for i in obj], indent=2, ensure_ascii=False)
            )
        else:
            click.echo(json.dumps(obj, indent=2, ensure_ascii=False))
    else:
        click.echo(obj)


# ── root group ──────────────────────────────────────────────────────

@click.group()
@click.option("--check-vpn", is_flag=True, help="Check host reachability before requests.")
@click.option("--env-file", type=click.Path(exists=True), default=None, help="Path to .env file.")
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging.")
@click.option("--auth-mode", type=click.Choice(["token", "adfs", "oauth", "cookie"]), default=None, help="Authentication mode.")
# ADFS options
@click.option("--adfs-url", default=None, help="ADFS WS-Trust endpoint URL.")
@click.option("--adfs-realm", default=None, help="ADFS relying party URI (realm).")
@click.option("--adfs-auth-type", type=click.Choice(["certificate", "userpass", "cert_file", "kerberos"]), default=None, help="ADFS authentication type.")
@click.option("--pkcs11-lib", default=None, help="Path to PKCS#11 library (.so/.dylib/.dll).")
@click.option("--pin", "pkcs11_pin", default=None, help="eToken PIN (will prompt if not set).")
@click.option("--pkcs11-slot", type=int, default=None, help="PKCS#11 slot index (default: 0).")
@click.option("--adfs-username", default=None, help="ADFS username (for userpass auth type).")
@click.option("--adfs-password", default=None, help="ADFS password (will prompt if not set).")
@click.option("--adfs-cert-file", default=None, help="PEM certificate file for mTLS.")
@click.option("--adfs-cert-key", default=None, help="PEM private key file for mTLS.")
# OAuth options
@click.option("--oauth-token-url", default=None, help="OAuth 2.0 token endpoint URL.")
@click.option("--oauth-client-id", default=None, help="OAuth client ID.")
@click.option("--oauth-client-secret", default=None, help="OAuth client secret.")
@click.option("--oauth-scope", default=None, help="OAuth scope.")
# Cookie option
@click.option("--session-cookie", default=None, help="Session cookie (NAME=VALUE or just VALUE for JSESSIONID).")
@click.pass_context
def cli(
    ctx: click.Context,
    check_vpn: bool,
    env_file: Optional[str],
    verbose: bool,
    auth_mode: Optional[str],
    # ADFS
    adfs_url: Optional[str],
    adfs_realm: Optional[str],
    adfs_auth_type: Optional[str],
    pkcs11_lib: Optional[str],
    pkcs11_pin: Optional[str],
    pkcs11_slot: Optional[int],
    adfs_username: Optional[str],
    adfs_password: Optional[str],
    adfs_cert_file: Optional[str],
    adfs_cert_key: Optional[str],
    # OAuth
    oauth_token_url: Optional[str],
    oauth_client_id: Optional[str],
    oauth_client_secret: Optional[str],
    oauth_scope: Optional[str],
    # Cookie
    session_cookie: Optional[str],
) -> None:
    """Confluence eToken API client."""
    ctx.ensure_object(dict)
    ctx.obj["check_vpn"] = check_vpn
    ctx.obj["env_file"] = env_file
    ctx.obj["auth_mode"] = auth_mode
    # ADFS
    ctx.obj["adfs_url"] = adfs_url
    ctx.obj["adfs_realm"] = adfs_realm
    ctx.obj["adfs_auth_type"] = adfs_auth_type
    ctx.obj["pkcs11_lib"] = pkcs11_lib
    ctx.obj["pkcs11_pin"] = pkcs11_pin
    ctx.obj["pkcs11_slot"] = pkcs11_slot
    ctx.obj["adfs_username"] = adfs_username
    ctx.obj["adfs_password"] = adfs_password
    ctx.obj["adfs_cert_file"] = adfs_cert_file
    ctx.obj["adfs_cert_key"] = adfs_cert_key
    # OAuth
    ctx.obj["oauth_token_url"] = oauth_token_url
    ctx.obj["oauth_client_id"] = oauth_client_id
    ctx.obj["oauth_client_secret"] = oauth_client_secret
    ctx.obj["oauth_scope"] = oauth_scope
    # Cookie
    ctx.obj["session_cookie"] = session_cookie
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s %(name)s: %(message)s")


# ── page commands ───────────────────────────────────────────────────

@cli.group()
def page() -> None:
    """Manage pages."""


@page.command("get")
@click.argument("page_id")
@click.option("-j", "--json-output", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_context
def page_get(ctx: click.Context, page_id: str, as_json: bool) -> None:
    """Get a page by ID."""
    client = _build_client(ctx)
    p = client.get_page(page_id)
    if as_json:
        _output(p, as_json=True)
    else:
        click.echo(f"[{p.id}] {p.title}  (space={p.space_key}, v{p.version})")


@page.command("find")
@click.option("-s", "--space", required=True, help="Space key.")
@click.option("-t", "--title", required=True, help="Page title.")
@click.option("-j", "--json-output", "as_json", is_flag=True)
@click.pass_context
def page_find(ctx: click.Context, space: str, title: str, as_json: bool) -> None:
    """Find a page by space + title."""
    client = _build_client(ctx)
    p = client.get_page_by_title(space, title)
    if p is None:
        click.echo("Page not found.", err=True)
        ctx.exit(1)
        return
    if as_json:
        _output(p, as_json=True)
    else:
        click.echo(f"[{p.id}] {p.title}  (space={p.space_key}, v{p.version})")


@page.command("create")
@click.option("-s", "--space", required=True, help="Space key.")
@click.option("-t", "--title", required=True, help="Page title.")
@click.option("-b", "--body", default=None, help="Page body (storage format).")
@click.option("--body-file", type=click.Path(exists=True), default=None, help="Read body from file.")
@click.option("--parent-id", default=None, help="Parent page ID.")
@click.pass_context
def page_create(
    ctx: click.Context,
    space: str,
    title: str,
    body: Optional[str],
    body_file: Optional[str],
    parent_id: Optional[str],
) -> None:
    """Create a new page."""
    if body_file:
        with open(body_file) as f:
            body = f.read()
    body = body or ""
    client = _build_client(ctx)
    p = client.create_page(space, title, body, parent_id=parent_id)
    click.echo(f"Created [{p.id}] {p.title}")


@page.command("update")
@click.argument("page_id")
@click.option("-t", "--title", default=None, help="New title.")
@click.option("-b", "--body", default=None, help="New body (storage format).")
@click.option("--body-file", type=click.Path(exists=True), default=None, help="Read body from file.")
@click.option("-m", "--message", default=None, help="Version message.")
@click.pass_context
def page_update(
    ctx: click.Context,
    page_id: str,
    title: Optional[str],
    body: Optional[str],
    body_file: Optional[str],
    message: Optional[str],
) -> None:
    """Update an existing page."""
    if body_file:
        with open(body_file) as f:
            body = f.read()
    client = _build_client(ctx)
    p = client.update_page(page_id, title=title, body=body, version_message=message)
    click.echo(f"Updated [{p.id}] {p.title} → v{p.version}")


@page.command("delete")
@click.argument("page_id")
@click.option("-y", "--yes", is_flag=True, help="Skip confirmation.")
@click.pass_context
def page_delete(ctx: click.Context, page_id: str, yes: bool) -> None:
    """Delete a page."""
    if not yes:
        click.confirm(f"Delete page {page_id}?", abort=True)
    client = _build_client(ctx)
    client.delete_page(page_id)
    click.echo(f"Deleted page {page_id}")


# ── search ──────────────────────────────────────────────────────────

@cli.command()
@click.argument("cql")
@click.option("-l", "--limit", default=25, type=int, help="Max results.")
@click.option("-j", "--json-output", "as_json", is_flag=True)
@click.pass_context
def search(ctx: click.Context, cql: str, limit: int, as_json: bool) -> None:
    """Search via CQL."""
    client = _build_client(ctx)
    result = client.search(cql, limit=limit)
    if as_json:
        _output(result, as_json=True)
    else:
        click.echo(f"Found {result.total_size} result(s):")
        for r in result.results:
            click.echo(f"  [{r.content_id}] {r.title} ({r.type}, space={r.space_key})")


# ── spaces ──────────────────────────────────────────────────────────

@cli.command()
@click.option("--type", "space_type", default=None, type=click.Choice(["global", "personal"]))
@click.option("-j", "--json-output", "as_json", is_flag=True)
@click.pass_context
def spaces(ctx: click.Context, space_type: Optional[str], as_json: bool) -> None:
    """List spaces."""
    client = _build_client(ctx)
    result = client.get_spaces(type=space_type)
    if as_json:
        _output(result, as_json=True)
    else:
        for s in result:
            click.echo(f"  [{s.key}] {s.name} ({s.type})")


# ── attachment commands ─────────────────────────────────────────────

@cli.group()
def attachment() -> None:
    """Manage attachments."""


@attachment.command("list")
@click.argument("page_id")
@click.option("-j", "--json-output", "as_json", is_flag=True)
@click.pass_context
def attachment_list(ctx: click.Context, page_id: str, as_json: bool) -> None:
    """List attachments on a page."""
    client = _build_client(ctx)
    atts = client.get_attachments(page_id)
    if as_json:
        _output(atts, as_json=True)
    else:
        for a in atts:
            click.echo(f"  [{a.id}] {a.title} ({a.media_type}, {a.file_size} bytes)")


@attachment.command("upload")
@click.argument("page_id")
@click.argument("file", type=click.Path(exists=True))
@click.option("-c", "--comment", default=None)
@click.pass_context
def attachment_upload(ctx: click.Context, page_id: str, file: str, comment: Optional[str]) -> None:
    """Upload a file as attachment."""
    client = _build_client(ctx)
    att = client.upload_attachment(page_id, file, comment=comment)
    click.echo(f"Uploaded [{att.id}] {att.title}")


@attachment.command("download")
@click.argument("page_id")
@click.argument("filename")
@click.option("-d", "--dest", default=None, help="Destination path.")
@click.pass_context
def attachment_download(ctx: click.Context, page_id: str, filename: str, dest: Optional[str]) -> None:
    """Download an attachment."""
    client = _build_client(ctx)
    path = client.download_attachment(page_id, filename, dest=dest)
    click.echo(f"Downloaded → {path}")


# ── error handling wrapper ──────────────────────────────────────────

def main() -> None:
    try:
        cli(standalone_mode=False)
    except ConfluenceError as exc:
        click.secho(f"Error: {exc}", fg="red", err=True)
        sys.exit(1)
