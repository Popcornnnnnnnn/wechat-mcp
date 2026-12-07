# Copyright (C) 2026 wechat-mcp contributors
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Command-line interface entrypoints for wechat-mcp."""
from __future__ import annotations

import datetime
from ipaddress import ip_address
import json
import logging
from pathlib import Path
import re
import sys
import threading
from typing import Any, Optional

import click

from wechat_mcp import __version__
from wechat_mcp.config import (
    Config,
    WeChatConfigError,
    configured_decrypted_dir,
    discover_accounts,
    load_config,
    load_send_config_fallback,
)
from wechat_mcp.crypto.decrypt import decrypt_database
from wechat_mcp.crypto.sync import SyncManager
from wechat_mcp.db.moments_refresh import refresh_moments
from wechat_mcp.private_files import invoking_user_owner, open_private_input, private_output
from wechat_mcp.update import maybe_notify_update, run_upgrade

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("wechat_mcp.cli")


def _notify_update_safe(subcommand: str | None) -> None:
    try:
        maybe_notify_update(__version__, subcommand=subcommand)
    except Exception:
        pass


@click.group()
@click.version_option(version=__version__, prog_name="wechat-mcp")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--verbose", "-v", is_flag=True, default=False, help="Enable debug logging output")
@click.pass_context
def main(ctx: click.Context, config: str | None, verbose: bool) -> None:
    """Unified macOS WeChat MCP server, database decryptor, and history service."""
    ctx.ensure_object(dict)
    ctx.obj["config_file"] = config
    ctx.obj["verbose"] = verbose
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)
        logger.setLevel(logging.DEBUG)
    ctx.call_on_close(lambda: _notify_update_safe(ctx.invoked_subcommand))


def _resolve_config_path(ctx: click.Context, local_config: str | None) -> str | None:
    """Resolve config file path from local subcommand option or global context."""
    if local_config:
        return local_config
    if ctx and ctx.obj and ctx.obj.get("config_file"):
        return ctx.obj.get("config_file")
    return None


def _load_cli_config_strict(
    config_file: Optional[str],
    *,
    db_dir: Optional[str] = None,
    allow_snapshot_fallback: bool = False,
) -> tuple[Optional[Config], Optional[Path]]:
    """Load config strictly, allowing fallback ONLY when local WeChat accounts are absent."""
    try:
        fallback_cfg = load_send_config_fallback(
            config_file=config_file,
            require_explicit=config_file is not None,
        )
    except WeChatConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir)
        return cfg, None
    except WeChatConfigError as exc:
        err_msg = str(exc)
        snapshot_dir = configured_decrypted_dir(config_file) if allow_snapshot_fallback else None
        has_snapshot = snapshot_dir is not None and snapshot_dir.is_dir()
        if "No WeChat accounts found" in err_msg:
            return fallback_cfg, (snapshot_dir if has_snapshot else None)
        if allow_snapshot_fallback and has_snapshot:
            return fallback_cfg, snapshot_dir
        raise click.ClickException(err_msg) from exc
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage directory")
@click.option("--wxid", default=None, help="Target WeChat account wxid")
@click.pass_context
def info(ctx: click.Context, config: str | None, db_dir: str | None, wxid: str | None) -> None:
    """Display discovered WeChat configuration, accounts, and storage paths."""
    config_file = _resolve_config_path(ctx, config)
    click.echo("=" * 60)
    click.echo("wechat-mcp Configuration & Discovery")
    click.echo("=" * 60)

    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir, wxid=wxid)
        click.echo(f"Active WXID:       {cfg.wxid}")
        click.echo(f"DB Storage Dir:    {cfg.db_dir}")
        click.echo(f"Decrypted Dir:     {cfg.decrypted_dir}")
        click.echo(f"Keys File:         {cfg.keys_file} (exists: {cfg.keys_file.is_file()})")
        click.echo(f"SQLCipher Binary:  {cfg.sqlcipher_bin or 'None (using pure-Python)'}")
        click.echo(f"API Endpoint:      http://{cfg.api_host}:{cfg.api_port}")
    except Exception as e:
        click.echo(f"Configuration resolution failed: {e}", err=True)

    click.echo("\nDiscovered Accounts:")
    try:
        accounts = discover_accounts()
        if not accounts:
            click.echo("  No WeChat accounts discovered.")
        for idx, acc in enumerate(accounts, 1):
            star = "*" if acc.is_active else " "
            click.echo(f"  [{idx}]{star} {acc.wxid} -> {acc.db_storage_dir}")
    except Exception as e:
        click.echo(f"  Error discovering accounts: {e}")


def _redact_key_cli_error(exc: Exception) -> str:
    """Redact paths, wxids, tokens, and 64-hex key/passphrase material from CLI errors."""
    from wechat_mcp.mcp.errors import redact_sensitive
    from wechat_mcp.privacy import redact_text

    msg = redact_sensitive(str(exc) or type(exc).__name__)
    msg, _ = redact_text(msg)
    return re.sub(
        r"(?<![0-9a-fA-F])(?:0[xX])?[0-9a-fA-F]{64}(?![0-9a-fA-F])",
        "[REDACTED_HEX]",
        msg,
    )


def _merge_keys_file(target_output: Path, updates: dict[str, Any]) -> None:
    """Validate and atomically merge key entries into *target_output* with 0600 permissions."""
    if target_output.is_symlink():
        raise click.ClickException(
            f"Refusing to overwrite symlink keys file: {target_output}"
        )
    existing: dict[str, Any] = {}
    if target_output.exists():
        if not target_output.is_file():
            raise click.ClickException(
                f"Refusing to overwrite non-file keys path: {target_output}"
            )
        try:
            loaded = json.loads(target_output.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise click.ClickException(
                f"Refusing to overwrite unreadable or invalid keys file: {target_output}"
            ) from exc
        if not isinstance(loaded, dict):
            raise click.ClickException(
                f"Refusing to overwrite non-object JSON keys file: {target_output}"
            )
        existing = loaded
    existing.update(updates)
    with private_output(target_output, "w", owner=invoking_user_owner()) as out_f:
        json.dump(existing, out_f, indent=2)


@main.command()
@click.option("--method", "-m", type=click.Choice(["auto", "lldb", "vm"]), default="auto", help="Key extraction method")
@click.option("--output", "-o", type=click.Path(), default=None, help="Path to output keys.json")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage directory to verify keys against")
@click.option("--pid", type=int, default=None, help="WeChat process PID (auto-discovered if omitted)")
@click.option("--timeout", type=int, default=180, help="Timeout in seconds for LLDB extraction")
@click.option("--image-keys-only", is_flag=True, default=False, help="Derive V2 DAT image keys offline and merge into keys.json")
@click.option("--shadow-bootstrap", is_flag=True, default=False, help="Capture SQLCipher passphrase/keys via no-SIP shadow WeChat bundle")
@click.option("--wechat-app", type=click.Path(), default=None, help="Source WeChat.app bundle path for --shadow-bootstrap")
@click.option("--passphrase-hex", default=None, help="64-hex SQLCipher 4 passphrase to derive DB keys offline (prefer --passphrase-file)")
@click.option("--passphrase-file", type=click.Path(dir_okay=False), default=None, help="Private file (0600) with 64-hex or 32-byte passphrase")
@click.option("--discover-external", is_flag=True, default=False, help="Discover external BYOK key/passphrase files without reading secrets")
@click.option("--import", "--import-path", "import_path", type=click.Path(dir_okay=False), default=None, help="Import and verify external BYOK keys/passphrase file")
@click.option(
    "--import-format",
    type=click.Choice(["auto", "wxkey", "wechat-cli", "wcdb-key-tool", "greenbubbles"]),
    default="auto",
    show_default=True,
    help="External BYOK key source format",
)
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def keys(
    ctx: click.Context,
    method: str,
    output: str | None,
    db_dir: str | None,
    pid: int | None,
    timeout: int,
    image_keys_only: bool,
    shadow_bootstrap: bool,
    wechat_app: str | None,
    passphrase_hex: str | None,
    passphrase_file: str | None,
    discover_external: bool,
    import_path: str | None,
    import_format: str,
    as_json: bool,
    config: str | None,
) -> None:
    """Extract, derive, discover, or import SQLite and V2 DAT image keys."""
    from wechat_mcp.crypto import passphrase_keys
    from wechat_mcp.crypto.image_keys import derive_v2_image_keys
    from wechat_mcp.crypto.lldb_keys import find_wechat_pid, run_lldb_extraction
    from wechat_mcp.crypto.vm_scan import scan_process_keys

    active_modes = sum([
        bool(image_keys_only),
        bool(shadow_bootstrap),
        bool(passphrase_hex is not None),
        bool(passphrase_file is not None),
        bool(discover_external),
        bool(import_path is not None),
    ])
    if active_modes > 1:
        raise click.UsageError(
            "Specify at most one key mode (--discover-external, --import, "
            "--passphrase-hex, --passphrase-file, --shadow-bootstrap, or --image-keys-only)."
        )

    if discover_external:
        sources = passphrase_keys.discover_external_key_sources()
        if as_json:
            click.echo(
                json.dumps(
                    {"schema": "wechat.core.keys-discovery.v1", "sources": sources},
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return
        click.echo("External BYOK Key Sources:")
        for src in sources:
            tag = "FOUND" if src.get("exists") else "MISSING"
            click.echo(
                f"  [{tag:<7}] {src['source_format']:<14} "
                f"valid_format={src['valid_format']} entry_count={src['entry_count']} "
                f"path={src['path']}"
            )
        return

    config_file = _resolve_config_path(ctx, config)
    cfg = None
    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir)
    except Exception as e:
        logger.debug("Config load note: %s", e)

    raw_db_path = Path(db_dir).expanduser().resolve() if db_dir else (cfg.db_dir if cfg else None)
    if (
        raw_db_path is not None
        and raw_db_path.is_dir()
        and raw_db_path.name != "db_storage"
        and (raw_db_path / "db_storage").is_dir()
    ):
        target_base_dir: Optional[Path] = raw_db_path
        target_db_dir: Optional[Path] = raw_db_path / "db_storage"
    else:
        target_db_dir = raw_db_path
        target_base_dir = (
            target_db_dir.parent
            if (target_db_dir is not None and target_db_dir.name == "db_storage")
            else (cfg.wechat_base_dir if cfg is not None else target_db_dir)
        )
    target_output = Path(output).expanduser().resolve() if output else (cfg.keys_file if cfg else Path("keys.json"))

    def _merge_v2_image_keys() -> Optional[dict]:
        derived = derive_v2_image_keys(target_base_dir, wxid=cfg.wxid if cfg else None)
        if not derived:
            return None
        updates: dict[str, Any] = {"_image_aes_key": derived["image_aes_key"]}
        if derived.get("image_xor_key") is not None:
            updates["_image_xor_key"] = derived["image_xor_key"]
        _merge_keys_file(target_output, updates)
        return derived

    def _require_db_dir() -> Path:
        if target_db_dir is None or not target_db_dir.is_dir():
            msg = "Error: WeChat db_storage directory not found. Pass --db-dir or configure wechat-mcp."
            if as_json:
                click.echo(json.dumps({"schema": "wechat.core.error.v1", "error": msg}))
            else:
                click.secho(msg, fg="red", err=True)
            sys.exit(1)
        return target_db_dir

    def _emit_key_op_result(
        payload: dict[str, Any],
        *,
        success_msg: str,
        empty_msg: str,
    ) -> None:
        verified_dbs = payload.get("verified_dbs") or []
        if as_json:
            click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        elif verified_dbs:
            click.secho(success_msg, fg="green")
            for rel in verified_dbs:
                click.echo(f"  {rel}")
        else:
            click.secho(empty_msg, fg="yellow", err=True)
        if not verified_dbs:
            sys.exit(1)

    if image_keys_only:
        derived = _merge_v2_image_keys()
        payload = {
            "schema": "wechat.core.keys-image.v1",
            "output": str(target_output),
            "verified_samples": int(derived["verified_samples"]) if derived else 0,
            "has_aes_key": bool(derived and derived.get("image_aes_key")),
            "has_xor_key": bool(derived and derived.get("image_xor_key") is not None),
        }
        if as_json:
            click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        elif derived:
            click.secho(
                f"Derived and verified V2 image keys ({derived['verified_samples']} sample(s)) -> {target_output}",
                fg="green",
            )
        else:
            click.secho("No verifiable V2 image keys found in local WeChat container.", fg="yellow", err=True)
        if not derived:
            sys.exit(1)
        return

    if passphrase_hex is not None or passphrase_file is not None:
        pp_hex_warning = (
            "--passphrase-hex exposes secret material in shell history and process argv (`ps`); prefer --passphrase-file."
        )
        if passphrase_hex is not None:
            if not as_json:
                click.secho(f"Warning: {pp_hex_warning}", fg="yellow", err=True)
            try:
                pp_bytes = passphrase_keys.parse_passphrase_bytes(passphrase_hex)
            except ValueError:
                msg = "Invalid passphrase hex: expected 64 hexadecimal characters (32 bytes)."
                if as_json:
                    click.echo(json.dumps({"schema": "wechat.core.keys-derive.v1", "error": msg, "warning": pp_hex_warning}))
                else:
                    click.secho(msg, fg="red", err=True)
                sys.exit(1)
        else:
            pf = Path(passphrase_file).expanduser()
            try:
                with open_private_input(pf, require_owner=True, mode="rb") as raw_f:
                    raw_bytes = raw_f.read(257)
                if len(raw_bytes) > 256:
                    raise ValueError("Passphrase file exceeds maximum length (256 bytes)")
                if len(raw_bytes) == 32:
                    pp_bytes = passphrase_keys.parse_passphrase_bytes(raw_bytes)
                else:
                    try:
                        decoded_pp = raw_bytes.decode("utf-8").strip()
                    except UnicodeDecodeError as exc:
                        raise ValueError("Passphrase file must be 32 raw bytes or UTF-8 64-hex text") from exc
                    pp_bytes = passphrase_keys.parse_passphrase_bytes(decoded_pp)
            except Exception as exc:
                msg = f"Invalid passphrase file: {_redact_key_cli_error(exc)}"
                if as_json:
                    click.echo(json.dumps({"schema": "wechat.core.keys-derive.v1", "error": msg}))
                else:
                    click.secho(msg, fg="red", err=True)
                sys.exit(1)

        resolved_db = _require_db_dir()
        try:
            verified = passphrase_keys.derive_all_db_keys_from_passphrase(pp_bytes, resolved_db)
            if verified:
                _merge_keys_file(target_output, verified)
                _merge_v2_image_keys()
        except click.ClickException:
            raise
        except Exception as exc:
            msg = f"Error deriving keys: {_redact_key_cli_error(exc)}"
            if as_json:
                err_payload: dict[str, Any] = {"schema": "wechat.core.keys-derive.v1", "error": msg}
                if passphrase_hex is not None:
                    err_payload["warning"] = pp_hex_warning
                click.echo(json.dumps(err_payload))
            else:
                click.secho(msg, fg="red", err=True)
            sys.exit(1)
        payload = {
            "schema": "wechat.core.keys-derive.v1",
            "output": str(target_output),
            "derived_count": len(verified),
            "verified_dbs": sorted(verified.keys()),
        }
        if passphrase_hex is not None:
            payload["warning"] = pp_hex_warning
        _emit_key_op_result(
            payload,
            success_msg=f"Derived and verified {len(verified)} database key(s) -> {target_output}",
            empty_msg=f"No database keys verified against {resolved_db} for the provided passphrase.",
        )
        return

    if import_path is not None:
        resolved_db = _require_db_dir()
        fmt = None if import_format == "auto" else import_format
        try:
            res = passphrase_keys.import_external_keys(
                Path(import_path),
                resolved_db,
                output_keys_file=target_output,
                source_format=fmt,
            )
        except Exception as exc:
            click.secho(f"Error importing keys: {_redact_key_cli_error(exc)}", fg="red", err=True)
            sys.exit(1)
        payload = {"schema": "wechat.core.keys-import.v1", "output": str(target_output), **res}
        _emit_key_op_result(
            payload,
            success_msg=(
                f"Imported {len(res.get('verified_dbs') or [])} verified key(s) "
                f"({res.get('source_format')}) -> {target_output}"
            ),
            empty_msg=(
                f"No matching database keys verified from {import_path} "
                f"(skipped={res.get('skipped_count', 0)})."
            ),
        )
        return

    if shadow_bootstrap:
        resolved_db = _require_db_dir()
        account_dir = (
            resolved_db.parent
            if resolved_db.name == "db_storage"
            else (target_base_dir or resolved_db)
        )
        try:
            bootstrap = passphrase_keys.ShadowWeChatBootstrap()
            capture_kwargs: dict[str, Any] = {
                "output_keys_file": target_output,
                "db_dir": resolved_db,
                "timeout_seconds": timeout,
                "pid": pid,
            }
            if wechat_app:
                capture_kwargs["source_app"] = Path(wechat_app).expanduser()
            res = bootstrap.run_shadow_passphrase_capture(account_dir, **capture_kwargs)
            if res.get("verified_dbs"):
                _merge_v2_image_keys()
        except Exception as exc:
            click.secho(
                f"Shadow bootstrap failed: {_redact_key_cli_error(exc)}",
                fg="red",
                err=True,
            )
            sys.exit(1)
        payload = {"schema": "wechat.core.keys-shadow.v1", "output": str(target_output), **res}
        _emit_key_op_result(
            payload,
            success_msg=(
                f"Shadow bootstrap verified {len(res.get('verified_dbs') or [])} database key(s) "
                f"(captured={res.get('captured_count', 0)}, derived={res.get('derived_count', 0)}) -> {target_output}"
            ),
            empty_msg="Shadow bootstrap completed but no matching database keys were verified.",
        )
        return

    target_pid = pid or find_wechat_pid()

    if not target_pid:
        msg = "Error: WeChat process is not running. Please start WeChat first."
        if as_json:
            click.echo(json.dumps({"schema": "wechat.core.keys-extract.v1", "method": method, "extracted_count": 0, "extracted_dbs": [], "error": msg}))
        else:
            click.secho(msg, fg="red", err=True)
        sys.exit(1)

    if not as_json:
        click.echo(f"Extracting WeChat encryption keys (method={method}, pid={target_pid})...")
    discovered_keys: dict[str, str] = {}

    try:
        if method in ("lldb", "auto"):
            try:
                discovered_keys = run_lldb_extraction(
                    db_dir=target_db_dir or Path("."),
                    output_keys_file=target_output,
                    pid=target_pid,
                    timeout_seconds=timeout,
                )
            except Exception as e:
                if method == "auto":
                    logger.info(
                        "LLDB extraction failed (%s); falling back to Mach VM scan",
                        _redact_key_cli_error(e),
                    )
                else:
                    raise

        if not discovered_keys and method in ("vm", "auto"):
            discovered_keys = scan_process_keys(pid=target_pid, db_dir=target_db_dir)
            if discovered_keys:
                formatted = {rel: {"enc_key": k} for rel, k in discovered_keys.items()}
                _merge_keys_file(target_output, formatted)

        derived_img = _merge_v2_image_keys()

        if as_json:
            extract_payload = {
                "schema": "wechat.core.keys-extract.v1",
                "method": method,
                "output": str(target_output),
                "extracted_count": len(discovered_keys),
                "extracted_dbs": sorted(discovered_keys.keys()),
                "image_keys_verified_samples": int(derived_img["verified_samples"]) if derived_img else 0,
            }
            click.echo(json.dumps(extract_payload, ensure_ascii=False, indent=2))
            return

        if discovered_keys:
            click.secho(f"Successfully extracted {len(discovered_keys)} keys -> {target_output}", fg="green")
            for rel in discovered_keys:
                click.echo(f"  {rel}")
        else:
            click.secho("Key extraction completed but no matching database keys were found.", fg="yellow")
        if derived_img:
            click.secho(
                f"Derived verified V2 image keys ({derived_img['verified_samples']} sample(s)) stored in {target_output}",
                fg="green",
            )
    except Exception as e:
        err_msg = _redact_key_cli_error(e)
        if as_json:
            click.echo(json.dumps({"schema": "wechat.core.keys-extract.v1", "method": method, "error": f"Error extracting keys: {err_msg}"}))
        else:
            click.secho(f"Error extracting keys: {err_msg}", fg="red", err=True)
        sys.exit(1)


@main.command()
@click.option("--force", "-f", is_flag=True, help="Force sync even if up to date")
@click.option("--refresh", is_flag=True, help="Open Moments briefly so WeChat fetches the latest timeline")
@click.option("--db-dir", type=click.Path(), default=None, help="Source db_storage directory")
@click.option("--keys", "-k", type=click.Path(), default=None, help="Path to keys.json")
@click.option("--output", "-o", type=click.Path(), default=None, help="Decrypted output directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def sync(ctx: click.Context, force: bool, refresh: bool, db_dir: str | None, keys: str | None, output: str | None, config: str | None) -> None:
    """Synchronize, snapshot, checkpoint WAL, and decrypt WeChat databases."""
    if refresh:
        click.echo("Refreshing Moments timeline...")
        if not refresh_moments():
            click.secho("  Warning: could not trigger a Moments refresh", fg="yellow")
    config_file = _resolve_config_path(ctx, config)
    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir, keys_file=keys, decrypted_dir=output)
    except Exception as e:
        click.echo(f"Error loading configuration: {e}", err=True)
        sys.exit(1)

    manager = SyncManager(cfg)
    click.echo(f"Starting database sync for {cfg.wxid}...")
    summary = manager.sync_all(force=force)

    click.echo("\nSync Summary:")
    click.echo(f"  Total:      {summary.total}")
    click.echo(f"  Synced:     {summary.synced}")
    click.echo(f"  Up-to-date: {summary.up_to_date}")
    click.echo(f"  Skipped:    {summary.skipped}")
    click.echo(f"  Failed:     {summary.failed}")

    for res in summary.results:
        status_color = "green" if res.status.value in ("synced", "up-to-date") else "yellow"
        if res.status.value == "failed":
            status_color = "red"
        click.secho(f"  {res.status.value:<14} {res.rel_path} ({res.duration_ms:.1f}ms)", fg=status_color)
        if res.error:
            click.secho(f"    Error: {res.error}", fg="red")


@main.command()
@click.argument("db_path", type=click.Path(exists=True))
@click.argument("output_path", type=click.Path())
@click.option("--key", "-k", required=True, help="32-byte encryption key (raw or 64-hex)")
def decrypt(db_path: str, output_path: str, key: str) -> None:
    """Decrypt a single SQLCipher database file to SQLite format."""
    click.echo(f"Decrypting {db_path} -> {output_path}...")
    success = decrypt_database(Path(db_path), Path(output_path), key)
    if success:
        click.secho("Decryption successful!", fg="green")
    else:
        click.secho("Decryption failed (check key and file integrity).", fg="red", err=True)
        sys.exit(1)


@main.command()
@click.option("--transport", type=click.Choice(["stdio", "sse"]), default="stdio", help="MCP transport mechanism")
@click.option("--host", default=None, help="Host to bind for SSE transport")
@click.option("--port", type=int, default=None, help="Port to bind for SSE transport")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--core-only", is_flag=True, default=False, help="Expose only the 31 wechat_core_* tools (omit 10 legacy aliases)")
@click.option("--demo", is_flag=True, default=False, help="Run against an isolated synthetic demo dataset (no SIP or real WeChat data required)")
@click.option("--demo-dir", type=click.Path(), default=None, help="Optional directory for the demo sandbox")
@click.pass_context
def mcp(
    ctx: click.Context,
    transport: str,
    host: str | None,
    port: int | None,
    db_dir: str | None,
    config: str | None,
    core_only: bool,
    demo: bool,
    demo_dir: str | None,
) -> None:
    """Run the FastMCP server exposing 41 tools (or 31 with --core-only)."""
    from wechat_mcp.db.reader import HistoryReader
    from wechat_mcp.mcp import create_mcp_server

    if demo:
        from wechat_mcp.demo import create_demo_workspace

        try:
            ws = create_demo_workspace(demo_dir)
        except (ValueError, OSError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(
            f"Starting FastMCP DEMO server (synthetic data only) at {ws.root_dir}...",
            err=True,
        )
        server = create_mcp_server(
            ws.config,
            reader=HistoryReader(ws.decrypted_dir),
            core_only=core_only,
            demo_mode=True,
        )
    else:
        config_file = _resolve_config_path(ctx, config)
        cfg, snapshot_dir = _load_cli_config_strict(
            config_file,
            db_dir=db_dir,
            allow_snapshot_fallback=True,
        )

        if snapshot_dir is not None and snapshot_dir.is_dir():
            logger.info("Using configured decrypted history because the WeChat source is unavailable")
            server = create_mcp_server(
                cfg,
                reader=HistoryReader(snapshot_dir),
                core_only=core_only,
            )
        else:
            server = create_mcp_server(cfg, core_only=core_only)
    click.echo(f"Starting FastMCP server with transport={transport}...", err=True)
    if transport == "stdio":
        server.run(transport="stdio")
    else:
        h = host or "127.0.0.1"
        p = port or 8301
        server.run(transport="sse", host=h, port=p)


@main.command()
@click.option("--target", "-t", required=True, help="Session id (e.g. filehelper) or wxid")
@click.option("--body", "-b", required=True, help="Text to send")
@click.option("--key", "-k", default=None, help="Idempotency key (default: target + timestamp)")
@click.option("--api-url", default=None, help="Optional HTTP send adapter URL (overrides WECHAT_SEND_API)")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--allow-target", "allowed_targets", multiple=True, help="Restrict outbound sending to listed target(s)")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def send(
    ctx: click.Context,
    target: str,
    body: str,
    key: str | None,
    api_url: str | None,
    ledger: str | None,
    allowed_targets: tuple[str, ...],
    config: str | None,
) -> None:
    """Send one text message through the configured optional outbound adapter."""
    from wechat_mcp.send import (
        IdempotencyConflictError,
        QueuePausedError,
        SendAdapterNotConfiguredError,
        SendApprovalRequiredError,
        SendContentBlockedError,
        SendQuietHoursError,
        SendQuotaExceededError,
        SendRateLimitedError,
        SendTargetBlockedError,
        send_text,
    )

    config_file = _resolve_config_path(ctx, config)
    cfg, _ = _load_cli_config_strict(config_file)

    try:
        result = send_text(
            target=target,
            body=body,
            idempotency_key=key,
            config=cfg,
            ledger_path=ledger,
            api_url=api_url,
            allowed_targets=allowed_targets or None,
        )
    except (
        SendAdapterNotConfiguredError,
        SendTargetBlockedError,
        QueuePausedError,
        IdempotencyConflictError,
        SendRateLimitedError,
        SendQuotaExceededError,
        SendQuietHoursError,
        SendContentBlockedError,
        SendApprovalRequiredError,
        ValueError,
    ) as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(json.dumps(result, ensure_ascii=False))
    if result.get("status") not in ("ok", "awaiting_approval", "pending"):
        raise click.ClickException("send failed: " + str(result.get("result")))


def _resolve_send_queue_context(
    ctx: click.Context, config: str | None, ledger: str | None
):
    from wechat_mcp.send import resolve_outbound_ledger_path

    config_file = _resolve_config_path(ctx, config)
    cfg, _ = _load_cli_config_strict(config_file)
    ledger_arg = ledger or ((ctx.obj or {}).get("send_queue_ledger") if ctx else None)
    ledger_path = resolve_outbound_ledger_path(config=cfg, ledger_path=ledger_arg)
    return cfg, ledger_path


@main.group("send-queue")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def send_queue(ctx: click.Context, ledger: str | None, config: str | None) -> None:
    """Inspect and manage the outbound send queue, circuit breaker, and approvals."""
    ctx.ensure_object(dict)
    if ledger:
        ctx.obj["send_queue_ledger"] = ledger
    if config:
        ctx.obj["config_file"] = config


@send_queue.command("status")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_status(
    ctx: click.Context, ledger: str | None, config: str | None, as_json: bool
) -> None:
    """Show outbound queue state, counts, quota usage, and active safety policy."""
    from wechat_mcp.reply.ledger import OutboundLedger
    from wechat_mcp.send_policy import SendSafetyPolicy

    cfg, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    try:
        policy = SendSafetyPolicy.from_env_and_config(cfg)
    except (ValueError, WeChatConfigError) as exc:
        raise click.ClickException(str(exc)) from exc
    if not ledger_path.is_file():
        payload = {
            "exists": False,
            "ledger_path": str(ledger_path),
            "queue": {
                "paused": False,
                "paused_reason": None,
                "consecutive_failures": 0,
                "last_failure_at": None,
                "last_sent_at": None,
            },
            "counts": {
                "pending": 0,
                "sending": 0,
                "unwired": 0,
                "sent": 0,
                "failed": 0,
                "awaiting_approval": 0,
                "rejected": 0,
                "processed": 0,
            },
            "quota_usage": {"minute": 0, "hour": 0, "day": 0, "last_sent_at": None},
            "policy": policy.to_summary_dict(),
        }
    else:
        out_ledger = OutboundLedger(ledger_path)
        payload = {
            "exists": True,
            "ledger_path": str(ledger_path),
            "queue": out_ledger.queue_state(),
            "counts": out_ledger.counts(),
            "quota_usage": out_ledger.quota_usage(),
            "policy": policy.to_summary_dict(),
        }
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2 if as_json else None))


@send_queue.command("list")
@click.option("--limit", type=int, default=100, show_default=True, help="Max approval rows to show")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_list(
    ctx: click.Context, limit: int, ledger: str | None, config: str | None, as_json: bool
) -> None:
    """List outbound messages currently awaiting human approval."""
    from wechat_mcp.reply.ledger import OutboundLedger

    _, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    if not ledger_path.is_file():
        payload = {"approvals": [], "total": 0}
    else:
        rows = OutboundLedger(ledger_path).list_approvals(limit=limit)
        payload = {"approvals": rows, "total": len(rows)}
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2 if as_json else None))


@send_queue.command("approve")
@click.argument("key")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional HTTP send adapter URL")
@click.option("--no-send", is_flag=True, default=False, help="Mark approved as pending without calling send adapter")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_approve(
    ctx: click.Context,
    key: str,
    ledger: str | None,
    config: str | None,
    api_url: str | None,
    no_send: bool,
    as_json: bool,
) -> None:
    """Approve an awaiting_approval request and deliver it (or queue as pending with --no-send)."""
    from wechat_mcp.reply.ledger import OutboundLedger
    from wechat_mcp.send import (
        IdempotencyConflictError,
        QueuePausedError,
        SendAdapterConfig,
        SendAdapterNotConfiguredError,
        SendApprovalRequiredError,
        SendContentBlockedError,
        SendQuietHoursError,
        SendQuotaExceededError,
        SendRateLimitedError,
        SendTargetBlockedError,
        approve_and_send,
    )

    cfg, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    if not ledger_path.is_file():
        raise click.ClickException(f"Outbound ledger not found: {ledger_path}")

    try:
        adapter = SendAdapterConfig.from_env_and_config(config=cfg, api_url=api_url)
    except (ValueError, WeChatConfigError) as exc:
        raise click.ClickException(str(exc)) from exc
    out_ledger = OutboundLedger(ledger_path)
    if adapter.api_url and not no_send:
        try:
            res = approve_and_send(
                key,
                config=cfg,
                ledger=out_ledger,
                api_url=api_url,
            )
        except (
            SendAdapterNotConfiguredError,
            SendTargetBlockedError,
            QueuePausedError,
            IdempotencyConflictError,
            SendRateLimitedError,
            SendQuotaExceededError,
            SendQuietHoursError,
            SendContentBlockedError,
            SendApprovalRequiredError,
            ValueError,
        ) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(json.dumps(res, ensure_ascii=False, indent=2 if as_json else None))
        if res.get("status") not in ("ok", "pending"):
            raise click.ClickException("approved send failed: " + str(res.get("result")))
        return

    res = out_ledger.approve(key)
    if res.get("status") == "not_found":
        raise click.ClickException(f"Outbound request '{key}' not found")
    if not res.get("updated") and res.get("status") != "pending":
        raise click.ClickException(
            f"Outbound request '{key}' is in state '{res.get('status')}', cannot approve"
        )
    click.echo(json.dumps(res, ensure_ascii=False, indent=2 if as_json else None))


@send_queue.command("reject")
@click.argument("key")
@click.option("--reason", default="", help="Optional rejection reason")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_reject(
    ctx: click.Context,
    key: str,
    reason: str,
    ledger: str | None,
    config: str | None,
    as_json: bool,
) -> None:
    """Reject an awaiting_approval or pending outbound request."""
    from wechat_mcp.reply.ledger import OutboundLedger

    _, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    if not ledger_path.is_file():
        raise click.ClickException(f"Outbound ledger not found: {ledger_path}")
    res = OutboundLedger(ledger_path).reject(key, reason=reason)
    if res.get("status") == "not_found":
        raise click.ClickException(f"Outbound request '{key}' not found")
    if not res.get("updated") and res.get("status") != "rejected":
        raise click.ClickException(
            f"Outbound request '{key}' is in state '{res.get('status')}', cannot reject"
        )
    click.echo(json.dumps(res, ensure_ascii=False, indent=2 if as_json else None))


@send_queue.command("pause")
@click.option("--reason", default=None, help="Optional pause reason")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_pause(
    ctx: click.Context,
    reason: str | None,
    ledger: str | None,
    config: str | None,
    as_json: bool,
) -> None:
    """Pause the outbound send queue."""
    from wechat_mcp.reply.ledger import OutboundLedger

    _, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    out_ledger = OutboundLedger(ledger_path)
    out_ledger.set_paused(True, reason=reason)
    qstate = out_ledger.queue_state()
    payload = {
        "paused": qstate["paused"],
        "paused_reason": qstate["paused_reason"],
        "consecutive_failures": qstate["consecutive_failures"],
        "counts": out_ledger.counts(),
    }
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2 if as_json else None))


@send_queue.command("resume")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_resume(
    ctx: click.Context,
    ledger: str | None,
    config: str | None,
    as_json: bool,
) -> None:
    """Resume the outbound send queue and clear circuit-breaker failure count."""
    from wechat_mcp.reply.ledger import OutboundLedger

    _, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    out_ledger = OutboundLedger(ledger_path)
    out_ledger.set_paused(False)
    qstate = out_ledger.queue_state()
    payload = {
        "paused": qstate["paused"],
        "paused_reason": qstate["paused_reason"],
        "consecutive_failures": qstate["consecutive_failures"],
        "counts": out_ledger.counts(),
    }
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2 if as_json else None))


def _loopback_api_host(host: str) -> str:
    if host.lower() == "localhost":
        return "127.0.0.1"
    try:
        if ip_address(host).is_loopback:
            return host
    except ValueError:
        pass
    raise click.ClickException(
        "The REST API only binds to loopback. Use an HTTPS reverse proxy for remote access."
    )


@main.command()
@click.option("--host", default=None, help="Loopback address to bind")
@click.option("--port", type=int, default=None, help="Port to bind")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def api(ctx: click.Context, host: str | None, port: int | None, db_dir: str | None, config: str | None) -> None:
    """Run the FastAPI REST query service on port 8300."""
    import uvicorn
    from wechat_mcp.api import create_api_app

    config_file = _resolve_config_path(ctx, config)
    cfg = None
    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir)
    except Exception as e:
        logger.debug("Config load note: %s", e)

    bind_host = host or (cfg.api_host if cfg else "127.0.0.1")
    bind_port = port or (cfg.api_port if cfg else 8300)
    bind_host = _loopback_api_host(bind_host)
    app = create_api_app(cfg)
    click.echo(f"Starting WeChat REST API at http://{bind_host}:{bind_port}...")
    uvicorn.run(app, host=bind_host, port=bind_port)


@main.command()
@click.option("--interval", "-i", type=float, default=2.0, help="Polling interval in seconds between scans")
@click.option("--archive-dir", "-a", type=click.Path(), default=None, help="Directory to store recall archive database")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage or decrypted directory")
@click.option("--session", "-s", default=None, help="Specific session/chatroom to watch (default: all)")
@click.option("--once", is_flag=True, help="Run single scan and exit")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def recall(ctx: click.Context, interval: float, archive_dir: str | None, db_dir: str | None, session: str | None, once: bool, config: str | None) -> None:
    """Run anti-recall watcher with dual-signal detection and message archiving."""
    import time
    from wechat_mcp.watcher.recall import RecallArchive

    config_file = _resolve_config_path(ctx, config)
    cfg = None
    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir)
    except Exception as e:
        logger.debug("Config load note: %s", e)

    target_db_dir = Path(db_dir) if db_dir else (cfg.decrypted_dir if cfg else Path("decrypted"))
    if not db_dir and cfg is None and not target_db_dir.is_dir():
        raise click.ClickException("No WeChat database directory found. Pass --db-dir or check your configuration.")
    archive_path = (Path(archive_dir) / "recall-archive.sqlite") if archive_dir else (
        cfg.recall_archive_path if cfg and cfg.recall_archive_path else None
    )

    try:
        archive = RecallArchive(target_db_dir, archive_path=archive_path)
    except Exception as e:
        click.secho(f"Failed to initialize RecallArchive: {e}", fg="red", err=True)
        sys.exit(1)

    click.echo(f"RecallArchive initialized (archive_path={archive.archive_path})")
    click.echo(f"Monitoring DB directory: {target_db_dir}")

    if once:
        click.echo("Running single scan...")
        detected = archive.scan(session=session)
        click.secho(f"Scan complete. Detected {len(detected)} recalled messages.", fg="green")
        for rec in detected:
            click.echo(f"  [{rec.get('source')}] {rec.get('session')} | {rec.get('sender')}: {rec.get('content')}")
        stats = archive.get_recall_stats()
        click.echo(f"Total archived: {stats.get('total', 0)} (tip: {stats.get('tip', 0)}, diff: {stats.get('diff', 0)})")
        return

    click.echo(f"Starting anti-recall watcher (interval={interval}s, press Ctrl+C to stop)...")
    try:
        while True:
            try:
                detected = archive.scan(session=session)
                if detected:
                    for rec in detected:
                        click.secho(
                            f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] RECALL DETECTED ({rec.get('source')}): "
                            f"{rec.get('session')} <{rec.get('sender')}>: {rec.get('content')}",
                            fg="yellow",
                        )
            except Exception as e:
                logger.error("Error during recall scan: %s", e)
            time.sleep(interval)
    except KeyboardInterrupt:
        click.echo("\nStopping anti-recall watcher.")


@main.command()
@click.option("--host", default=None, help="Host address to bind")
@click.option("--port", type=int, default=None, help="Port to bind for REST API")
@click.option("--mcp-port", type=int, default=None, help="Port to bind for FastMCP SSE server")
@click.option("--mode", type=click.Choice(["all", "mcp", "api"]), default="all", help="Service mode to start")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def serve(ctx: click.Context, host: str | None, port: int | None, mcp_port: int | None, mode: str, db_dir: str | None, config: str | None) -> None:
    """Unified service runner hosting REST API and MCP server."""
    if mode == "mcp":
        ctx.invoke(mcp, transport="stdio", host=host, port=mcp_port, db_dir=db_dir, config=config)
    elif mode == "api":
        ctx.invoke(api, host=host, port=port, db_dir=db_dir, config=config)
    else:
        # mode == "all": run FastAPI on port 8300 and FastMCP on SSE port 8301
        import uvicorn
        from wechat_mcp.api import create_api_app
        from wechat_mcp.mcp import create_mcp_server

        config_file = _resolve_config_path(ctx, config)
        cfg = None
        try:
            cfg = load_config(config_file=config_file, db_dir=db_dir)
        except Exception as e:
            logger.debug("Config load note: %s", e)

        bind_host = host or (cfg.api_host if cfg else "127.0.0.1")
        api_p = port or (cfg.api_port if cfg else 8300)
        sse_p = mcp_port or 8301
        bind_host = _loopback_api_host(bind_host)

        click.echo("=" * 60)
        click.echo("Starting unified wechat-mcp services:")
        click.echo(f"  REST API:    http://{bind_host}:{api_p}")
        click.echo(f"  FastMCP SSE: http://{bind_host}:{sse_p}/sse")
        click.echo("=" * 60)

        api_app = create_api_app(cfg)
        mcp_srv = create_mcp_server(cfg)

        api_thread = threading.Thread(
            target=lambda: uvicorn.run(api_app, host=bind_host, port=api_p, log_level="warning"),
            daemon=True,
        )
        api_thread.start()
        mcp_srv.run(transport="sse", host=bind_host, port=sse_p)


@main.command()
@click.option("--check", is_flag=True, default=False, help="Check for updates without installing")
@click.option("--json", "as_json", is_flag=True, default=False, help="Print update check result as JSON")
def upgrade(check: bool, as_json: bool) -> None:
    """Check for new wechat-mcp releases and upgrade the installed tool."""
    code = run_upgrade(check_only=check, as_json=as_json)
    if code != 0:
        sys.exit(code)


@main.command()
@click.option("--rules", type=click.Path(exists=True, dir_okay=False), default=None, help="JSON reply rules file")
@click.option("--ledger", type=click.Path(), default=None, help="Outbound ledger SQLite path")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage or decrypted directory")
@click.option("--transport-cmd", default=None, help="External send helper argv (shlex-parsed); receives request JSON on stdin")
@click.option("--once", is_flag=True, help="Single poll+ingest+flush and exit")
@click.option("--interval", "-i", type=float, default=10.0, help="Polling interval in seconds")
@click.option("--self-wxid", default=None, help="Explicit own wxid to skip self-messages (overrides config.wxid)")
@click.option("--allow-empty-self", is_flag=True, default=False, help="Allow running without resolved self wxid (unsafe for live chats)")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def reply(
    ctx: click.Context,
    rules: str | None,
    ledger: str | None,
    db_dir: str | None,
    transport_cmd: str | None,
    once: bool,
    interval: float,
    self_wxid: str | None,
    allow_empty_self: bool,
    config: str | None,
) -> None:
    """Run the auto-reply pipeline: read inbound, match rules, queue, deliver."""
    import shlex
    import time as _time

    from wechat_mcp.db.reader import HistoryReader
    from wechat_mcp.reply import (
        CommandTransport,
        NoopTransport,
        OutboundLedger,
        ReaderPollSource,
        ReplyEngine,
        RuleSet,
    )
    from wechat_mcp.send_policy import SendSafetyPolicy

    config_file = _resolve_config_path(ctx, config)
    cfg, _ = _load_cli_config_strict(config_file, db_dir=db_dir)

    target_db_dir = Path(db_dir) if db_dir else (cfg.decrypted_dir if cfg else None)
    if target_db_dir is None:
        raise click.ClickException("No database directory. Pass --db-dir or configure wechat-mcp.")
    reader = HistoryReader(target_db_dir)
    resolved_self_wxid = (self_wxid or (cfg.wxid if cfg else "") or "").strip()
    if not resolved_self_wxid and not allow_empty_self:
        raise click.ClickException(
            "Cannot resolve self wxid (risk of auto-reply self-loop). Set wxid in config or pass --self-wxid."
        )

    def _resolve_display_name(session: str) -> str:
        try:
            return reader.sender.resolve_display_name(session)
        except Exception:
            return session

    ruleset = RuleSet.from_file(rules) if rules else RuleSet([])
    if not ruleset.rules:
        click.secho("Warning: no reply rules configured; nothing will be queued.", fg="yellow", err=True)

    ledger_path = Path(ledger) if ledger else (
        (cfg.runtime_dir / "reply-queue.sqlite") if cfg else Path("reply-queue.sqlite")
    )
    out_ledger = OutboundLedger(ledger_path)
    transport = CommandTransport(shlex.split(transport_cmd)) if transport_cmd else NoopTransport()
    sessions = sorted(ruleset.sessions) if (ruleset.rules and not ruleset.has_catch_all) else None
    source = ReaderPollSource(reader, self_wxid=resolved_self_wxid, sessions=sessions)
    try:
        policy = SendSafetyPolicy.from_env_and_config(cfg)
    except (ValueError, WeChatConfigError) as exc:
        raise click.ClickException(str(exc)) from exc
    engine = ReplyEngine(
        out_ledger,
        ruleset,
        self_wxid=resolved_self_wxid,
        transport=transport,
        source=source,
        resolve_display_name=_resolve_display_name,
        allow_empty_self_wxid=allow_empty_self,
        policy=policy,
    )

    click.echo(
        f"Reply pipeline: ledger={ledger_path} "
        f"transport={'command' if transport_cmd else 'noop'} sessions={sessions or 'all'}"
    )
    if once:
        click.echo(json.dumps(engine.run_once(), ensure_ascii=False))
        return

    click.echo(f"Polling every {interval}s (Ctrl+C to stop)...")
    try:
        while True:
            summary = engine.run_once()
            if any(
                value
                for key, value in summary.items()
                if key.startswith("in_queued") or key.startswith("out_sent")
            ):
                click.echo(json.dumps(summary, ensure_ascii=False))
            _time.sleep(interval)
    except KeyboardInterrupt:
        click.echo("\nStopping reply pipeline.")


def _load_reader_context(
    ctx: click.Context, db_dir: Optional[str], config: Optional[str] = None
):
    from wechat_mcp.db.reader import HistoryReader

    config_file = _resolve_config_path(ctx, config)
    cfg, snapshot_dir = _load_cli_config_strict(
        config_file,
        db_dir=db_dir,
        allow_snapshot_fallback=True,
    )
    target_db_dir = (
        Path(db_dir).expanduser().resolve()
        if db_dir
        else (snapshot_dir or (cfg.decrypted_dir if cfg is not None else None))
    )
    if target_db_dir is None:
        raise click.ClickException(
            "No decrypted database directory found. Pass --db-dir or configure wechat-mcp."
        )
    if not target_db_dir.is_dir():
        raise click.ClickException(
            f"Decrypted database directory not found: {target_db_dir}"
        )
    reader = HistoryReader(target_db_dir)
    return cfg, target_db_dir, reader


@main.command("dossier")
@click.argument("contact")
@click.option("--days", type=int, default=90, show_default=True, help="Lookback window in days (0 = all)")
@click.option("--max-messages", type=int, default=100, show_default=True, help="Max DMs scanned for loops")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def dossier_cmd(
    ctx: click.Context,
    contact: str,
    days: int,
    max_messages: int,
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Build an offline pre-meeting person dossier (DMs, groups, Moments, files, recalls, open loops)."""
    from wechat_mcp.db.dossier import DossierBuilder, format_dossier_markdown
    from wechat_mcp.db.favorites import FavoritesReader
    from wechat_mcp.db.moments import MomentsReader
    from wechat_mcp.privacy import PrivacyPolicy
    from wechat_mcp.watcher.recall import RecallArchive

    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        moments_reader = MomentsReader(data_dir, container_dir=cfg.wechat_base_dir if cfg else None)
        recall_path = (
            cfg.recall_archive_path
            if cfg is not None and cfg.recall_archive_path is not None
            else (data_dir / "recall-archive.sqlite")
        )
        recall_archive = None
        if recall_path.is_file():
            try:
                recall_archive = RecallArchive(data_dir, archive_path=recall_path, reader=reader)
            except Exception:
                recall_archive = None
        fav_reader = FavoritesReader(data_dir, reader=reader)
        builder = DossierBuilder(
            reader,
            moments_reader=moments_reader,
            recall_archive=recall_archive,
            favorites_reader=fav_reader,
            self_wxid=cfg.wxid if cfg else None,
            privacy_policy=PrivacyPolicy.from_env_and_config(cfg),
        )
        res = builder.build(contact, days=days, max_messages=max_messages)
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()
    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        click.echo(format_dossier_markdown(res))


@main.command("favorites")
@click.option("--query", "-q", default="", help="Keyword to search in saved Favorites")
@click.option("--type", "fav_type", default=None, help="Filter by type (link, file, image, location, note, ...)")
@click.option("--tag", default=None, help="Filter by tag name")
@click.option("--limit", type=int, default=20, show_default=True, help="Max results to return")
@click.option("--offset", type=int, default=0, show_default=True, help="Pagination offset")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def favorites_cmd(
    ctx: click.Context,
    query: str,
    fav_type: Optional[str],
    tag: Optional[str],
    limit: int,
    offset: int,
    db_dir: Optional[str],
    as_json: bool,
) -> None:
    """Read or search parsed WeChat Favorites from decrypted favorite.db."""
    from wechat_mcp.db.favorites import FavoritesReader

    _, data_dir, reader = _load_reader_context(ctx, db_dir)
    fav_reader = FavoritesReader(data_dir, reader=reader)
    if query.strip():
        res = fav_reader.search_favorites(
            query, limit=limit, offset=offset, type_filter=fav_type, tag=tag
        )
    else:
        res = fav_reader.list_favorites(
            limit=limit, offset=offset, type_filter=fav_type, tag=tag
        )
    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    if not res.get("available"):
        click.echo("No decrypted favorite.db found.")
        return
    click.echo(f"Favorites ({len(res['favorites'])}/{res['total']}):")
    for item in res["favorites"]:
        title = item.get("title") or item.get("description") or item.get("url") or "(untitled)"
        tags_str = f" [{', '.join(item['tags'])}]" if item.get("tags") else ""
        click.echo(f"- [{item['type_name']}] #{item['local_id']} {title[:90]}{tags_str}")


def _parse_timestamp_arg(raw: Optional[str], *, name: str) -> Optional[int]:
    """Parse Unix epoch integer or ISO-8601 date/datetime string into epoch seconds."""
    if raw is None or not str(raw).strip():
        return None
    text = str(raw).strip()
    try:
        return int(text)
    except ValueError:
        pass
    iso_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", iso_text):
            d = datetime.date.fromisoformat(iso_text)
            dt = datetime.datetime.combine(d, datetime.time.min)
        else:
            dt = datetime.datetime.fromisoformat(iso_text)
        return int(dt.timestamp())
    except ValueError as exc:
        raise click.BadParameter(
            f"Expected Unix epoch seconds or ISO-8601 timestamp, got {raw!r}",
            param_hint=f"--{name}",
        ) from exc


@main.command("timeline")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option(
    "--session-type",
    "--type",
    "session_type",
    type=click.Choice(["all", "dm", "group"]),
    default="all",
    show_default=True,
    help="Filter sessions by conversation type",
)
@click.option("--since", default=None, help="Start timestamp (Unix epoch seconds or ISO-8601)")
@click.option("--until", default=None, help="End timestamp (Unix epoch seconds or ISO-8601)")
@click.option("--query", "--search", "-q", "query", default=None, help="Case-insensitive keyword filter on message content")
@click.option("--sender", "sender_only", default=None, help="Filter by sender wxid, remark, nickname, or alias")
@click.option("--limit", type=int, default=50, show_default=True, help="Maximum messages to return (1-1000)")
@click.option("--order", type=click.Choice(["desc", "asc"]), default="desc", show_default=True, help="Chronological sort order")
@click.option("--cursor", default=None, help="Opaque pagination cursor from a previous timeline call")
@click.option("--redact", is_flag=True, default=False, help="Redact phone numbers, emails, IDs, cards, and secrets")
@click.option("--include-hidden", is_flag=True, default=False, help="Include sessions matched by configured privacy hide-lists")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def timeline_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session_type: str,
    since: Optional[str],
    until: Optional[str],
    query: Optional[str],
    sender_only: Optional[str],
    limit: int,
    order: str,
    cursor: Optional[str],
    redact: bool,
    include_hidden: bool,
    as_json: bool,
) -> None:
    """Query unified chronological messages across decrypted sessions with privacy filtering."""
    import sqlite3

    from wechat_mcp.db.reader import HistoryReader
    from wechat_mcp.db.timeline import TimelineReader
    from wechat_mcp.privacy import PrivacyPolicy

    if limit < 1:
        raise click.ClickException("Invalid --limit: must be >= 1.")

    since_val = _parse_timestamp_arg(since, name="since")
    until_val = _parse_timestamp_arg(until, name="until")
    config_file = _resolve_config_path(ctx, config)
    cfg, snapshot_dir = _load_cli_config_strict(
        config_file,
        db_dir=db_dir,
        allow_snapshot_fallback=True,
    )
    target_db_dir = (
        Path(db_dir).expanduser().resolve()
        if db_dir
        else (snapshot_dir or (cfg.decrypted_dir if cfg is not None else None))
    )
    if target_db_dir is None:
        raise click.ClickException(
            "No decrypted database directory found. Pass --db-dir or configure wechat-mcp."
        )
    if not target_db_dir.is_dir():
        raise click.ClickException(
            f"Decrypted database directory not found: {target_db_dir}"
        )

    policy = PrivacyPolicy.from_env_and_config(cfg)
    privacy_bypassed = bool(include_hidden and not policy.is_empty)
    reader = HistoryReader(target_db_dir)
    try:
        tl = TimelineReader(reader, privacy_policy=policy)
        res = tl.query_timeline(
            since=since_val or 0,
            until=until_val,
            limit=limit,
            cursor=cursor,
            order=order,
            session_type=session_type,
            sender_only=sender_only,
            query=query,
            redact=redact,
            include_hidden=include_hidden,
        )
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        reader.shards.close()

    meta = dict(res.get("meta") or {})
    if privacy_bypassed:
        meta["privacy_bypassed"] = True
        res = dict(res)
        res["meta"] = meta

    payload = {"schema": "wechat.core.v1", **res}
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    if privacy_bypassed:
        click.secho(
            "Warning: --include-hidden bypassed active privacy hide-list rules for this query.",
            fg="yellow",
            err=True,
        )

    click.echo(
        f"Timeline ({res['count']} message(s), order={order}, "
        f"excluded_sessions={meta.get('excluded_count', 0)}, "
        f"redacted={bool(meta.get('redacted'))}):"
    )
    for msg in res.get("messages", []):
        ts_label = msg.get("time") or str(msg.get("create_time") or "")
        sess_label = msg.get("session_display_name") or msg.get("session") or ""
        sender_label = msg.get("sender") or msg.get("sender_wxid") or ""
        content = str(msg.get("content") or "").replace("\n", " ")
        click.echo(f"  [{ts_label}] ({sess_label}) {sender_label}: {content[:200]}")
    if res.get("has_more") and res.get("next_cursor"):
        click.echo(f"\nNext page cursor: {res['next_cursor']}")


@main.command("index")
@click.option("--favorites/--no-favorites", default=True, show_default=True, help="Index decrypted Favorites")
@click.option("--chats/--no-chats", default=False, show_default=True, help="Incrementally index decrypted chat messages into FTS5")
@click.option("--images/--no-images", default=False, show_default=True, help="OCR decoded local images")
@click.option("--voice/--no-voice", default=False, show_default=True, help="Transcribe local SILK voice notes")
@click.option("--limit", type=int, default=50, show_default=True, help="Max images/voice messages (or chat rows if explicitly set) per run")
@click.option("--session", default="", help="Restrict chat/image/voice indexing to one session")
@click.option("--ocr", type=click.Choice(["auto", "vision", "tesseract"]), default="auto", show_default=True)
@click.option("--whisper-model", type=click.Path(dir_okay=False), default=None, help="Path to ggml whisper model")
@click.option("--transcribe-cmd", default=None, help="Custom local command taking WAV via {wav}")
@click.option("--stats", "stats_only", is_flag=True, default=False, help="Show index stats without indexing")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def index_cmd(
    ctx: click.Context,
    favorites: bool,
    chats: bool,
    images: bool,
    voice: bool,
    limit: int,
    session: str,
    ocr: str,
    whisper_model: Optional[str],
    transcribe_cmd: Optional[str],
    stats_only: bool,
    db_dir: Optional[str],
    as_json: bool,
) -> None:
    """Build or inspect the private SQLite FTS5 multimodal index (Favorites, Chats, Vision OCR, Whisper voice)."""
    import tempfile

    from wechat_mcp.db.favorites import FavoritesReader
    from wechat_mcp.db.media import MediaManager
    from wechat_mcp.db.multimodal_index import MultimodalIndex, select_ocr_backend

    cfg, data_dir, reader = _load_reader_context(ctx, db_dir)
    idx = MultimodalIndex(data_dir)
    if stats_only:
        summary = {"stats": idx.stats()}
        click.echo(json.dumps(summary, ensure_ascii=False, indent=2) if as_json else str(summary["stats"]))
        return

    report: dict = {}
    if favorites:
        fav_reader = FavoritesReader(data_dir, reader=reader)
        report["favorites"] = idx.index_favorites(fav_reader)

    if chats:
        chat_limit = (
            limit
            if ctx.get_parameter_source("limit") != click.core.ParameterSource.DEFAULT
            else None
        )
        report["chats"] = idx.index_chats(reader, session=session, limit=chat_limit)

    if images or voice:
        with tempfile.TemporaryDirectory(prefix="wechat-mcp-idx-") as tmp_dir:
            tmp_path = Path(tmp_dir)
            mgr = MediaManager(
                reader=reader,
                wechat_base_dir=cfg.wechat_base_dir if cfg else None,
                media_export_dir=cfg.media_export_dir if cfg else None,
                decoded_image_dir=tmp_path / "images",
                audio_export_dir=tmp_path / "audio",
                image_aes_key=cfg.image_aes_key if cfg else None,
                image_xor_key=cfg.image_xor_key if cfg else None,
                keys_file=cfg.keys_file if cfg else None,
            )
            if images:
                report["images"] = idx.index_images(
                    reader,
                    mgr,
                    limit=limit,
                    session=session,
                    ocr_backend=select_ocr_backend(ocr),
                )
            if voice:
                model = whisper_model or (cfg.whisper_model_path if cfg else None)
                cmd = transcribe_cmd or (cfg.transcribe_cmd if cfg else None)
                report["voice"] = idx.index_voice(
                    reader,
                    mgr,
                    limit=limit,
                    session=session,
                    model_path=model,
                    transcribe_cmd=cmd,
                )

    report["stats"] = idx.stats()
    if as_json:
        click.echo(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        click.echo(f"Index summary: {report['stats']}")
        for key in ("favorites", "chats", "images", "voice"):
            if key in report:
                click.echo(f"  {key}: {report[key]}")


@main.command("find")
@click.argument("query")
@click.option("--kind", default=None, help="Filter multimodal index by source_kind (favorite, chat, image_ocr, voice)")
@click.option("--session", default=None, help="Filter by conversation session")
@click.option("--index-only", is_flag=True, default=False, help="Search only the multimodal index & Favorites")
@click.option("--limit", type=int, default=20, show_default=True, help="Max results per source")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def find_cmd(
    ctx: click.Context,
    query: str,
    kind: Optional[str],
    session: Optional[str],
    index_only: bool,
    limit: int,
    db_dir: Optional[str],
    as_json: bool,
) -> None:
    """Search across chat history, parsed Favorites, and the FTS5 multimodal index."""
    from wechat_mcp.db.favorites import FavoritesReader
    from wechat_mcp.db.multimodal_index import MultimodalIndex

    _, data_dir, reader = _load_reader_context(ctx, db_dir)
    idx = MultimodalIndex(data_dir)
    fav_reader = FavoritesReader(data_dir, reader=reader)

    chat_hits = [] if index_only else reader.search_messages(query, limit=limit, session=session)
    idx_res = idx.search(query, kind=kind, session=session, limit=limit)
    fav_res = (
        fav_reader.search_favorites(query, limit=limit)
        if (not kind or kind == "favorite") and fav_reader.available()
        else {"favorites": []}
    )
    payload = {
        "query": query,
        "chats": chat_hits,
        "index": idx_res.get("results", []),
        "favorites": fav_res.get("favorites", []),
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    click.echo(
        f"Matches for '{query}': {len(chat_hits)} chats, "
        f"{len(payload['index'])} indexed items, {len(payload['favorites'])} favorites"
    )
    for m in chat_hits[:10]:
        click.echo(f"  [chat] {m.get('session') or ''} {m.get('sender')}: {str(m.get('content') or '')[:80]}")
    for r in payload["index"][:10]:
        click.echo(f"  [{r['source_kind']}] {r.get('title') or r['source_id']}: {r['text'][:80]}")
    for f in payload["favorites"][:10]:
        click.echo(f"  [fav:{f['type_name']}] #{f['local_id']} {f.get('title') or f.get('url') or ''}")


@main.command("doctor")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage or decrypted directory")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.option("--strict", is_flag=True, default=False, help="Exit with code 1 if any check fails")
@click.pass_context
def doctor_cmd(
    ctx: click.Context,
    config: Optional[str],
    db_dir: Optional[str],
    as_json: bool,
    strict: bool,
) -> None:
    """Check Full Disk Access, SIP/LLDB readiness, keys.json, snapshots, and decoders."""
    from wechat_mcp.doctor import format_doctor_report, run_doctor

    config_file = _resolve_config_path(ctx, config)
    report = run_doctor(config_file=config_file, db_dir=db_dir)
    if as_json:
        click.echo(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        click.echo(format_doctor_report(report))
    if strict and report.get("overall") == "fail":
        sys.exit(1)


@main.command("demo")
@click.option("--dir", "demo_dir", type=click.Path(), default=None, help="Directory for the synthetic demo sandbox")
@click.option("--reset", is_flag=True, default=False, help="Rebuild the demo sandbox from scratch")
@click.option("--clean", is_flag=True, default=False, help="Remove the demo sandbox directory")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
def demo_cmd(demo_dir: Optional[str], reset: bool, clean: bool, as_json: bool) -> None:
    """Create, inspect, or remove an isolated synthetic demo sandbox."""
    from wechat_mcp.demo import clean_demo_workspace, create_demo_workspace, default_demo_dir

    if clean:
        try:
            removed = clean_demo_workspace(demo_dir)
        except (ValueError, OSError) as exc:
            raise click.ClickException(str(exc)) from exc
        target = str(Path(demo_dir).expanduser().resolve()) if demo_dir else str(default_demo_dir().resolve())
        if as_json:
            click.echo(json.dumps({"removed": removed, "root_dir": target}, indent=2))
        elif removed:
            click.secho(f"Removed demo sandbox at {target}", fg="green")
        else:
            click.echo(f"Demo sandbox not present at {target}")
        return

    try:
        ws = create_demo_workspace(demo_dir, force=reset)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    payload = {
        "schema": "wechat.core.demo.v1",
        "root_dir": str(ws.root_dir),
        "decrypted_dir": str(ws.decrypted_dir),
        "account_dir": str(ws.account_dir),
        "sessions": ws.sessions,
        "sample_ids": ws.sample_ids,
        "summary": ws.summary,
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    click.secho(f"Demo sandbox ready -> {ws.root_dir}", fg="green")
    click.echo(f"  Sessions: {', '.join(ws.sessions)}")
    click.echo(
        f"  Decrypted: {ws.decrypted_dir}\n"
        f"  Try CLI:   wechat-mcp dossier wxid_alice --db-dir {ws.decrypted_dir}\n"
        f"             wechat-mcp find Coffee --db-dir {ws.decrypted_dir}\n"
        f"  Try MCP:   wechat-mcp mcp --demo --core-only\n"
        f"  Client:    wechat-mcp setup --client claude-desktop --demo --print"
    )


@main.command("setup")
@click.option(
    "--client",
    type=click.Choice(["claude-desktop", "cursor", "claude-code", "codex", "antigravity"]),
    default=None,
    help="Target MCP client to generate or write config for",
)
@click.option("--demo", is_flag=True, default=False, help="Configure the isolated synthetic demo server (`--demo`)")
@click.option("--demo-dir", type=click.Path(), default=None, help="Optional custom demo directory when --demo is set")
@click.option("--core-only", is_flag=True, default=False, help="Pass --core-only (31 core tools without legacy aliases)")
@click.option("--print", "print_only", is_flag=True, default=False, help="Print only the raw client config snippet (pipe-friendly)")
@click.option("--write", "do_write", is_flag=True, default=False, help="Safely merge into JSON client config (creates .bak backup)")
@click.option("--config-path", type=click.Path(dir_okay=False), default=None, help="Custom JSON client config path for --write")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
def setup_cmd(
    client: Optional[str],
    demo: bool,
    demo_dir: Optional[str],
    core_only: bool,
    print_only: bool,
    do_write: bool,
    config_path: Optional[str],
    as_json: bool,
) -> None:
    """Guided onboarding checklist and MCP client configuration helper."""
    from wechat_mcp.doctor import run_doctor
    from wechat_mcp.setup_wizard import (
        build_client_snippet,
        build_onboarding_steps,
        detect_installed_clients,
        write_client_config,
    )

    if do_write and not client:
        raise click.UsageError("Specify `--client` when using `--write`.")
    if print_only and not client:
        raise click.UsageError("Specify `--client` when using `--print`.")

    if client:
        if do_write:
            try:
                res = write_client_config(
                    client,
                    config_path=Path(config_path) if config_path else None,
                    demo=demo,
                    core_only=core_only,
                    demo_dir=demo_dir,
                )
            except ValueError as exc:
                raise click.ClickException(str(exc)) from exc
            if print_only:
                snip = build_client_snippet(client, demo=demo, core_only=core_only, demo_dir=demo_dir)
                click.echo(snip["snippet"])
                return
            if as_json:
                click.echo(json.dumps(res, ensure_ascii=False, indent=2))
                return
            click.secho(f"Configured `{res['server_name']}` in {res['config_path']}", fg="green")
            if res.get("backup_path"):
                click.echo(f"Backup saved: {res['backup_path']}")
            click.echo("Restart your MCP client to load the server.")
            return

        snip = build_client_snippet(client, demo=demo, core_only=core_only, demo_dir=demo_dir)
        if print_only:
            click.echo(snip["snippet"])
            return
        if as_json:
            click.echo(json.dumps(snip, ensure_ascii=False, indent=2))
            return
        click.echo(f"Client: {snip['client']} ({snip['format']})")
        if snip.get("config_path"):
            click.echo(f"Target: {snip['config_path']}")
        click.echo("-" * 40)
        click.echo(snip["snippet"])
        return

    report = run_doctor()
    clients = detect_installed_clients()
    steps = build_onboarding_steps(report)
    payload = {
        "schema": "wechat.core.setup.v1",
        "overall": report.get("overall", "warn"),
        "steps": steps,
        "clients": clients,
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    click.echo(f"wechat-mcp setup — environment status: {str(payload['overall']).upper()}")
    click.echo("=" * 60)
    click.echo("Next Steps:")
    for step in steps:
        click.echo(f"  {step}")
    click.echo("\nDetected MCP Clients:")
    for item in clients:
        mark = "detected" if item["installed"] else "not found"
        mode = "auto-write (--write)" if item["writable"] else "snippet (--print)"
        click.echo(f"  - {item['client']:<15} [{mark:<9}] {mode}")
    click.echo("\nExamples:")
    click.echo("  wechat-mcp setup --client claude-desktop --write")
    click.echo("  wechat-mcp setup --client claude-desktop --demo --write")
    click.echo("  wechat-mcp setup --client codex --print")


if __name__ == "__main__":
    main()
