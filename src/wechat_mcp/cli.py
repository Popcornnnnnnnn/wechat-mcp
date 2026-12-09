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
import signal
import sys
import threading
import time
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
    resolve_imported_archive_path,
)
from wechat_mcp.crypto.decrypt import decrypt_database
from wechat_mcp.crypto.sync import (
    CORE_QUERY_CATEGORIES,
    SyncManager,
    run_sync_watch,
    write_sync_status_file,
)
from wechat_mcp.db.moments_refresh import refresh_moments
from wechat_mcp.private_files import (
    cross_process_file_lock,
    invoking_user_owner,
    open_private_input,
    private_output,
)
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
    """Validate and atomically merge key entries into *target_output* under cross-process flock."""
    if target_output.is_symlink():
        raise click.ClickException(
            f"Refusing to overwrite symlink keys file: {target_output}"
        )
    with cross_process_file_lock(target_output):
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
@click.option(
    "--save-passphrase",
    is_flag=True,
    default=False,
    help="Save captured/imported 32-byte account passphrase for automatic salt-rotation self-heal",
)
@click.option(
    "--passphrase-store",
    type=click.Choice(["auto", "keychain", "file"]),
    default="auto",
    show_default=True,
    help="Passphrase storage backend when --save-passphrase is set",
)
@click.option(
    "--clear-passphrase",
    is_flag=True,
    default=False,
    help="Remove any saved account passphrase from Keychain and local private file",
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
    save_passphrase: bool,
    passphrase_store: str,
    clear_passphrase: bool,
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
    if clear_passphrase and (save_passphrase or active_modes > 0):
        raise click.UsageError(
            "--clear-passphrase cannot be combined with key extraction modes or --save-passphrase."
        )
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

    if clear_passphrase:
        clear_keys_target = (
            Path(output).expanduser().resolve()
            if output
            else (cfg.keys_file if cfg else None)
        )
        try:
            cleared = passphrase_keys.clear_saved_passphrase(
                wxid=cfg.wxid if cfg else None,
                keys_file=clear_keys_target,
            )
        except Exception as exc:
            err_msg = f"Failed to clear saved passphrase: {_redact_key_cli_error(exc)}"
            if as_json:
                click.echo(json.dumps({"schema": "wechat.core.keys-passphrase.v1", "error": err_msg}))
                sys.exit(1)
            raise click.ClickException(err_msg) from exc
        clear_payload = {"schema": "wechat.core.keys-passphrase.v1", "action": "cleared", **cleared}
        if as_json:
            click.echo(json.dumps(clear_payload, ensure_ascii=False, indent=2))
        elif cleared["keychain_cleared"] or cleared["file_cleared"]:
            click.secho("Cleared saved account passphrase.", fg="green")
        else:
            click.echo("No saved account passphrase found.")
        return

    saved_passphrase_store: Optional[str] = None
    passphrase_save_warning: Optional[str] = None

    def _on_captured_passphrase(pp_bytes: bytes) -> None:
        nonlocal saved_passphrase_store, passphrase_save_warning
        if not save_passphrase:
            return
        try:
            saved_passphrase_store = passphrase_keys.save_saved_passphrase(
                pp_bytes,
                wxid=cfg.wxid if cfg else None,
                keys_file=target_output,
                store=passphrase_store,
            )
        except Exception as exc:
            passphrase_save_warning = (
                f"Keys saved, but could not save passphrase ({type(exc).__name__}): "
                f"{_redact_key_cli_error(exc)}"
            )
            logger.warning("%s", passphrase_save_warning)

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
                _on_captured_passphrase(pp_bytes)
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
        if save_passphrase:
            payload["passphrase_saved"] = saved_passphrase_store is not None
            payload["passphrase_store"] = saved_passphrase_store
            if passphrase_save_warning:
                payload["passphrase_warning"] = passphrase_save_warning
        if passphrase_hex is not None:
            payload["warning"] = pp_hex_warning
        _emit_key_op_result(
            payload,
            success_msg=f"Derived and verified {len(verified)} database key(s) -> {target_output}",
            empty_msg=f"No database keys verified against {resolved_db} for the provided passphrase.",
        )
        if not as_json:
            if saved_passphrase_store is not None:
                click.secho(
                    f"Saved account passphrase ({saved_passphrase_store}) for automatic salt-rotation self-heal.",
                    fg="green",
                )
            elif passphrase_save_warning:
                click.secho(f"Warning: {passphrase_save_warning}", fg="yellow", err=True)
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
                on_passphrase=_on_captured_passphrase if save_passphrase else None,
            )
        except Exception as exc:
            click.secho(f"Error importing keys: {_redact_key_cli_error(exc)}", fg="red", err=True)
            sys.exit(1)
        payload = {"schema": "wechat.core.keys-import.v1", "output": str(target_output), **res}
        if save_passphrase:
            payload["passphrase_saved"] = saved_passphrase_store is not None
            payload["passphrase_store"] = saved_passphrase_store
            if passphrase_save_warning:
                payload["passphrase_warning"] = passphrase_save_warning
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
        if not as_json:
            if saved_passphrase_store is not None:
                click.secho(
                    f"Saved account passphrase ({saved_passphrase_store}) for automatic salt-rotation self-heal.",
                    fg="green",
                )
            elif passphrase_save_warning:
                click.secho(f"Warning: {passphrase_save_warning}", fg="yellow", err=True)
        return

    if shadow_bootstrap:
        resolved_db = _require_db_dir()
        account_dir = (
            resolved_db.parent
            if resolved_db.name == "db_storage"
            else (target_base_dir or resolved_db)
        )
        source_bundle = (
            Path(wechat_app).expanduser()
            if wechat_app
            else passphrase_keys._DEFAULT_SOURCE_APP
        )
        preflight_warnings = (
            passphrase_keys.inspect_shadow_bootstrap_risks(source_bundle)
            if pid is None
            else []
        )
        if not as_json:
            for warn_msg in preflight_warnings:
                click.secho(f"Warning: {warn_msg}", fg="yellow", err=True)
        try:
            bootstrap = passphrase_keys.ShadowWeChatBootstrap()
            capture_kwargs: dict[str, Any] = {
                "output_keys_file": target_output,
                "db_dir": resolved_db,
                "timeout_seconds": timeout,
                "pid": pid,
            }
            if save_passphrase:
                capture_kwargs["on_passphrase"] = _on_captured_passphrase
            if wechat_app:
                capture_kwargs["source_app"] = source_bundle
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
        payload = {
            "schema": "wechat.core.keys-shadow.v1",
            "output": str(target_output),
            **({"warnings": preflight_warnings} if preflight_warnings else {}),
            **res,
        }
        if save_passphrase:
            payload["passphrase_saved"] = saved_passphrase_store is not None
            payload["passphrase_store"] = saved_passphrase_store
            if passphrase_save_warning:
                payload["passphrase_warning"] = passphrase_save_warning
        _emit_key_op_result(
            payload,
            success_msg=(
                f"Shadow bootstrap verified {len(res.get('verified_dbs') or [])} database key(s) "
                f"(captured={res.get('captured_count', 0)}, derived={res.get('derived_count', 0)}) -> {target_output}"
            ),
            empty_msg="Shadow bootstrap completed but no matching database keys were verified.",
        )
        if not as_json:
            if saved_passphrase_store is not None:
                click.secho(
                    f"Saved account passphrase ({saved_passphrase_store}) for automatic salt-rotation self-heal.",
                    fg="green",
                )
            elif passphrase_save_warning:
                click.secho(f"Warning: {passphrase_save_warning}", fg="yellow", err=True)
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
                lldb_kwargs: dict[str, Any] = {}
                if save_passphrase:
                    lldb_kwargs["on_passphrase"] = _on_captured_passphrase
                discovered_keys = run_lldb_extraction(
                    db_dir=target_db_dir or Path("."),
                    output_keys_file=target_output,
                    pid=target_pid,
                    timeout_seconds=timeout,
                    **lldb_kwargs,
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
            extract_payload: dict[str, Any] = {
                "schema": "wechat.core.keys-extract.v1",
                "method": method,
                "output": str(target_output),
                "extracted_count": len(discovered_keys),
                "extracted_dbs": sorted(discovered_keys.keys()),
                "image_keys_verified_samples": int(derived_img["verified_samples"]) if derived_img else 0,
            }
            if save_passphrase:
                extract_payload["passphrase_saved"] = saved_passphrase_store is not None
                extract_payload["passphrase_store"] = saved_passphrase_store
                if passphrase_save_warning:
                    extract_payload["passphrase_warning"] = passphrase_save_warning
            click.echo(json.dumps(extract_payload, ensure_ascii=False, indent=2))
            return

        if discovered_keys:
            click.secho(f"Successfully extracted {len(discovered_keys)} keys -> {target_output}", fg="green")
            for rel in discovered_keys:
                click.echo(f"  {rel}")
        else:
            click.secho("Key extraction completed but no matching database keys were found.", fg="yellow")
            click.echo(
                "Hint: On WeChat 4.1+/4.2+ with SIP enabled, try 'wechat-mcp keys --shadow-bootstrap' or 'wechat-mcp keys --discover-external'."
            )
        if derived_img:
            click.secho(
                f"Derived verified V2 image keys ({derived_img['verified_samples']} sample(s)) stored in {target_output}",
                fg="green",
            )
        if saved_passphrase_store is not None:
            click.secho(
                f"Saved account passphrase ({saved_passphrase_store}) for automatic salt-rotation self-heal.",
                fg="green",
            )
        elif passphrase_save_warning:
            click.secho(f"Warning: {passphrase_save_warning}", fg="yellow", err=True)
        elif save_passphrase:
            click.secho(
                "Note: Passphrase was not observed during this extraction (already unlocked in WeChat memory); restart WeChat or run `--shadow-bootstrap --save-passphrase` if salt rotation happens later.",
                fg="yellow",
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
@click.option("--watch", "-w", is_flag=True, help="Continuously watch WeChat db_storage via kqueue for incremental sync")
@click.option("--core-only", is_flag=True, help="Sync only core query databases (session, contact, message shards)")
@click.option("--debounce-ms", type=int, default=300, show_default=True, help="Coalesce window (ms) for WAL write bursts in --watch mode")
@click.option("--fallback-interval", type=float, default=15.0, show_default=True, help="Fallback stat/rescan check interval (seconds) in --watch mode")
@click.option("--full-sync-interval", type=float, default=300.0, show_default=True, help="Periodic full sync interval (seconds) in --watch mode")
@click.option("--triggers/--no-triggers", default=False, show_default=True, help="Evaluate config-driven read-only triggers after each watch sync cycle")
@click.option("--triggers-file", type=click.Path(dir_okay=False), default=None, help="Optional JSON file containing read-only trigger rules")
@click.option("--status-file", type=click.Path(dir_okay=False), default=None, help="Optional atomic status file path for aggregate sync counts")
@click.option("--db-dir", type=click.Path(), default=None, help="Source db_storage directory")
@click.option("--keys", "-k", type=click.Path(), default=None, help="Path to keys.json")
@click.option("--output", "-o", type=click.Path(), default=None, help="Decrypted output directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def sync(
    ctx: click.Context,
    force: bool,
    refresh: bool,
    watch: bool,
    core_only: bool,
    debounce_ms: int,
    fallback_interval: float,
    full_sync_interval: float,
    triggers: bool,
    triggers_file: str | None,
    status_file: str | None,
    db_dir: str | None,
    keys: str | None,
    output: str | None,
    config: str | None,
) -> None:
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
    status_path = Path(status_file).expanduser() if status_file else None

    if watch:
        stop_event = threading.Event()
        prev_handlers = {}
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, lambda _s, _f: stop_event.set())
            except (ValueError, OSError):
                pass

        trigger_engine = None
        trigger_reader = None
        if triggers or triggers_file:
            from wechat_mcp.db.reader import HistoryReader
            from wechat_mcp.privacy import PrivacyPolicy
            from wechat_mcp.watcher.triggers import WatchTriggerEngine, load_trigger_rules

            rule_src = (
                Path(triggers_file).expanduser()
                if triggers_file
                else (cfg.config_file or (Path.home() / ".config/wechat-mcp/config.json"))
            )
            try:
                loaded_rules = load_trigger_rules(rule_src)
                if loaded_rules:
                    trigger_reader = HistoryReader(cfg.decrypted_dir)
                    trigger_engine = WatchTriggerEngine(
                        trigger_reader,
                        loaded_rules,
                        self_wxid=cfg.wxid,
                        privacy_policy=PrivacyPolicy.from_env_and_config(cfg),
                    )
            except Exception as exc:
                click.secho(f"  Warning: could not initialize watch triggers: {exc}", fg="yellow")

        def _on_cycle(cycle_summary: Any, reason: str) -> None:
            click.echo(
                f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {reason}: "
                f"synced={cycle_summary.synced} up_to_date={cycle_summary.up_to_date} "
                f"skipped={cycle_summary.skipped} failed={cycle_summary.failed}"
            )
            if trigger_engine is not None and trigger_reader is not None:
                try:
                    trigger_reader.refresh()
                    t_res = trigger_engine.evaluate_once()
                    if t_res.get("fired"):
                        click.echo(
                            f"  triggers: matched={t_res['matched']} fired={t_res['fired']}"
                        )
                except Exception as exc:
                    click.echo(f"  triggers warning: {exc}", err=True)

        click.echo(
            f"Starting continuous incremental sync watcher (core_only={core_only}, "
            f"debounce={debounce_ms}ms, fallback={fallback_interval:.1f}s)..."
        )
        try:
            run_sync_watch(
                manager,
                core_only=core_only,
                initial_force=force,
                debounce_ms=debounce_ms,
                fallback_interval=fallback_interval,
                full_sync_interval=full_sync_interval,
                status_file=status_path,
                stop_event=stop_event,
                on_cycle=_on_cycle,
            )
        finally:
            if trigger_reader is not None and hasattr(trigger_reader, "shards"):
                trigger_reader.shards.close()
            for sig, prev in prev_handlers.items():
                if prev is None:
                    continue
                try:
                    signal.signal(sig, prev)
                except (ValueError, OSError, TypeError):
                    pass
        return

    click.echo(f"Starting database sync for {cfg.wxid}...")
    summary = (
        manager.sync_all(force=force, categories=list(CORE_QUERY_CATEGORIES))
        if core_only
        else manager.sync_all(force=force)
    )
    if status_path is not None:
        write_sync_status_file(status_path, summary, cli_exit=1 if summary.failed > 0 else 0)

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
@click.option("--core-only", is_flag=True, default=False, envvar="WECHAT_MCP_CORE_ONLY", help="Expose only the 38 wechat_core_* tools (omit 10 legacy aliases)")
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
    """Run the FastMCP server exposing 48 tools (or 38 with --core-only)."""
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
@click.option("--stage", "--draft-only", "draft_only", is_flag=True, default=False, help="Stage draft in WeChat composer via adapter without clicking Send")
@click.option("--display-name", default=None, help="Optional UI display name hint for send-bridge header verification")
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
    draft_only: bool,
    display_name: str | None,
    config: str | None,
) -> None:
    """Send or stage (--stage) one text message through the configured optional outbound adapter."""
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
            draft_only=draft_only,
            display_name=display_name,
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
    if result.get("status") not in ("ok", "staged", "awaiting_approval", "pending"):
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
                "staged": 0,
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


def _resolve_bridge_api_context(
    ctx: click.Context,
    config: str | None,
    api_url: str | None,
):
    from wechat_mcp.bridge_client import derive_bridge_base_url
    from wechat_mcp.privacy import redact_sensitive
    from wechat_mcp.send import SendAdapterConfig

    config_file = _resolve_config_path(ctx, config)
    cfg, _ = _load_cli_config_strict(config_file)
    try:
        adapter = SendAdapterConfig.from_env_and_config(config=cfg, api_url=api_url)
    except (ValueError, WeChatConfigError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    if not adapter.api_url:
        raise click.ClickException(
            "No outbound send bridge URL configured. Pass --api-url, set WECHAT_SEND_API, or run `wechat-mcp setup --outbound`."
        )
    try:
        base_url = derive_bridge_base_url(adapter.api_url, require_loopback=True)
    except ValueError as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    return cfg, adapter, base_url


def _redact_bridge_payload(payload: Any) -> Any:
    """Redact wxids, private paths, credentials, and PII inside bridge JSON/text payloads."""
    from wechat_mcp.privacy import redact_data, redact_text

    scrubbed = redact_data(payload)

    def _walk_text_fields(node: Any) -> Any:
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if k in ("body", "last_preview") and isinstance(v, str) and v:
                    out[k] = redact_text(v)[0]
                else:
                    out[k] = _walk_text_fields(v)
            return out
        if isinstance(node, list):
            return [_walk_text_fields(item) for item in node]
        return node

    return _walk_text_fields(scrubbed)


def _parse_bridge_approval_state(bridge_res: dict[str, Any]) -> Optional[str]:
    """Return explicit 'sent' or 'staged' from bridge response, or None when unrecognized."""
    raw = str(bridge_res.get("state") or "").strip().lower()
    if raw in ("sent", "staged"):
        return raw
    return None


@send_queue.command("bridge-status")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_bridge_status(
    ctx: click.Context, config: str | None, api_url: str | None, as_json: bool
) -> None:
    """Inspect live loopback wechat-send-bridge /status and iLink readiness."""
    from wechat_mcp.bridge_client import fetch_bridge_status

    _, adapter, _ = _resolve_bridge_api_context(ctx, config, api_url)
    st = fetch_bridge_status(adapter.api_url, token=adapter.token, timeout=2.0)
    if as_json:
        click.echo(json.dumps(_redact_bridge_payload(st), ensure_ascii=False, indent=2))
        return
    if not st.get("reachable"):
        click.secho(
            f"Bridge unreachable ({st.get('base_url') or 'invalid'}): {st.get('error')}",
            fg="yellow",
        )
        return
    click.echo(
        f"Bridge {st['base_url']} — transport={st['transport']} send_mode={st['send_mode']} "
        f"paused={st['paused']} pending_approvals={st['pending_approvals']} "
        f"ilink_auth={st['ilink_authenticated']} ilink_pending={st['ilink_pending']}"
    )


@send_queue.command("bridge-approvals")
@click.option(
    "--status",
    type=click.Choice(["pending", "approved", "rejected", "all"]),
    default="pending",
    show_default=True,
    help="Filter bridge approvals by status",
)
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_bridge_approvals(
    ctx: click.Context, status: str, config: str | None, api_url: str | None, as_json: bool
) -> None:
    """List manual approvals held in wechat-send-bridge."""
    from wechat_mcp.bridge_client import BridgeClientError, list_bridge_approvals
    from wechat_mcp.privacy import redact_sensitive

    _, adapter, base_url = _resolve_bridge_api_context(ctx, config, api_url)
    try:
        rows = list_bridge_approvals(adapter.api_url, status=status, token=adapter.token)
    except (BridgeClientError, ValueError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    payload = _redact_bridge_payload(
        {"base_url": base_url, "status": status, "approvals": rows, "total": len(rows)}
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    if not rows:
        click.echo(f"No {status} approvals on {base_url}.")
        return
    for item in payload["approvals"]:
        click.echo(
            f"- {item.get('id')} [{item.get('status')}] target={item.get('target') or ''} "
            f"reason={item.get('reason') or ''}"
        )


@send_queue.command("bridge-approve")
@click.argument("approval_id")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_bridge_approve(
    ctx: click.Context,
    approval_id: str,
    ledger: str | None,
    config: str | None,
    api_url: str | None,
    as_json: bool,
) -> None:
    """Approve an item on the bridge and reconcile any matching local OutboundLedger row."""
    import sqlite3

    from wechat_mcp.bridge_client import BridgeClientError, resolve_bridge_approval
    from wechat_mcp.privacy import redact_sensitive
    from wechat_mcp.reply.ledger import OutboundLedger
    from wechat_mcp.send import resolve_outbound_ledger_path

    cfg, adapter, _ = _resolve_bridge_api_context(ctx, config, api_url)
    ledger_arg = ledger or ((ctx.obj or {}).get("send_queue_ledger") if ctx else None)
    ledger_path = resolve_outbound_ledger_path(config=cfg, ledger_path=ledger_arg)
    try:
        bridge_res = resolve_bridge_approval(
            adapter.api_url,
            approval_id,
            approve=True,
            token=adapter.token,
        )
    except (BridgeClientError, ValueError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc

    delivery_state = _parse_bridge_approval_state(bridge_res)
    if delivery_state is None:
        err_msg = (
            f"Bridge /approve returned unrecognized delivery state {bridge_res.get('state')!r}; "
            "local ledger left untouched."
        )
        partial_payload = _redact_bridge_payload(
            {
                "status": "partial",
                "approval_id": approval_id,
                "bridge": bridge_res,
                "ledger_reconciled": {
                    "matched_count": 0,
                    "updated_keys": [],
                    "reconciled": False,
                    "error": err_msg,
                },
            }
        )
        if as_json:
            click.echo(json.dumps(partial_payload, ensure_ascii=False, indent=2))
        else:
            click.secho(err_msg, fg="red", err=True)
        sys.exit(1)

    if ledger_path.is_file():
        try:
            reconciled = OutboundLedger(ledger_path).reconcile_bridge_approval(
                approval_id, delivery_state=delivery_state
            )
        except sqlite3.Error as exc:
            err_msg = redact_sensitive(str(exc) or type(exc).__name__)
            partial_payload = _redact_bridge_payload(
                {
                    "status": "partial",
                    "approval_id": approval_id,
                    "bridge": bridge_res,
                    "ledger_reconciled": {
                        "matched_count": 0,
                        "updated_keys": [],
                        "state": delivery_state,
                        "approval_id": approval_id,
                        "reconciled": False,
                        "error": err_msg,
                        "hint": f"Bridge approval succeeded ({delivery_state}); re-run `wechat-mcp send-queue bridge-approve {approval_id}` after SQLite lock clears.",
                    },
                }
            )
            if as_json:
                click.echo(json.dumps(partial_payload, ensure_ascii=False, indent=2))
            else:
                click.secho(
                    f"Bridge approval {approval_id} succeeded ({delivery_state}), but local ledger reconciliation failed: {err_msg}",
                    fg="yellow",
                    err=True,
                )
            sys.exit(1)
    else:
        reconciled = {
            "matched_count": 0,
            "updated_keys": [],
            "state": delivery_state,
            "approval_id": approval_id,
            "ledger_exists": False,
        }

    payload = _redact_bridge_payload(
        {
            "status": "ok",
            "approval_id": approval_id,
            "bridge": bridge_res,
            "ledger_reconciled": reconciled,
        }
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    click.secho(
        f"Bridge approval {approval_id} approved ({delivery_state}); reconciled {reconciled['matched_count']} local row(s).",
        fg="green",
    )


@send_queue.command("bridge-reject")
@click.argument("approval_id")
@click.option("--reason", default="", help="Optional rejection note")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_bridge_reject(
    ctx: click.Context,
    approval_id: str,
    reason: str,
    ledger: str | None,
    config: str | None,
    api_url: str | None,
    as_json: bool,
) -> None:
    """Reject a bridge approval and mark any matching local OutboundLedger row rejected."""
    import sqlite3

    from wechat_mcp.bridge_client import BridgeClientError, resolve_bridge_approval
    from wechat_mcp.privacy import redact_sensitive
    from wechat_mcp.reply.ledger import OutboundLedger
    from wechat_mcp.send import resolve_outbound_ledger_path

    cfg, adapter, _ = _resolve_bridge_api_context(ctx, config, api_url)
    ledger_arg = ledger or ((ctx.obj or {}).get("send_queue_ledger") if ctx else None)
    ledger_path = resolve_outbound_ledger_path(config=cfg, ledger_path=ledger_arg)
    try:
        bridge_res = resolve_bridge_approval(
            adapter.api_url,
            approval_id,
            approve=False,
            note=reason,
            token=adapter.token,
        )
    except (BridgeClientError, ValueError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc

    if ledger_path.is_file():
        try:
            reconciled = OutboundLedger(ledger_path).reconcile_bridge_approval(
                approval_id, delivery_state="rejected", reason=reason
            )
        except sqlite3.Error as exc:
            err_msg = redact_sensitive(str(exc) or type(exc).__name__)
            partial_payload = _redact_bridge_payload(
                {
                    "status": "partial",
                    "approval_id": approval_id,
                    "bridge": bridge_res,
                    "ledger_reconciled": {
                        "matched_count": 0,
                        "updated_keys": [],
                        "state": "rejected",
                        "approval_id": approval_id,
                        "reconciled": False,
                        "error": err_msg,
                        "hint": f"Bridge rejection succeeded; re-run `wechat-mcp send-queue bridge-reject {approval_id}` after SQLite lock clears.",
                    },
                }
            )
            if as_json:
                click.echo(json.dumps(partial_payload, ensure_ascii=False, indent=2))
            else:
                click.secho(
                    f"Bridge approval {approval_id} rejected, but local ledger reconciliation failed: {err_msg}",
                    fg="yellow",
                    err=True,
                )
            sys.exit(1)
    else:
        reconciled = {
            "matched_count": 0,
            "updated_keys": [],
            "state": "rejected",
            "approval_id": approval_id,
            "ledger_exists": False,
        }

    payload = _redact_bridge_payload(
        {
            "status": "ok",
            "approval_id": approval_id,
            "bridge": bridge_res,
            "ledger_reconciled": reconciled,
        }
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    click.echo(
        f"Bridge approval {approval_id} rejected; reconciled {reconciled['matched_count']} local row(s)."
    )


@send_queue.command("ilink-senders")
@click.option(
    "--status",
    type=click.Choice(["pending", "approved", "blocked", "all"]),
    default="pending",
    show_default=True,
    help="Filter quarantined iLink senders",
)
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_ilink_senders(
    ctx: click.Context, status: str, config: str | None, api_url: str | None, as_json: bool
) -> None:
    """List quarantined/approved/blocked iLink bot senders on the localhost bridge."""
    from wechat_mcp.bridge_client import BridgeClientError, list_ilink_senders
    from wechat_mcp.privacy import redact_sensitive

    _, adapter, base_url = _resolve_bridge_api_context(ctx, config, api_url)
    try:
        rows = list_ilink_senders(adapter.api_url, status=status, token=adapter.token)
    except (BridgeClientError, ValueError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    payload = _redact_bridge_payload(
        {"base_url": base_url, "status": status, "senders": rows, "total": len(rows)}
    )
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    if not rows:
        click.echo(f"No iLink senders with status={status!r} on {base_url}.")
        return
    for s in payload["senders"]:
        click.echo(
            f"- {s.get('sender_id')} [{s.get('status')}] count={s.get('message_count', 0)} "
            f"name={s.get('display_name') or ''} preview={s.get('last_preview') or ''!r}"
        )


@send_queue.command("ilink-approve")
@click.argument("sender_id")
@click.option("--name", "display_name", default="", help="Optional display name label")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_ilink_approve(
    ctx: click.Context,
    sender_id: str,
    display_name: str,
    config: str | None,
    api_url: str | None,
    as_json: bool,
) -> None:
    """Host-approve a quarantined iLink sender on localhost bridge."""
    from wechat_mcp.bridge_client import BridgeClientError, resolve_ilink_sender
    from wechat_mcp.privacy import redact_sensitive

    _, adapter, _ = _resolve_bridge_api_context(ctx, config, api_url)
    try:
        res = resolve_ilink_sender(
            adapter.api_url,
            sender_id,
            approve=True,
            display_name=display_name,
            token=adapter.token,
        )
    except (BridgeClientError, ValueError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    if as_json:
        click.echo(json.dumps(_redact_bridge_payload(res), ensure_ascii=False, indent=2))
        return
    click.secho(f"Approved iLink sender: {redact_sensitive(sender_id)}", fg="green")


@send_queue.command("ilink-reject")
@click.argument("sender_id")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_ilink_reject(
    ctx: click.Context,
    sender_id: str,
    config: str | None,
    api_url: str | None,
    as_json: bool,
) -> None:
    """Host-block a quarantined iLink sender on localhost bridge."""
    from wechat_mcp.bridge_client import BridgeClientError, resolve_ilink_sender
    from wechat_mcp.privacy import redact_sensitive

    _, adapter, _ = _resolve_bridge_api_context(ctx, config, api_url)
    try:
        res = resolve_ilink_sender(
            adapter.api_url,
            sender_id,
            approve=False,
            token=adapter.token,
        )
    except (BridgeClientError, ValueError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    if as_json:
        click.echo(json.dumps(_redact_bridge_payload(res), ensure_ascii=False, indent=2))
        return
    click.echo(f"Blocked iLink sender: {redact_sensitive(sender_id)}")


@send_queue.command("review")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--no-body", is_flag=True, default=False, help="Hide message body/preview snippets during review")
@click.pass_context
def send_queue_review(
    ctx: click.Context,
    ledger: str | None,
    config: str | None,
    api_url: str | None,
    no_body: bool,
) -> None:
    """Interactively review local awaiting approvals, bridge approvals, and iLink pending senders."""
    import sqlite3

    from wechat_mcp.bridge_client import (
        BridgeClientError,
        derive_bridge_base_url,
        list_bridge_approvals,
        list_ilink_senders,
        resolve_bridge_approval,
        resolve_ilink_sender,
    )
    from wechat_mcp.privacy import redact_sensitive, redact_text
    from wechat_mcp.reply.ledger import OutboundLedger
    from wechat_mcp.send import SendAdapterConfig, approve_and_send

    cfg, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    try:
        adapter = SendAdapterConfig.from_env_and_config(config=cfg, api_url=api_url)
    except (ValueError, WeChatConfigError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc

    def _safe_snippet(text: Any) -> str:
        if no_body:
            return "(hidden)"
        scrubbed = redact_text(redact_sensitive(str(text or "")))[0]
        return scrubbed[:80]

    local_rows: list[dict[str, Any]] = []
    if ledger_path.is_file():
        out_ledger = OutboundLedger(ledger_path)
        for row in out_ledger.list_approvals(limit=100):
            raw_meta = row.get("metadata")
            meta: dict[str, Any] = {}
            if isinstance(raw_meta, str) and raw_meta.strip():
                try:
                    parsed = json.loads(raw_meta)
                    if isinstance(parsed, dict):
                        meta = parsed
                except json.JSONDecodeError:
                    pass
            if not meta.get("bridge_approval_required"):
                local_rows.append(row)
    else:
        out_ledger = None

    bridge_rows: list[dict[str, Any]] = []
    ilink_rows: list[dict[str, Any]] = []
    bridge_loopback = False
    if adapter.api_url:
        try:
            derive_bridge_base_url(adapter.api_url, require_loopback=True)
            bridge_loopback = True
        except ValueError:
            bridge_loopback = False
    if bridge_loopback and adapter.api_url:
        try:
            bridge_rows = list_bridge_approvals(
                adapter.api_url, status="pending", token=adapter.token, timeout=2.0
            )
        except (BridgeClientError, ValueError) as exc:
            click.secho(f"Bridge /approvals unavailable: {redact_sensitive(str(exc))}", fg="yellow")
        try:
            ilink_rows = list_ilink_senders(
                adapter.api_url, status="pending", token=adapter.token, timeout=2.0
            )
        except (BridgeClientError, ValueError) as exc:
            click.secho(f"Bridge /ilink/pending unavailable: {redact_sensitive(str(exc))}", fg="yellow")

    if not local_rows and not bridge_rows and not ilink_rows:
        click.echo("No pending local approvals, bridge approvals, or iLink senders.")
        return

    def _ask_action() -> str:
        return (
            click.prompt(
                "Action ([a]pprove / [r]eject / [s]kip / [q]uit)",
                type=click.Choice(["a", "r", "s", "q"], case_sensitive=False),
                default="s",
            )
            .strip()
            .lower()
        )

    for row in local_rows:
        key = str(row.get("idempotency_key") or "")
        click.echo(
            f"\n[Local Approval] key={key} target={redact_sensitive(str(row.get('target') or ''))} "
            f"body={_safe_snippet(row.get('body'))!r}"
        )
        action = _ask_action()
        if action == "q":
            return
        if action == "s" or out_ledger is None:
            continue
        if action == "a":
            try:
                if adapter.api_url:
                    res = approve_and_send(key, config=cfg, ledger=out_ledger, api_url=adapter.api_url)
                    click.secho(f"  -> {res.get('status')}", fg="green")
                else:
                    out_ledger.approve(key)
                    click.secho("  -> marked pending", fg="green")
            except Exception as exc:
                click.secho(f"  -> approve failed: {redact_sensitive(str(exc))}", fg="red")
        elif action == "r":
            reason = click.prompt("Rejection reason (optional)", default="", show_default=False)
            out_ledger.reject(key, reason=reason)
            click.echo("  -> rejected")

    for appr in bridge_rows:
        appr_id = str(appr.get("id") or "")
        click.echo(
            f"\n[Bridge Approval] id={appr_id} target={redact_sensitive(str(appr.get('target') or ''))} "
            f"reason={appr.get('reason') or ''} body={_safe_snippet(appr.get('body'))!r}"
        )
        action = _ask_action()
        if action == "q":
            return
        if action == "s":
            continue
        if action == "a":
            try:
                res = resolve_bridge_approval(
                    adapter.api_url or "", appr_id, approve=True, token=adapter.token
                )
                dstate = _parse_bridge_approval_state(res)
                if dstate is None:
                    click.secho(
                        f"  -> bridge returned unrecognized state {res.get('state')!r}; local ledger left untouched",
                        fg="yellow",
                    )
                    continue
                if ledger_path.is_file():
                    try:
                        OutboundLedger(ledger_path).reconcile_bridge_approval(
                            appr_id, delivery_state=dstate
                        )
                    except sqlite3.Error as exc:
                        click.secho(
                            f"  -> bridge approved ({dstate}), but local ledger reconcile failed: {redact_sensitive(str(exc))}",
                            fg="yellow",
                        )
                        continue
                click.secho(f"  -> bridge approved ({dstate})", fg="green")
            except (BridgeClientError, ValueError) as exc:
                click.secho(f"  -> approve failed: {redact_sensitive(str(exc))}", fg="red")
        elif action == "r":
            reason = click.prompt("Rejection note (optional)", default="", show_default=False)
            try:
                resolve_bridge_approval(
                    adapter.api_url or "", appr_id, approve=False, note=reason, token=adapter.token
                )
                if ledger_path.is_file():
                    try:
                        OutboundLedger(ledger_path).reconcile_bridge_approval(
                            appr_id, delivery_state="rejected", reason=reason
                        )
                    except sqlite3.Error as exc:
                        click.secho(
                            f"  -> bridge rejected, but local ledger reconcile failed: {redact_sensitive(str(exc))}",
                            fg="yellow",
                        )
                        continue
                click.echo("  -> bridge rejected")
            except (BridgeClientError, ValueError) as exc:
                click.secho(f"  -> reject failed: {redact_sensitive(str(exc))}", fg="red")

    for sender in ilink_rows:
        sender_id = str(sender.get("sender_id") or "")
        click.echo(
            f"\n[iLink Pending Sender] sender_id={redact_sensitive(sender_id)} name={sender.get('display_name') or ''} "
            f"count={sender.get('message_count', 0)} preview={_safe_snippet(sender.get('last_preview'))!r}"
        )
        action = _ask_action()
        if action == "q":
            return
        if action == "s":
            continue
        if action == "a":
            label = click.prompt(
                "Display name (optional)",
                default=str(sender.get("display_name") or ""),
                show_default=False,
            )
            try:
                resolve_ilink_sender(
                    adapter.api_url or "",
                    sender_id,
                    approve=True,
                    display_name=label,
                    token=adapter.token,
                )
                click.secho("  -> iLink sender approved", fg="green")
            except (BridgeClientError, ValueError) as exc:
                click.secho(f"  -> approve failed: {redact_sensitive(str(exc))}", fg="red")
        elif action == "r":
            try:
                resolve_ilink_sender(
                    adapter.api_url or "", sender_id, approve=False, token=adapter.token
                )
                click.echo("  -> iLink sender blocked")
            except (BridgeClientError, ValueError) as exc:
                click.secho(f"  -> block failed: {redact_sensitive(str(exc))}", fg="red")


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
@click.option("--core-only", is_flag=True, default=False, envvar="WECHAT_MCP_CORE_ONLY", help="Expose only the 38 wechat_core_* tools (omit 10 legacy aliases)")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def serve(ctx: click.Context, host: str | None, port: int | None, mcp_port: int | None, mode: str, db_dir: str | None, core_only: bool, config: str | None) -> None:
    """Unified service runner hosting REST API and MCP server."""
    if mode == "mcp":
        ctx.invoke(mcp, transport="stdio", host=host, port=mcp_port, db_dir=db_dir, config=config, core_only=core_only)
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
        mcp_srv = create_mcp_server(cfg, core_only=core_only)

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
@click.option("--files/--no-files", default=False, show_default=True, help="Extract text from local PDF/Office/text file attachments")
@click.option("--embed/--no-embed", default=False, show_default=True, help="Compute offline float32 embeddings via loopback Ollama/OpenAI endpoint")
@click.option("--embed-url", default=None, help="Loopback embedding endpoint URL (e.g. http://127.0.0.1:11434)")
@click.option("--embed-model", default=None, help="Local embedding model name (default: nomic-embed-text)")
@click.option("--embed-provider", type=click.Choice(["auto", "ollama", "openai"]), default=None, help="Local embedding API dialect")
@click.option("--embed-limit", type=int, default=500, show_default=True, help="Max index entries to embed per run")
@click.option("--embed-force", is_flag=True, default=False, help="Recompute embeddings even when content hash is unchanged")
@click.option("--limit", type=int, default=50, show_default=True, help="Max images/voice/file messages (or chat rows if explicitly set) per run")
@click.option("--session", default="", help="Restrict chat/image/voice/file indexing to one session")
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
    files: bool,
    embed: bool,
    embed_url: Optional[str],
    embed_model: Optional[str],
    embed_provider: Optional[str],
    embed_limit: int,
    embed_force: bool,
    limit: int,
    session: str,
    ocr: str,
    whisper_model: Optional[str],
    transcribe_cmd: Optional[str],
    stats_only: bool,
    db_dir: Optional[str],
    as_json: bool,
) -> None:
    """Build or inspect the private SQLite FTS5 + vector multimodal index (Favorites, Chats, Vision OCR, Whisper voice, Files)."""
    import tempfile

    from wechat_mcp.db.embeddings import build_embedding_client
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

    if images or voice or files:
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
            if files:
                report["files"] = idx.index_files(
                    reader,
                    mgr,
                    limit=limit,
                    session=session,
                )

    if embed:
        try:
            embed_client = build_embedding_client(
                cfg,
                url=embed_url,
                model=embed_model,
                provider=embed_provider,
                allow_default=True,
            )
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        assert embed_client is not None
        report["embeddings"] = idx.index_embeddings(
            embed_client,
            session=session or None,
            limit=embed_limit,
            force=embed_force,
        )

    report["stats"] = idx.stats()
    if as_json:
        click.echo(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        click.echo(f"Index summary: {report['stats']}")
        for key in ("favorites", "chats", "images", "voice", "files", "embeddings"):
            if key in report:
                click.echo(f"  {key}: {report[key]}")


@main.command("find")
@click.argument("query")
@click.option("--kind", default=None, help="Filter multimodal index by source_kind (favorite, chat, image_ocr, voice, file)")
@click.option("--session", default=None, help="Filter by conversation session")
@click.option("--since", default=None, help="Only include chat hits at/after this Unix timestamp or ISO date")
@click.option("--until", default=None, help="Only include chat hits at/before this Unix timestamp or ISO date")
@click.option("--sender", default=None, help="Filter chat hits by sender display name or wxid")
@click.option("--compact", is_flag=True, default=False, help="Summarize XML payloads and include match snippets for chat hits")
@click.option("--index-only", is_flag=True, default=False, help="Search only the multimodal index & Favorites")
@click.option("--mode", type=click.Choice(["lexical", "semantic", "hybrid"]), default="lexical", show_default=True, help="Multimodal index retrieval mode")
@click.option("--semantic", is_flag=True, default=False, help="Enable offline hybrid semantic+lexical search (shortcut for --mode hybrid)")
@click.option("--embed-url", default=None, help="Loopback embedding endpoint URL for semantic/hybrid search")
@click.option("--embed-model", default=None, help="Local embedding model name")
@click.option("--limit", type=int, default=20, show_default=True, help="Max results per source")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def find_cmd(
    ctx: click.Context,
    query: str,
    kind: Optional[str],
    session: Optional[str],
    since: Optional[str],
    until: Optional[str],
    sender: Optional[str],
    compact: bool,
    index_only: bool,
    mode: str,
    semantic: bool,
    embed_url: Optional[str],
    embed_model: Optional[str],
    limit: int,
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Search across chat history, parsed Favorites, and the FTS5 + semantic multimodal index (enforces PrivacyPolicy)."""
    from wechat_mcp.db.embeddings import build_embedding_client
    from wechat_mcp.db.favorites import FavoritesReader
    from wechat_mcp.db.multimodal_index import MultimodalIndex
    from wechat_mcp.db.timeline import TimelineReader
    from wechat_mcp.privacy import PrivacyPolicy

    since_ts = _parse_timestamp_arg(since, name="since")
    until_ts = _parse_timestamp_arg(until, name="until")

    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        policy = PrivacyPolicy.from_env_and_config(cfg)
        meta_map: dict[str, dict[str, Any]] = {}
        target_session = session
        name_index: dict[str, list[Any]] = {}
        if not policy.is_empty:
            tl = TimelineReader(reader, privacy_policy=policy)
            if session:
                resolved_sess, _, _, meta_map = _resolve_cli_session_target(
                    reader, tl, session, policy, include_hidden=False
                )
                target_session = resolved_sess or session
            else:
                _, meta_map = _build_cli_meta_map(reader, tl)
            name_index = policy.build_name_meta_index(meta_map)

        idx = MultimodalIndex(data_dir)
        fav_reader = FavoritesReader(data_dir, reader=reader)
        fetch_lim = min(500, max(limit * 4, limit)) if not policy.is_empty else limit

        if not policy.is_empty and sender and policy._is_person_excluded("", sender, meta_map, name_index):
            chat_hits = []
        elif index_only:
            chat_hits = []
        else:
            search_kw: dict[str, Any] = {"limit": fetch_lim, "session": target_session}
            if since_ts is not None:
                search_kw["since_time"] = since_ts
            if until_ts is not None:
                search_kw["until_time"] = until_ts
            if sender:
                search_kw["sender"] = sender
            if compact:
                search_kw["compact"] = True
            raw_chats = reader.search_messages(query, **search_kw)
            if not policy.is_empty:
                chat_hits = policy.filter_messages(
                    raw_chats, session_meta_map=meta_map, query=query
                )[:limit]
            else:
                chat_hits = raw_chats[:limit]

        eff_mode = "hybrid" if (semantic and mode == "lexical") else mode
        idx_mode_info: dict[str, Any] = {"mode": eff_mode}
        if eff_mode == "lexical":
            idx_res = idx.search(query, kind=kind, session=target_session, limit=fetch_lim)
        else:
            try:
                embed_client = build_embedding_client(
                    cfg,
                    url=embed_url,
                    model=embed_model,
                    allow_default=bool(semantic or embed_url or embed_model),
                )
            except ValueError as exc:
                raise click.ClickException(str(exc)) from exc
            idx_res = idx.search_hybrid(
                query,
                client=embed_client,
                mode=eff_mode,
                kind=kind,
                session=target_session,
                limit=fetch_lim,
            )
            idx_mode_info = {
                "mode": idx_res.get("mode", eff_mode),
                "requested_mode": idx_res.get("requested_mode", eff_mode),
            }
            if idx_res.get("fallback_reason"):
                idx_mode_info["fallback_reason"] = idx_res["fallback_reason"]
        raw_idx = idx_res.get("results", [])
        raw_favs = (
            fav_reader.search_favorites(query, limit=fetch_lim).get("favorites", [])
            if (not kind or kind == "favorite") and fav_reader.available()
            else []
        )
        if not policy.is_empty:
            def _cli_entry_excluded(uid: str, disp: str, *, is_grp: Optional[bool]) -> bool:
                if uid:
                    meta = meta_map.get(uid) or {}
                    if policy.is_excluded(
                        uid,
                        display_name=disp or str(meta.get("display_name") or ""),
                        remark=str(meta.get("remark") or ""),
                        tags=meta.get("tags"),
                        nick_name=str(meta.get("nick_name") or ""),
                        alias=str(meta.get("alias") or ""),
                        is_group=is_grp,
                    ):
                        return True
                if disp:
                    if policy.is_excluded("", display_name=disp, is_group=is_grp):
                        return True
                    if is_grp is not True:
                        if policy._is_person_excluded("", disp, meta_map, name_index):
                            return True
                    else:
                        for entry in meta_map.values():
                            if str(entry.get("display_name") or "").strip().casefold() == disp.casefold():
                                if policy.is_excluded(
                                    str(entry.get("username") or ""),
                                    display_name=str(entry.get("display_name") or ""),
                                    tags=entry.get("tags"),
                                    is_group=True,
                                ):
                                    return True
                return False

            def _fav_cli_visible(fav: dict[str, Any]) -> bool:
                c_id = str(fav.get("chat") or "").strip()
                c_name = str(fav.get("chat_name") or "").strip()
                if (c_id or c_name) and _cli_entry_excluded(c_id, c_name, is_grp=None):
                    return False
                f_id = str(fav.get("from_user") or "").strip()
                f_name = str(fav.get("from_name") or "").strip()
                if (f_id or f_name) and _cli_entry_excluded(f_id, f_name, is_grp=False):
                    return False
                return True

            idx_hits = policy.filter_index_results(raw_idx, meta_map)[:limit]
            fav_hits = [f for f in raw_favs if _fav_cli_visible(f)][:limit]
        else:
            idx_hits = raw_idx[:limit]
            fav_hits = raw_favs[:limit]
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()
    payload = {
        "query": query,
        "index_mode": idx_mode_info.get("mode", "lexical"),
        "chats": chat_hits,
        "index": idx_hits,
        "favorites": fav_hits,
    }
    if idx_mode_info.get("fallback_reason"):
        payload["index_fallback_reason"] = idx_mode_info["fallback_reason"]
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    click.echo(
        f"Matches for '{query}': {len(chat_hits)} chats, "
        f"{len(payload['index'])} indexed items, {len(payload['favorites'])} favorites"
    )
    for m in chat_hits[:10]:
        body = m.get("snippet") or m.get("content") or ""
        click.echo(f"  [chat] {m.get('session') or ''} {m.get('sender')}: {str(body)[:80]}")
    for r in payload["index"][:10]:
        click.echo(f"  [{r['source_kind']}] {r.get('title') or r['source_id']}: {r['text'][:80]}")
    for f in payload["favorites"][:10]:
        click.echo(f"  [fav:{f['type_name']}] #{f['local_id']} {f.get('title') or f.get('url') or ''}")


@main.command("resolve")
@click.argument("query")
@click.option("--limit", type=int, default=10, show_default=True, help="Maximum candidates to return")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def resolve_cmd(
    ctx: click.Context,
    query: str,
    limit: int,
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Resolve a fuzzy name, remark, alias, or wxid into ranked session candidates."""
    from wechat_mcp.db.timeline import TimelineReader
    from wechat_mcp.privacy import PrivacyPolicy

    cfg, _, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        policy = PrivacyPolicy.from_env_and_config(cfg)
        if policy.is_empty:
            res = reader.resolve_session(query, limit=limit)
        else:
            tl = TimelineReader(reader, privacy_policy=policy)
            _, meta_map = _build_cli_meta_map(reader, tl)
            fetch_lim = min(100, max(limit * 4, 20))
            raw_res = reader.resolve_session(query, limit=fetch_lim)
            visible_cands = []
            for cand in raw_res.get("candidates") or []:
                uname = str(cand.get("username") or "")
                meta = meta_map.get(uname) or {}
                if policy.is_excluded(
                    uname,
                    display_name=str(cand.get("display_name") or meta.get("display_name") or ""),
                    remark=str(cand.get("remark") or meta.get("remark") or ""),
                    tags=meta.get("tags"),
                    nick_name=str(cand.get("nick_name") or meta.get("nick_name") or ""),
                    alias=str(cand.get("alias") or meta.get("alias") or ""),
                    is_group=cand.get("is_group") if isinstance(cand.get("is_group"), bool) else None,
                ):
                    continue
                visible_cands.append(cand)
                if len(visible_cands) >= limit:
                    break
            needle_l = (query or "").strip().lower()
            if not visible_cands:
                res = {
                    "query": query,
                    "found": False,
                    "ambiguous": False,
                    "session": None,
                    "display_name": None,
                    "is_group": False,
                    "candidates": [],
                }
            else:
                first = visible_cands[0]
                first_uname = str(first.get("username") or "").lower()
                first_alias = str(first.get("alias") or "").lower()
                ambiguous = (
                    False
                    if (len(visible_cands) == 1 or first_uname == needle_l or (first_alias and first_alias == needle_l))
                    else (first.get("match_type") == visible_cands[1].get("match_type"))
                )
                winner = None if ambiguous else first
                res = {
                    "query": query,
                    "found": True,
                    "ambiguous": ambiguous,
                    "session": winner.get("username") if winner else None,
                    "display_name": winner.get("display_name") if winner else None,
                    "is_group": bool(winner.get("is_group")) if winner else False,
                    "candidates": visible_cands,
                }
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    if not res.get("found"):
        click.echo(f"No session matched '{query}'.")
        return
    status = "AMBIGUOUS" if res.get("ambiguous") else f"Resolved -> {res.get('session')}"
    click.echo(f"{query}: {status} ({len(res.get('candidates') or [])} candidate(s))")
    for cand in res.get("candidates") or []:
        click.echo(
            f"  [{cand.get('match_type')}] {cand.get('display_name')} ({cand.get('username')})"
        )


@main.command("context")
@click.argument("session")
@click.option("--server-id", type=int, default=None, help="Anchor message server_id")
@click.option("--around-time", default=None, help="Anchor Unix timestamp or ISO date/datetime")
@click.option("--before", type=int, default=10, show_default=True, help="Messages before the anchor")
@click.option("--after", type=int, default=10, show_default=True, help="Messages after the anchor")
@click.option("--raw", is_flag=True, default=False, help="Disable compact XML summarization")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def context_cmd(
    ctx: click.Context,
    session: str,
    server_id: Optional[int],
    around_time: Optional[str],
    before: int,
    after: int,
    raw: bool,
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Fetch chronological messages immediately before and after an anchor."""
    from wechat_mcp.db.timeline import TimelineReader
    from wechat_mcp.privacy import PrivacyPolicy

    if server_id is None and around_time is None:
        raise click.UsageError("Provide either --server-id or --around-time.")
    around_ts = _parse_timestamp_arg(around_time, name="around-time")

    cfg, _, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        policy = PrivacyPolicy.from_env_and_config(cfg)
        meta_map: dict[str, dict[str, Any]] = {}
        target_session = session
        if not policy.is_empty:
            tl = TimelineReader(reader, privacy_policy=policy)
            resolved_sess, _, _, meta_map = _resolve_cli_session_target(
                reader, tl, session, policy, include_hidden=False
            )
            target_session = resolved_sess or session
        res = dict(
            reader.get_context(
                target_session,
                server_id=server_id,
                around_time=around_ts,
                before=before,
                after=after,
                compact=not raw,
            )
        )
        msgs = list(res.get("messages") or [])
        if not policy.is_empty and msgs:
            msgs = policy.filter_messages(msgs, session_meta_map=meta_map)
        anchor_index: Optional[int] = None
        for idx, msg in enumerate(msgs):
            if isinstance(msg, dict) and (
                msg.get("is_anchor") is True
                or (
                    res.get("anchor_server_id") is not None
                    and msg.get("server_id") == res.get("anchor_server_id")
                )
            ):
                anchor_index = idx
                break
        res["messages"] = msgs
        res["count"] = len(msgs)
        res["anchor_index"] = anchor_index
        if not policy.is_empty:
            if anchor_index is None:
                res["before_count"] = 0
                res["after_count"] = 0
                if server_id is not None:
                    res["found"] = False
            else:
                res["before_count"] = anchor_index
                res["after_count"] = len(msgs) - anchor_index - 1
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    if not res.get("found"):
        click.echo(f"No anchor found in session '{res.get('session')}'.")
        return
    click.echo(
        f"Context for {res.get('chat_name') or res.get('session')} "
        f"(before={res.get('before_count', 0)}, after={res.get('after_count', 0)}):"
    )
    for msg in res.get("messages") or []:
        marker = ">>>" if msg.get("is_anchor") else "   "
        click.echo(
            f"{marker} [{msg.get('time') or msg.get('create_time')}] "
            f"{msg.get('sender')}: {msg.get('content')}"
        )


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
    from wechat_mcp.privacy import redact_data

    config_file = _resolve_config_path(ctx, config)
    report = run_doctor(config_file=config_file, db_dir=db_dir)
    if as_json:
        click.echo(json.dumps(redact_data(report), ensure_ascii=False, indent=2))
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
@click.option("--core-only", is_flag=True, default=False, help="Pass --core-only (38 core tools without legacy aliases)")
@click.option("--print", "print_only", is_flag=True, default=False, help="Print only the raw client config snippet (pipe-friendly)")
@click.option("--write", "do_write", is_flag=True, default=False, help="Safely merge into JSON client config (creates .bak backup)")
@click.option("--config-path", type=click.Path(dir_okay=False), default=None, help="Custom JSON client config path for --write")
@click.option("--verify", "do_verify", is_flag=True, default=False, help="Run read-only readiness + query smoke verification (probes configured loopback bridge if set)")
@click.option("--interactive", "-i", is_flag=True, default=False, help="Launch guided terminal onboarding wizard")
@click.option("--outbound", "configure_outbound", is_flag=True, default=False, help="Configure localhost outbound send bridge in config.json")
@click.option("--outbound-url", default="http://127.0.0.1:36060/send", show_default=True, help="Outbound bridge HTTP endpoint")
@click.option(
    "--outbound-mode",
    type=click.Choice(["ilink", "stage", "send"]),
    default="ilink",
    show_default=True,
    help="Outbound bridge mode persisted as send_outbound_mode in config.json",
)
@click.option(
    "--approval-mode",
    type=click.Choice(["non_allowlist", "all", "off"]),
    default="non_allowlist",
    show_default=True,
    help="Local outbound human-approval guardrail mode",
)
@click.option("--config", "-c", "config_file", type=click.Path(dir_okay=False), default=None, help="Path to wechat-mcp config.json")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def setup_cmd(
    ctx: click.Context,
    client: Optional[str],
    demo: bool,
    demo_dir: Optional[str],
    core_only: bool,
    print_only: bool,
    do_write: bool,
    config_path: Optional[str],
    do_verify: bool,
    interactive: bool,
    configure_outbound: bool,
    outbound_url: str,
    outbound_mode: str,
    approval_mode: str,
    config_file: Optional[str],
    as_json: bool,
) -> None:
    """Guided onboarding checklist and MCP client configuration helper."""
    from wechat_mcp.bridge_client import validate_outbound_url
    from wechat_mcp.doctor import run_doctor
    from wechat_mcp.privacy import redact_data, redact_sensitive
    from wechat_mcp.setup_wizard import (
        SUPPORTED_CLIENTS,
        build_client_snippet,
        build_onboarding_steps,
        detect_installed_clients,
        recommend_onboarding_path,
        verify_setup_query,
        write_client_config,
        write_outbound_config,
    )

    resolved_cfg = _resolve_config_path(ctx, config_file)

    if do_write and not client:
        raise click.UsageError("Specify `--client` when using `--write`.")
    if print_only and not client:
        raise click.UsageError("Specify `--client` when using `--print`.")
    if interactive and (as_json or print_only):
        raise click.UsageError("`--interactive` cannot be combined with `--json` or `--print`.")

    if interactive:
        report = run_doctor(config_file=resolved_cfg)
        rec = recommend_onboarding_path(report)
        by_id = {c.get("id"): c for c in report.get("checks", [])}
        click.secho("wechat-mcp interactive setup wizard", fg="cyan", bold=True)
        click.echo("=" * 60)
        click.echo(f"WeChat version : {rec['wechat_version'] or 'not detected'} (series: {rec['wechat_series']})")
        click.echo(f"Key path       : {rec['key_strategy']} — {rec['key_reason']}")
        click.echo(f"Outbound path  : {rec['outbound_strategy']} — {rec['outbound_reason']}")

        fda_status = by_id.get("full_disk_access", {}).get("status")
        keys_status = by_id.get("keys_file", {}).get("status")
        snaps_status = by_id.get("decrypted_snapshots", {}).get("status")

        if fda_status in ("fail", "warn"):
            click.echo(
                "\n[1] Full Disk Access required:\n"
                "    System Settings -> Privacy & Security -> Full Disk Access -> enable your terminal/IDE."
            )
            if not click.confirm("Continue through onboarding checklist?", default=True):
                return

        if keys_status in ("fail", "warn"):
            click.echo("\n[2] Recommended key / archive commands:")
            for cmd in rec["key_commands"]:
                click.echo(f"    $ {cmd}")
        elif snaps_status in ("fail", "warn"):
            click.echo("\n[2] Encryption keys exist, but decrypted snapshots need a sync.")
            if click.confirm("Run `wechat-mcp sync` now?", default=True):
                ctx.invoke(sync, force=False, refresh=False, db_dir=None, keys=None, output=None, config=resolved_cfg)

        click.echo("\n[3] Read-only query verification...")
        v_res = verify_setup_query(config_file=resolved_cfg, demo=demo, demo_dir=demo_dir)
        if v_res.get("ok"):
            click.secho(
                f"    OK — source={v_res['source']}, sessions_found={v_res['sessions_found']}",
                fg="green",
            )
        else:
            click.secho(f"    Not ready ({v_res.get('error')})", fg="yellow")

        clients = detect_installed_clients()
        detected_names = [c["client"] for c in clients if c["installed"]]
        default_client = detected_names[0] if detected_names else "claude-desktop"
        chosen_client = click.prompt(
            "\n[4] Choose MCP client to configure (or 'skip')",
            type=click.Choice([*SUPPORTED_CLIENTS, "skip"]),
            default=default_client,
        )
        if chosen_client != "skip":
            use_core_only = click.confirm("Enable `--core-only` (38 tools, cleaner tool list)?", default=True)
            snip = build_client_snippet(
                chosen_client,
                demo=demo,
                core_only=use_core_only,
                demo_dir=demo_dir,
            )
            if snip["writable"] and click.confirm(
                f"Write config to {config_path or snip['config_path']} (creates .bak)?", default=True
            ):
                res = write_client_config(
                    chosen_client,
                    config_path=Path(config_path) if config_path else None,
                    demo=demo,
                    core_only=use_core_only,
                    demo_dir=demo_dir,
                )
                click.secho(f"    Wrote {res['config_path']}", fg="green")
            else:
                click.echo(snip["snippet"])

        if click.confirm(
            "\n[5] Configure optional localhost outbound bridge (`config.json`, allowlist enabled)?",
            default=False,
        ):
            default_mode = "ilink" if rec["outbound_strategy"] == "ilink_bot" else "stage"
            click.echo("    Outbound modes:")
            click.echo("      - ilink : Official 1:1 iLink Bot via QR scan (does not touch desktop UI; recommended for WeChat 4.2+)")
            click.echo("      - stage : Desktop wxsend draft-only mode (pastes reply into input box without pressing Send; 4.0/4.1 only)")
            click.echo("      - send  : Desktop wxsend guarded auto-send (strictly gated by allowlist, quotas, and approval rules)")
            while True:
                chosen_mode = click.prompt(
                    "Outbound mode",
                    type=click.Choice(["ilink", "stage", "send"]),
                    default=default_mode,
                )
                if chosen_mode in ("stage", "send") and rec["wechat_series"] in ("4.2+", "unknown"):
                    click.echo(
                        click.style(
                            "    Warning: Desktop wxsend GUI automation on WeChat 4.2+ / unknown versions "
                            "is blocked by NSWindowSharingNone and risks forced re-login / logout. "
                            "Recommended: ilink.",
                            fg="yellow",
                        )
                    )
                    if not click.confirm("Continue with GUI wxsend mode anyway?", default=False):
                        continue
                break
            while True:
                chosen_url = click.prompt("Bridge send API URL", default=outbound_url)
                try:
                    validate_outbound_url(chosen_url)
                    break
                except ValueError as exc:
                    click.secho(f"Invalid URL: {redact_sensitive(str(exc))}", fg="red")
            click.echo("    Approval modes:")
            click.echo("      - non_allowlist : Allowlist auto-proceeds; other targets pause for human approval (Recommended)")
            click.echo("      - all           : Every message waits for manual approval")
            click.echo("      - off           : Allowlist only (non-allowlist rejected outright)")
            chosen_approval = click.prompt(
                "Approval mode",
                type=click.Choice(["non_allowlist", "all", "off"]),
                default=approval_mode,
            )
            try:
                out_res = write_outbound_config(
                    api_url=chosen_url,
                    mode=chosen_mode,
                    approval_mode=chosen_approval,
                    config_path=Path(resolved_cfg) if resolved_cfg else None,
                )
            except ValueError as exc:
                raise click.ClickException(redact_sensitive(str(exc))) from exc
            click.secho(f"    Saved outbound settings -> {out_res['config_path']}", fg="green")
            if chosen_mode == "ilink":
                click.echo(
                    "    Next (in wechat-send-bridge):\n"
                    "      ILINK_TOKEN_FILE=~/.config/wechat-mcp/ilink-token.json python3 src/ilink.py qr-login --open\n"
                    "      BRIDGE_TRANSPORT=ilink ILINK_TOKEN_FILE=~/.config/wechat-mcp/ilink-token.json python3 src/bridge.py"
                )
        return

    if do_verify:
        report = run_doctor(config_file=resolved_cfg)
        rec = recommend_onboarding_path(report)
        verify_res = verify_setup_query(config_file=resolved_cfg, demo=demo, demo_dir=demo_dir)
        payload = {
            "schema": "wechat.core.setup-verify.v1",
            "overall": report.get("overall", "warn"),
            "recommendation": rec,
            "verify": verify_res,
            "doctor": report,
        }
        if as_json:
            click.echo(json.dumps(redact_data(payload), ensure_ascii=False, indent=2))
        elif verify_res.get("ok"):
            click.secho(
                f"Verified {verify_res['source']} query: {verify_res['sessions_found']} session(s) readable.",
                fg="green",
            )
        else:
            click.secho(f"Verification failed: {verify_res.get('error')}", fg="red", err=True)
        if not verify_res.get("ok"):
            sys.exit(1)
        return

    outbound_res: Optional[dict[str, Any]] = None
    if configure_outbound:
        try:
            outbound_res = write_outbound_config(
                api_url=outbound_url,
                mode=outbound_mode,
                approval_mode=approval_mode,
                config_path=Path(resolved_cfg) if resolved_cfg else None,
            )
        except ValueError as exc:
            raise click.ClickException(redact_sensitive(str(exc))) from exc

        if not client:
            if as_json:
                click.echo(json.dumps({"schema": "wechat.core.outbound-setup.v1", **outbound_res}, ensure_ascii=False, indent=2))
                return
            click.secho(f"Saved outbound settings -> {outbound_res['config_path']}", fg="green")
            click.echo(
                f"  mode={outbound_res['mode']} allowlist={outbound_res['send_allowed_targets']} "
                f"approval={outbound_res['send_approval_mode']}"
            )
            if outbound_mode == "ilink":
                click.echo(
                    "Next steps in `wechat-send-bridge`:\n"
                    "  ILINK_TOKEN_FILE=~/.config/wechat-mcp/ilink-token.json python3 src/ilink.py qr-login --open\n"
                    "  BRIDGE_TRANSPORT=ilink ILINK_TOKEN_FILE=~/.config/wechat-mcp/ilink-token.json python3 src/bridge.py\n"
                    "  wechat-mcp send-queue bridge-status"
                )
            return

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
            if outbound_res is not None:
                res["outbound"] = outbound_res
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
            if outbound_res is not None:
                click.secho(f"Saved outbound settings -> {outbound_res['config_path']}", fg="green")
            click.echo("Restart your MCP client to load the server.")
            return

        snip = build_client_snippet(client, demo=demo, core_only=core_only, demo_dir=demo_dir)
        if outbound_res is not None:
            snip["outbound"] = outbound_res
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

    report = run_doctor(config_file=resolved_cfg)
    clients = detect_installed_clients()
    steps = build_onboarding_steps(report)
    rec = recommend_onboarding_path(report)
    payload = {
        "schema": "wechat.core.setup.v1",
        "overall": report.get("overall", "warn"),
        "steps": steps,
        "recommendation": rec,
        "clients": clients,
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    click.echo(f"wechat-mcp setup — environment status: {str(payload['overall']).upper()}")
    click.echo(
        f"WeChat series: {rec['wechat_series']} | Key path: {rec['key_strategy']} | Outbound: {rec['outbound_strategy']}"
    )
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
    click.echo("  wechat-mcp setup --interactive")
    click.echo("  wechat-mcp setup --verify")
    click.echo("  wechat-mcp setup --outbound --outbound-mode ilink")
    click.echo("  wechat-mcp setup --client claude-desktop --core-only --write")
    click.echo("  wechat-mcp setup --client claude-desktop --demo --write")
    click.echo("  wechat-mcp setup --client codex --print")


# ---------------------------------------------------------------------------
# W2: Forward-ZIP importer, interactive reports, and private exporters
# ---------------------------------------------------------------------------


def _build_cli_meta_map(reader: Any, tl: Any) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Collect session metadata keyed by username and Msg_<md5> table."""
    from wechat_mcp.db.shards import md5_table
    from wechat_mcp.db.timeline import load_contact_tags

    all_sessions = list(tl._collect_session_metadata())
    meta_map: dict[str, dict[str, Any]] = {}
    for sess in all_sessions:
        uname = str(sess.get("username") or "").strip()
        if not uname:
            continue
        meta_map[uname] = sess
        if not uname.startswith("Msg_"):
            meta_map.setdefault(md5_table(uname), sess)

    sender = getattr(reader, "sender", None)
    if sender is not None and hasattr(sender, "_ensure_loaded"):
        sender._ensure_loaded()
    contact_cache = dict(getattr(sender, "_contact_cache", {}) or {}) if sender is not None else {}
    contact_db = getattr(reader, "contact_db", None)
    tags_by_user = load_contact_tags(contact_db if isinstance(contact_db, Path) else None)
    for uname, info in contact_cache.items():
        if not uname:
            continue
        remark = str(info.get("remark") or "")
        nick = str(info.get("nick_name") or "")
        alias = str(info.get("alias") or "")
        ctags = tags_by_user.get(uname, [])
        if uname in meta_map:
            existing = meta_map[uname]
            if not existing.get("tags") and ctags:
                existing["tags"] = ctags
            if not existing.get("remark") and remark:
                existing["remark"] = remark
            if not existing.get("nick_name") and nick:
                existing["nick_name"] = nick
            if not existing.get("alias") and alias:
                existing["alias"] = alias
            continue
        entry = {
            "username": uname,
            "display_name": remark or nick or alias or uname,
            "remark": remark,
            "nick_name": nick,
            "alias": alias,
            "tags": ctags,
            "is_group": uname.lower().endswith(("@chatroom", "@im.chatroom")),
        }
        meta_map[uname] = entry
        if not uname.startswith("Msg_"):
            meta_map.setdefault(md5_table(uname), entry)
    return all_sessions, meta_map


def _resolve_cli_session_target(
    reader: Any,
    tl: Any,
    session_arg: Optional[str],
    policy: Any,
    include_hidden: bool,
) -> tuple[Optional[str], Optional[str], Optional[bool], dict[str, dict[str, Any]]]:
    """Resolve an optional --session argument and fail closed if excluded by PrivacyPolicy."""
    all_sessions, meta_map = _build_cli_meta_map(reader, tl)
    if session_arg is None or not str(session_arg).strip():
        return None, None, None, meta_map

    target = str(session_arg).strip()
    target_cf = target.casefold()
    matched_entries: list[dict[str, Any]] = []
    if target in meta_map:
        matched_entries.append(meta_map[target])
    else:
        seen: set[str] = set()
        for entry in list(all_sessions) + list(meta_map.values()):
            uname = str(entry.get("username") or "").strip()
            if not uname or uname in seen:
                continue
            if any(
                str(entry.get(k) or "").strip().casefold() == target_cf
                for k in ("username", "display_name", "remark", "nick_name", "alias")
            ):
                seen.add(uname)
                matched_entries.append(entry)

    if not include_hidden and not policy.is_empty:
        for entry in matched_entries:
            if policy.is_excluded(
                str(entry.get("username") or ""),
                display_name=str(entry.get("display_name") or ""),
                remark=str(entry.get("remark") or ""),
                tags=entry.get("tags"),
                nick_name=str(entry.get("nick_name") or ""),
                alias=str(entry.get("alias") or ""),
                is_group=entry.get("is_group") if isinstance(entry.get("is_group"), bool) else None,
            ):
                raise click.ClickException(
                    "Session is excluded by privacy policy (pass --include-hidden to override)."
                )
        if not matched_entries:
            if policy.is_excluded(target, display_name=target, is_group=False) or policy.is_excluded(
                target, display_name=target, is_group=True
            ):
                raise click.ClickException(
                    "Session is excluded by privacy policy (pass --include-hidden to override)."
                )

    if matched_entries:
        chosen = matched_entries[0]
        uname = str(chosen.get("username") or target)
        disp = str(chosen.get("display_name") or uname)
        is_grp = bool(chosen.get("is_group")) or uname.lower().endswith(("@chatroom", "@im.chatroom"))
        return uname, disp, is_grp, meta_map

    is_grp = target.lower().endswith(("@chatroom", "@im.chatroom"))
    return target, target, is_grp, meta_map


def _fetch_cli_messages(
    ctx: click.Context,
    *,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    since_ts: Optional[int],
    until_ts: Optional[int],
    limit: int,
    redact: bool,
    include_hidden: bool,
) -> tuple[Optional[Config], Path, list[dict[str, Any]], dict[str, Any], Any, dict[str, dict[str, Any]]]:
    """Load DB context, enforce PrivacyPolicy, and fetch bounded messages cleanly."""
    import sqlite3
    import time

    from wechat_mcp.db.timeline import TimelineReader
    from wechat_mcp.privacy import PrivacyPolicy

    if limit < 1:
        raise click.ClickException("Invalid --limit: must be >= 1.")
    if days < 0:
        raise click.ClickException("Invalid --days: must be >= 0.")

    eff_limit = min(int(limit), 5000)
    eff_since = since_ts if since_ts is not None else (int(time.time()) - days * 86400 if days > 0 else 0)
    order = "asc" if (since_ts is not None and days == 0) else "desc"

    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    policy = PrivacyPolicy.from_env_and_config(cfg)
    privacy_bypassed = bool(include_hidden and not policy.is_empty)

    try:
        tl = TimelineReader(reader, privacy_policy=policy)
        target_uname, target_display, target_is_group, meta_map = _resolve_cli_session_target(
            reader, tl, session, policy, include_hidden
        )

        collected: list[dict[str, Any]] = []
        cursor: Optional[str] = None
        excluded_count = 0
        has_more = False
        while len(collected) < eff_limit:
            batch_limit = min(1000, eff_limit - len(collected))
            res = tl.query_timeline(
                since=max(0, eff_since),
                until=until_ts,
                limit=batch_limit,
                cursor=cursor,
                order=order,
                redact=redact,
                include_hidden=include_hidden,
                session=target_uname,
            )
            batch = list(res.get("messages") or [])
            res_meta = res.get("meta") or {}
            excluded_count = int(res_meta.get("excluded_count") or excluded_count)
            collected.extend(batch)
            has_more = bool(res.get("has_more"))
            cursor = res.get("next_cursor")
            if not has_more or not cursor or not batch:
                break
    except click.ClickException:
        raise
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        from wechat_mcp.mcp.errors import redact_sensitive

        raise click.ClickException(redact_sensitive(str(exc) or type(exc).__name__)) from exc
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if order == "desc":
        collected.reverse()

    if not include_hidden and not policy.is_empty:
        collected = policy.filter_messages(collected, session_meta_map=meta_map)

    self_wxid = (cfg.wxid if cfg else "").strip()
    for msg in collected:
        if msg.get("is_sender") is not None:
            continue
        s_wxid = str(msg.get("sender_wxid") or "").strip()
        s_name = str(msg.get("sender") or "").strip()
        sess_id = str(msg.get("session") or "").strip()
        is_grp = bool(msg.get("is_group")) or sess_id.lower().endswith(("@chatroom", "@im.chatroom"))
        unresolved_wxid = (not s_wxid) or s_wxid.isdigit()
        if not unresolved_wxid and self_wxid:
            msg["is_sender"] = s_wxid == self_wxid
        elif not unresolved_wxid and sess_id and not is_grp and s_wxid == sess_id:
            msg["is_sender"] = False
        elif (
            not self_wxid
            and not unresolved_wxid
            and sess_id
            and not is_grp
            and s_wxid != sess_id
            and msg.get("status") == 2
        ):
            msg["is_sender"] = True
        elif unresolved_wxid and msg.get("status") == 2:
            msg["is_sender"] = True
        elif (s_wxid.casefold() in {"wxid_self", "self"}) or (
            s_name.casefold() in {"me", "self", "我", "owner"}
        ):
            msg["is_sender"] = True

    meta: dict[str, Any] = {
        "excluded_count": 0 if include_hidden else excluded_count,
        "redacted": bool(redact),
        "since": max(0, eff_since),
        "until": until_ts,
        "limit": eff_limit,
        "truncated": bool(has_more),
        "session": target_uname,
        "session_display_name": target_display,
        "is_group": target_is_group,
    }
    if privacy_bypassed:
        meta["privacy_bypassed"] = True
    return cfg, data_dir, collected, meta, policy, meta_map


def _safe_cli_error(exc: Exception) -> str:
    """Redact personal paths, wxids, and tokens from CLI exception text."""
    from wechat_mcp.mcp.errors import redact_sensitive

    return redact_sensitive(str(exc) or type(exc).__name__)


def _redact_favorite_value(value: Any, redact_fn: Any) -> Any:
    """Recursively redact PII strings across nested favorite dicts/lists."""
    if isinstance(value, str):
        return redact_fn(value)[0]
    if isinstance(value, list):
        return [_redact_favorite_value(item, redact_fn) for item in value]
    if isinstance(value, dict):
        skip_keys = {"data_format", "full_md5", "type", "fav_id", "local_id"}
        return {
            k: (v if k in skip_keys else _redact_favorite_value(v, redact_fn))
            for k, v in value.items()
        }
    return value


def _write_private_text(output_path: Path, text: str) -> Path:
    """Atomically write a private 0600 text artifact, failing closed on symlink/OS errors."""
    from wechat_mcp.mcp.errors import redact_sensitive

    try:
        with private_output(output_path, "w", owner=invoking_user_owner()) as fh:
            fh.write(text)
    except (OSError, ValueError) as exc:
        raise click.ClickException(
            redact_sensitive(f"Failed writing output '{output_path}': {exc}")
        ) from exc
    return output_path


def _emit_report_output(
    *,
    as_json: bool,
    output: Optional[str],
    payload: dict[str, Any],
    html_or_text: str,
    meta: dict[str, Any],
) -> None:
    """Write report output safely to --output or stdout, honoring --json and privacy warnings."""
    out_path = Path(output).expanduser() if output else None
    if out_path is not None:
        if as_json and out_path.suffix.lower() == ".json":
            _write_private_text(out_path, json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            _write_private_text(out_path, html_or_text)
        payload = {**payload, "output_path": str(out_path)}

    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    if meta.get("privacy_bypassed"):
        click.secho(
            "Warning: --include-hidden bypassed active privacy hide-list rules for this report.",
            fg="yellow",
            err=True,
        )
    if out_path is not None:
        click.echo(f"Report written -> {out_path}")
    else:
        click.echo(html_or_text)


def _validate_claims_arg(
    claims_file: Optional[str],
    messages: list[dict[str, Any]],
    *,
    self_wxid: str,
    validate_evidence: bool,
    fallback_citations: list[dict[str, Any]] | None = None,
) -> Optional[dict[str, Any]]:
    """Run deterministic EvidenceValidator against visible filtered messages."""
    from wechat_mcp.reports.evidence import EvidenceValidator

    validator = EvidenceValidator(messages, self_wxid=self_wxid or None)
    if claims_file:
        cf_path = Path(claims_file).expanduser()
        try:
            with open_private_input(cf_path, mode="r") as fh:
                raw_obj = json.load(fh)
        except (OSError, ValueError) as exc:
            from wechat_mcp.mcp.errors import redact_sensitive

            raise click.ClickException(
                redact_sensitive(f"Failed reading claims file '{cf_path}': {exc}")
            ) from exc

        if isinstance(raw_obj, list):
            raw_claims = raw_obj
        elif isinstance(raw_obj, dict) and isinstance(raw_obj.get("claims"), list):
            raw_claims = raw_obj["claims"]
        else:
            raise click.ClickException(
                "Invalid claims file: expected a JSON array of claims or an object with 'claims'."
            )
        val_res = validator.validate_claims(raw_claims)
        if validate_evidence and not val_res["valid"]:
            bad_cnt = len(val_res["rejected_claims"]) + len(val_res["rejected_citations"])
            raise click.ClickException(
                f"Evidence validation failed ({bad_cnt} rejected claim/citation check(s))."
            )
        return val_res

    if validate_evidence:
        synthetic_claims = [
            {"claim": f"Excerpt {idx + 1}", "citations": [cit]}
            for idx, cit in enumerate(fallback_citations or [])
        ]
        val_res = validator.validate_claims(synthetic_claims)
        if not val_res["valid"]:
            raise click.ClickException("Internal report citation evidence validation failed.")
        return val_res

    return None


@main.command("import-zip")
@click.argument("zip_path", type=click.Path(dir_okay=False))
@click.option("--archive-db", type=click.Path(dir_okay=False), default=None, help="Target imported SQLite archive path")
@click.option("--media-dir", type=click.Path(file_okay=False), default=None, help="Private directory for extracted ZIP attachments")
@click.option("--session-name", default=None, help="Override inferred conversation session title")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def import_zip_cmd(
    ctx: click.Context,
    zip_path: str,
    archive_db: Optional[str],
    media_dir: Optional[str],
    session_name: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Import a WeChat 4.1.13+ merge-forward ZIP transcript and attachments safely into SQLite."""
    from wechat_mcp.importers.forward_zip import ZipImportError, import_forward_zip

    config_file = _resolve_config_path(ctx, config)
    cfg, _ = _load_cli_config_strict(config_file, allow_snapshot_fallback=True)
    try:
        target_db = (
            Path(archive_db).expanduser()
            if archive_db
            else resolve_imported_archive_path(cfg)
        )
    except WeChatConfigError as exc:
        raise click.ClickException(_safe_cli_error(exc)) from exc
    target_media = (
        Path(media_dir).expanduser()
        if media_dir
        else (target_db.parent / "media")
    )

    try:
        res = import_forward_zip(
            Path(zip_path).expanduser(),
            target_db,
            media_dir=target_media,
            session_label=session_name,
        )
    except (ZipImportError, OSError, ValueError) as exc:
        raise click.ClickException(_safe_cli_error(exc)) from exc

    payload = {"schema": "wechat.core.v1", **res}
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return

    click.echo(
        f"Imported {res['imported']} message(s) "
        f"(deduplicated={res['deduplicated']}, attachments={res['attachments_extracted']}) "
        f"across {len(res['sessions'])} session(s) -> {res['archive_db_path']}"
    )


@main.group("report")
def report_group() -> None:
    """Generate zero-dependency interactive HTML or JSON reports with PrivacyPolicy enforcement."""


@report_group.command("daily")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--session", default=None, help="Restrict digest to a single session/contact")
@click.option("--days", type=int, default=7, show_default=True, help="Lookback window in days (0 = all)")
@click.option("--limit", type=int, default=500, show_default=True, help="Max messages to include (1-5000)")
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=None, help="Write report atomically (0600)")
@click.option("--redact", is_flag=True, default=False, help="Redact phones, emails, IDs, cards, and secrets")
@click.option("--include-hidden", is_flag=True, default=False, help="Include hide-listed sessions (CLI-only)")
@click.option("--claims-file", type=click.Path(dir_okay=False), default=None, help="Optional JSON claims file to verify")
@click.option("--validate-evidence", is_flag=True, default=False, help="Fail closed if any cited claim fails EvidenceValidator")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def report_daily_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    limit: int,
    output: Optional[str],
    redact: bool,
    include_hidden: bool,
    claims_file: Optional[str],
    validate_evidence: bool,
    as_json: bool,
) -> None:
    """Build an offline interactive daily digest HTML or JSON report."""
    import time

    from wechat_mcp.reports.html_reports import _fmt_ts_utc, _parse_ts, _safe_dt_utc, render_daily_digest_html

    cfg, _, messages, meta, _, _ = _fetch_cli_messages(
        ctx,
        db_dir=db_dir,
        config=config,
        session=session,
        days=days,
        since_ts=None,
        until_ts=None,
        limit=limit,
        redact=redact,
        include_hidden=include_hidden,
    )

    hourly_counts = [0] * 24
    by_sess: dict[str, list[dict[str, Any]]] = {}
    open_loops: list[dict[str, Any]] = []
    auto_citations: list[dict[str, Any]] = []

    for msg in messages:
        ts = _parse_ts(msg.get("create_time") or msg.get("ts") or msg.get("time"))
        dt = _safe_dt_utc(ts)
        if dt is not None:
            hourly_counts[dt.hour] += 1
        sess_id = str(msg.get("session") or "unknown")
        by_sess.setdefault(sess_id, []).append(msg)

    session_cards: list[dict[str, Any]] = []
    for sess_id, sess_msgs in sorted(
        by_sess.items(),
        key=lambda kv: (len(kv[1]), int(kv[1][-1].get("create_time") or 0)),
        reverse=True,
    ):
        disp = str(sess_msgs[-1].get("session_display_name") or sess_id)
        is_grp = bool(sess_msgs[-1].get("is_group")) or sess_id.lower().endswith(("@chatroom", "@im.chatroom"))
        text_items = [
            m for m in sess_msgs
            if (int(m["type"]) if m.get("type") not in (None, "") else 1) == 1
            and str(m.get("content") or "").strip()
        ]
        citations: list[dict[str, Any]] = []
        for m in text_items[-3:]:
            lid = m.get("local_id")
            sid = m.get("server_id")
            mid = f"{sess_id}:{lid}" if lid is not None else str(sid or "")
            cit = {
                "msg_id": mid,
                "session": sess_id,
                "speaker": str(m.get("sender") or m.get("sender_wxid") or disp),
                "quote": str(m.get("content") or "").strip()[:280],
                "create_time": int(m.get("create_time") or 0),
                "time": str(m.get("time") or _fmt_ts_utc(int(m.get("create_time") or 0))),
            }
            if cit["quote"] and cit["msg_id"]:
                citations.append(cit)
                auto_citations.append(cit)

        for idx, m in enumerate(text_items):
            body = str(m.get("content") or "").strip()
            if ("?" in body or "？" in body) and idx == len(text_items) - 1 and len(open_loops) < 15:
                lid = m.get("local_id")
                mid = f"{sess_id}:{lid}" if lid is not None else str(m.get("server_id") or "")
                open_loops.append(
                    {
                        "chat_name": disp,
                        "session": sess_id,
                        "is_group": is_grp,
                        "speaker": str(m.get("sender") or m.get("sender_wxid") or disp),
                        "kind": "unanswered_question",
                        "text": body[:240],
                        "msg_id": mid,
                        "create_time": int(m.get("create_time") or 0),
                        "time": str(m.get("time") or ""),
                    }
                )

        latest_preview = citations[-1]["quote"][:140] if citations else f"{len(sess_msgs)} message(s)"
        session_cards.append(
            {
                "username": sess_id,
                "display_name": disp,
                "is_group": is_grp,
                "message_count": len(sess_msgs),
                "summary": latest_preview,
                "highlights": [c["quote"][:160] for c in citations],
                "citations": citations,
            }
        )

    self_wxid = (cfg.wxid if cfg else "").strip()
    val_res = _validate_claims_arg(
        claims_file,
        messages,
        self_wxid=self_wxid,
        validate_evidence=validate_evidence,
        fallback_citations=auto_citations,
    )
    if val_res is not None:
        meta["evidence_validation"] = {
            "valid": val_res["valid"],
            "pass_rate": val_res["pass_rate"],
            "verified_count": len(val_res["verified_claims"]),
            "rejected_count": len(val_res["rejected_claims"]),
        }

    now = int(time.time())
    digest_data: dict[str, Any] = {
        "schema": "wechat.core.v1",
        "title": f"WeChat Daily Digest ({meta['session_display_name']})" if meta.get("session") else "WeChat Daily Digest",
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        "generated_at": now,
        "summary": (
            f"{len(messages)} message(s) across {len(session_cards)} active chat(s)"
            + (f" over the last {days} day(s)." if days > 0 else ".")
        ),
        "hourly_counts": hourly_counts,
        "open_loops": open_loops,
        "sessions": session_cards,
        "claims": val_res["verified_claims"] if (val_res is not None and claims_file) else [],
        "stats": {
            "total_messages": len(messages),
            "active_chats": len(session_cards),
            "unreplied_count": len(open_loops),
        },
        "meta": meta,
    }
    if val_res is not None and claims_file:
        digest_data["evidence_validation"] = val_res

    html_doc = render_daily_digest_html(digest_data)
    _emit_report_output(
        as_json=as_json,
        output=output,
        payload=digest_data,
        html_or_text=html_doc,
        meta=meta,
    )


@report_group.command("favorites")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--session", default=None, help="Filter favorites by chat or sender session")
@click.option("--days", type=int, default=0, show_default=True, help="Lookback window in days (0 = all)")
@click.option("--query", "-q", default="", help="Optional keyword query over Favorites")
@click.option("--type", "fav_type", default=None, help="Filter by favorite type (link, file, note, ...)")
@click.option("--tag", default=None, help="Filter by favorite tag")
@click.option("--limit", type=int, default=200, show_default=True, help="Max items to include (1-2000)")
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=None, help="Write report atomically (0600)")
@click.option("--redact", is_flag=True, default=False, help="Redact phones, emails, IDs, cards, and secrets")
@click.option("--include-hidden", is_flag=True, default=False, help="Include hide-listed contacts/chats (CLI-only)")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def report_favorites_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    query: str,
    fav_type: Optional[str],
    tag: Optional[str],
    limit: int,
    output: Optional[str],
    redact: bool,
    include_hidden: bool,
    as_json: bool,
) -> None:
    """Build an offline interactive Favorites HTML or JSON report."""
    import sqlite3
    import time

    from wechat_mcp.db.favorites import FavoritesReader
    from wechat_mcp.db.timeline import TimelineReader
    from wechat_mcp.privacy import PrivacyPolicy, redact_message, redact_text
    from wechat_mcp.reports.html_reports import render_favorites_html

    if limit < 1:
        raise click.ClickException("Invalid --limit: must be >= 1.")
    if days < 0:
        raise click.ClickException("Invalid --days: must be >= 0.")

    eff_limit = min(int(limit), 2000)
    cutoff_ts = (int(time.time()) - days * 86400) if days > 0 else 0
    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    policy = PrivacyPolicy.from_env_and_config(cfg)
    privacy_bypassed = bool(include_hidden and not policy.is_empty)

    try:
        tl = TimelineReader(reader, privacy_policy=policy)
        target_uname, _, _, meta_map = _resolve_cli_session_target(
            reader, tl, session, policy, include_hidden
        )
        fav_reader = FavoritesReader(data_dir, reader=reader)
        available = fav_reader.available()

        kept: list[dict[str, Any]] = []
        if available:
            scan_offset = 0
            batch_size = min(500, max(eff_limit * 2, 100))
            for _ in range(25):
                if query.strip():
                    batch_res = fav_reader.search_favorites(
                        query, limit=batch_size, offset=scan_offset, type_filter=fav_type, tag=tag
                    )
                else:
                    batch_res = fav_reader.list_favorites(
                        limit=batch_size, offset=scan_offset, type_filter=fav_type, tag=tag
                    )
                rows = list(batch_res.get("favorites") or [])
                if not rows:
                    break
                for fav in rows:
                    if not include_hidden and not policy.is_empty:
                        chat_id = str(fav.get("chat") or "")
                        from_user = str(fav.get("from_user") or "")
                        chat_meta = meta_map.get(chat_id) or {}
                        from_meta = meta_map.get(from_user) or {}
                        if chat_id and policy.is_excluded(
                            chat_id,
                            display_name=str(fav.get("chat_name") or chat_meta.get("display_name") or ""),
                            remark=str(chat_meta.get("remark") or ""),
                            tags=chat_meta.get("tags"),
                            nick_name=str(chat_meta.get("nick_name") or ""),
                            alias=str(chat_meta.get("alias") or ""),
                            is_group=chat_meta.get("is_group") if isinstance(chat_meta.get("is_group"), bool) else None,
                        ):
                            continue
                        if from_user and policy.is_excluded(
                            from_user,
                            display_name=str(fav.get("from_name") or from_meta.get("display_name") or ""),
                            remark=str(from_meta.get("remark") or ""),
                            tags=from_meta.get("tags"),
                            nick_name=str(from_meta.get("nick_name") or ""),
                            alias=str(from_meta.get("alias") or ""),
                            is_group=False,
                        ):
                            continue
                        if not from_user and fav.get("from_name"):
                            if policy.is_excluded(
                                "", display_name=str(fav.get("from_name") or ""), is_group=False
                            ):
                                continue
                    if target_uname and target_uname not in (
                        str(fav.get("chat") or ""),
                        str(fav.get("from_user") or ""),
                    ):
                        continue
                    item_ts = int(fav.get("update_time") or fav.get("create_time") or 0)
                    if cutoff_ts > 0 and item_ts > 0 and item_ts < cutoff_ts:
                        continue
                    clean_fav = dict(fav)
                    if redact:
                        clean_fav, _ = redact_message(clean_fav)
                        for fld in (
                            "from_name",
                            "chat_name",
                            "source",
                            "source_name",
                            "title",
                            "description",
                            "snippet",
                            "url",
                            "items",
                            "location",
                            "inline_tags",
                            "tags",
                        ):
                            if clean_fav.get(fld) is not None:
                                clean_fav[fld] = _redact_favorite_value(
                                    clean_fav[fld], redact_text
                                )
                    kept.append(clean_fav)
                    if len(kept) >= eff_limit:
                        break
                if len(kept) >= eff_limit or len(rows) < batch_size:
                    break
                scan_offset += len(rows)
    except click.ClickException:
        raise
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        raise click.ClickException(_safe_cli_error(exc)) from exc
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    meta: dict[str, Any] = {
        "available": available,
        "redacted": bool(redact),
        "days": days,
        "limit": eff_limit,
        "session": target_uname,
    }
    if privacy_bypassed:
        meta["privacy_bypassed"] = True

    payload = {
        "schema": "wechat.core.v1",
        "available": available,
        "favorites": kept,
        "total": len(kept),
        "meta": meta,
    }
    html_doc = render_favorites_html(kept, title="WeChat Favorites")
    _emit_report_output(
        as_json=as_json,
        output=output,
        payload=payload,
        html_or_text=html_doc,
        meta=meta,
    )


@report_group.command("portrait")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--session", required=True, help="Target contact username or display name")
@click.option("--days", type=int, default=90, show_default=True, help="Lookback window in days (0 = all)")
@click.option("--limit", type=int, default=1000, show_default=True, help="Max messages to analyze (1-5000)")
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=None, help="Write report atomically (0600)")
@click.option("--redact", is_flag=True, default=False, help="Redact phones, emails, IDs, cards, and secrets")
@click.option("--include-hidden", is_flag=True, default=False, help="Include hide-listed contact (CLI-only)")
@click.option("--claims-file", type=click.Path(dir_okay=False), default=None, help="Optional JSON claims file to verify")
@click.option("--validate-evidence", is_flag=True, default=False, help="Fail closed if any cited claim/excerpt fails EvidenceValidator")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def report_portrait_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session: str,
    days: int,
    limit: int,
    output: Optional[str],
    redact: bool,
    include_hidden: bool,
    claims_file: Optional[str],
    validate_evidence: bool,
    as_json: bool,
) -> None:
    """Build an offline 1:1 behavioral portrait HTML or JSON report for a contact."""
    from wechat_mcp.reports.html_reports import compute_portrait_metrics, render_portrait_html

    cfg, _, messages, meta, _, _ = _fetch_cli_messages(
        ctx,
        db_dir=db_dir,
        config=config,
        session=session,
        days=days,
        since_ts=None,
        until_ts=None,
        limit=limit,
        redact=redact,
        include_hidden=include_hidden,
    )
    contact_label = str(meta.get("session_display_name") or meta.get("session") or session)
    metrics = compute_portrait_metrics(contact_label, messages, self_label="Me")

    self_wxid = (cfg.wxid if cfg else "").strip()
    val_res = _validate_claims_arg(
        claims_file,
        messages,
        self_wxid=self_wxid,
        validate_evidence=validate_evidence,
        fallback_citations=metrics.get("excerpts") or [],
    )
    if val_res is not None:
        meta["evidence_validation"] = {
            "valid": val_res["valid"],
            "pass_rate": val_res["pass_rate"],
            "verified_count": len(val_res["verified_claims"]),
            "rejected_count": len(val_res["rejected_claims"]),
        }

    payload: dict[str, Any] = {
        "schema": "wechat.core.v1",
        **metrics,
        "meta": meta,
    }
    if val_res is not None and claims_file:
        payload["evidence_validation"] = val_res

    html_doc = render_portrait_html(contact_label, messages, self_label="Me")
    _emit_report_output(
        as_json=as_json,
        output=output,
        payload=payload,
        html_or_text=html_doc,
        meta=meta,
    )


@report_group.command("style")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--session", default=None, help="Restrict style distillation to a single session")
@click.option("--days", type=int, default=90, show_default=True, help="Lookback window in days (0 = all)")
@click.option("--limit", type=int, default=1000, show_default=True, help="Max messages to analyze (1-5000)")
@click.option("--owner", "owner_aliases", multiple=True, help="Explicit owner speaker alias/wxid (repeatable)")
@click.option("--max-exemplars", type=int, default=8, show_default=True, help="Max few-shot style exemplars (1-20)")
@click.option("--output", "-o", type=click.Path(dir_okay=False), default=None, help="Write style profile atomically (0600)")
@click.option("--redact", is_flag=True, default=False, help="Redact phones, emails, IDs, cards, and secrets")
@click.option("--include-hidden", is_flag=True, default=False, help="Include hide-listed sessions (CLI-only)")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def report_style_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    limit: int,
    owner_aliases: tuple[str, ...],
    max_exemplars: int,
    output: Optional[str],
    redact: bool,
    include_hidden: bool,
    as_json: bool,
) -> None:
    """Distill deterministic messaging cadence, length stats, and few-shot style exemplars."""
    from wechat_mcp.reports.html_reports import extract_style_profile

    cfg, _, messages, meta, _, _ = _fetch_cli_messages(
        ctx,
        db_dir=db_dir,
        config=config,
        session=session,
        days=days,
        since_ts=None,
        until_ts=None,
        limit=limit,
        redact=redact,
        include_hidden=include_hidden,
    )
    aliases = list(owner_aliases)
    if (
        not aliases
        and cfg
        and cfg.wxid
        and any(str(m.get("sender_wxid") or "").strip() == cfg.wxid for m in messages)
    ):
        aliases.append(cfg.wxid)

    profile = extract_style_profile(
        messages,
        owner_aliases=aliases or None,
        max_exemplars=max_exemplars,
        redact_pii=True,
    )
    payload: dict[str, Any] = {
        "schema": "wechat.core.v1",
        **profile,
        "meta": meta,
    }
    text_summary = json.dumps(payload, ensure_ascii=False, indent=2)
    if not as_json:
        sp = profile["style_prompt"]
        lines = [
            f"Style Profile ({profile['message_count']} message(s))",
            f"Summary: {sp['summary']}",
            f"Traits: {', '.join(sp['tone_traits']) or 'none'}",
        ]
        for guide in sp.get("guidelines") or []:
            lines.append(f"- {guide}")
        if sp.get("exemplars"):
            lines.append("Exemplars:")
            for ex in sp["exemplars"]:
                lines.append(f"  > {ex}")
        text_summary = "\n".join(lines) + "\n"
        if output and Path(output).suffix.lower() == ".json":
            text_summary = json.dumps(payload, ensure_ascii=False, indent=2)

    _emit_report_output(
        as_json=as_json,
        output=output,
        payload=payload,
        html_or_text=text_summary,
        meta=meta,
    )


@main.group("export")
def export_group() -> None:
    """Export PrivacyPolicy-filtered chats privately (0600/0700) to Obsidian, HTML, CSV, or JSONL."""


@export_group.command("obsidian")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--session", default=None, help="Export a single session (default: all visible sessions)")
@click.option("--days", type=int, default=0, show_default=True, help="Lookback window in days (0 = all)")
@click.option("--since", default=None, help="Start timestamp (Unix epoch seconds or ISO-8601)")
@click.option("--until", default=None, help="End timestamp (Unix epoch seconds or ISO-8601)")
@click.option("--limit", type=int, default=1000, show_default=True, help="Max messages to export (1-5000)")
@click.option("--output", "-o", type=click.Path(file_okay=False), required=True, help="Target Obsidian vault folder (0700)")
@click.option("--tags", "tags_opt", multiple=True, help="Frontmatter tags (repeatable)")
@click.option("--copy-media", is_flag=True, default=False, help="Copy local media attachments into attachments/")
@click.option("--redact", is_flag=True, default=False, help="Redact phones, emails, IDs, cards, and secrets")
@click.option("--include-hidden", is_flag=True, default=False, help="Include hide-listed sessions (CLI-only)")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def export_obsidian_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    since: Optional[str],
    until: Optional[str],
    limit: int,
    output: str,
    tags_opt: tuple[str, ...],
    copy_media: bool,
    redact: bool,
    include_hidden: bool,
    as_json: bool,
) -> None:
    """Export conversations to private Obsidian Markdown notes with wikilinks and quote callouts."""
    import hashlib

    from wechat_mcp.reports.exporters import _safe_filename_stem, export_obsidian_markdown

    since_val = _parse_timestamp_arg(since, name="since")
    until_val = _parse_timestamp_arg(until, name="until")
    _, _, messages, meta, _, _ = _fetch_cli_messages(
        ctx,
        db_dir=db_dir,
        config=config,
        session=session,
        days=days,
        since_ts=since_val,
        until_ts=until_val,
        limit=limit,
        redact=redact,
        include_hidden=include_hidden,
    )

    out_dir = Path(output).expanduser()
    tags_list = list(tags_opt) if tags_opt else None
    exported_files: list[dict[str, Any]] = []
    try:
        if meta.get("session"):
            sess_name = str(meta.get("session_display_name") or meta["session"])
            res = export_obsidian_markdown(
                sess_name,
                messages,
                out_dir,
                tags=tags_list,
                copy_media=copy_media,
                session_id=str(meta["session"]),
            )
            exported_files.append(res)
        else:
            grouped: dict[str, list[dict[str, Any]]] = {}
            for m in messages:
                grouped.setdefault(str(m.get("session") or "wechat-export"), []).append(m)
            if not grouped:
                res = export_obsidian_markdown("wechat-export", [], out_dir, tags=tags_list, copy_media=copy_media)
                exported_files.append(res)
            else:
                used_stems: set[str] = set()
                for sid, sess_msgs in grouped.items():
                    sname = str(sess_msgs[0].get("session_display_name") or sid)
                    base_stem = _safe_filename_stem(sname, fallback="wechat-session")
                    stem = base_stem
                    if stem.casefold() in used_stems:
                        suffix = hashlib.sha256(sid.encode("utf-8")).hexdigest()[:8]
                        stem = f"{base_stem}-{suffix}"
                        counter = 2
                        while stem.casefold() in used_stems:
                            stem = f"{base_stem}-{suffix}-{counter}"
                            counter += 1
                    used_stems.add(stem.casefold())
                    res = export_obsidian_markdown(
                        sname,
                        sess_msgs,
                        out_dir,
                        tags=tags_list,
                        copy_media=copy_media,
                        session_id=sid,
                        filename_stem=stem,
                    )
                    exported_files.append(res)
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"Obsidian export failed: {_safe_cli_error(exc)}") from exc

    payload: dict[str, Any] = {
        "schema": "wechat.core.v1",
        "format": "obsidian",
        "output_dir": str(out_dir),
        "path": exported_files[0]["path"] if len(exported_files) == 1 else str(out_dir),
        "files": exported_files,
        "message_count": len(messages),
        "meta": meta,
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    if meta.get("privacy_bypassed"):
        click.secho(
            "Warning: --include-hidden bypassed active privacy hide-list rules for this export.",
            fg="yellow",
            err=True,
        )
    click.echo(f"Exported {len(messages)} message(s) across {len(exported_files)} note(s) -> {out_dir}")


def _run_file_export_cmd(
    ctx: click.Context,
    *,
    fmt: str,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    since: Optional[str],
    until: Optional[str],
    limit: int,
    output: str,
    redact: bool,
    include_hidden: bool,
    as_json: bool,
) -> None:
    """Shared implementation for file-based private exporters (html, csv, jsonl)."""
    from wechat_mcp.reports.exporters import (
        export_jsonl,
        export_offline_html_transcript,
        export_safe_csv,
    )

    since_val = _parse_timestamp_arg(since, name="since")
    until_val = _parse_timestamp_arg(until, name="until")
    _, _, messages, meta, _, _ = _fetch_cli_messages(
        ctx,
        db_dir=db_dir,
        config=config,
        session=session,
        days=days,
        since_ts=since_val,
        until_ts=until_val,
        limit=limit,
        redact=redact,
        include_hidden=include_hidden,
    )

    out_path = Path(output).expanduser()
    try:
        if fmt == "html":
            sess_title = str(meta.get("session_display_name") or meta.get("session") or "WeChat Transcript")
            export_offline_html_transcript(sess_title, messages, out_path, self_label="Me")
        elif fmt == "csv":
            export_safe_csv(messages, out_path)
        elif fmt == "jsonl":
            export_jsonl(messages, out_path)
        else:
            raise ValueError(f"Unsupported export format: {fmt}")
    except (OSError, ValueError) as exc:
        from wechat_mcp.mcp.errors import redact_sensitive

        raise click.ClickException(
            redact_sensitive(f"Export failed for '{out_path}': {exc}")
        ) from exc

    payload: dict[str, Any] = {
        "schema": "wechat.core.v1",
        "format": fmt,
        "output_path": str(out_path),
        "message_count": len(messages),
        "meta": meta,
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    if meta.get("privacy_bypassed"):
        click.secho(
            "Warning: --include-hidden bypassed active privacy hide-list rules for this export.",
            fg="yellow",
            err=True,
        )
    click.echo(f"Exported {len(messages)} message(s) ({fmt}) -> {out_path}")


def _common_file_export_options(fn):
    for opt in reversed([
        click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory"),
        click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file"),
        click.option("--session", default=None, help="Filter export to a single session/contact"),
        click.option("--days", type=int, default=0, show_default=True, help="Lookback window in days (0 = all)"),
        click.option("--since", default=None, help="Start timestamp (Unix epoch seconds or ISO-8601)"),
        click.option("--until", default=None, help="End timestamp (Unix epoch seconds or ISO-8601)"),
        click.option("--limit", type=int, default=1000, show_default=True, help="Max messages to export (1-5000)"),
        click.option("--output", "-o", type=click.Path(dir_okay=False), required=True, help="Target output file path (0600)"),
        click.option("--redact", is_flag=True, default=False, help="Redact phones, emails, IDs, cards, and secrets"),
        click.option("--include-hidden", is_flag=True, default=False, help="Include hide-listed sessions (CLI-only)"),
        click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON"),
        click.pass_context,
    ]):
        fn = opt(fn)
    return fn


@export_group.command("html")
@_common_file_export_options
def export_html_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    since: Optional[str],
    until: Optional[str],
    limit: int,
    output: str,
    redact: bool,
    include_hidden: bool,
    as_json: bool,
) -> None:
    """Export an offline chat-bubble HTML transcript with search and theme toggle."""
    _run_file_export_cmd(
        ctx, fmt="html", db_dir=db_dir, config=config, session=session,
        days=days, since=since, until=until, limit=limit, output=output,
        redact=redact, include_hidden=include_hidden, as_json=as_json,
    )


@export_group.command("csv")
@_common_file_export_options
def export_csv_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    since: Optional[str],
    until: Optional[str],
    limit: int,
    output: str,
    redact: bool,
    include_hidden: bool,
    as_json: bool,
) -> None:
    """Export messages as formula-safe UTF-8 CSV (0600)."""
    _run_file_export_cmd(
        ctx, fmt="csv", db_dir=db_dir, config=config, session=session,
        days=days, since=since, until=until, limit=limit, output=output,
        redact=redact, include_hidden=include_hidden, as_json=as_json,
    )


@export_group.command("jsonl")
@_common_file_export_options
def export_jsonl_cmd(
    ctx: click.Context,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    since: Optional[str],
    until: Optional[str],
    limit: int,
    output: str,
    redact: bool,
    include_hidden: bool,
    as_json: bool,
) -> None:
    """Export messages as private UTF-8 JSON Lines (0600)."""
    _run_file_export_cmd(
        ctx, fmt="jsonl", db_dir=db_dir, config=config, session=session,
        days=days, since=since, until=until, limit=limit, output=output,
        redact=redact, include_hidden=include_hidden, as_json=as_json,
    )


@main.group("daemon")
def daemon_group() -> None:
    """Manage background macOS LaunchAgent continuous sync (`sync --watch`)."""


@daemon_group.command("install")
@click.option("--label", default="io.github.popcornnnnnnnn.wechat-mcp.sync", show_default=True, help="launchd job label")
@click.option("--plist-dir", type=click.Path(file_okay=False), default=None, help="Directory for LaunchAgent plist (default: ~/Library/LaunchAgents)")
@click.option("--core-only", is_flag=True, default=False, help="Sync only core query databases (session, contact, message shards)")
@click.option("--debounce-ms", type=int, default=300, show_default=True, help="Coalesce window (ms) for WAL write bursts")
@click.option("--fallback-interval", type=float, default=15.0, show_default=True, help="Fallback stat/rescan check interval (seconds)")
@click.option("--full-sync-interval", type=float, default=300.0, show_default=True, help="Periodic full sync interval (seconds)")
@click.option("--status-file", type=click.Path(dir_okay=False), default=None, help="Aggregate sync status file path")
@click.option("--config", "-c", "config_file", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--print-only", is_flag=True, default=False, help="Print generated LaunchAgent plist XML without writing or loading")
@click.option("--no-load", is_flag=True, default=False, help="Write plist file without calling launchctl bootstrap")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def daemon_install(
    ctx: click.Context,
    label: str,
    plist_dir: str | None,
    core_only: bool,
    debounce_ms: int,
    fallback_interval: float,
    full_sync_interval: float,
    status_file: str | None,
    config_file: str | None,
    print_only: bool,
    no_load: bool,
    as_json: bool,
) -> None:
    """Install (and start) a macOS LaunchAgent running `wechat-mcp sync --watch`."""
    from wechat_mcp.daemon import install_launchagent

    resolved_cfg = _resolve_config_path(ctx, config_file)
    try:
        res = install_launchagent(
            label=label,
            plist_dir=Path(plist_dir) if plist_dir else None,
            core_only=core_only,
            debounce_ms=debounce_ms,
            fallback_interval=fallback_interval,
            full_sync_interval=full_sync_interval,
            status_file=Path(status_file) if status_file else None,
            config_file=Path(resolved_cfg) if resolved_cfg else None,
            print_only=print_only,
            load=not no_load,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        raise click.ClickException(_redact_key_cli_error(exc)) from exc

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    if print_only:
        click.echo(res["plist_xml"], nl=False)
        return
    click.secho(f"Installed LaunchAgent {res['label']} -> {res['plist_path']}", fg="green")
    click.echo(f"  loaded={res['loaded']}  status_file={res['status_file']}")


@daemon_group.command("uninstall")
@click.option("--label", default="io.github.popcornnnnnnnn.wechat-mcp.sync", show_default=True, help="launchd job label")
@click.option("--plist-dir", type=click.Path(file_okay=False), default=None, help="Directory containing LaunchAgent plist")
@click.option("--no-unload", is_flag=True, default=False, help="Remove plist file without calling launchctl bootout")
@click.option("--keep-plist", is_flag=True, default=False, help="Unload launchd job but keep plist file on disk")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
def daemon_uninstall(
    label: str,
    plist_dir: str | None,
    no_unload: bool,
    keep_plist: bool,
    as_json: bool,
) -> None:
    """Stop and remove the macOS sync LaunchAgent."""
    from wechat_mcp.daemon import uninstall_launchagent

    try:
        res = uninstall_launchagent(
            label=label,
            plist_dir=Path(plist_dir) if plist_dir else None,
            unload=not no_unload,
            keep_plist=keep_plist,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        raise click.ClickException(_redact_key_cli_error(exc)) from exc

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    click.echo(
        f"Daemon {res['label']}: unloaded={res['unloaded']} removed={res['removed']} ({res['plist_path']})"
    )


@daemon_group.command("status")
@click.option("--label", default="io.github.popcornnnnnnnn.wechat-mcp.sync", show_default=True, help="launchd job label")
@click.option("--plist-dir", type=click.Path(file_okay=False), default=None, help="Directory containing LaunchAgent plist")
@click.option("--status-file", type=click.Path(dir_okay=False), default=None, help="Aggregate sync status file path")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
def daemon_status(
    label: str,
    plist_dir: str | None,
    status_file: str | None,
    as_json: bool,
) -> None:
    """Inspect LaunchAgent status and last aggregate sync counts."""
    from wechat_mcp.daemon import get_launchagent_status

    try:
        res = get_launchagent_status(
            label=label,
            plist_dir=Path(plist_dir) if plist_dir else None,
            status_file=Path(status_file) if status_file else None,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        raise click.ClickException(_redact_key_cli_error(exc)) from exc

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    state_label = "running" if res["pid"] is not None else ("loaded" if res["loaded"] else "stopped")
    click.echo(f"LaunchAgent {res['label']}: {state_label} (pid={res['pid']}, plist_exists={res['plist_exists']})")
    last_sync = res.get("last_sync")
    if isinstance(last_sync, dict):
        click.echo(
            f"  Last sync: {last_sync.get('timestamp')} {last_sync.get('state')} "
            f"(total={last_sync.get('total')}, synced={last_sync.get('synced')}, "
            f"up_to_date={last_sync.get('up_to_date')}, failed={last_sync.get('failed')})"
        )


@main.command("open-loops")
@click.option("--days", type=int, default=14, show_default=True, help="Lookback window in days (1-90)")
@click.option("--limit", type=int, default=30, show_default=True, help="Maximum open loops returned")
@click.option("--session", default=None, help="Restrict scan to one session name or wxid")
@click.option("--no-groups", is_flag=True, default=False, help="Exclude group @mentions and group commitments")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def open_loops_cmd(
    ctx: click.Context,
    days: int,
    limit: int,
    session: Optional[str],
    no_groups: bool,
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """List pending DM questions, unaddressed group @mentions, and open commitments."""
    from wechat_mcp.db.open_loops import OpenLoopsTracker, format_open_loops_markdown
    from wechat_mcp.privacy import PrivacyPolicy

    cfg, _data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        policy = PrivacyPolicy.from_env_and_config(cfg)
        tracker = OpenLoopsTracker(reader, self_wxid=cfg.wxid if cfg else None)
        res = tracker.scan(
            days=days,
            limit=limit,
            include_groups=not no_groups,
            privacy_policy=policy,
            session_filter=session,
        )
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    click.echo(format_open_loops_markdown(res))


@main.group("triggers")
def triggers_group() -> None:
    """Inspect and evaluate config-driven read-only watch triggers."""
    pass


@triggers_group.command("check")
@click.option("--rules", "rules_file", type=click.Path(dir_okay=False), default=None, help="JSON file with 'triggers' list (defaults to config.json)")
@click.option("--dry-run", is_flag=True, default=False, help="Evaluate without dispatching actions or mutating trigger-state.json")
@click.option("--backfill-seconds", type=int, default=0, show_default=True, help="On cold start, scan this many trailing seconds instead of seeding")
@click.option("--state-file", type=click.Path(dir_okay=False), default=None, help="Path to persistent trigger cursor/cooldown JSON")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def triggers_check_cmd(
    ctx: click.Context,
    rules_file: Optional[str],
    dry_run: bool,
    backfill_seconds: int,
    state_file: Optional[str],
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Evaluate read-only watch triggers once against decrypted messages."""
    from wechat_mcp.privacy import PrivacyPolicy
    from wechat_mcp.watcher.triggers import WatchTriggerEngine, load_trigger_rules

    cfg, _data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        src = (
            Path(rules_file).expanduser()
            if rules_file
            else ((cfg.config_file if cfg else None) or (Path.home() / ".config/wechat-mcp/config.json"))
        )
        rules = load_trigger_rules(src)
        policy = PrivacyPolicy.from_env_and_config(cfg)
        engine = WatchTriggerEngine(
            reader,
            rules,
            state_path=state_file,
            self_wxid=cfg.wxid if cfg else None,
            privacy_policy=policy,
            dry_run=dry_run,
            backfill_seconds=backfill_seconds,
        )
        res = engine.evaluate_once()
        res["rules_loaded"] = len(rules)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    click.echo(
        f"Triggers (rules={res['rules_loaded']}, seeded={res['seeded']}, "
        f"scanned={res['scanned_sessions']}, matched={res['matched']}, fired={res['fired']})"
    )
    for ev in res.get("events", []):
        click.echo(
            f"  [{ev['rule']} -> {ev['outcome']}] ({ev['session_display_name']}) "
            f"{ev['sender']}: {ev['preview']}"
        )



if __name__ == "__main__":
    main()
