# Copyright (C) 2026 chatvault-mcp contributors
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

"""Command-line interface entrypoints for chatvault-mcp."""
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

from chatvault_mcp import __version__
from chatvault_mcp.companion.cli import companion
from chatvault_mcp.config import (
    Config,
    WeChatConfigError,
    configured_decrypted_dir,
    discover_accounts,
    load_config,
    load_send_config_fallback,
    resolve_imported_archive_path,
)
from chatvault_mcp.crypto.decrypt import decrypt_database
from chatvault_mcp.crypto.sync import (
    CORE_QUERY_CATEGORIES,
    DEFAULT_WATCH_INTERVAL,
    SyncManager,
    run_sync_watch,
    write_sync_status_file,
)
from chatvault_mcp.db.moments_refresh import refresh_moments
from chatvault_mcp.env import click_envvars, get_env
from chatvault_mcp.maintenance.cli import maintenance
from chatvault_mcp.private_files import (
    cross_process_file_lock,
    invoking_user_owner,
    open_private_input,
    private_output,
)
from chatvault_mcp.update import maybe_notify_update, run_upgrade

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("chatvault_mcp.cli")


def _notify_update_safe(subcommand: str | None) -> None:
    try:
        maybe_notify_update(__version__, subcommand=subcommand)
    except Exception:
        pass


def _privacy_metadata_click_exception(exc: Exception) -> click.ClickException:
    from chatvault_mcp.privacy import redact_sensitive

    detail = redact_sensitive(str(exc) or type(exc).__name__)
    return click.ClickException(
        f"Privacy metadata unavailable ({detail}). "
        "Re-sync your local WeChat databases (`chatvault-mcp sync`) and retry."
    )


class _ChatVaultGroup(click.Group):
    """Root CLI group that turns known read failures into a ClickException."""

    def invoke(self, ctx: click.Context) -> Any:
        from chatvault_mcp.db.shards import SnapshotUnstable
        from chatvault_mcp.privacy_scope import PrivacyMetadataError

        try:
            return super().invoke(ctx)
        except SnapshotUnstable as exc:
            raise click.ClickException(str(exc)) from exc
        except PrivacyMetadataError as exc:
            raise _privacy_metadata_click_exception(exc) from exc


@click.group(cls=_ChatVaultGroup)
@click.version_option(version=__version__, prog_name="chatvault-mcp")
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


main.add_command(companion)
main.add_command(maintenance)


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
    click.echo("chatvault-mcp Configuration & Discovery")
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
    from chatvault_mcp.mcp.errors import redact_sensitive
    from chatvault_mcp.privacy import redact_text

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
    from chatvault_mcp.crypto import passphrase_keys
    from chatvault_mcp.crypto.image_keys import derive_v2_image_keys
    from chatvault_mcp.crypto.lldb_keys import find_wechat_pid, run_lldb_extraction
    from chatvault_mcp.crypto.vm_scan import scan_process_keys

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
            msg = "Error: WeChat db_storage directory not found. Pass --db-dir or configure chatvault-mcp."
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
        except Exception:
            # Exceptions may contain process output, paths or private identifiers.
            res = {"verified_dbs": [], "diagnostic_code": "operation_failed"}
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
            empty_msg=(
                f"Shadow bootstrap failed [{res.get('diagnostic_code', 'unverified')}]. "
                "No database keys were verified. Keep macOS protections enabled. "
                "For exported conversations, use chatvault-mcp import-zip <archive.zip>."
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
                "Hint: On WeChat 4.1+/4.2+ with SIP enabled, try 'chatvault-mcp keys --shadow-bootstrap' or 'chatvault-mcp keys --discover-external'."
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
@click.option("--watch", "-w", is_flag=True, help="Continuously watch WeChat db_storage for incremental sync")
@click.option("--scheduled", is_flag=True, hidden=True)
@click.option("--core-only", is_flag=True, help="Sync only core query databases (session, contact, message shards)")
@click.option("--debounce-ms", type=int, default=300, show_default=True, help="Coalesce window (ms) for WAL write bursts in --watch mode")
@click.option("--fallback-interval", type=float, default=DEFAULT_WATCH_INTERVAL, show_default=True, help="Fallback stat/rescan check interval (seconds) in --watch mode")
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
    scheduled: bool,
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
        if scheduled:
            from chatvault_mcp.windows_task import task_config

            if not config_file:
                raise ValueError("Scheduled sync requires --config.")
            cfg = task_config(Path(config_file))
        else:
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
            from chatvault_mcp.db.reader import HistoryReader
            from chatvault_mcp.privacy import PrivacyPolicy
            from chatvault_mcp.watcher.triggers import WatchTriggerEngine, load_trigger_rules

            rule_src = (
                Path(triggers_file).expanduser()
                if triggers_file
                else (cfg.config_file or (Path.home() / ".config/chatvault-mcp/config.json"))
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
                f"skipped={cycle_summary.skipped} failed={cycle_summary.failed} "
                f"source_busy={cycle_summary.source_busy} using_previous_snapshot={cycle_summary.using_previous_snapshot}"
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


def _emit_sse_deprecation_warning() -> None:
    click.secho(
        "Deprecation warning: Legacy SSE transport (/sse) is deprecated and will be removed in a future release. "
        "Use --transport streamable-http (/mcp) or --transport stdio instead.",
        fg="yellow",
        err=True,
    )


def _emit_insecure_no_auth_warning() -> None:
    click.secho(
        "SECURITY WARNING: --insecure-no-auth disables Bearer authentication on legacy SSE! "
        "Any local process can access this endpoint. Loopback binding and Host/Origin DNS-rebinding checks remain enforced. "
        "Remove --insecure-no-auth and migrate to --transport streamable-http (/mcp) with Bearer auth.",
        fg="red",
        bold=True,
        err=True,
    )


_MCP_READ_ONLY_HELP = (
    "MCP tools may update only the local decrypted snapshot, sync state and recall archive "
    "(the read-only demo writes nothing). Sends, exports, media derivation, ledger and config changes are disabled."
)


@main.command()
@click.option("--transport", type=click.Choice(["stdio", "sse", "streamable-http"]), default="stdio", help="MCP transport mechanism")
@click.option("--host", default=None, help="Loopback address for SSE or Streamable HTTP")
@click.option("--port", type=click.IntRange(1, 65535), default=None, help="SSE port (8301) or Streamable HTTP port (8302)")
@click.option("--connection-profile", type=click.Path(file_okay=False, path_type=Path), help="Use an isolated read-only profile")
@click.option("--message-tools", is_flag=True, help="Include allowed conversation summaries and counts for a profile")
@click.option("--media-tools", is_flag=True, help="Enable scoped private media jobs for an initialized stdio profile")
@click.option("--action-sandbox", is_flag=True, help="Simulate actions in an explicit synthetic stdio profile only")
@click.option("--social-tools", is_flag=True, help="Read an authorized directory, groups, Moments and notes over stdio")
@click.option("--social-sandbox", is_flag=True, help="Include social tools and synthetic rehearsals over stdio")
@click.option("--desktop-tools", is_flag=True, help="Include read-only desktop tools for an initialized stdio profile")
@click.option("--companion", type=click.Path(dir_okay=False, path_type=Path), help="Absolute path to a trusted Swift Companion")
@click.option(
    "--http-token-file",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Private (0600) Bearer token file for Streamable HTTP or legacy SSE (default: <runtime_dir>/mcp-http-token; profiles use their own http-token)",
)
@click.option(
    "--insecure-no-auth",
    is_flag=True,
    default=False,
    help="Disable Bearer authentication on legacy SSE only (loopback binding and Host/Origin checks remain enforced)",
)
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option(
    "--core-only",
    is_flag=True,
    default=False,
    envvar=click_envvars("CHATVAULT_MCP_CORE_ONLY"),
    help="Expose only wechat_core_* tools (omit legacy aliases)",
)
@click.option(
    "--toolsets",
    default=None,
    envvar=click_envvars("CHATVAULT_MCP_TOOLSETS"),
    help="Comma-separated toolsets or presets (e.g. minimal, triage, read,search, media, moments, favorites, recalls, outbound, admin, legacy, core, all)",
)
@click.option(
    "--read-only",
    is_flag=True,
    default=False,
    envvar=click_envvars("CHATVAULT_MCP_READ_ONLY"),
    help=_MCP_READ_ONLY_HELP,
)
@click.option(
    "--spotlighting/--no-spotlighting",
    default=None,
    help="Enable/disable Spotlighting untrusted-data framing on MCP read/search/OCR/STT outputs (default: on; env CHATVAULT_MCP_SPOTLIGHTING)",
)
@click.option(
    "--spotlighting-mode",
    type=click.Choice(["envelope", "delimited"]),
    default=None,
    envvar=click_envvars("CHATVAULT_MCP_SPOTLIGHTING_MODE"),
    help="Spotlighting framing mode: 'envelope' (default, JSON-compatible) or 'delimited' (nonce delimiters around untrusted strings)",
)
@click.option(
    "--demo",
    is_flag=True,
    default=False,
    envvar=click_envvars("CHATVAULT_MCP_DEMO"),
    help="Run against an isolated synthetic demo dataset (no SIP or real WeChat data required)",
)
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
    toolsets: str | None,
    read_only: bool,
    spotlighting: bool | None,
    spotlighting_mode: str | None,
    demo: bool,
    demo_dir: str | None,
    connection_profile: Path | None,
    companion: Path | None,
    http_token_file: Path | None,
    insecure_no_auth: bool,
    message_tools: bool,
    action_sandbox: bool,
    media_tools: bool,
    social_tools: bool,
    social_sandbox: bool,
    desktop_tools: bool,
) -> None:
    """Run FastMCP with 50 tools, 40 core tools, composable --toolsets, or a read-only connection profile."""
    from chatvault_mcp.companion.profile import ConnectionProblem, Profile
    from chatvault_mcp.db.reader import HistoryReader
    from chatvault_mcp.mcp import create_mcp_server
    from chatvault_mcp.mcp.metadata import is_read_only_tool, resolve_allowed_tools

    if demo_dir and not demo:
        raise click.UsageError("`--demo-dir` requires `--demo`.")
    if toolsets is not None:
        try:
            resolve_allowed_tools(toolsets, core_only=core_only, read_only=read_only)
        except ValueError as exc:
            raise click.BadParameter(str(exc), param_hint="'--toolsets'") from exc

    address = "127.0.0.1" if (host is None or host.lower() == "localhost") else host
    if transport != "stdio" and address not in ("127.0.0.1", "::1"):
        raise click.UsageError("MCP HTTP transports require a loopback address.")
    if media_tools and (transport != "stdio" or connection_profile is None or companion is None):
        raise click.UsageError("--media-tools requires stdio, --connection-profile and --companion.")
    if desktop_tools and (transport != "stdio" or connection_profile is None or companion is None):
        raise click.UsageError("--desktop-tools requires stdio, --connection-profile and --companion.")
    if (social_tools or social_sandbox) and (transport != "stdio" or connection_profile is None or companion is None):
        raise click.UsageError("Social tools require stdio, --connection-profile and --companion.")
    if action_sandbox and (transport != "stdio" or connection_profile is None or companion is None):
        raise click.UsageError("--action-sandbox requires stdio, --connection-profile and --companion.")
    if (companion is not None or message_tools) and connection_profile is None:
        raise click.UsageError("--companion and --message-tools require --connection-profile.")
    if insecure_no_auth:
        if transport != "sse" or connection_profile is not None:
            raise click.UsageError(
                "--insecure-no-auth is only supported with --transport sse and cannot be used with --connection-profile."
            )
        if http_token_file is not None:
            raise click.UsageError("--insecure-no-auth cannot be combined with --http-token-file.")
    if http_token_file is not None:
        if transport == "stdio":
            raise click.UsageError("--http-token-file is only used with --transport streamable-http or --transport sse.")
        if connection_profile is not None:
            raise click.UsageError(
                "--http-token-file cannot be used with --connection-profile; profiles use their own http-token."
            )

    runtime_cfg: Any = None
    if connection_profile is None and transport in ("streamable-http", "sse") and not insecure_no_auth:
        if http_token_file is None:
            env_token_file = get_env("CHATVAULT_MCP_HTTP_TOKEN_FILE")
            if env_token_file:
                http_token_file = Path(env_token_file).expanduser()
        if http_token_file is not None:
            from chatvault_mcp.mcp.http import read_token

            try:
                read_token(http_token_file)
            except ConnectionProblem as exc:
                raise click.ClickException(exc.code) from None

    if connection_profile is not None:
        from chatvault_mcp.companion.manager import ConnectionManager
        from chatvault_mcp.mcp.connection import Snapshot, create_connection_server

        if toolsets is not None:
            raise click.UsageError("--toolsets cannot be combined with --connection-profile; use profile tool flags instead.")
        if demo or demo_dir or db_dir or _resolve_config_path(ctx, config) or transport == "sse":
            raise click.UsageError("Use a connection profile alone over stdio or authenticated Streamable HTTP.")
        try:
            bound = Profile(connection_profile)
        except ConnectionProblem as exc:
            raise click.ClickException(exc.code) from None
        manager = ConnectionManager(bound, companion)
        snapshot = Snapshot(bound)
        ctx.call_on_close(manager.close)
        ctx.call_on_close(snapshot.close)
        server = create_connection_server(
            manager, snapshot, message_tools=message_tools or action_sandbox or media_tools
        )
        if desktop_tools:
            import sqlite3

            from chatvault_mcp.companion.client import executable_path
            from chatvault_mcp.desk.service import Desk
            from chatvault_mcp.desk.store import Store
            from chatvault_mcp.mcp.desktop import install_desktop
            from chatvault_mcp.media_jobs.source import Sources
            from chatvault_mcp.social.scope import Access

            try:
                executable_path(companion)
                install_desktop(server, Desk(Store(Access(Sources(manager, snapshot)))))
            except ConnectionProblem as exc:
                raise click.ClickException(exc.code) from None
            except (OSError, sqlite3.Error, ValueError):
                raise click.ClickException("Desktop workspace unavailable") from None
        if social_tools or social_sandbox:
            import sqlite3

            from chatvault_mcp.companion.client import executable_path
            from chatvault_mcp.mcp.social import install_social
            from chatvault_mcp.media_jobs.source import Sources
            from chatvault_mcp.social.scope import Access

            try:
                executable_path(companion)
                install_social(server, Access(Sources(manager, snapshot), sandbox=social_sandbox))
            except ConnectionProblem as exc:
                raise click.ClickException(exc.code) from None
            except (OSError, sqlite3.Error, ValueError):
                raise click.ClickException("Social workspace unavailable") from None
        if media_tools:
            import sqlite3

            from chatvault_mcp.companion.client import executable_path
            from chatvault_mcp.mcp.media_jobs import install_media
            from chatvault_mcp.media_jobs.service import Jobs
            from chatvault_mcp.media_jobs.source import Sources

            try:
                executable_path(companion)
                install_media(server, Jobs(Sources(manager, snapshot)))
            except ConnectionProblem as exc:
                raise click.ClickException(exc.code) from None
            except (OSError, sqlite3.Error):
                raise click.ClickException("Media workspace unavailable") from None
        if action_sandbox:
            import sqlite3

            from chatvault_mcp.companion.client import executable_path
            from chatvault_mcp.mcp.sandbox import install_sandbox
            from chatvault_mcp.messaging.sandbox import ActionSandbox

            try:
                executable_path(companion)
                install_sandbox(server, ActionSandbox(manager, snapshot))
            except ConnectionProblem as exc:
                raise click.ClickException(exc.code) from None
            except (OSError, sqlite3.Error):
                raise click.ClickException("Sandbox unavailable") from None
        if read_only:
            for tool in list(server._tool_manager.list_tools()):
                if not is_read_only_tool(tool.name):
                    server.remove_tool(tool.name)
        http_token_file = bound.root / "http-token"
    elif demo:
        from chatvault_mcp.demo import create_demo_workspace

        try:
            ws = create_demo_workspace(demo_dir)
        except (ValueError, OSError, ConnectionProblem) as exc:
            raise click.ClickException(str(exc)) from exc
        runtime_cfg = ws.config
        click.echo(
            f"Starting FastMCP DEMO server (synthetic data only) at {ws.root_dir}...",
            err=True,
        )
        server = create_mcp_server(
            ws.config,
            reader=HistoryReader(ws.decrypted_dir),
            core_only=core_only,
            toolsets=toolsets,
            # The HTTP demo allowlist also needs read-only behavior inside tools.
            read_only=True if transport == "streamable-http" else read_only,
            demo_mode=True,
            spotlighting=spotlighting,
            spotlighting_mode=spotlighting_mode,
        )
    else:
        config_file = _resolve_config_path(ctx, config)
        cfg, snapshot_dir = _load_cli_config_strict(
            config_file,
            db_dir=db_dir,
            allow_snapshot_fallback=True,
        )
        runtime_cfg = cfg

        if snapshot_dir is not None and snapshot_dir.is_dir():
            logger.info("Using configured decrypted history because the WeChat source is unavailable")
            server = create_mcp_server(
                cfg,
                reader=HistoryReader(snapshot_dir),
                core_only=core_only,
                toolsets=toolsets,
                read_only=read_only,
                spotlighting=spotlighting,
                spotlighting_mode=spotlighting_mode,
            )
        else:
            server = create_mcp_server(
                cfg,
                core_only=core_only,
                toolsets=toolsets,
                read_only=read_only,
                spotlighting=spotlighting,
                spotlighting_mode=spotlighting_mode,
            )

    if connection_profile is None and transport in ("streamable-http", "sse") and not insecure_no_auth and http_token_file is None:
        from chatvault_mcp.mcp.http import default_runtime_dir, ensure_http_token_file

        try:
            http_token_file = ensure_http_token_file(default_runtime_dir(runtime_cfg) / "mcp-http-token")
        except ConnectionProblem as exc:
            raise click.ClickException(exc.code) from None
    click.echo(f"Starting FastMCP server with transport={transport}...", err=True)
    if transport == "stdio":
        server.run(transport="stdio")
    elif transport == "streamable-http":
        from chatvault_mcp.mcp.http import http_address, restrict_demo_tools, run_http

        bind_port = port or 8302
        try:
            authority = http_address(address, bind_port)
            if demo:
                restrict_demo_tools(server)
            assert http_token_file is not None
            click.echo(
                f"Streamable HTTP endpoint: http://{authority}/mcp (Bearer token file: {http_token_file})",
                err=True,
            )
            run_http(server, address, bind_port, http_token_file)
        except ConnectionProblem as exc:
            raise click.ClickException(exc.code) from None
    else:
        from chatvault_mcp.mcp.http import http_address, run_sse

        bind_port = port or 8301
        _emit_sse_deprecation_warning()
        try:
            authority = http_address(address, bind_port)
            if insecure_no_auth:
                _emit_insecure_no_auth_warning()
                click.echo(f"Legacy SSE endpoint: http://{authority}/sse (Bearer auth disabled)", err=True)
                run_sse(server, address, bind_port, insecure_no_auth=True)
            else:
                assert http_token_file is not None
                click.echo(
                    f"Legacy SSE endpoint: http://{authority}/sse (Bearer token file: {http_token_file})",
                    err=True,
                )
                run_sse(server, address, bind_port, http_token_file)
        except ConnectionProblem as exc:
            raise click.ClickException(exc.code) from None


@main.command()
@click.option("--target", "-t", required=True, help="Session id (e.g. filehelper) or wxid")
@click.option("--body", "-b", required=True, help="Text to send")
@click.option("--key", "-k", default=None, help="Idempotency key (default: target + timestamp)")
@click.option("--api-url", default=None, help="Optional HTTP send adapter URL (overrides CHATVAULT_SEND_API)")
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
    from chatvault_mcp.send import (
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
    if result.get("status") == "unknown":
        ctx.exit(2)
    if result.get("status") not in ("ok", "staged", "awaiting_approval", "pending", "submitted"):
        raise click.ClickException("send failed: " + str(result.get("result")))


def _resolve_send_queue_context(
    ctx: click.Context, config: str | None, ledger: str | None
):
    from chatvault_mcp.send import resolve_outbound_ledger_path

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
    from chatvault_mcp.reply.ledger import OutboundLedger
    from chatvault_mcp.send_policy import SendSafetyPolicy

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
                "submitted": 0,
                "unknown": 0,
                "unbound": 0,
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
@click.option("--unbound", is_flag=True, help="Show unbound work without message bodies")
@click.option("--limit", type=int, default=100, show_default=True, help="Max approval rows to show")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_list(
    ctx: click.Context, limit: int, unbound: bool, ledger: str | None, config: str | None, as_json: bool
) -> None:
    """List outbound messages currently awaiting human approval."""
    from chatvault_mcp.reply.ledger import OutboundLedger

    cfg, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    rows = []
    if ledger_path.is_file():
        queue = OutboundLedger(ledger_path)
        rows = queue.list_unbound(limit) if unbound else queue.list_approvals(
            limit=limit, account_id=cfg.wxid if cfg else "",
        )
    payload = {"unbound" if unbound else "approvals": rows, "total": len(rows)}
    click.echo(json.dumps(payload, ensure_ascii=False, indent=2 if as_json else None))


@send_queue.command("bind")
@click.argument("key")
@click.option("--account", required=True, help="Must match the selected profile's account ID")
@click.option("--target", required=True, help="Must match the stored target exactly")
@click.option("--ledger", type=click.Path(), default=None, help="Optional outbound SQLite ledger path")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def send_queue_bind(
    ctx: click.Context, key: str, account: str, target: str, ledger: str | None, config: str | None,
) -> None:
    """Bind one unbound local queue item for review. Never approve or send it."""
    from chatvault_mcp.reply.ledger import OutboundLedger

    cfg, path = _resolve_send_queue_context(ctx, config, ledger)
    if not cfg or not account.strip() or account.strip() != (cfg.wxid or "").strip():
        raise click.ClickException("Account must match the selected profile")
    if not path.is_file():
        raise click.ClickException("Outbound ledger not found")
    try:
        result = OutboundLedger(path).bind_unbound(key, account_id=account, target=target)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(result, ensure_ascii=False))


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
    from chatvault_mcp.reply.ledger import OutboundLedger
    from chatvault_mcp.send import (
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
        if res.get("status") == "unknown":
            ctx.exit(2)
        if res.get("status") not in ("ok", "pending", "submitted", "staged", "awaiting_approval"):
            raise click.ClickException("approved send failed: " + str(res.get("result")))
        return

    res = out_ledger.approve(key, account_id=cfg.wxid if cfg else "")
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
    from chatvault_mcp.reply.ledger import OutboundLedger

    cfg, ledger_path = _resolve_send_queue_context(ctx, config, ledger)
    if not ledger_path.is_file():
        raise click.ClickException(f"Outbound ledger not found: {ledger_path}")
    res = OutboundLedger(ledger_path).reject(key, reason=reason, account_id=cfg.wxid if cfg else "")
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
    from chatvault_mcp.reply.ledger import OutboundLedger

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
    from chatvault_mcp.reply.ledger import OutboundLedger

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
    from chatvault_mcp.bridge_client import derive_bridge_base_url
    from chatvault_mcp.privacy import redact_sensitive
    from chatvault_mcp.send import SendAdapterConfig

    config_file = _resolve_config_path(ctx, config)
    cfg, _ = _load_cli_config_strict(config_file)
    try:
        adapter = SendAdapterConfig.from_env_and_config(config=cfg, api_url=api_url)
    except (ValueError, WeChatConfigError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    if not adapter.api_url:
        raise click.ClickException(
            "No outbound send bridge URL configured. Pass --api-url, set CHATVAULT_SEND_API, or run `chatvault-mcp setup --outbound`."
        )
    try:
        base_url = derive_bridge_base_url(adapter.api_url, require_loopback=True)
    except ValueError as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    return cfg, adapter, base_url


def _redact_bridge_payload(payload: Any) -> Any:
    """Redact wxids, private paths, credentials, and PII inside bridge JSON/text payloads."""
    from chatvault_mcp.privacy import redact_data, redact_text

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


def _bridge_decision(
    ctx: click.Context, approval_id: str, ledger: str | None, config: str | None,
    api_url: str | None, as_json: bool, *, approve: bool, reason: str = "",
) -> None:
    import sqlite3

    from chatvault_mcp.privacy import redact_sensitive
    from chatvault_mcp.reply.ledger import OutboundLedger
    from chatvault_mcp.send import resolve_approval, resolve_outbound_ledger_path

    cfg, adapter, _ = _resolve_bridge_api_context(ctx, config, api_url)
    ledger_arg = ledger or ((ctx.obj or {}).get("send_queue_ledger") if ctx else None)
    path = resolve_outbound_ledger_path(config=cfg, ledger_path=ledger_arg)
    try:
        result = resolve_approval(
            adapter, approval_id, approve=approve, note=reason, account_id=cfg.wxid if cfg else "",
            ledger=OutboundLedger(path) if path.is_file() else None,
        )
    except (sqlite3.Error, ValueError, OSError) as exc:
        raise click.ClickException(redact_sensitive(str(exc))) from exc
    payload = _redact_bridge_payload(result)
    info = payload["ledger_reconciled"]
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
    elif payload["status"] == "partial":
        click.secho(f"{info['error']}. {info['hint']}", fg="yellow", err=True)
    else:
        click.secho(
            f"Bridge approval {approval_id} ({info['state']}). Reconciled {info['matched_count']} local row(s).",
            fg="green" if payload["status"] == "ok" else "yellow",
        )
    if payload["status"] in ("partial", "unknown"):
        ctx.exit(1 if payload["status"] == "partial" else 2)


@send_queue.command("bridge-status")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--api-url", default=None, help="Optional loopback bridge URL")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def send_queue_bridge_status(
    ctx: click.Context, config: str | None, api_url: str | None, as_json: bool
) -> None:
    """Inspect live loopback wechat-send-bridge /status and iLink readiness."""
    from chatvault_mcp.bridge_client import fetch_bridge_status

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
    from chatvault_mcp.bridge_client import BridgeClientError, list_bridge_approvals
    from chatvault_mcp.privacy import redact_sensitive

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
    _bridge_decision(ctx, approval_id, ledger, config, api_url, as_json, approve=True)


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
    _bridge_decision(ctx, approval_id, ledger, config, api_url, as_json, approve=False, reason=reason)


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
    from chatvault_mcp.bridge_client import BridgeClientError, list_ilink_senders
    from chatvault_mcp.privacy import redact_sensitive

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
    from chatvault_mcp.bridge_client import BridgeClientError, resolve_ilink_sender
    from chatvault_mcp.privacy import redact_sensitive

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
    from chatvault_mcp.bridge_client import BridgeClientError, resolve_ilink_sender
    from chatvault_mcp.privacy import redact_sensitive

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

    from chatvault_mcp.bridge_client import (
        BridgeClientError,
        derive_bridge_base_url,
        list_bridge_approvals,
        list_ilink_senders,
        resolve_ilink_sender,
    )
    from chatvault_mcp.privacy import redact_sensitive, redact_text
    from chatvault_mcp.reply.ledger import OutboundLedger
    from chatvault_mcp.send import SendAdapterConfig, approve_and_send, resolve_approval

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
        for row in out_ledger.list_approvals(limit=100, account_id=cfg.wxid if cfg else ""):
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
                    color = "green" if res.get("status") == "ok" else "yellow"
                    click.secho(f"  -> {res.get('status')}", fg=color)
                else:
                    out_ledger.approve(key, account_id=cfg.wxid if cfg else "")
                    click.secho("  -> marked pending", fg="green")
            except Exception as exc:
                click.secho(f"  -> approve failed: {redact_sensitive(str(exc))}", fg="red")
        elif action == "r":
            reason = click.prompt("Rejection reason (optional)", default="", show_default=False)
            out_ledger.reject(key, reason=reason, account_id=cfg.wxid if cfg else "")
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
        if action in ("a", "r"):
            note = click.prompt("Rejection note (optional)", default="", show_default=False) if action == "r" else ""
            try:
                result = resolve_approval(
                    adapter, appr_id, approve=action == "a", note=note, ledger=out_ledger,
                    account_id=cfg.wxid if cfg else "",
                )
                info = result["ledger_reconciled"]
                color = "green" if result["status"] == "ok" else "yellow"
                click.secho(f"  -> bridge {info['state']} {info.get('hint', '')}".rstrip(), fg=color)
            except (sqlite3.Error, ValueError, OSError) as exc:
                click.secho(f"  -> bridge decision failed: {redact_sensitive(str(exc))}", fg="red")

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
    from chatvault_mcp.api.server import create_api_app, loopback_allowed_hosts

    config_file = _resolve_config_path(ctx, config)
    cfg = None
    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir)
    except Exception as e:
        logger.debug("Config load note: %s", e)

    bind_host = host or (cfg.api_host if cfg else "127.0.0.1")
    bind_port = port or (cfg.api_port if cfg else 8300)
    bind_host = _loopback_api_host(bind_host)
    allowed_hosts = loopback_allowed_hosts(bind_host, bind_port)
    app = create_api_app(cfg, allowed_hosts=allowed_hosts)
    click.echo(f"Starting WeChat REST API at http://{bind_host}:{bind_port}...")
    uvicorn.run(app, host=bind_host, port=bind_port, proxy_headers=False, ws="none")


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
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import SessionMetaIndex, filter_recall, scoped_recall_stats
    from chatvault_mcp.watcher.recall import RecallArchive

    config_file = _resolve_config_path(ctx, config)
    cfg = None
    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir)
    except Exception as e:
        if config_file:
            raise click.ClickException("Cannot verify recall privacy settings.") from e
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

    policy = PrivacyPolicy.from_env_and_config(cfg)

    def visible_recalls(rows):
        if not rows or policy.is_empty:
            return rows
        meta = SessionMetaIndex.build(archive.reader, policy=policy)
        return [clean for row in rows if (clean := filter_recall(policy, row, meta)) is not None]

    if once:
        click.echo("Running single scan...")
        detected = visible_recalls(archive.scan(session=session))
        click.secho(f"Scan complete. Detected {len(detected)} recalled messages.", fg="green")
        for rec in detected:
            click.echo(f"  [{rec.get('source')}] {rec.get('session')} | {rec.get('sender')}: {rec.get('content')}")
        stats = archive.get_recall_stats() if policy.is_empty else scoped_recall_stats(
            policy, archive, SessionMetaIndex.build(archive.reader, policy=policy)
        )
        click.echo(f"Total archived: {stats.get('total', 0)} (tip: {stats.get('tip', 0)}, diff: {stats.get('diff', 0)})")
        return

    click.echo(f"Starting anti-recall watcher (interval={interval}s, press Ctrl+C to stop)...")
    try:
        while True:
            try:
                detected = visible_recalls(archive.scan(session=session, skip_unchanged=True))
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
@click.option("--mcp-port", type=click.IntRange(1, 65535), default=None, help="Port to bind for FastMCP HTTP/SSE server")
@click.option(
    "--mcp-transport",
    type=click.Choice(["sse", "streamable-http"]),
    default=None,
    help="MCP HTTP transport (defaults to sse in --mode all for compatibility, or stdio in --mode mcp; streamable-http recommended)",
)
@click.option(
    "--http-token-file",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Private (0600) Bearer token file for MCP HTTP/SSE transport (default: <runtime_dir>/mcp-http-token)",
)
@click.option(
    "--insecure-no-auth",
    is_flag=True,
    default=False,
    help="Disable Bearer authentication on legacy SSE only (loopback binding and Host/Origin checks remain enforced)",
)
@click.option("--mode", type=click.Choice(["all", "mcp", "api"]), default="all", help="Service mode to start")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage directory")
@click.option(
    "--core-only",
    is_flag=True,
    default=False,
    envvar=click_envvars("CHATVAULT_MCP_CORE_ONLY"),
    help="Expose only wechat_core_* tools (omit legacy aliases)",
)
@click.option(
    "--toolsets",
    default=None,
    envvar=click_envvars("CHATVAULT_MCP_TOOLSETS"),
    help="Comma-separated toolsets or presets to expose on the MCP server",
)
@click.option(
    "--read-only",
    is_flag=True,
    default=False,
    envvar=click_envvars("CHATVAULT_MCP_READ_ONLY"),
    help=_MCP_READ_ONLY_HELP,
)
@click.option(
    "--spotlighting/--no-spotlighting",
    default=None,
    help="Enable/disable Spotlighting untrusted-data framing on MCP read/search/OCR/STT outputs (default: on; env CHATVAULT_MCP_SPOTLIGHTING)",
)
@click.option(
    "--spotlighting-mode",
    type=click.Choice(["envelope", "delimited"]),
    default=None,
    envvar=click_envvars("CHATVAULT_MCP_SPOTLIGHTING_MODE"),
    help="Spotlighting framing mode: 'envelope' (default, JSON-compatible) or 'delimited' (nonce delimiters around untrusted strings)",
)
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.pass_context
def serve(
    ctx: click.Context,
    host: str | None,
    port: int | None,
    mcp_port: int | None,
    mcp_transport: str | None,
    http_token_file: Path | None,
    insecure_no_auth: bool,
    mode: str,
    db_dir: str | None,
    core_only: bool,
    toolsets: str | None,
    read_only: bool,
    spotlighting: bool | None,
    spotlighting_mode: str | None,
    config: str | None,
) -> None:
    """Unified service runner hosting REST API and MCP server."""
    if toolsets is not None:
        from chatvault_mcp.mcp.metadata import resolve_allowed_tools

        try:
            resolve_allowed_tools(toolsets, core_only=core_only, read_only=read_only)
        except ValueError as exc:
            raise click.BadParameter(str(exc), param_hint="'--toolsets'") from exc

    if mode == "mcp":
        ctx.invoke(
            mcp,
            transport=mcp_transport or "stdio",
            host=host,
            port=mcp_port,
            db_dir=db_dir,
            config=config,
            core_only=core_only,
            toolsets=toolsets,
            read_only=read_only,
            spotlighting=spotlighting,
            spotlighting_mode=spotlighting_mode,
            http_token_file=http_token_file,
            insecure_no_auth=insecure_no_auth,
        )
    elif mode == "api":
        if mcp_transport is not None or http_token_file is not None or insecure_no_auth:
            raise click.UsageError("--mcp-transport, --http-token-file, and --insecure-no-auth are not used with --mode api.")
        ctx.invoke(api, host=host, port=port, db_dir=db_dir, config=config)
    else:
        # mode == "all": run FastAPI on port 8300 and FastMCP on SSE (:8301) or Streamable HTTP (:8302)
        import uvicorn
        from chatvault_mcp.api.server import create_api_app, loopback_allowed_hosts
        from chatvault_mcp.companion.profile import ConnectionProblem
        from chatvault_mcp.mcp import create_mcp_server
        from chatvault_mcp.mcp.http import (
            default_runtime_dir,
            ensure_http_token_file,
            http_address,
            read_token,
            run_http,
            run_sse,
        )

        selected_transport = mcp_transport or "sse"
        if insecure_no_auth:
            if selected_transport != "sse":
                raise click.UsageError("--insecure-no-auth is only supported with legacy SSE transport.")
            if http_token_file is not None:
                raise click.UsageError("--insecure-no-auth cannot be combined with --http-token-file.")

        config_file = _resolve_config_path(ctx, config)
        cfg = None
        try:
            cfg = load_config(config_file=config_file, db_dir=db_dir)
        except Exception as e:
            logger.debug("Config load note: %s", e)

        bind_host = host or (cfg.api_host if cfg else "127.0.0.1")
        api_p = port or (cfg.api_port if cfg else 8300)
        mcp_p = mcp_port or (8302 if selected_transport == "streamable-http" else 8301)
        bind_host = _loopback_api_host(bind_host)

        try:
            mcp_authority = http_address(bind_host, mcp_p)
            token_path = http_token_file
            if not insecure_no_auth:
                if token_path is None:
                    env_token_file = get_env("CHATVAULT_MCP_HTTP_TOKEN_FILE")
                    if env_token_file:
                        token_path = Path(env_token_file).expanduser()
                if token_path is not None:
                    read_token(token_path)
                else:
                    token_path = ensure_http_token_file(default_runtime_dir(cfg) / "mcp-http-token")
        except ConnectionProblem as exc:
            raise click.ClickException(exc.code) from None

        api_authority = f"[{bind_host}]:{api_p}" if ":" in bind_host else f"{bind_host}:{api_p}"
        click.echo("=" * 60)
        click.echo("Starting unified chatvault-mcp services:")
        click.echo(f"  REST API:    http://{api_authority}")
        if selected_transport == "streamable-http":
            click.echo(f"  FastMCP HTTP: http://{mcp_authority}/mcp")
            click.echo(f"  MCP Token:    {token_path}")
        else:
            click.echo(f"  FastMCP SSE: http://{mcp_authority}/sse")
            if insecure_no_auth:
                click.echo("  MCP Auth:    DISABLED (--insecure-no-auth)")
            else:
                click.echo(f"  MCP Token:   {token_path}")
        click.echo("=" * 60)

        if selected_transport == "sse":
            _emit_sse_deprecation_warning()
            if insecure_no_auth:
                _emit_insecure_no_auth_warning()

        api_allowed_hosts = loopback_allowed_hosts(bind_host, api_p)
        api_app = create_api_app(cfg, allowed_hosts=api_allowed_hosts)
        mcp_srv = create_mcp_server(
            cfg,
            core_only=core_only,
            toolsets=toolsets,
            read_only=read_only,
            spotlighting=spotlighting,
            spotlighting_mode=spotlighting_mode,
        )

        api_thread = threading.Thread(
            target=lambda: uvicorn.run(
                api_app,
                host=bind_host,
                port=api_p,
                log_level="warning",
                proxy_headers=False,
                ws="none",
            ),
            daemon=True,
        )
        api_thread.start()
        try:
            if selected_transport == "streamable-http":
                assert token_path is not None
                run_http(mcp_srv, bind_host, mcp_p, token_path)
            else:
                run_sse(mcp_srv, bind_host, mcp_p, token_path, insecure_no_auth=insecure_no_auth)
        except ConnectionProblem as exc:
            raise click.ClickException(exc.code) from None


@main.command()
@click.option("--check", is_flag=True, default=False, help="Check for updates without installing")
@click.option("--json", "as_json", is_flag=True, default=False, help="Print update check result as JSON")
def upgrade(check: bool, as_json: bool) -> None:
    """Check for new chatvault-mcp releases and upgrade the installed tool."""
    code = run_upgrade(check_only=check, as_json=as_json)
    if code != 0:
        sys.exit(code)


@main.command()
@click.option("--rules", type=click.Path(exists=True, dir_okay=False), default=None, help="JSON reply rules file")
@click.option("--ledger", type=click.Path(), default=None, help="Outbound ledger SQLite path")
@click.option("--db-dir", type=click.Path(), default=None, help="WeChat db_storage or decrypted directory")
@click.option("--transport-cmd", default=None, help="External send helper argv (shlex-parsed); receives request JSON on stdin")
@click.option("--connection-profile", type=click.Path(file_okay=False, path_type=Path), default=None,
              help="Add account, conversation and revocation checks to an existing reply adapter")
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
    connection_profile: Path | None,
    once: bool,
    interval: float,
    self_wxid: str | None,
    allow_empty_self: bool,
    config: str | None,
) -> None:
    """Run the auto-reply pipeline: read inbound, match rules, queue, deliver."""
    import shlex
    import time as _time

    from chatvault_mcp.db.reader import HistoryReader
    from chatvault_mcp.reply import (
        CommandTransport,
        NoopTransport,
        OutboundLedger,
        ReaderPollSource,
        ReplyEngine,
        RuleSet,
    )
    from chatvault_mcp.send_policy import SendSafetyPolicy

    config_file = _resolve_config_path(ctx, config)
    profile = None
    if connection_profile is not None:
        from chatvault_mcp.companion.profile import ConnectionProblem, Profile
        from chatvault_mcp.reply.receipts import account_scope

        if not config_file or db_dir or allow_empty_self:
            raise click.UsageError("Profile-gated replies require an explicit --config and its own database and actor.")
        try:
            profile = Profile(connection_profile)
            if profile.policy().source != "registered":
                raise ConnectionProblem("registered_profile_required")
        except ConnectionProblem as exc:
            raise click.ClickException(exc.code) from None
    cfg, _ = _load_cli_config_strict(config_file, db_dir=db_dir)

    target_db_dir = Path(db_dir) if db_dir else (cfg.decrypted_dir if cfg else None)
    if target_db_dir is None:
        raise click.ClickException("No database directory. Pass --db-dir or configure chatvault-mcp.")
    resolved_self_wxid = (self_wxid or (cfg.wxid if cfg else "") or "").strip()
    if not resolved_self_wxid and not allow_empty_self:
        raise click.ClickException(
            "Cannot resolve self wxid (risk of auto-reply self-loop). Set wxid in config or pass --self-wxid."
        )

    permitted = None
    if profile is not None:
        if not cfg or resolved_self_wxid != cfg.wxid or profile.account != account_scope(cfg.wxid):
            raise click.ClickException("account_mismatch")

        def permitted() -> list[str]:
            try:
                access = profile.policy()
                access.check("read")
                return list(access.conversations)
            except ConnectionProblem:
                return []

    reader = HistoryReader(target_db_dir)
    ctx.call_on_close(reader.shards.close)

    def _resolve_display_name(session: str) -> str:
        try:
            return reader.sender.resolve_display_name(session)
        except Exception:
            return session

    ruleset = RuleSet.from_file(rules) if rules else RuleSet([])
    if not ruleset.rules:
        click.secho("Warning: no reply rules configured; nothing will be queued.", fg="yellow", err=True)

    ledger_path = Path(ledger) if ledger else (
        profile.root / "reply-queue.sqlite" if profile is not None else
        (cfg.runtime_dir / "reply-queue.sqlite") if cfg else Path("reply-queue.sqlite")
    )
    out_ledger = OutboundLedger(ledger_path)
    transport = CommandTransport(shlex.split(transport_cmd)) if transport_cmd else NoopTransport()
    sessions = sorted(ruleset.sessions) if (ruleset.rules and not ruleset.has_catch_all) else None
    source = ReaderPollSource(reader, self_wxid=resolved_self_wxid, sessions=sessions, permitted_sessions=permitted)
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
        profile=profile,
    )

    click.echo(
        f"Reply pipeline: ledger={ledger_path} "
        f"transport={'command' if transport_cmd else 'noop'} sessions={sessions or 'all'}"
    )
    if once:
        click.echo(json.dumps(engine.run_once(), ensure_ascii=False))
        return

    click.echo(f"Polling every {interval}s (Ctrl+C to stop)...")
    previous_held = 0
    try:
        while True:
            summary = engine.run_once()
            held = summary.get("out_scope_held", 0)
            if held != previous_held or any(
                summary.get(key) for key in ("in_queued", "out_sent", "in_skipped_scope", "out_scope_revoked")
            ):
                click.echo(json.dumps(summary, ensure_ascii=False))
            previous_held = held
            _time.sleep(interval)
    except KeyboardInterrupt:
        click.echo("\nStopping reply pipeline.")


def _resolve_cli_recall_archive_path(
    cfg: Optional[Config],
    data_dir: Path,
    *,
    db_dir: Optional[str] = None,
) -> Path:
    """Resolve recall archive path without borrowing another account's archive on --db-dir override."""
    if (
        cfg is not None
        and cfg.recall_archive_path is not None
        and (
            db_dir is None
            or cfg.decrypted_dir is None
            or Path(data_dir).resolve() == Path(cfg.decrypted_dir).resolve()
        )
    ):
        return Path(cfg.recall_archive_path)
    return Path(data_dir) / "recall-archive.sqlite"


def _load_reader_context(
    ctx: click.Context, db_dir: Optional[str], config: Optional[str] = None
):
    from chatvault_mcp.db.reader import HistoryReader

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
            "No decrypted database directory found. Pass --db-dir or configure chatvault-mcp."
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
    from chatvault_mcp.db.dossier import DossierBuilder, format_dossier_markdown
    from chatvault_mcp.db.favorites import FavoritesReader
    from chatvault_mcp.db.moments import MomentsReader
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.watcher.recall import RecallArchive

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


@main.command("crm")
@click.option("--dormant-days", type=int, default=None, help="Filter to contacts silent for at least N days")
@click.option("--tag", default=None, help="Filter contacts by exact tag name (case-insensitive)")
@click.option("--min-messages", type=int, default=0, show_default=True, help="Minimum direct message count")
@click.option(
    "--sort-by",
    type=click.Choice(["recency", "volume", "dormant", "shared_groups"], case_sensitive=False),
    default="recency",
    show_default=True,
    help="Sort order for portfolio CRM results",
)
@click.option(
    "--between",
    multiple=True,
    help="Two contacts to compare (comma-separated or repeated --between A --between B)",
)
@click.option("--limit", type=int, default=50, show_default=True, help="Maximum contacts or mutual groups to return")
@click.option("--redact", is_flag=True, default=False, help="Redact phone numbers, emails, IDs, tokens, and URLs")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def crm_cmd(
    ctx: click.Context,
    dormant_days: Optional[int],
    tag: Optional[str],
    min_messages: int,
    sort_by: str,
    between: tuple[str, ...],
    limit: int,
    redact: bool,
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Analyze local contact relationship signals (cadence, dormant contacts, shared groups & artifacts)."""
    from chatvault_mcp.db.relationships import RelationshipAnalyzer, format_relationships_text
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import PrivacyMetadataError

    parsed_between: Optional[list[str]] = None
    if between:
        expanded: list[str] = []
        for item in between:
            for part in str(item).split(","):
                cleaned = part.strip()
                if cleaned:
                    expanded.append(cleaned)
        if len(expanded) != 2:
            raise click.BadParameter(
                "Expected exactly two non-empty contacts (e.g. --between a,b or --between a --between b)",
                param_hint="--between",
            )
        parsed_between = expanded

    if dormant_days is not None and dormant_days < 1:
        raise click.BadParameter("Must be a positive integer", param_hint="--dormant-days")

    cfg, _data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        analyzer = RelationshipAnalyzer(
            reader,
            self_wxid=cfg.wxid if cfg else None,
            privacy_policy=PrivacyPolicy.from_env_and_config(cfg),
        )
        try:
            res = analyzer.analyze(
                tag=tag,
                dormant_days=dormant_days,
                min_messages=min_messages,
                sort_by=sort_by.lower(),
                limit=limit,
                between=parsed_between,
                redact=redact,
            )
        except PrivacyMetadataError as exc:
            raise _privacy_metadata_click_exception(exc) from exc
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        click.echo(format_relationships_text(res))


@main.command("favorites")
@click.option("--query", "-q", default="", help="Keyword to search in saved Favorites")
@click.option("--type", "fav_type", default=None, help="Filter by type (link, file, image, location, note, ...)")
@click.option("--tag", default=None, help="Filter by tag name")
@click.option("--limit", type=int, default=20, show_default=True, help="Max results to return")
@click.option("--offset", type=int, default=0, show_default=True, help="Pagination offset")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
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
    config: Optional[str],
    as_json: bool,
) -> None:
    """Read or search parsed WeChat Favorites from decrypted favorite.db."""
    from chatvault_mcp.db.favorites import (
        FavoritesReader,
        normalize_favorites_pagination,
        strip_internal_favorite_fields,
    )
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import SessionMetaIndex, query_visible_favorites

    eff_limit, eff_offset = normalize_favorites_pagination(limit, offset, max_limit=500)
    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        policy = PrivacyPolicy.from_env_and_config(cfg)
        meta_index = (
            SessionMetaIndex.build(reader, include_chats=True, policy=policy)
            if not policy.is_empty
            else SessionMetaIndex.empty()
        )
        fav_reader = FavoritesReader(data_dir, reader=reader)
        if policy.is_empty:
            if query.strip():
                res = fav_reader.search_favorites(
                    query, limit=eff_limit, offset=eff_offset, type_filter=fav_type, tag=tag
                )
            else:
                res = fav_reader.list_favorites(
                    limit=eff_limit, offset=eff_offset, type_filter=fav_type, tag=tag
                )
            if isinstance(res, dict) and isinstance(res.get("favorites"), list):
                res = dict(res)
                res["favorites"] = [
                    strip_internal_favorite_fields(fav) if isinstance(fav, dict) else fav
                    for fav in res["favorites"]
                ]
        else:
            available, visible = query_visible_favorites(
                policy,
                fav_reader,
                meta_index,
                query=query,
                type_filter=fav_type,
                tag=tag,
            )
            page = visible[eff_offset : eff_offset + eff_limit]
            res = {
                "available": available,
                "favorites": page,
                "count": len(page),
                "total": len(visible),
                "offset": eff_offset,
                "limit": eff_limit,
                "has_more": (eff_offset + len(page)) < len(visible),
            }
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()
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
@click.option("--include-recalls/--no-include-recalls", default=True, show_default=True, help="Restore archived recalled messages in-place")
@click.option("--exclude-noise", is_flag=True, default=False, help="Filter low-signal noise (stickers, system notices, red packets, trivial acks)")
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
    include_recalls: bool,
    exclude_noise: bool,
    as_json: bool,
) -> None:
    """Query unified chronological messages across decrypted sessions with privacy filtering."""
    import sqlite3

    from chatvault_mcp.db.reader import HistoryReader
    from chatvault_mcp.db.timeline import TimelineReader
    from chatvault_mcp.privacy import PrivacyPolicy, redact_message, redact_text
    from chatvault_mcp.privacy_scope import SessionMetaIndex
    from chatvault_mcp.watcher.recall_merge import (
        RecalledRecord,
        compute_page_window_bounds,
        load_recalls_readonly,
        merge_recalls_inline,
    )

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
            "No decrypted database directory found. Pass --db-dir or configure chatvault-mcp."
        )
    if not target_db_dir.is_dir():
        raise click.ClickException(
            f"Decrypted database directory not found: {target_db_dir}"
        )

    policy = PrivacyPolicy.from_env_and_config(cfg)
    privacy_bypassed = bool(include_hidden and not policy.is_empty)
    reader = HistoryReader(target_db_dir)
    try:
        recall_path = _resolve_cli_recall_archive_path(cfg, target_db_dir, db_dir=db_dir)
        norm_stype = (session_type or "all").strip().lower()
        raw_recalls: list[RecalledRecord] = []
        if include_recalls:
            loaded = load_recalls_readonly(
                recall_path,
                since_time=since_val,
                until_time=until_val,
            )
            for rec in loaded:
                is_grp = bool(rec.chatroom_id) or rec.session.lower().endswith(
                    ("@chatroom", "@im.chatroom")
                )
                if norm_stype == "dm" and is_grp:
                    continue
                if norm_stype == "group" and not is_grp:
                    continue
                raw_recalls.append(rec)

        defer_redact = bool(redact and raw_recalls and not query)
        tl = TimelineReader(reader, privacy_policy=policy)
        res = dict(
            tl.query_timeline(
                since=since_val or 0,
                until=until_val,
                limit=limit,
                cursor=cursor,
                order=order,
                session_type=session_type,
                sender_only=sender_only,
                query=query,
                redact=(False if defer_redact else redact),
                include_hidden=include_hidden,
                exclude_noise=exclude_noise,
            )
        )
        if raw_recalls:
            tl_msgs = list(res.get("messages") or [])
            effective_recalls = raw_recalls
            if redact and query and not defer_redact:
                effective_recalls = [
                    RecalledRecord(
                        server_id=r.server_id,
                        session=r.session,
                        sender=r.sender,
                        sender_wxid=r.sender_wxid,
                        content=redact_text(r.content)[0],
                        created_at=r.created_at,
                        recalled_at=r.recalled_at,
                        source=r.source,
                        seq=r.seq,
                        media_path=r.media_path,
                        chatroom_id=r.chatroom_id,
                    )
                    for r in raw_recalls
                ]
            prev_tl_ts: Optional[int] = None
            if cursor:
                from chatvault_mcp.db.timeline import _decode_cursor

                prev_tl_ts = _decode_cursor(cursor, expected_order=order)[0]
            window_bounds = compute_page_window_bounds(
                tl_msgs,
                order=order,
                offset=(1 if cursor else 0),
                has_more=bool(res.get("has_more")),
                prev_page_tail_ts=prev_tl_ts,
            )
            meta_index = (
                SessionMetaIndex.build(reader, include_chats=True, policy=policy)
                if (not include_hidden and not policy.is_empty)
                else SessionMetaIndex.empty()
            )
            merged = merge_recalls_inline(
                tl_msgs,
                effective_recalls,
                order=order,
                compact=False,
                since_time=since_val,
                until_time=until_val,
                window_bounds=window_bounds,
                sender=sender_only,
                query=query,
                timeline_sort=True,
                filter_message_fn=(
                    None
                    if (include_hidden or policy.is_empty)
                    else lambda m: policy.filter_message(
                        m,
                        session_meta_map=meta_index.meta_map,
                        _name_index=meta_index.name_index,
                        query=query,
                    )
                ),
                reader=reader,
            )
            for msg in merged:
                if not msg.get("session_display_name") and msg.get("session"):
                    sess_id = str(msg["session"])
                    s_meta = meta_index.meta_map.get(sess_id) or {}
                    disp = str(s_meta.get("display_name") or "")
                    if not disp and hasattr(reader, "sender"):
                        disp = str(reader.sender.resolve_display_name(sess_id) or "")
                    msg["session_display_name"] = disp or sess_id
            if not include_hidden and not policy.is_empty:
                merged = [
                    fm
                    for fm in (
                        policy.filter_message(
                            m,
                            session_meta_map=meta_index.meta_map,
                            _name_index=meta_index.name_index,
                            query=query,
                        )
                        for m in merged
                    )
                    if fm is not None
                ]
            if defer_redact:
                merged = [redact_message(m)[0] for m in merged]
                meta_out = dict(res.get("meta") or {})
                meta_out["redacted"] = True
                res["meta"] = meta_out
            elif redact:
                merged = [
                    redact_message(m)[0] if m.get("restored_from_recall") else m
                    for m in merged
                ]
            res["messages"] = merged
            res["count"] = len(merged)
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        from chatvault_mcp.privacy_scope import PrivacyMetadataError

        if isinstance(exc, PrivacyMetadataError):
            raise _privacy_metadata_click_exception(exc) from exc
        raise click.ClickException(_safe_cli_error(exc)) from exc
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


def _call_runtime_dir(config_file: str | None) -> Path:
    try:
        return load_send_config_fallback(config_file=config_file).runtime_dir
    except WeChatConfigError as exc:
        raise click.ClickException(_safe_cli_error(exc)) from exc


@main.command("calls")
@click.option("--tasks", is_flag=True, help="List pending local call follow-ups")
@click.option("--done", "done_id", metavar="ID", help="Mark a local follow-up complete with --tasks")
@click.option("--transcripts", is_flag=True, help="List saved assistant calls without accessing chat databases")
@click.option("--open", "open_id", metavar="ID", help="Open a saved conversation with --transcripts")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--days", type=int, default=30, show_default=True, help="Look back this many days (ignored when --since is set)")
@click.option("--since", default=None, help="Start timestamp (Unix epoch seconds or ISO-8601)")
@click.option("--until", default=None, help="End timestamp (Unix epoch seconds or ISO-8601)")
@click.option("--missed/--all", "missed_only", default=False, show_default=True, help="Show only missed calls")
@click.option("--session", default=None, help="Restrict to one session username")
@click.option("--limit", type=int, default=100, show_default=True, help="Maximum call records (1-1000)")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def calls_cmd(
    ctx: click.Context,
    tasks: bool,
    done_id: Optional[str],
    transcripts: bool,
    open_id: Optional[str],
    db_dir: Optional[str],
    config: Optional[str],
    days: int,
    since: Optional[str],
    until: Optional[str],
    missed_only: bool,
    session: Optional[str],
    limit: int,
    as_json: bool,
) -> None:
    """List local call records or manage assistant follow-ups. Never rings or answers."""
    from chatvault_mcp.db.reader import HistoryReader
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.voice import list_call_records

    if limit < 1:
        raise click.ClickException("Invalid --limit: must be >= 1.")
    if tasks or transcripts:
        history_options = ("db_dir", "days", "since", "until", "missed_only", "session")
        if any(ctx.get_parameter_source(k) != click.core.ParameterSource.DEFAULT for k in history_options):
            raise click.UsageError(
                "The call history options --db-dir, --days, --since, --until, --missed/--all and --session "
                "cannot filter --tasks or --transcripts."
            )
    if done_id is not None and not tasks:
        raise click.UsageError("--done requires --tasks")
    if tasks:
        if transcripts or open_id is not None:
            raise click.UsageError("Use --tasks separately from transcript options")
        from chatvault_mcp.voice.tasks import complete_followup, list_followups

        directory = _call_runtime_dir(_resolve_config_path(ctx, config)) / "call-tasks"
        try:
            if done_id is not None:
                item = complete_followup(directory, done_id)
                click.echo(json.dumps(item, ensure_ascii=False) if as_json else f"Completed: {item['id']}")
            else:
                items = list_followups(directory, min(limit, 1000))
                if as_json:
                    click.echo(json.dumps({"tasks": items, "count": len(items)}, ensure_ascii=False))
                else:
                    click.echo(f"Pending follow-ups ({len(items)}, unverified caller messages):")
                    for item in items:
                        urgent = " [urgent]" if item["urgent"] else ""
                        click.echo(f"  {item['id']}{urgent}  {item['text']}")
        except (OSError, ValueError):
            raise click.ClickException("Cannot access the local call task. Check the ID and storage permissions.") from None
        return
    if open_id is not None and not transcripts:
        raise click.UsageError("--open requires --transcripts")
    if transcripts:
        from chatvault_mcp.voice.transcripts import list_saved, load_saved

        directory = _call_runtime_dir(_resolve_config_path(ctx, config)) / "call-transcripts"
        try:
            if open_id is not None:
                saved = load_saved(directory, open_id)
                saved.open_view()
                saved.close()
                if as_json:
                    click.echo(json.dumps({"id": saved.id, "engine": saved.engine,
                                           "started": saved.started, "transcript": saved.turns}, ensure_ascii=False))
            else:
                entries = list_saved(directory, min(limit, 1000))
                if as_json:
                    click.echo(json.dumps({"count": len(entries), "transcripts": entries}))
                else:
                    click.echo(f"Saved calls ({len(entries)}):")
                    for entry in entries:
                        click.echo(f"  {entry['id']}  {entry['engine']}")
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise click.ClickException("Cannot read call transcripts. Check the ID and runtime directory.") from exc
        return

    since_val = _parse_timestamp_arg(since, name="since")
    until_val = _parse_timestamp_arg(until, name="until")
    if since_val is None:
        since_val = int(time.time()) - max(1, int(days)) * 86400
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
            "No decrypted database directory found. Pass --db-dir or configure chatvault-mcp."
        )
    if not target_db_dir.is_dir():
        raise click.ClickException(f"Decrypted database directory not found: {target_db_dir}")

    policy = PrivacyPolicy.from_env_and_config(cfg)
    reader = HistoryReader(target_db_dir)
    try:
        rows = list_call_records(
            reader,
            since_time=since_val,
            until_time=until_val,
            missed_only=missed_only,
            session=session,
            limit=limit,
            privacy_policy=policy,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        from chatvault_mcp.privacy_scope import PrivacyMetadataError

        if isinstance(exc, PrivacyMetadataError):
            raise _privacy_metadata_click_exception(exc) from exc
        raise click.ClickException(_safe_cli_error(exc)) from exc
    finally:
        reader.shards.close()

    payload = {
        "schema": "wechat.core.calls.v1",
        "count": len(rows),
        "missed_only": bool(missed_only),
        "calls": rows,
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    click.echo(f"Calls ({len(rows)} record(s), missed_only={bool(missed_only)}):")
    for row in rows:
        peer = row.get("session_display_name") or row.get("session") or ""
        status = row.get("call_status") or row.get("call_outcome") or ""
        click.echo(
            f"  [{row.get('time') or row.get('create_time')}] {peer} "
            f"{row.get('direction')}/{row.get('call_kind')}/{row.get('call_outcome')}"
            + (f" ({status})" if status else "")
        )


@main.command("call-assistant")
@click.option("--agent", "agent_file", type=click.Path(dir_okay=False, path_type=Path),
              help="Owner JSON for optional public facts, live directions and local follow-ups (GPT-Live only)")
@click.option("--save-transcript/--no-save-transcript", envvar="CHATVAULT_SAVE_TRANSCRIPT",
              default=False, help="Save call text and metadata privately on this Mac")
@click.option("--view", is_flag=True, help="Open a local live transcript in the default browser")
@click.option("--engine", type=click.Choice(["local", "openai-live"]), default="local", show_default=True,
              help="openai-live sends caller audio to OpenAI and incurs charges.")
@click.option("--live-voice", default="bailin", show_default=True, help="GPT-Live output voice")
@click.option("--capture-device", default="BlackHole 2ch", show_default=True, help="Loopback input device carrying the call audio")
@click.option("--route", type=click.Choice(["speaker", "silent", "loopback"]), default="silent", show_default=True,
              help="Silent needs a separate driver. Select speaker explicitly for audible replies. Loopback is local only.")
@click.option("--mic-device", default="ChatVault Mic", show_default=True, help="Input-only microphone for --route silent")
@click.option("--playback-device", default=None, help="Reply output (silent route defaults to ChatVault Mic Feed)")
@click.option("--speaker-volume", type=click.FloatRange(0, 1, min_open=True), default=0.4, show_default=True,
              help="Speaker volume during screening (0 < volume <= 1)")
@click.option("--capture-gain-db", type=click.FloatRange(0, 60), default=32.0, show_default=True,
              help="Caller gain in dB before limiting and PCM conversion")
@click.option("--list-devices", is_flag=True, default=False, help="List ffmpeg capture/playback devices and exit")
@click.option("--policy", type=click.Path(exists=True, dir_okay=False), default=None, help="Screening policy JSON file")
@click.option("--caller", default=None, help="Caller wxid/name keys (comma-separated) for allowlist/human-only checks")
@click.option("--disclosure", default=None, help="Override the initial AI disclosure text")
@click.option("--tts-voice", default="", help="macOS say voice name (full name from `say -v '?'`)")
@click.option("--brain-cmd", default=None, help="External brain command: JSON on stdin, JSON {'reply','done'} or text on stdout")
@click.option(
    "--whisper-model",
    type=click.Path(dir_okay=False),
    default=None,
    help="Local ggml whisper model (recommended: ggml-large-v3-turbo-q5_0.bin)",
)
@click.option("--transcribe-cmd", default=None, help="Custom local STT command template receiving {wav}")
@click.option("--language", default="zh", show_default=True, help="Whisper language code or auto")
@click.option(
    "--whisper-prompt",
    default=None,
    help="Whisper initial prompt (default: simplified-Chinese call vocabulary hint)",
)
@click.option("--max-seconds", type=int, default=None, help="Seconds (policy value or 120 local / 240 live)")
@click.option("--idle-timeout", type=float, default=12.0, show_default=True, help="Stop after this many seconds of silence")
@click.option("--vad-rms", type=float, default=350.0, show_default=True, help="Speech energy threshold (RMS)")
@click.option("--wait/--no-wait", "wait_for_audio", default=False, show_default=True, help="Wait for a call. Silent mode may switch input and output while ringing. Answer manually.")
@click.option("--wait-timeout", type=float, default=120.0, show_default=True, help="Maximum seconds to wait for call audio")
@click.option("--switch-defaults/--no-switch-defaults", default=True, show_default=True, help="Switch default output (also input for silent and loopback) and restore on exit")
@click.option("--notify/--no-notify", default=True, show_default=True, help="Send a local desktop notification with the captured message")
@click.option("--log-transcript/--no-log-transcript", default=False, show_default=True, help="Include caller/assistant text in stderr logs")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def call_assistant_cmd(
    ctx: click.Context,
    agent_file: Optional[Path],
    save_transcript: bool,
    view: bool,
    engine: str,
    live_voice: str,
    capture_device: str,
    playback_device: Optional[str],
    route: str,
    mic_device: str,
    speaker_volume: float,
    capture_gain_db: float,
    list_devices: bool,
    policy: Optional[str],
    caller: Optional[str],
    disclosure: Optional[str],
    tts_voice: str,
    brain_cmd: Optional[str],
    whisper_model: Optional[str],
    transcribe_cmd: Optional[str],
    language: str,
    whisper_prompt: Optional[str],
    max_seconds: Optional[int],
    idle_timeout: float,
    vad_rms: float,
    wait_for_audio: bool,
    wait_timeout: float,
    switch_defaults: bool,
    notify: bool,
    log_transcript: bool,
    as_json: bool,
) -> None:
    """Answer manually. Pause other audio. Speaker mode is audible in the room."""
    import dataclasses

    from chatvault_mcp.db.multimodal_index import CommandTranscriber, WhisperCliTranscriber
    from chatvault_mcp.platform.notifier import send_notification
    from chatvault_mcp.voice.assistant import (
        DEFAULT_CALL_WHISPER_PROMPT,
        CommandBrain,
        ScriptedScreeningBrain,
        VirtualAudioCallBackend,
    )
    from chatvault_mcp.voice.audio import (
        DEFAULT_AUDIO_STATE_PATH,
        CAPTURE_SAMPLE_RATE,
        AudioDeviceError,
        EnergyVad,
        VirtualAudioSession,
        choose_playback_device,
        choose_speakers,
        recover_audio_route,
        list_capture_devices,
        list_playback_devices,
        resolve_device,
    )
    from chatvault_mcp.voice.screening import (
        DEFAULT_DISCLOSURE,
        ScreeningOutcome,
        ScreeningPolicy,
        VoiceCallScreener,
        decide_incoming_call,
    )

    if list_devices:
        try:
            captures = list_capture_devices()
            playbacks = list_playback_devices()
        except AudioDeviceError as exc:
            raise click.ClickException(str(exc)) from exc
        payload = {
            "schema": "wechat.core.call_audio_devices.v1",
            "capture": [{"index": d.index, "name": d.name} for d in captures],
            "playback": [{"index": d.index, "name": d.name} for d in playbacks],
        }
        if as_json:
            click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            click.echo("Capture devices (ffmpeg avfoundation):")
            for dev in captures:
                click.echo(f"  [{dev.index}] {dev.name}")
            click.echo("Playback devices (ffmpeg audiotoolbox):")
            for dev in playbacks:
                click.echo(f"  [{dev.index}] {dev.name}")
        return

    if sys.platform != "darwin":
        raise click.ClickException("call-assistant currently supports macOS virtual audio devices only")
    try:
        recover_audio_route(DEFAULT_AUDIO_STATE_PATH)
    except AudioDeviceError as exc:
        raise click.ClickException(str(exc)) from exc

    caller_keys = tuple(part.strip() for part in (caller or "").split(",") if part.strip())
    raw_policy = {}
    if policy:
        try:
            raw_policy = json.loads(Path(policy).read_text(encoding="utf-8"))
            active_policy = ScreeningPolicy.from_mapping(raw_policy)
        except (OSError, ValueError, TypeError) as exc:
            raise click.ClickException(f"Invalid policy file: {exc}") from exc
    else:
        active_policy = ScreeningPolicy(
            enabled=True,
            auto_answer=True,
            allowlist=caller_keys,
            disclosure=DEFAULT_DISCLOSURE,
            max_call_seconds=120,
        )
    from chatvault_mcp.voice.agent import AgentOptions

    live = engine == "openai-live"
    agent = AgentOptions()
    if agent_file is not None:
        if not live or ctx.get_parameter_source("agent_file") != click.core.ParameterSource.COMMANDLINE:
            raise click.UsageError("--agent requires explicit --engine openai-live and --agent FILE")
        try:
            agent = AgentOptions.read(agent_file)
        except OSError:
            raise click.ClickException("Cannot read the owner agent file. Check file ownership and permissions.") from None
        except ValueError as exc:
            raise click.UsageError(str(exc)) from None
        if agent.steering and not view:
            raise click.UsageError("Owner steering requires --view")
    if live:
        from chatvault_mcp.voice.live import GREETING, RATE, LiveBackend

        if route == "loopback":
            raise click.UsageError("--engine openai-live requires a monitored silent or speaker route")
        if ctx.get_parameter_source("engine") != click.core.ParameterSource.COMMANDLINE:
            raise click.UsageError("Streaming requires an explicit --engine openai-live")
        for option in ("tts_voice", "brain_cmd", "whisper_model", "transcribe_cmd",
                       "language", "whisper_prompt", "idle_timeout"):
            if ctx.get_parameter_source(option) == click.core.ParameterSource.COMMANDLINE:
                raise click.UsageError(f"--{option.replace('_', '-')} is only available with --engine local")
        if max_seconds is not None and max_seconds < 1:
            raise click.UsageError("--max-seconds must be positive")
        if "disclosure" not in raw_policy:
            active_policy = dataclasses.replace(active_policy, disclosure=GREETING)
        if "max_call_seconds" not in raw_policy:
            active_policy = dataclasses.replace(active_policy, max_call_seconds=240)
    elif ctx.get_parameter_source("live_voice") == click.core.ParameterSource.COMMANDLINE:
        raise click.UsageError("--live-voice requires --engine openai-live")
    if disclosure is not None:
        active_policy = dataclasses.replace(active_policy, disclosure=disclosure)
    if max_seconds is not None:
        active_policy = dataclasses.replace(active_policy, max_call_seconds=max_seconds)
    if not active_policy.enabled or not active_policy.auto_answer:
        raise click.ClickException("Policy must set enabled=true and auto_answer=true for the call assistant")
    if not active_policy.allow_any and not caller_keys:
        raise click.ClickException(
            "Pass --caller NAME[,NAME] for the allowlist checks, or use a policy JSON with allow_any=true explicitly."
        )

    if live or view or save_transcript:
        decision = decide_incoming_call(policy=active_policy, caller_keys=caller_keys)
        if decision.action != "auto_answer":
            raise click.ClickException(f"Call screening declined: {decision.reason}")

    try:
        captures = list_capture_devices()
        playbacks = list_playback_devices()
        capture_dev = resolve_device(capture_device, captures, kind="capture")
        if route == "silent":
            try:
                playback_dev = resolve_device(playback_device or "ChatVault Mic Feed", playbacks, kind="feed")
            except AudioDeviceError as exc:
                raise AudioDeviceError(f"{exc}. Install the silent driver or use --route speaker.") from exc
        elif playback_device:
            playback_dev = resolve_device(playback_device, playbacks, kind="playback")
        elif route == "speaker":
            playback_dev = choose_speakers(playbacks)
        else:
            playback_dev = choose_playback_device(capture_dev, playbacks)
        session = VirtualAudioSession(
            capture_device=capture_dev,
            playback_device=playback_dev,
            tts_voice=tts_voice,
            route=route,
            mic_device=mic_device,
            speaker_volume=speaker_volume,
            capture_gain_db=capture_gain_db,
            switch_defaults=switch_defaults,
            state_path=DEFAULT_AUDIO_STATE_PATH,
            sample_rate=RATE if live else CAPTURE_SAMPLE_RATE,
        )
    except AudioDeviceError as exc:
        raise click.ClickException(str(exc)) from exc

    def log(message: str) -> None:
        click.echo(message, err=True)

    if live:
        backend = LiveBackend(session, live_voice, log, log_transcript, agent=agent)
        if agent.public_facts:
            log(f"[agent] {len(agent.public_facts)} public facts will go to OpenAI and may be shared with any caller.")
        if agent.steering:
            log("[agent] Owner directions go to OpenAI and may be spoken. Keep the live viewer private.")
        if agent.follow_up:
            log("[agent] A caller message excerpt will be saved as a local follow-up.")
    else:
        prompt = DEFAULT_CALL_WHISPER_PROMPT if whisper_prompt is None else whisper_prompt
        transcriber = (
            CommandTranscriber(transcribe_cmd, runner=session.run_command)
            if transcribe_cmd and transcribe_cmd.strip()
            else WhisperCliTranscriber(
                model_path=whisper_model,
                language=language,
                prompt=prompt,
                runner=session.run_command,
            )
        )
        if not transcriber.available():
            hint = (
                "Set --whisper-model / CHATVAULT_WHISPER_MODEL to a ggml-*.bin file "
                "(or pass --transcribe-cmd)."
                if isinstance(transcriber, WhisperCliTranscriber)
                else ""
            )
            raise click.ClickException(f"Speech transcription unavailable: {transcriber.reason()} {hint}".strip())

        try:
            brain = CommandBrain(brain_cmd, runner=session.run_command) if brain_cmd else ScriptedScreeningBrain()
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc

        backend = VirtualAudioCallBackend(
            session=session,
            transcriber=transcriber,
            brain=brain,
            vad=EnergyVad(rms_threshold=vad_rms),
            wait_for_audio=wait_for_audio,
            wait_timeout_seconds=wait_timeout,
            vad_rms=vad_rms,
            idle_timeout_seconds=idle_timeout,
            logger=log,
            log_transcript=log_transcript,
        )
        screener = VoiceCallScreener(active_policy, notifier=lambda reason: log(f"[notify] {reason}"))
    log(
        f"[setup] route={route} capture={capture_dev.name}[{capture_dev.index}] "
        f"playback={playback_dev.name}[{playback_dev.index}]"
    )
    if route == "speaker":
        log("[setup] Answer manually with the built-in mic. Pause music. Replies are audible in the room.")
    runtime = _call_runtime_dir(_resolve_config_path(ctx, None)) if agent.follow_up or save_transcript else None
    conversation = None
    if save_transcript or view:
        from chatvault_mcp.voice.transcripts import Conversation

        directory = runtime / "call-transcripts" if save_transcript else None
        conversation = Conversation(engine, directory, steering=backend.steering if live else None,
                                    follow_up=agent.follow_up)
        backend.observer = conversation
        if view:
            conversation.open_view()
    previous_handlers = {}
    interrupted = False

    def stop_call(signum, frame):
        nonlocal interrupted
        # The live loop handles active calls. After it exits, finish restoring audio
        # and publishing any pending follow-up without interrupting a file write.
        if live and backend.finishing:
            interrupted = True
        else:
            raise KeyboardInterrupt

    outcome = None
    task = None
    task_error = False
    try:
        for sig in ((signal.SIGINT, signal.SIGTERM) if live else (signal.SIGTERM,)):
            try:
                previous_handlers[sig] = signal.signal(sig, stop_call)
            except (ValueError, OSError):
                pass
        if live:
            outcome = backend.run(
                active_policy.disclosure,
                max_seconds=min(active_policy.max_call_seconds, max_seconds or 3600),
                wait_timeout=wait_timeout if wait_for_audio else None,
                vad_rms=vad_rms,
            )
            if agent.follow_up and outcome.answered:
                from chatvault_mcp.voice.tasks import create_followup

                try:
                    task = create_followup(runtime / "call-tasks", backend.caller_utterances, backend.urgent)
                except (OSError, ValueError):
                    task_error = True
                    log("[agent] Cannot save the follow-up. Check local storage permissions.")
        else:
            outcome = screener.screen_incoming_call(backend, caller_keys=caller_keys)
    except KeyboardInterrupt:
        log("[interrupted] stopping call assistant")
        outcome = ScreeningOutcome(action="interrupted", reason="keyboard_interrupt")
    finally:
        try:
            try:
                session.close()
            finally:
                if conversation:
                    if agent.follow_up:
                        conversation.follow_up = "failed" if task_error else "saved" if task else "empty"
                    conversation.close()
        finally:
            for sig, handler in previous_handlers.items():
                signal.signal(sig, handler)
    if interrupted:
        outcome.action = "interrupted"
        if not outcome.error:
            outcome.reason = "interrupted"

    for warning in session.warnings:
        log(f"[audio] {warning}")
    notification_outcome = ""
    if outcome.answered and notify:
        subtitle = ",".join(caller_keys[:1]) if caller_keys else ""
        try:
            notification_outcome = send_notification(
                title="Call follow-up saved" if task else "Call assistant",
                subtitle=subtitle,
                message=(backend.summary_text or "No speech captured")[:220],
            )
        except Exception:
            notification_outcome = "notify_error"
        if notification_outcome in ("notify_error", "notify_unsupported"):
            log("[notify] Desktop notification unavailable or failed.")

    payload = {
        "schema": "wechat.core.call_assistant.v1",
        "route": route,
        "capture_device": {"index": capture_dev.index, "name": capture_dev.name},
        "playback_device": {"index": playback_dev.index, "name": playback_dev.name},
        "caller_keys": list(caller_keys),
        "outcome": outcome.to_dict(),
        "summary": backend.summary_text,
        "urgent": backend.urgent,
        "metrics": backend.metrics,
        "recognition": {
            "caller_utterances": backend.caller_utterances,
            "transcript": backend.transcript,
        },
        "transcript": backend.transcript,
        "caller_utterances": backend.caller_utterances,
        "assistant_replies": backend.assistant_replies,
        "session_warnings": session.warnings,
        "notification": notification_outcome,
    }
    if task:
        payload["follow_up_id"] = task["id"]
        if not as_json:
            click.echo(f"Saved follow-up: {task['id']} (review with chatvault-mcp calls --tasks)")
    elif task_error:
        payload["follow_up_error"] = "save_failed"
    if conversation and conversation.save_error:
        payload["transcript_error"] = conversation.save_error
        log("[transcript] Save failed. A partial transcript may remain on this Mac.")
    elif conversation and conversation.id:
        payload["transcript_id"] = conversation.id
        if not as_json:
            click.echo(f"Saved transcript: {conversation.id}")
    if live:
        result = backend.result()
        payload.update(result)
        payload["outcome"].update(result)
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if live:
            click.echo(f"openai-live voice={live_voice} duration={backend.duration:.2f}s "
                       f"estimated cost USD {result['estimated_cost_usd']:.4f}")
        click.echo(
            f"Call assistant finished: action={outcome.action} answered={outcome.answered} "
            f"reason={outcome.reason} utterances={len(backend.caller_utterances)}"
        )
        if outcome.error and not live:
            click.echo(f"Call assistant error: {outcome.error}", err=True)
    if outcome.action != "auto_answer" or outcome.error:
        ctx.exit(1)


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

    from chatvault_mcp.db.embeddings import build_embedding_client
    from chatvault_mcp.db.favorites import FavoritesReader
    from chatvault_mcp.db.media import MediaManager
    from chatvault_mcp.db.multimodal_index import MultimodalIndex, select_ocr_backend
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import SessionMetaIndex, scoped_index_stats

    cfg, data_dir, reader = _load_reader_context(ctx, db_dir)
    ctx.call_on_close(reader.close)
    policy = PrivacyPolicy.from_env_and_config(cfg)
    idx = MultimodalIndex(data_dir)

    def index_stats():
        return scoped_index_stats(
            policy,
            idx,
            SessionMetaIndex.build(reader, policy=policy),
            reader,
        )

    if stats_only:
        summary = {"stats": index_stats()}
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
        with tempfile.TemporaryDirectory(prefix="chatvault-mcp-idx-") as tmp_dir:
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

    if not policy.is_empty:
        report = {"note": "Raw processing counts omitted under active privacy policy."}
    report["stats"] = index_stats()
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
    from chatvault_mcp.db.embeddings import build_embedding_client
    from chatvault_mcp.db.favorites import FavoritesReader
    from chatvault_mcp.db.multimodal_index import MultimodalIndex
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import (
        excluded_search_sessions,
        filter_transform_paged_items,
        PrivacyMetadataError,
        SessionMetaIndex,
        is_session_excluded,
        is_target_excluded,
        query_visible_favorites,
        resolve_meta_matches_by_name,
        search_scoped_index,
    )

    since_ts = _parse_timestamp_arg(since, name="since")
    until_ts = _parse_timestamp_arg(until, name="until")

    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        policy = PrivacyPolicy.from_env_and_config(cfg)
        meta_index = SessionMetaIndex.empty()
        target_session = session
        if not policy.is_empty:
            try:
                meta_index = SessionMetaIndex.build(
                    reader, include_chats=True, policy=policy
                )
            except PrivacyMetadataError as exc:
                raise _privacy_metadata_click_exception(exc) from exc
            if session:
                sess_arg = str(session).strip()
                matched_entries = resolve_meta_matches_by_name(sess_arg, meta_index)
                for entry in matched_entries:
                    if is_session_excluded(
                        policy, str(entry.get("username") or ""), meta_index
                    ):
                        raise click.ClickException(
                            "Session is excluded by privacy policy (pass --include-hidden to override)."
                        )
                if not matched_entries and (
                    is_session_excluded(
                        policy, sess_arg, meta_index, extra_display=sess_arg, is_group=False
                    )
                    or is_session_excluded(
                        policy, sess_arg, meta_index, extra_display=sess_arg, is_group=True
                    )
                ):
                    raise click.ClickException(
                        "Session is excluded by privacy policy (pass --include-hidden to override)."
                    )
                if matched_entries:
                    target_session = str(matched_entries[0].get("username") or sess_arg)
                else:
                    target_session = sess_arg

        idx = MultimodalIndex(data_dir)
        fav_reader = FavoritesReader(data_dir, reader=reader)

        if not policy.is_empty and sender and is_target_excluded(
            policy, sender, meta_index, is_group=False
        ):
            chat_hits = []
        elif index_only:
            chat_hits = []
        else:
            search_kw: dict[str, Any] = {"session": target_session}
            if since_ts is not None:
                search_kw["since_time"] = since_ts
            if until_ts is not None:
                search_kw["until_time"] = until_ts
            if sender:
                search_kw["sender"] = sender
            if compact:
                search_kw["compact"] = True
            if not policy.is_empty and target_session is None:
                excluded_sessions = excluded_search_sessions(policy, meta_index)
                if excluded_sessions:
                    search_kw["excluded_sessions"] = excluded_sessions
            if policy.is_empty:
                chat_hits = reader.search_messages(query, limit=limit, **search_kw)[:max(0, limit)]
            else:
                chat_hits = filter_transform_paged_items(
                    lambda lim, off: reader.search_messages(query, limit=lim, offset=off, **search_kw),
                    lambda msg: policy.filter_message(
                        msg, meta_index.meta_map, _name_index=meta_index.name_index, query=query
                    ),
                    limit=limit, offset=0,
                ).items[:max(0, limit)]

        eff_mode = "hybrid" if (semantic and mode == "lexical") else mode
        idx_mode_info: dict[str, Any] = {"mode": eff_mode}
        embed_client = None
        if eff_mode != "lexical":
            try:
                embed_client = build_embedding_client(
                    cfg,
                    url=embed_url,
                    model=embed_model,
                    allow_default=bool(semantic or embed_url or embed_model),
                )
            except ValueError as exc:
                raise click.ClickException(str(exc)) from exc
        if not policy.is_empty:
            _, vis_favs = (
                query_visible_favorites(
                    policy, fav_reader, meta_index, query=query, include_placeholders=False
                )
                if (not kind or kind == "favorite") and fav_reader.available()
                else (False, [])
            )
            if target_session:
                vis_favs = [
                    f for f in vis_favs if target_session in (f.get("chat"), f.get("from_user"))
                ]
            idx_res = search_scoped_index(
                policy,
                idx,
                fav_reader,
                meta_index,
                query,
                reader=reader,
                mode=eff_mode,
                kind=kind,
                session=target_session,
                limit=limit,
                offset=0,
                embed_client=embed_client,
                visible_favorites=vis_favs,
            )
            idx_hits = list(idx_res.get("results") or [])[:limit]
            fav_hits = vis_favs[:limit]
        else:
            from chatvault_mcp.db.favorites import strip_internal_favorite_fields

            idx_res = (
                idx.search(query, kind=kind, session=target_session, limit=limit)
                if eff_mode == "lexical"
                else idx.search_hybrid(
                    query,
                    client=embed_client,
                    mode=eff_mode,
                    kind=kind,
                    session=target_session,
                    limit=limit,
                )
            )
            raw_favs = (
                fav_reader.search_favorites(query, limit=limit).get("favorites", [])
                if (not kind or kind == "favorite") and fav_reader.available()
                else []
            )
            idx_hits = list(idx_res.get("results") or [])[:limit]
            fav_hits = [
                strip_internal_favorite_fields(fav) if isinstance(fav, dict) else fav
                for fav in raw_favs[:limit]
            ]
        if eff_mode != "lexical":
            idx_mode_info = {
                "mode": idx_res.get("mode", eff_mode),
                "requested_mode": idx_res.get("requested_mode", eff_mode),
            }
            if idx_res.get("fallback_reason"):
                idx_mode_info["fallback_reason"] = idx_res["fallback_reason"]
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
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import resolve_visible_session

    cfg, _, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        res = resolve_visible_session(reader, PrivacyPolicy.from_env_and_config(cfg), query, limit)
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
@click.option("--include-recalls/--no-include-recalls", default=True, show_default=True, help="Restore archived recalled messages in-place")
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
    include_recalls: bool,
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Fetch chronological messages immediately before and after an anchor."""
    from chatvault_mcp.db.timeline import TimelineReader
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.watcher.recall import _safe_int
    from chatvault_mcp.watcher.recall_merge import load_recalls_readonly, merge_recalls_inline

    if server_id is None and around_time is None:
        raise click.UsageError("Provide either --server-id or --around-time.")
    around_ts = _parse_timestamp_arg(around_time, name="around-time")

    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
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
        if include_recalls:
            recall_path = _resolve_cli_recall_archive_path(cfg, data_dir, db_dir=db_dir)
            ts_vals = [
                _safe_int(m.get("create_time") or m.get("ts"), 0)
                for m in msgs
                if _safe_int(m.get("create_time") or m.get("ts"), 0) > 0
            ]
            ctx_bounds = (
                (min(ts_vals), max(ts_vals))
                if ts_vals
                else ((around_ts, around_ts) if around_ts is not None else None)
            )
            if ctx_bounds is not None:
                recalls = load_recalls_readonly(
                    recall_path,
                    session=target_session,
                    since_time=ctx_bounds[0],
                    until_time=ctx_bounds[1],
                )
                if recalls:
                    msgs = merge_recalls_inline(
                        msgs,
                        recalls,
                        session=target_session,
                        order="asc",
                        compact=not raw,
                        window_bounds=ctx_bounds,
                        filter_message_fn=(
                            None
                            if policy.is_empty
                            else lambda m: policy.filter_message(m, session=target_session, session_meta_map=meta_map)
                        ),
                        reader=reader,
                    )
                    if msgs and not res.get("found") and around_ts is not None:
                        res["found"] = True
        if not policy.is_empty and msgs:
            msgs = policy.filter_messages(msgs, session=target_session, session_meta_map=meta_map)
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
        if anchor_index is not None:
            res["before_count"] = anchor_index
            res["after_count"] = len(msgs) - anchor_index - 1
        elif not policy.is_empty:
            res["before_count"] = 0
            res["after_count"] = 0
            res["anchor_server_id"] = server_id
            res["found"] = server_id is None and bool(msgs)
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
    from chatvault_mcp.doctor import format_doctor_report, run_doctor
    from chatvault_mcp.privacy import redact_data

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
    import shlex

    from chatvault_mcp.demo import clean_demo_workspace, create_demo_workspace, default_demo_dir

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

    def quote(path: Path) -> str:
        if sys.platform == "win32":
            return "'" + str(path).replace("'", "''") + "'"  # PowerShell
        return shlex.quote(str(path))

    demo_args = f"--demo --demo-dir {quote(ws.root_dir)}" if demo_dir else "--demo"
    click.secho(f"Demo sandbox ready -> {ws.root_dir}", fg="green")
    click.echo(f"  Sessions: {', '.join(ws.sessions)}")
    click.echo(
        f"  Decrypted: {ws.decrypted_dir}\n"
        f"  Try CLI:   chatvault-mcp dossier wxid_alice --db-dir {quote(ws.decrypted_dir)}\n"
        f"             chatvault-mcp find Coffee --db-dir {quote(ws.decrypted_dir)}\n"
        f"  Try MCP:   chatvault-mcp mcp {demo_args} --core-only\n"
        f"  Client:    chatvault-mcp setup --client claude-desktop {demo_args} --print"
    )


class _SetupCommand(click.Command):
    """Keep `setup --write --json` machine-readable even for Click validation errors."""

    @staticmethod
    def _json_error(exc: click.ClickException) -> None:
        from chatvault_mcp.privacy import redact_sensitive

        click.echo(json.dumps({
            "schema": "wechat.core.error.v1", "ok": False, "error": redact_sensitive(exc.format_message()),
        }, ensure_ascii=False))
        raise click.exceptions.Exit(exc.exit_code) from exc

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        json_write = "--write" in args and "--json" in args
        try:
            return super().parse_args(ctx, args)
        except click.ClickException as exc:
            if json_write:
                self._json_error(exc)
            raise

    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except click.ClickException as exc:
            if ctx.params.get("do_write") and ctx.params.get("as_json"):
                self._json_error(exc)
            raise


@main.command("setup", cls=_SetupCommand)
@click.option(
    "--client",
    type=click.Choice(["claude-desktop", "cursor", "claude-code", "codex", "antigravity", "windsurf", "openclaw"]),
    default=None,
    help="Target MCP client to generate or write config for",
)
@click.option(
    "--transport",
    type=click.Choice(["stdio", "streamable-http"]),
    default=None,
    show_default="stdio",
    help="MCP transport for generated client config snippets",
)
@click.option(
    "--http-url",
    default=None,
    help="Streamable HTTP endpoint URL when --transport streamable-http is used",
)
@click.option("--demo", is_flag=True, default=False, help="Configure the isolated synthetic demo server (`--demo`)")
@click.option("--demo-dir", type=click.Path(), default=None, help="Optional custom demo directory when --demo is set")
@click.option("--core-only/--no-core-only", default=None, help="Omit legacy tool aliases; keep existing setting if omitted")
@click.option(
    "--toolsets",
    default=None,
    help="Optional comma-separated --toolsets preset/groups to include in generated client config (e.g. minimal, triage, read,search)",
)
@click.option(
    "--read-only/--no-read-only",
    default=None,
    help=_MCP_READ_ONLY_HELP + " Keep the current setting if omitted.",
)
@click.option("--print", "print_only", is_flag=True, default=False, help="Print only the raw client config snippet (pipe-friendly)")
@click.option(
    "--write", "do_write", is_flag=True, default=False,
    help="Add or update ChatVault in a JSON config with a backup. For Codex and Claude Code use --print.",
)
@click.option("--replace", is_flag=True, help="Allow --write to replace another server or relax existing restrictions")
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
@click.option("--config", "-c", "config_file", type=click.Path(dir_okay=False), default=None, help="ChatVault config used by setup and the generated non-demo stdio server")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def setup_cmd(
    ctx: click.Context,
    client: Optional[str],
    transport: Optional[str],
    http_url: Optional[str],
    demo: bool,
    demo_dir: Optional[str],
    core_only: Optional[bool],
    toolsets: Optional[str],
    read_only: Optional[bool],
    print_only: bool,
    do_write: bool,
    replace: bool,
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
    from chatvault_mcp.bridge_client import validate_outbound_url
    from chatvault_mcp.doctor import run_doctor
    from chatvault_mcp.mcp.metadata import parse_toolsets
    from chatvault_mcp.privacy import redact_data, redact_sensitive
    from chatvault_mcp.setup_wizard import (
        ClientConfigConflict,
        SUPPORTED_CLIENTS,
        build_client_snippet,
        build_onboarding_steps,
        detect_installed_clients,
        recommend_onboarding_path,
        storage_hints,
        verify_setup_query,
        write_client_config,
        write_outbound_config,
    )

    if toolsets is not None:
        try:
            parse_toolsets(toolsets)
        except ValueError as exc:
            raise click.BadParameter(str(exc), param_hint="'--toolsets'") from exc

    resolved_cfg = _resolve_config_path(ctx, config_file)

    if demo_dir and not demo:
        raise click.UsageError("`--demo-dir` requires `--demo`.")
    if demo and configure_outbound:
        raise click.UsageError("`--demo` cannot configure a live outbound bridge. Omit `--outbound`.")
    if do_verify and (do_write or print_only or configure_outbound):
        raise click.UsageError("Run read-only `--verify` separately from `--write`, `--print` or `--outbound`.")
    if do_write and not client:
        raise click.UsageError("Specify `--client` when using `--write`.")
    if replace and (not do_write or interactive):
        raise click.UsageError("Use `--replace` only with non-interactive `--write`.")
    if print_only and not client:
        raise click.UsageError("Specify `--client` when using `--print`.")
    if interactive and (as_json or print_only):
        raise click.UsageError("`--interactive` cannot be combined with `--json` or `--print`.")

    client_options: dict[str, Any] = dict(
        config_file=resolved_cfg, demo=demo, demo_dir=demo_dir, core_only=core_only,
        toolsets=toolsets, read_only=read_only, transport=transport, http_url=http_url,
    )

    def save_client(name: str, snippet: Optional[str] = None) -> Optional[dict[str, Any]]:
        approved = None
        try:
            while True:
                try:
                    return write_client_config(
                        name, config_path=Path(config_path) if config_path else None,
                        replace=replace, approved=approved, **client_options,
                    )
                except ClientConfigConflict as conflict:
                    if not interactive:
                        raise
                    # Do not hold the file lock while the user reviews the change.
                    click.echo(conflict.diff)
                    if not click.confirm("Replace this server and save a backup?", default=False):
                        if conflict.losses:
                            click.echo("No changes made. Existing restrictions and options preserved.")
                        else:
                            click.echo("No changes made. Merge this snippet manually:")
                            click.echo(snippet)
                        return None
                    approved = conflict
        except (FileExistsError, TimeoutError) as exc:
            raise click.ClickException(
                f"Cannot update {name} config: another write is in progress or the file changed. "
                "Review the current config and retry."
            ) from exc
        except OSError as exc:
            reason = exc.strerror or str(exc) or type(exc).__name__
            raise click.ClickException(
                f"Cannot update {name} config: {redact_sensitive(reason)}. "
                "Check file and directory permissions, choose a writable `--config-path`, "
                "or use `--print` to merge manually."
            ) from exc
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc

    def show_changes(result: dict[str, Any]) -> None:
        if result["changed_fields"]:
            click.echo(f"Changed fields: {', '.join(result['changed_fields'])}")
            if result["removed_restrictions_or_options"]:
                click.echo(f"Removed restrictions or options: {', '.join(result['removed_restrictions_or_options'])}")
        else:
            click.echo("Already configured. No changes made.")
        if result.get("backup_path"):
            click.echo(f"Backup saved: {result['backup_path']}")

    if interactive or do_verify or not (client or configure_outbound):
        if demo:
            demo_check = verify_setup_query(demo=True, demo_dir=demo_dir)
            report = {
                "schema": "wechat.core.doctor.v1", "version": __version__,
                "overall": "ok" if demo_check["ok"] else "warn",
                "counts": {"ok": 0, "warn": 0, "fail": 0, "info": 0},
                "checks": [], "skipped": True,
            }
            rec = {
                "wechat_version": None, "wechat_series": None,
                "key_strategy": "demo", "key_reason": None, "key_commands": [],
                "outbound_strategy": "disabled", "outbound_reason": None, "outbound_commands": [],
                "ready_for_query": demo_check["ok"],
            }
        else:
            report = run_doctor(config_file=resolved_cfg)
            rec = recommend_onboarding_path(report)

    if interactive:
        by_id = {c.get("id"): c for c in report.get("checks", [])}
        click.secho("chatvault-mcp interactive setup wizard", fg="cyan", bold=True)
        click.echo("=" * 60)
        if demo:
            click.echo("Demo: synthetic data only. No desktop login or outbound setup required.")
        else:
            click.echo(f"WeChat version : {rec['wechat_version'] or 'not detected'} (series: {rec['wechat_series']})")
            click.echo(f"Key path       : {rec['key_strategy']} — {rec['key_reason']}")
            click.echo(f"Outbound path  : {rec['outbound_strategy']} — {rec['outbound_reason']}")
            if not rec["ready_for_query"]:
                for hint in storage_hints(report):
                    click.echo(f"    {hint}")
                click.echo("    Try synthetic data: `chatvault-mcp demo`, then `chatvault-mcp setup --demo -i`.")

        fda_status = by_id.get("full_disk_access", {}).get("status")
        keys_status = by_id.get("keys_file", {}).get("status")
        snaps_status = by_id.get("decrypted_snapshots", {}).get("status")

        if fda_status == "fail" and rec["key_strategy"] != "forward_zip":
            if not click.confirm("Continue through onboarding checklist?", default=True):
                raise click.Abort()

        if keys_status in ("fail", "warn"):
            click.echo("\nDatabase keys missing or not verified. Recommended next steps:")
            for cmd in rec["key_commands"]:
                click.echo(f"    $ {cmd}")
        elif snaps_status in ("fail", "warn"):
            click.echo("\nEncryption keys exist, but decrypted snapshots need a sync.")
            if click.confirm("Run `chatvault-mcp sync` now?", default=True):
                ctx.invoke(sync, force=False, refresh=False, db_dir=None, keys=None, output=None, config=resolved_cfg)

        click.echo("\nRead-only query verification...")
        v_res = demo_check if demo else verify_setup_query(config_file=resolved_cfg)
        if v_res.get("ok"):
            click.secho(
                f"    OK — source={v_res['source']}, sessions_found={v_res['sessions_found']}",
                fg="green",
            )
        else:
            click.secho(f"    Not ready ({v_res.get('error')})", fg="yellow")

        clients = detect_installed_clients()
        detected_names = [c["client"] for c in clients if c["installed"]]
        default_client = client or (detected_names[0] if detected_names else "claude-desktop")
        chosen_client = click.prompt(
            "\nChoose MCP client to configure (or 'skip')",
            type=click.Choice([*SUPPORTED_CLIENTS, "skip"]),
            default=default_client,
        )
        if chosen_client != "skip":
            if core_only is None:
                client_options["core_only"] = click.confirm("Enable `--core-only` (omit legacy aliases)?", default=True)
            try:
                snip = build_client_snippet(chosen_client, **client_options)
            except ValueError as exc:
                raise click.ClickException(str(exc)) from exc
            if snip["writable"] and click.confirm(
                f"Write config to {config_path or snip['config_path']} (backs up changes)?", default=True
            ):
                res = save_client(chosen_client, snip["snippet"])
                if res is not None:
                    show_changes(res)
                    click.secho(f"    Configured {res['config_path']}. Restart your MCP client.", fg="green")
            else:
                click.echo(snip["snippet"])

        if not demo and click.confirm(
            "\nConfigure optional localhost outbound bridge (`config.json`, allowlist enabled)?",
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
                    "      ILINK_TOKEN_FILE=~/.config/chatvault-mcp/ilink-token.json python3 src/ilink.py qr-login --open\n"
                    "      BRIDGE_TRANSPORT=ilink ILINK_TOKEN_FILE=~/.config/chatvault-mcp/ilink-token.json python3 src/bridge.py"
                )
        return

    if do_verify:
        verify_res = demo_check if demo else verify_setup_query(config_file=resolved_cfg)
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
            if not demo:
                click.echo("Run `chatvault-mcp setup --interactive` for next steps or `chatvault-mcp demo` to try synthetic data.", err=True)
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
                    "  ILINK_TOKEN_FILE=~/.config/chatvault-mcp/ilink-token.json python3 src/ilink.py qr-login --open\n"
                    "  BRIDGE_TRANSPORT=ilink ILINK_TOKEN_FILE=~/.config/chatvault-mcp/ilink-token.json python3 src/bridge.py\n"
                    "  chatvault-mcp send-queue bridge-status"
                )
            return

    if client:
        if do_write:
            res = save_client(client)
            assert res is not None  # Only an interactive user can decline replacement.
            if outbound_res is not None:
                res["outbound"] = outbound_res
            if print_only:
                # Print the merged launch options, never the user's existing env block.
                servers = {res["server_name"]: res["entry"]}
                snippet = {"mcp": {"servers": servers}} if client == "openclaw" else {"mcpServers": servers}
                click.echo(json.dumps(snippet, ensure_ascii=False, indent=2))
                return
            if as_json:
                click.echo(json.dumps(res, ensure_ascii=False, indent=2))
                return
            click.secho(f"Configured `{res['server_name']}` in {res['config_path']}", fg="green")
            show_changes(res)
            if outbound_res is not None:
                click.secho(f"Saved outbound settings -> {outbound_res['config_path']}", fg="green")
            click.echo("Restart your MCP client to load the server.")
            return

        try:
            snip = build_client_snippet(client, **client_options)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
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

    clients = detect_installed_clients()
    if demo:
        steps = [demo_check["error"]] if not demo_check["ok"] else []
        steps.append("Connect the synthetic server with `chatvault-mcp setup --demo --interactive`.")
    else:
        steps = build_onboarding_steps(report)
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

    click.echo(f"chatvault-mcp setup — environment status: {str(payload['overall']).upper()}")
    if not demo:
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
    if demo:
        click.echo("  chatvault-mcp setup --demo --verify")
        click.echo("  chatvault-mcp setup --client claude-desktop --demo --write")
        return
    click.echo("  chatvault-mcp setup --interactive")
    click.echo("  chatvault-mcp setup --verify")
    click.echo("  chatvault-mcp setup --outbound --outbound-mode ilink")
    click.echo("  chatvault-mcp setup --client claude-desktop --core-only --write")
    click.echo("  chatvault-mcp setup --client claude-desktop --demo --write")
    click.echo("  chatvault-mcp setup --client codex --print")


# ---------------------------------------------------------------------------
# W2: Forward-ZIP importer, interactive reports, and private exporters
# ---------------------------------------------------------------------------


def _build_cli_meta_map(reader: Any, tl: Any) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Collect session metadata keyed by username and Msg_<md5> table."""
    from chatvault_mcp.db.shards import md5_table
    from chatvault_mcp.db.timeline import load_contact_tags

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
    from chatvault_mcp.privacy_scope import SessionMetaIndex

    if not include_hidden and not policy.is_empty:
        # Fail closed before reading sessions if contact/tag metadata cannot be loaded.
        privacy_meta = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
    else:
        privacy_meta = None
    all_sessions, meta_map = _build_cli_meta_map(reader, tl)
    if privacy_meta is not None:
        for k, v in privacy_meta.meta_map.items():
            meta_map[k] = dict(v)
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
    include_recalls: bool = True,
    max_content_bytes: Optional[int] = None,
) -> tuple[Optional[Config], Path, list[dict[str, Any]], dict[str, Any], Any, dict[str, dict[str, Any]]]:
    """Load DB context, enforce PrivacyPolicy, and fetch bounded messages cleanly."""
    import sqlite3
    import time

    from chatvault_mcp.db.decompress import MAX_CONTENT_BYTES
    from chatvault_mcp.db.timeline import TimelineReader
    from chatvault_mcp.privacy import redact_message
    from chatvault_mcp.privacy_scope import PolicyProvider
    from chatvault_mcp.watcher.recall_merge import load_recalls_readonly, merge_recalls_inline

    eff_content_bytes = MAX_CONTENT_BYTES if max_content_bytes is None else max_content_bytes

    if limit < 1:
        raise click.ClickException("Invalid --limit: must be >= 1.")
    if days < 0:
        raise click.ClickException("Invalid --days: must be >= 0.")

    eff_limit = min(int(limit), 5000)
    eff_since = since_ts if since_ts is not None else (int(time.time()) - days * 86400 if days > 0 else 0)
    order = "asc" if (since_ts is not None and days == 0) else "desc"

    resolved_cfg_path = _resolve_config_path(ctx, config)
    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    policy_provider = PolicyProvider(cfg, config_path=resolved_cfg_path)
    policy = policy_provider.get()
    privacy_bypassed = bool(include_hidden and not policy.is_empty)

    try:
        tl = TimelineReader(reader, privacy_policy=policy)
        target_uname, target_display, target_is_group, meta_map = _resolve_cli_session_target(
            reader, tl, session, policy, include_hidden
        )

        recalls = []
        if include_recalls:
            recall_path = _resolve_cli_recall_archive_path(cfg, data_dir, db_dir=db_dir)
            recalls = load_recalls_readonly(
                recall_path,
                session=target_uname,
                since_time=max(0, eff_since) or None,
                until_time=until_ts,
            )

        defer_redact = bool(redact and recalls)
        collected: list[dict[str, Any]] = []
        cursor: Optional[str] = None
        excluded_count = 0
        has_more = False
        while len(collected) < eff_limit:
            batch_limit = min(1000, eff_limit - len(collected))
            if not include_hidden:
                policy = policy_provider.get()
                tl.privacy_policy = policy
            res = tl.query_timeline(
                since=max(0, eff_since),
                until=until_ts,
                limit=batch_limit,
                cursor=cursor,
                order=order,
                redact=(False if defer_redact else redact),
                include_hidden=include_hidden,
                session=target_uname,
                max_content_bytes=eff_content_bytes,
            )
            batch = list(res.get("messages") or [])
            res_meta = res.get("meta") or {}
            excluded_count = int(res_meta.get("excluded_count") or excluded_count)
            collected.extend(batch)
            has_more = bool(res.get("has_more"))
            cursor = res.get("next_cursor")
            if not has_more or not cursor or not batch:
                break

        if order == "desc":
            collected.reverse()

        if recalls:
            collected = merge_recalls_inline(
                collected,
                recalls,
                session=target_uname,
                order="asc",
                compact=False,
                since_time=max(0, eff_since) or None,
                until_time=until_ts,
                filter_message_fn=(
                    None
                    if (include_hidden or policy.is_empty)
                    else lambda m: policy.filter_message(m, session=target_uname, session_meta_map=meta_map)
                ),
                reader=reader,
            )
            for msg in collected:
                if not msg.get("session_display_name") and msg.get("session"):
                    sess_id = str(msg["session"])
                    s_meta = meta_map.get(sess_id) or {}
                    disp = str(s_meta.get("display_name") or "")
                    if not disp and target_uname and sess_id == target_uname and target_display:
                        disp = str(target_display)
                    if not disp and hasattr(reader, "sender"):
                        disp = str(reader.sender.resolve_display_name(sess_id) or "")
                    msg["session_display_name"] = disp or sess_id
            if len(collected) > eff_limit:
                collected = collected[-eff_limit:] if order == "desc" else collected[:eff_limit]
                has_more = True
    except click.ClickException:
        raise
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        from chatvault_mcp.privacy_scope import PrivacyMetadataError

        if isinstance(exc, PrivacyMetadataError):
            raise _privacy_metadata_click_exception(exc) from exc
        from chatvault_mcp.mcp.errors import redact_sensitive

        raise click.ClickException(redact_sensitive(str(exc) or type(exc).__name__)) from exc
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if not include_hidden:
        policy = policy_provider.get()
        if not policy.is_empty:
            collected = policy.filter_messages(collected, session_meta_map=meta_map)

    if defer_redact:
        collected = [redact_message(m)[0] for m in collected]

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
    from chatvault_mcp.mcp.errors import redact_sensitive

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
    from chatvault_mcp.mcp.errors import redact_sensitive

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
    from chatvault_mcp.reports.evidence import EvidenceValidator

    validator = EvidenceValidator(messages, self_wxid=self_wxid or None)
    if claims_file:
        cf_path = Path(claims_file).expanduser()
        try:
            with open_private_input(cf_path, mode="r") as fh:
                raw_obj = json.load(fh)
        except (OSError, ValueError) as exc:
            from chatvault_mcp.mcp.errors import redact_sensitive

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
    from chatvault_mcp.importers.forward_zip import ZipImportError, import_forward_zip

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
@click.option("--include-recalls/--no-include-recalls", default=True, show_default=True, help="Restore archived recalled messages in-place")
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
    include_recalls: bool,
    claims_file: Optional[str],
    validate_evidence: bool,
    as_json: bool,
) -> None:
    """Build an offline interactive daily digest HTML or JSON report."""
    import time

    from chatvault_mcp.reports.html_reports import _fmt_ts_utc, _parse_ts, _safe_dt_utc, render_daily_digest_html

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
        include_recalls=include_recalls,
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

    from chatvault_mcp.db.favorites import FavoritesReader
    from chatvault_mcp.db.timeline import TimelineReader
    from chatvault_mcp.privacy import redact_message, redact_text
    from chatvault_mcp.privacy_scope import PolicyProvider, SessionMetaIndex, filter_favorite
    from chatvault_mcp.reports.html_reports import render_favorites_html

    if limit < 1:
        raise click.ClickException("Invalid --limit: must be >= 1.")
    if days < 0:
        raise click.ClickException("Invalid --days: must be >= 0.")

    eff_limit = min(int(limit), 2000)
    cutoff_ts = (int(time.time()) - days * 86400) if days > 0 else 0
    resolved_cfg_path = _resolve_config_path(ctx, config)
    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    policy_provider = PolicyProvider(cfg, config_path=resolved_cfg_path)
    policy = policy_provider.get()
    privacy_bypassed = bool(include_hidden and not policy.is_empty)

    try:
        tl = TimelineReader(reader, privacy_policy=policy)
        target_uname, _, _, meta_map = _resolve_cli_session_target(
            reader, tl, session, policy, include_hidden
        )
        cached_meta_index: Optional[SessionMetaIndex] = (
            SessionMetaIndex(meta_map, name_index=policy.build_name_meta_index(meta_map))
            if (not include_hidden and not policy.is_empty)
            else None
        )
        fav_reader = FavoritesReader(data_dir, reader=reader)
        available = fav_reader.available()

        kept: list[dict[str, Any]] = []
        if available:
            resolved_type = (
                fav_reader._resolve_type_filter(fav_type)
                if fav_type is not None and fav_type != ""
                else None
            )
            tag_needle = (tag or "").strip().lower()
            if fav_type is not None and fav_type != "" and resolved_type is None:
                all_rows: list[dict[str, Any]] = []
            else:
                _, all_rows = fav_reader.query_all(since=cutoff_ts or None)
            for fav in all_rows:
                if query.strip() and not FavoritesReader.matches_query(fav, query):
                    continue
                if not include_hidden:
                    cur_policy = policy_provider.get()
                    if not cur_policy.is_empty:
                        if cached_meta_index is None:
                            cached_meta_index = SessionMetaIndex(
                                meta_map,
                                name_index=cur_policy.build_name_meta_index(meta_map),
                            )
                        filtered_fav = filter_favorite(
                            cur_policy, fav, cached_meta_index, query=query
                        )
                        if filtered_fav is None:
                            continue
                        fav = filtered_fav
                is_ph = bool(fav.get("redacted"))
                if resolved_type is not None and fav.get("type") != resolved_type:
                    continue
                if tag_needle and (
                    is_ph or not any(tag_needle in str(t).lower() for t in (fav.get("tags") or ()))
                ):
                    continue
                if query.strip() and not FavoritesReader.matches_query(fav, query):
                    continue
                if target_uname and target_uname not in (
                    str(fav.get("chat") or ""),
                    str(fav.get("from_user") or ""),
                ):
                    continue
                item_ts = int(fav.get("update_time") or fav.get("create_time") or 0)
                if cutoff_ts > 0 and item_ts > 0 and item_ts < cutoff_ts:
                    continue
                from chatvault_mcp.db.favorites import strip_internal_favorite_fields

                clean_fav = strip_internal_favorite_fields(dict(fav))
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
    except click.ClickException:
        raise
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        from chatvault_mcp.privacy_scope import PrivacyMetadataError

        if isinstance(exc, PrivacyMetadataError):
            raise _privacy_metadata_click_exception(exc) from exc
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
@click.option("--include-recalls/--no-include-recalls", default=True, show_default=True, help="Restore archived recalled messages in-place")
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
    include_recalls: bool,
    claims_file: Optional[str],
    validate_evidence: bool,
    as_json: bool,
) -> None:
    """Build an offline 1:1 behavioral portrait HTML or JSON report for a contact."""
    from chatvault_mcp.reports.html_reports import (
        _render_portrait_html_from_metrics,
        compute_portrait_metrics,
    )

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
        include_recalls=include_recalls,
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

    needs_html = (not as_json) or (
        bool(output) and Path(output).expanduser().suffix.lower() != ".json"
    )
    html_doc = _render_portrait_html_from_metrics(metrics) if needs_html else ""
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
@click.option("--include-recalls/--no-include-recalls", default=True, show_default=True, help="Restore archived recalled messages in-place")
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
    include_recalls: bool,
    as_json: bool,
) -> None:
    """Distill deterministic messaging cadence, length stats, and few-shot style exemplars."""
    from chatvault_mcp.reports.html_reports import extract_style_profile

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
        include_recalls=include_recalls,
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
@click.option("--incremental", is_flag=True, default=False, help="Incrementally sync new messages using watermarks and fenced managed blocks")
@click.option("--watermark-file", type=click.Path(dir_okay=False), default=None, help="Private 0600 watermark state JSON (default: <output>/.chatvault-obsidian-state.json)")
@click.option("--with-media", is_flag=True, default=False, help="Derive/copy cached media into content-hashed attachments/ and embed voice transcripts")
@click.option("--clippings", is_flag=True, default=False, help="Extract shared type=49 article/URL cards into Clippings/ notes")
@click.option("--all-favorites", is_flag=True, default=False, help="Also sync PrivacyPolicy-filtered Favorites into the vault")
@click.option("--redact", is_flag=True, default=False, help="Redact phones, emails, IDs, cards, and secrets")
@click.option("--include-hidden", is_flag=True, default=False, help="Include hide-listed sessions (CLI-only)")
@click.option("--include-recalls/--no-include-recalls", default=True, show_default=True, help="Restore archived recalled messages in-place")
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
    incremental: bool,
    watermark_file: Optional[str],
    with_media: bool,
    clippings: bool,
    all_favorites: bool,
    redact: bool,
    include_hidden: bool,
    include_recalls: bool,
    as_json: bool,
) -> None:
    """Export conversations to private Obsidian Markdown notes with wikilinks and quote callouts."""
    import hashlib

    from chatvault_mcp.reports.exporters import _safe_filename_stem, export_obsidian_markdown

    if incremental:
        _run_obsidian_incremental_cmd(
            ctx,
            db_dir=db_dir,
            config=config,
            session=session,
            days=days,
            since=since,
            until=until,
            limit=limit,
            output=output,
            tags_opt=tags_opt,
            watermark_file=watermark_file,
            with_media=bool(with_media or copy_media),
            clippings=clippings,
            all_favorites=all_favorites,
            redact=redact,
            include_hidden=include_hidden,
            include_recalls=include_recalls,
            as_json=as_json,
        )
        return

    if watermark_file is not None:
        raise click.ClickException("--watermark-file requires --incremental.")
    if clippings:
        raise click.ClickException("--clippings requires --incremental.")
    if all_favorites:
        raise click.ClickException("--all-favorites requires --incremental.")

    from chatvault_mcp.db.doc_parser import MAX_MESSAGE_XML_BYTES

    eff_copy_media = bool(copy_media or with_media)
    since_val = _parse_timestamp_arg(since, name="since")
    until_val = _parse_timestamp_arg(until, name="until")
    _, _, messages, meta, policy, meta_map = _fetch_cli_messages(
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
        include_recalls=include_recalls,
        max_content_bytes=MAX_MESSAGE_XML_BYTES,
    )
    active_policy = None if include_hidden else policy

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
                copy_media=eff_copy_media,
                session_id=str(meta["session"]),
                redact=redact,
                privacy_policy=active_policy,
                session_meta_map=meta_map,
            )
            exported_files.append(res)
        else:
            grouped: dict[str, list[dict[str, Any]]] = {}
            for m in messages:
                grouped.setdefault(str(m.get("session") or "wechat-export"), []).append(m)
            if not grouped:
                res = export_obsidian_markdown(
                    "wechat-export",
                    [],
                    out_dir,
                    tags=tags_list,
                    copy_media=eff_copy_media,
                    redact=redact,
                    privacy_policy=active_policy,
                    session_meta_map=meta_map,
                )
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
                        copy_media=eff_copy_media,
                        session_id=sid,
                        filename_stem=stem,
                        redact=redact,
                        privacy_policy=active_policy,
                        session_meta_map=meta_map,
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


def _run_obsidian_incremental_cmd(
    ctx: click.Context,
    *,
    db_dir: Optional[str],
    config: Optional[str],
    session: Optional[str],
    days: int,
    since: Optional[str],
    until: Optional[str],
    limit: int,
    output: str,
    tags_opt: tuple[str, ...],
    watermark_file: Optional[str],
    with_media: bool,
    clippings: bool,
    all_favorites: bool,
    redact: bool,
    include_hidden: bool,
    include_recalls: bool,
    as_json: bool,
) -> None:
    """Run incremental watermark-tracked Obsidian Vault sync."""
    import sqlite3
    import tempfile
    import time

    from chatvault_mcp.db.doc_parser import MAX_MESSAGE_XML_BYTES
    from chatvault_mcp.db.favorites import FavoritesReader
    from chatvault_mcp.db.media import MediaManager
    from chatvault_mcp.db.multimodal_index import MultimodalIndex
    from chatvault_mcp.db.timeline import TimelineReader
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import PolicyProvider, SessionMetaIndex, filter_session
    from chatvault_mcp.reports.obsidian_sync import (
        DEFAULT_WATERMARK_FILENAME,
        load_obsidian_watermark,
        pending_image_ids,
        sync_obsidian_vault,
    )
    from chatvault_mcp.watcher.recall_merge import load_recalls_readonly, merge_recalls_inline

    if limit < 1:
        raise click.ClickException("Invalid --limit: must be >= 1.")
    if days < 0:
        raise click.ClickException("Invalid --days: must be >= 0.")

    eff_limit = min(int(limit), 5000)
    since_val = _parse_timestamp_arg(since, name="since")
    until_val = _parse_timestamp_arg(until, name="until")
    base_since = (
        since_val
        if since_val is not None
        else (int(time.time()) - days * 86400 if days > 0 else 0)
    )

    out_dir = Path(output).expanduser()
    wm_path = (
        Path(watermark_file).expanduser()
        if watermark_file
        else (out_dir / DEFAULT_WATERMARK_FILENAME)
    )
    try:
        state = load_obsidian_watermark(wm_path)
    except (OSError, ValueError) as exc:
        raise click.ClickException(f"Obsidian sync failed: {_safe_cli_error(exc)}") from exc

    resolved_cfg_path = _resolve_config_path(ctx, config)
    cfg, data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    policy_provider = PolicyProvider(cfg, config_path=resolved_cfg_path)
    policy = policy_provider.get()
    privacy_bypassed = bool(include_hidden and not policy.is_empty)
    effective_policy: PrivacyPolicy | PolicyProvider = (
        PrivacyPolicy() if include_hidden else policy_provider
    )

    try:
        tl = TimelineReader(reader, privacy_policy=policy)
        session_targets: list[tuple[str, str]] = []
        meta_map: dict[str, dict[str, Any]] = {}
        excluded_count = 0
        target_uname: Optional[str] = None
        target_display: Optional[str] = None

        if session:
            target_uname, target_display, _, meta_map = _resolve_cli_session_target(
                reader, tl, session, policy, include_hidden
            )
            if target_uname:
                session_targets.append((target_uname, str(target_display or target_uname)))
        else:
            privacy_meta = (
                SessionMetaIndex.build(reader, include_chats=True, policy=policy)
                if (not include_hidden and not policy.is_empty)
                else None
            )
            all_sessions, meta_map = _build_cli_meta_map(reader, tl)
            if privacy_meta is not None:
                for k, v in privacy_meta.meta_map.items():
                    meta_map[k] = dict(v)
            visible_sessions = (
                all_sessions
                if privacy_meta is None
                else [row for sess in all_sessions if (row := filter_session(policy, sess, privacy_meta))]
            )
            excluded_count = len(all_sessions) - len(visible_sessions)
            for s in visible_sessions:
                uname = str(s.get("username") or "").strip()
                if uname:
                    session_targets.append((uname, str(s.get("display_name") or uname)))

        recall_path = (
            _resolve_cli_recall_archive_path(cfg, data_dir, db_dir=db_dir)
            if include_recalls
            else None
        )
        sessions_messages: dict[str, list[dict[str, Any]]] = {}
        session_names: dict[str, str] = {}
        truncated = False

        for sid, sdisplay in session_targets:
            if not include_hidden:
                cur_policy = policy_provider.get()
                tl.privacy_policy = cur_policy
            stored_wm = state.get("sessions", {}).get(sid)
            wm_since = (
                int(stored_wm.get("last_create_time") or 0)
                if isinstance(stored_wm, dict)
                else 0
            )
            sess_since = max(0, base_since, wm_since)
            collected: list[dict[str, Any]] = []
            cursor: Optional[str] = None
            has_more = False

            while len(collected) < eff_limit:
                batch_limit = min(1000, eff_limit - len(collected))
                res = tl.query_timeline(
                    since=sess_since,
                    until=until_val,
                    limit=batch_limit,
                    cursor=cursor,
                    order="asc",
                    redact=False,
                    include_hidden=include_hidden,
                    session=sid,
                    max_content_bytes=MAX_MESSAGE_XML_BYTES,
                )
                batch = list(res.get("messages") or [])
                collected.extend(batch)
                has_more = bool(res.get("has_more"))
                cursor = res.get("next_cursor")
                if not has_more or not cursor or not batch:
                    break

            if include_recalls and recall_path is not None:
                recalls = load_recalls_readonly(
                    recall_path,
                    session=sid,
                    since_time=sess_since or None,
                    until_time=until_val,
                )
                if recalls:
                    collected = merge_recalls_inline(
                        collected,
                        recalls,
                        session=sid,
                        order="asc",
                        compact=False,
                        since_time=sess_since or None,
                        until_time=until_val,
                        filter_message_fn=(
                            None
                            if (include_hidden or cur_policy.is_empty)
                            else lambda m: cur_policy.filter_message(m, session=sid, session_meta_map=meta_map)
                        ),
                        reader=reader,
                    )
                    if len(collected) > eff_limit:
                        collected = collected[:eff_limit]
                        has_more = True

            if has_more:
                truncated = True
            # A skipped image can precede the timeline watermark. Fetch only those
            # rows for retry, preserving the requested range and sync privacy filter.
            if with_media:
                for image_id in pending_image_ids(stored_wm):
                    image = reader.get_message_by_server_id(sid, image_id)
                    if image and image.get("type") == 3:
                        ts = int(image.get("create_time") or 0)
                        if base_since <= ts < wm_since and (until_val is None or ts <= until_val):
                            collected.append(image)
            sessions_messages[sid] = collected
            session_names[sid] = sdisplay

        favorites_list: list[dict[str, Any]] = []
        if all_favorites:
            fav_reader = FavoritesReader(data_dir, reader=reader)
            if fav_reader.available():
                favorites_list = list(fav_reader.iter_all(for_export=True))

        tags_list = list(tags_opt) if tags_opt else None
        if with_media:
            with tempfile.TemporaryDirectory(prefix="chatvault-mcp-obs-media-") as tmp_dir:
                tmp_path = Path(tmp_dir)
                mgr = MediaManager(
                    reader=reader,
                    wechat_base_dir=cfg.wechat_base_dir if cfg else None,
                    media_export_dir=tmp_path / "export",
                    decoded_image_dir=tmp_path / "images",
                    audio_export_dir=tmp_path / "audio",
                    image_aes_key=cfg.image_aes_key if cfg else None,
                    image_xor_key=cfg.image_xor_key if cfg else None,
                    keys_file=cfg.keys_file if cfg else None,
                )
                idx = MultimodalIndex(data_dir)
                sync_res = sync_obsidian_vault(
                    sessions_messages,
                    out_dir,
                    session_names=session_names,
                    watermark_file=wm_path,
                    tags=tags_list,
                    with_media=True,
                    clippings=clippings,
                    all_favorites=all_favorites,
                    favorites=favorites_list,
                    media_manager=mgr,
                    multimodal_index=idx,
                    privacy_policy=effective_policy,
                    session_meta_map=meta_map,
                    redact=redact,
                )
        else:
            sync_res = sync_obsidian_vault(
                sessions_messages,
                out_dir,
                session_names=session_names,
                watermark_file=wm_path,
                tags=tags_list,
                with_media=False,
                clippings=clippings,
                all_favorites=all_favorites,
                favorites=favorites_list,
                privacy_policy=effective_policy,
                session_meta_map=meta_map,
                redact=redact,
            )
    except click.ClickException:
        raise
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        from chatvault_mcp.privacy_scope import PrivacyMetadataError

        if isinstance(exc, PrivacyMetadataError):
            raise _privacy_metadata_click_exception(exc) from exc
        raise click.ClickException(f"Obsidian sync failed: {_safe_cli_error(exc)}") from exc
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    meta: dict[str, Any] = {
        "excluded_count": 0 if include_hidden else excluded_count,
        "redacted": bool(redact),
        "since": max(0, base_since),
        "until": until_val,
        "limit": eff_limit,
        "truncated": truncated,
        "session": target_uname,
        "session_display_name": target_display,
        "incremental": True,
        "with_media": bool(with_media),
        "clippings": bool(clippings),
        "all_favorites": bool(all_favorites),
    }
    if privacy_bypassed:
        meta["privacy_bypassed"] = True

    payload: dict[str, Any] = {
        "schema": "wechat.core.v1",
        "format": "obsidian",
        "incremental": True,
        **sync_res,
        "message_count": int(sync_res["new_message_count"]),
        "meta": meta,
    }
    if as_json:
        click.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    if privacy_bypassed:
        click.secho(
            "Warning: --include-hidden bypassed active privacy hide-list rules for this export.",
            fg="yellow",
            err=True,
        )
    if not sync_res["changed"]:
        click.echo(f"Obsidian sync up to date (0 new messages) -> {out_dir}")
        return
    parts = [
        f"Synced {sync_res['new_message_count']} new message(s) across {sync_res['sessions_updated']} updated note(s)"
    ]
    if sync_res["clippings"]["created"]:
        parts.append(f"{sync_res['clippings']['created']} clipping(s)")
    if sync_res["favorites"]["synced"]:
        parts.append(f"{sync_res['favorites']['synced']} favorite(s)")
    click.echo(", ".join(parts) + f" -> {out_dir}")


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
    include_recalls: bool,
    as_json: bool,
) -> None:
    """Shared implementation for file-based private exporters (html, csv, jsonl)."""
    from chatvault_mcp.db.doc_parser import MAX_MESSAGE_XML_BYTES
    from chatvault_mcp.reports.exporters import (
        export_jsonl,
        export_offline_html_transcript,
        export_safe_csv,
    )

    since_val = _parse_timestamp_arg(since, name="since")
    until_val = _parse_timestamp_arg(until, name="until")
    _, _, messages, meta, policy, meta_map = _fetch_cli_messages(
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
        include_recalls=include_recalls,
        max_content_bytes=MAX_MESSAGE_XML_BYTES,
    )
    active_policy = None if include_hidden else policy

    out_path = Path(output).expanduser()
    try:
        if fmt == "html":
            sess_title = str(meta.get("session_display_name") or meta.get("session") or "WeChat Transcript")
            export_offline_html_transcript(
                sess_title,
                messages,
                out_path,
                self_label="Me",
                redact=redact,
                privacy_policy=active_policy,
                session_meta_map=meta_map,
            )
        elif fmt == "csv":
            export_safe_csv(messages, out_path)
        elif fmt == "jsonl":
            export_jsonl(messages, out_path)
        else:
            raise ValueError(f"Unsupported export format: {fmt}")
    except (OSError, ValueError) as exc:
        from chatvault_mcp.mcp.errors import redact_sensitive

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
        click.option("--include-recalls/--no-include-recalls", default=True, show_default=True, help="Restore archived recalled messages in-place"),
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
    include_recalls: bool,
    as_json: bool,
) -> None:
    """Export an offline chat-bubble HTML transcript with search and theme toggle."""
    _run_file_export_cmd(
        ctx, fmt="html", db_dir=db_dir, config=config, session=session,
        days=days, since=since, until=until, limit=limit, output=output,
        redact=redact, include_hidden=include_hidden, include_recalls=include_recalls,
        as_json=as_json,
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
    include_recalls: bool,
    as_json: bool,
) -> None:
    """Export messages as formula-safe UTF-8 CSV (0600)."""
    _run_file_export_cmd(
        ctx, fmt="csv", db_dir=db_dir, config=config, session=session,
        days=days, since=since, until=until, limit=limit, output=output,
        redact=redact, include_hidden=include_hidden, include_recalls=include_recalls,
        as_json=as_json,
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
    include_recalls: bool,
    as_json: bool,
) -> None:
    """Export messages as private UTF-8 JSON Lines (0600)."""
    _run_file_export_cmd(
        ctx, fmt="jsonl", db_dir=db_dir, config=config, session=session,
        days=days, since=since, until=until, limit=limit, output=output,
        redact=redact, include_hidden=include_hidden, include_recalls=include_recalls,
        as_json=as_json,
    )


@main.group("daemon")
def daemon_group() -> None:
    """Manage continuous sync with macOS LaunchAgents or Windows Task Scheduler."""


@daemon_group.command("task")
@click.argument("operation", type=click.Choice(["install", "status", "stop", "uninstall"]))
@click.option("--label", default="default", show_default=True, help="Per-user Windows task label")
@click.option("--config", "-c", type=click.Path(path_type=Path, dir_okay=False))
@click.option("--json", "as_json", is_flag=True)
@click.pass_context
def daemon_task(ctx, operation, label, config, as_json):
    """Manage a Windows logon task. Install with --config and repeat install to resume."""
    from chatvault_mcp.windows_task import manage

    path = _resolve_config_path(ctx, config)
    result = manage(operation, label, Path(path) if path else None)
    click.echo(json.dumps(result) if as_json else "  ".join(f"{k}={v}" for k, v in result.items()))


@daemon_group.command("install")
@click.option("--label", default="io.github.popcornnnnnnnn.chatvault-mcp.sync", show_default=True, help="launchd job label")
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
    """Install (and start) a macOS LaunchAgent running `chatvault-mcp sync --watch`."""
    from chatvault_mcp.daemon import install_launchagent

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
@click.option("--label", default="io.github.popcornnnnnnnn.chatvault-mcp.sync", show_default=True, help="launchd job label")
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
    from chatvault_mcp.daemon import uninstall_launchagent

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
@click.option("--label", default="io.github.popcornnnnnnnn.chatvault-mcp.sync", show_default=True, help="launchd job label")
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
    from chatvault_mcp.daemon import get_launchagent_status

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


@main.command("threads")
@click.argument("session")
@click.option("--since", default=None, help="Start timestamp (Unix epoch seconds or ISO-8601)")
@click.option("--until", default=None, help="End timestamp (Unix epoch seconds or ISO-8601)")
@click.option("--limit", type=int, default=20, show_default=True, help="Maximum threads to return")
@click.option("--max-messages", type=int, default=500, show_default=True, help="Maximum recent messages to scan")
@click.option("--time-gap", "time_gap_seconds", type=int, default=300, show_default=True, help="Max gap (seconds) to group unquoted messages (0 disables)")
@click.option("--exclude-noise", is_flag=True, default=False, help="Filter stickers, system notices, red packets, and trivial acks")
@click.option("--no-acks", is_flag=True, default=False, help="When --exclude-noise is set, keep trivial acknowledgement texts")
@click.option("--min-messages", type=int, default=1, show_default=True, help="Minimum messages per returned thread")
@click.option("--sort", "sort_by", type=click.Choice(["recency", "activity"]), default="recency", show_default=True, help="Thread sort order")
@click.option("--db-dir", type=click.Path(file_okay=False), default=None, help="Decrypted database directory")
@click.option("--config", "-c", type=click.Path(dir_okay=False), default=None, help="Path to config.json file")
@click.option("--json", "as_json", is_flag=True, default=False, help="Output structured JSON")
@click.pass_context
def threads_cmd(
    ctx: click.Context,
    session: str,
    since: Optional[str],
    until: Optional[str],
    limit: int,
    max_messages: int,
    time_gap_seconds: int,
    exclude_noise: bool,
    no_acks: bool,
    min_messages: int,
    sort_by: str,
    db_dir: Optional[str],
    config: Optional[str],
    as_json: bool,
) -> None:
    """Reconstruct deterministic reply threads (<refermsg> + time-gap) for a session."""
    from chatvault_mcp.db.threads import format_threads_text, reconstruct_threads
    from chatvault_mcp.db.timeline import TimelineReader
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import PrivacyMetadataError, SessionMetaIndex

    if limit < 1:
        raise click.ClickException("Invalid --limit: must be >= 1.")
    if max_messages < 1:
        raise click.ClickException("Invalid --max-messages: must be >= 1.")
    if time_gap_seconds < 0:
        raise click.ClickException("Invalid --time-gap: must be >= 0.")

    since_ts = _parse_timestamp_arg(since, name="since")
    until_ts = _parse_timestamp_arg(until, name="until")

    cfg, _data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        policy = PrivacyPolicy.from_env_and_config(cfg)
        tl = TimelineReader(reader, privacy_policy=policy)
        resolved_sess, _, _, _ = _resolve_cli_session_target(
            reader, tl, session, policy, include_hidden=False
        )
        target_session = resolved_sess or session
        meta_index = SessionMetaIndex.empty()
        if not policy.is_empty:
            try:
                meta_index = SessionMetaIndex.build(reader, include_chats=True, policy=policy)
            except PrivacyMetadataError as exc:
                raise _privacy_metadata_click_exception(exc) from exc

        eff_max = min(int(max_messages), 5000)
        fetch_kw: dict[str, Any] = {
            "since_time": since_ts or None,
            "order": "desc",
            "compact": True,
        }
        if until_ts is not None:
            fetch_kw["until_time"] = until_ts

        visible_messages: list[dict[str, Any]] = []
        window_truncated = False
        scan_offset = 0
        batch_size = min(1000, max(eff_max, 200))
        for _ in range(25):
            page_res = reader.get_messages(
                target_session, limit=batch_size, offset=scan_offset, **fetch_kw
            )
            raw_batch = list(page_res.get("messages") or []) if isinstance(page_res, dict) else []
            if not raw_batch:
                break
            for m in raw_batch:
                if not policy.is_empty:
                    fm = policy.filter_message(
                        m,
                        session=target_session, session_meta_map=meta_index.meta_map,
                        _name_index=meta_index.name_index,
                    )
                    if fm is None:
                        continue
                else:
                    fm = dict(m)
                visible_messages.append(fm)
                if len(visible_messages) > eff_max:
                    window_truncated = True
                    break
            if window_truncated:
                visible_messages = visible_messages[:eff_max]
                break
            if len(raw_batch) < batch_size:
                break
            scan_offset += len(raw_batch)

        visible_messages.reverse()
        res = reconstruct_threads(
            visible_messages,
            session=target_session,
            exclude_noise=exclude_noise,
            include_acks=not no_acks,
            time_gap_seconds=time_gap_seconds,
            limit=limit,
            min_messages=min_messages,
            sort_by=sort_by,
        )
        res["window_truncated"] = window_truncated
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    click.echo(format_threads_text(res))


@main.command("open-loops")
@click.option("--days", type=int, default=14, show_default=True, help="Lookback window in days (1-365)")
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
    from chatvault_mcp.db.open_loops import OpenLoopsTracker, format_open_loops_markdown
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import PrivacyMetadataError

    cfg, _data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        policy = PrivacyPolicy.from_env_and_config(cfg)
        tracker = OpenLoopsTracker(reader, self_wxid=cfg.wxid if cfg else None)
        try:
            res = tracker.scan(
                days=days,
                limit=limit,
                include_groups=not no_groups,
                privacy_policy=policy,
                session_filter=session,
            )
        except PrivacyMetadataError as exc:
            raise _privacy_metadata_click_exception(exc) from exc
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
    from chatvault_mcp.privacy import PrivacyPolicy
    from chatvault_mcp.privacy_scope import PrivacyMetadataError
    from chatvault_mcp.watcher.triggers import WatchTriggerEngine, load_trigger_rules

    cfg, _data_dir, reader = _load_reader_context(ctx, db_dir, config=config)
    try:
        src = (
            Path(rules_file).expanduser()
            if rules_file
            else ((cfg.config_file if cfg else None) or (Path.home() / ".config/chatvault-mcp/config.json"))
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
    except TimeoutError as exc:
        raise click.ClickException("Timed out waiting for the trigger state lock. Try again later.") from exc
    except PrivacyMetadataError as exc:
        raise _privacy_metadata_click_exception(exc) from exc
    except ValueError as exc:
        raise click.ClickException(_safe_cli_error(exc)) from exc
    finally:
        if hasattr(reader, "shards") and hasattr(reader.shards, "close"):
            reader.shards.close()

    if as_json:
        click.echo(json.dumps(res, ensure_ascii=False, indent=2))
        return
    if res.get("warning"):
        click.echo(f"Warning: {res['warning']}", err=True)
    click.echo(
        f"Triggers (rules={res['rules_loaded']}, seeded={res['seeded']}, "
        f"scanned={res['scanned_sessions']}, matched={res['matched']}, fired={res['fired']}, "
        f"abandoned={res['abandoned']}, skipped_invalid={res['skipped_invalid']})"
    )
    for ev in res.get("events", []):
        click.echo(
            f"  [{ev['rule']} -> {ev['outcome']}] ({ev['session_display_name']}) "
            f"{ev['sender']}: {ev['preview']}"
        )



if __name__ == "__main__":
    main()
