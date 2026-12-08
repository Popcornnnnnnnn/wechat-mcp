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

"""Client config snippet generator and safe merger (`wechat-mcp setup`)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import shutil
from typing import Any, Dict, List, Optional, Sequence, Tuple

from wechat_mcp.bridge_client import validate_outbound_url
from wechat_mcp.config import (
    WeChatConfigError,
    get_user_home,
    load_config,
    load_send_config_fallback,
    resolve_imported_archive_path,
)
from wechat_mcp.private_files import _reject_path_symlinks, open_private_input, private_output
from wechat_mcp.privacy import redact_sensitive

_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
OUTBOUND_MODES = ("ilink", "stage", "send")
APPROVAL_MODES = ("non_allowlist", "all", "off")

SUPPORTED_CLIENTS = ("claude-desktop", "cursor", "claude-code", "codex", "antigravity")
_WRITABLE_JSON_CLIENTS = frozenset({"claude-desktop", "cursor", "antigravity"})


def resolve_cli_command() -> str:
    """Resolve the installed `wechat-mcp` executable for client configs."""
    brew_bin = Path("/opt/homebrew/bin/wechat-mcp")
    if brew_bin.is_file() and os.access(brew_bin, os.X_OK):
        return str(brew_bin)
    found = shutil.which("wechat-mcp")
    return found if found else "wechat-mcp"


def default_client_config_path(client: str, home: Optional[Path] = None) -> Optional[Path]:
    """Return the canonical host config file path for *client*, or None for CLI-only clients."""
    if client not in SUPPORTED_CLIENTS:
        raise ValueError(f"Unsupported MCP client: {client}")
    user_home = home or get_user_home()
    if client == "claude-desktop":
        return user_home / "Library/Application Support/Claude/claude_desktop_config.json"
    if client == "cursor":
        return user_home / ".cursor/mcp.json"
    if client == "antigravity":
        return user_home / ".gemini/config/mcp_config.json"
    if client == "codex":
        return user_home / ".codex/config.toml"
    return None


def detect_installed_clients(home: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Inspect host client locations read-only and report presence."""
    user_home = home or get_user_home()
    out: List[Dict[str, Any]] = []
    for client in SUPPORTED_CLIENTS:
        cfg_path = default_client_config_path(client, home=user_home)
        if client == "claude-code":
            installed = shutil.which("claude") is not None
        else:
            assert cfg_path is not None
            installed = cfg_path.is_file() or cfg_path.parent.is_dir()
        out.append(
            {
                "client": client,
                "installed": installed,
                "config_path": str(cfg_path) if cfg_path is not None else None,
                "writable": client in _WRITABLE_JSON_CLIENTS,
            }
        )
    return out


def build_client_snippet(
    client: str,
    *,
    command: Optional[str] = None,
    demo: bool = False,
    core_only: bool = False,
    demo_dir: Optional[str] = None,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Generate a ready-to-use MCP configuration snippet for *client*."""
    if client not in SUPPORTED_CLIENTS:
        raise ValueError(f"Unsupported MCP client: {client}")

    exe = command or resolve_cli_command()
    server_name = "wechat-demo" if demo else "wechat"
    args: List[str] = ["mcp", "--transport", "stdio"]
    if core_only:
        args.append("--core-only")
    if demo:
        args.append("--demo")
        if demo_dir:
            args.extend(["--demo-dir", str(demo_dir)])

    cfg_path = default_client_config_path(client, home=home)
    entry = {"command": exe, "args": args}

    if client in _WRITABLE_JSON_CLIENTS:
        snippet = json.dumps({"mcpServers": {server_name: entry}}, indent=2)
        fmt = "json"
    elif client == "codex":
        toml_args = json.dumps(args)
        snippet = f"[mcp_servers.{server_name}]\ncommand = {json.dumps(exe)}\nargs = {toml_args}\n"
        fmt = "toml"
    else:
        cmd_parts = [exe, *args]
        joined = " ".join(shlex.quote(part) for part in cmd_parts)
        snippet = f"claude mcp add {shlex.quote(server_name)} -- {joined}"
        fmt = "cli"

    return {
        "client": client,
        "server_name": server_name,
        "format": fmt,
        "config_path": str(cfg_path) if cfg_path is not None else None,
        "writable": client in _WRITABLE_JSON_CLIENTS,
        "entry": entry,
        "snippet": snippet,
    }


def write_client_config(
    client: str,
    *,
    config_path: Optional[Path] = None,
    command: Optional[str] = None,
    demo: bool = False,
    core_only: bool = False,
    demo_dir: Optional[str] = None,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Safely merge the `wechat` / `wechat-demo` server entry into a JSON client config."""
    if client not in _WRITABLE_JSON_CLIENTS:
        raise ValueError(
            f"`--write` is only supported for JSON clients ({', '.join(sorted(_WRITABLE_JSON_CLIENTS))}); "
            f"use `--print` for {client}."
        )

    info = build_client_snippet(
        client,
        command=command,
        demo=demo,
        core_only=core_only,
        demo_dir=demo_dir,
        home=home,
    )
    target = (
        Path(config_path).expanduser().resolve()
        if config_path is not None
        else default_client_config_path(client, home=home)
    )
    assert target is not None

    data: Dict[str, Any] = {}
    backup_path: Optional[Path] = None
    raw_text: Optional[str] = None
    if target.exists():
        if not target.is_file():
            raise ValueError(f"Refusing to overwrite non-file path: {target}")
        raw_text = target.read_text(encoding="utf-8")
        try:
            loaded = json.loads(raw_text)
        except ValueError as exc:
            raise ValueError(f"Refusing to overwrite corrupt JSON config: {target}") from exc
        if not isinstance(loaded, dict):
            raise ValueError(f"Refusing to overwrite non-object JSON config: {target}")
        data = loaded

    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
        data["mcpServers"] = servers
    elif not isinstance(servers, dict):
        raise ValueError(f"Refusing to overwrite config where `mcpServers` is not a JSON object: {target}")

    if raw_text is not None:
        backup_path = target.with_name(target.name + ".bak")
        with private_output(backup_path, "w") as bak:
            bak.write(raw_text)

    servers[info["server_name"]] = info["entry"]
    with private_output(target, "w") as out:
        json.dump(data, out, indent=2)
        out.write("\n")

    return {
        "client": client,
        "server_name": info["server_name"],
        "config_path": str(target),
        "backup_path": str(backup_path) if backup_path else None,
        "entry": info["entry"],
    }


def parse_wechat_version(raw: Optional[str]) -> Optional[Tuple[int, int, int]]:
    """Parse a CFBundleShortVersionString (e.g. '4.2.1.12') into `(major, minor, patch)`."""
    text = str(raw or "").strip()
    if not text:
        return None
    m = _VERSION_RE.search(text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def classify_wechat_series(raw: Optional[str]) -> str:
    """Classify installed macOS WeChat version into '4.2+', '4.1', '4.0', or 'unknown'."""
    parsed = parse_wechat_version(raw)
    if parsed is None:
        return "unknown"
    major, minor, _ = parsed
    if major > 4 or (major == 4 and minor >= 2):
        return "4.2+"
    if major == 4 and minor == 1:
        return "4.1"
    if major == 4 and minor == 0:
        return "4.0"
    return "unknown"


def _coerce_non_neg_int(val: Any) -> int:
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return 0


def _index_doctor_checks(doctor_report: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    raw_checks = doctor_report.get("checks") if isinstance(doctor_report, dict) else None
    if not isinstance(raw_checks, list):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for chk in raw_checks:
        if isinstance(chk, dict) and chk.get("id"):
            out[str(chk["id"])] = chk
    return out


def recommend_onboarding_path(doctor_report: Dict[str, Any]) -> Dict[str, Any]:
    """Recommend version- and SIP-aware key extraction and outbound setup paths."""
    by_id = _index_doctor_checks(doctor_report)
    wechat_app = by_id.get("wechat_app", {})
    raw_w_details = wechat_app.get("details")
    wechat_details = raw_w_details if isinstance(raw_w_details, dict) else {}
    wechat_version = wechat_details.get("version")
    wechat_series = classify_wechat_series(wechat_version)

    fda_ok = by_id.get("full_disk_access", {}).get("status") == "ok"
    sip_ok = by_id.get("sip_and_lldb", {}).get("status") == "ok"
    keys_ok = by_id.get("keys_file", {}).get("status") == "ok"
    snaps_ok = by_id.get("decrypted_snapshots", {}).get("status") == "ok"
    archive_ok = by_id.get("imported_archive", {}).get("status") == "ok"
    ext_chk = by_id.get("external_byok_sources", {})
    raw_ext_details = ext_chk.get("details")
    ext_details = raw_ext_details if isinstance(raw_ext_details, dict) else {}
    has_byok = (
        ext_chk.get("status") == "ok"
        or _coerce_non_neg_int(ext_details.get("available_count")) > 0
    )

    ready_for_query = bool(snaps_ok or archive_ok)

    if keys_ok and snaps_ok:
        key_strategy = "already_ready"
        key_reason = "Verified encryption keys and decrypted snapshots are already present."
        key_commands = ["wechat-mcp setup --verify"]
    elif keys_ok:
        key_strategy = "sync_existing_keys"
        key_reason = "Encryption keys already exist; run sync to create/refresh decrypted snapshots."
        key_commands = ["wechat-mcp sync", "wechat-mcp setup --verify"]
    elif has_byok:
        key_strategy = "byok_import"
        key_reason = "External BYOK key sources were detected on disk; import them without LLDB or disabling SIP."
        key_commands = ["wechat-mcp keys --discover-external", "wechat-mcp sync"]
    elif sip_ok:
        key_strategy = "lldb_direct"
        key_reason = "SIP debugging is relaxed and LLDB is available for direct key extraction."
        key_commands = ["wechat-mcp keys", "wechat-mcp sync"]
    elif fda_ok:
        key_strategy = "shadow_bootstrap"
        key_reason = (
            "SIP debugging protection is enabled, so direct attach is blocked; use zero-SIP "
            "shadow bootstrap (`--shadow-bootstrap`) or import a forwarded chat ZIP (`import-zip`)."
        )
        key_commands = [
            "wechat-mcp keys --shadow-bootstrap",
            "wechat-mcp sync",
            "wechat-mcp import-zip <export.zip>",
        ]
    else:
        key_strategy = "forward_zip"
        if archive_ok:
            key_reason = (
                "An imported forward-ZIP archive is already ready for read-only queries without FDA or SIP changes."
            )
            key_commands = ["wechat-mcp setup --verify"]
        else:
            key_reason = (
                "Grant Full Disk Access first to unlock zero-SIP `--shadow-bootstrap` + `sync`, "
                "or use `wechat-mcp import-zip <export.zip>` immediately without FDA or disabling SIP."
            )
            key_commands = [
                "wechat-mcp import-zip <export.zip>",
                "wechat-mcp keys --shadow-bootstrap",
                "wechat-mcp sync",
            ]

    if wechat_series in ("4.2+", "unknown"):
        outbound_strategy = "ilink_bot"
        if wechat_series == "4.2+":
            outbound_reason = (
                "macOS WeChat 4.2+ enables NSWindowSharingNone and tightens GUI automation "
                "(risking forced logout); use official iLink Bot (`BRIDGE_TRANSPORT=ilink`) instead of `wxsend`."
            )
        else:
            outbound_reason = (
                "Default to official iLink Bot (`BRIDGE_TRANSPORT=ilink`) for 1:1 outbound delivery; "
                "WeChat 4.2+ sets NSWindowSharingNone and risks forced logout under GUI automation."
            )
        outbound_commands = [
            "ILINK_TOKEN_FILE=~/.config/wechat-mcp/ilink-token.json python3 src/ilink.py qr-login --open",
            "BRIDGE_TRANSPORT=ilink ILINK_TOKEN_FILE=~/.config/wechat-mcp/ilink-token.json python3 src/bridge.py",
            "wechat-mcp setup --outbound --outbound-mode ilink",
        ]
    else:
        outbound_strategy = "ilink_or_wxsend_stage"
        outbound_reason = (
            f"WeChat {wechat_series} supports GUI `wxsend` (recommended with draft `stage` mode) "
            "as well as official 1:1 `iLink` Bot."
        )
        outbound_commands = [
            "BRIDGE_TRANSPORT=ilink python3 src/bridge.py  # or BRIDGE_TRANSPORT=wxsend BRIDGE_SEND_MODE=stage",
            "wechat-mcp setup --outbound --outbound-mode ilink",
        ]

    return {
        "wechat_version": wechat_version,
        "wechat_series": wechat_series,
        "key_strategy": key_strategy,
        "key_reason": key_reason,
        "key_commands": key_commands,
        "outbound_strategy": outbound_strategy,
        "outbound_reason": outbound_reason,
        "outbound_commands": outbound_commands,
        "ready_for_query": ready_for_query,
    }


def verify_setup_query(
    *,
    db_dir: Optional[str] = None,
    config_file: Optional[str] = None,
    demo: bool = False,
    demo_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Strictly read-only query smoke check across decrypted snapshots, archive, or demo DB."""
    from wechat_mcp.db.reader import HistoryReader
    from wechat_mcp.demo import default_demo_dir
    from wechat_mcp.importers.forward_zip import ImportedArchiveReader

    if demo:
        root = Path(demo_dir).expanduser().resolve() if demo_dir else default_demo_dir()
        dec_dir = root / "decrypted"
        if not (dec_dir / "session" / "session.db").is_file() and not (dec_dir / "message").is_dir():
            return {
                "schema": "wechat.core.verify.v1",
                "ok": False,
                "source": "demo",
                "sessions_found": 0,
                "sample_count": 0,
                "error": "Demo workspace not initialized yet; run `wechat-mcp demo` or `wechat-mcp mcp --demo`.",
            }
        reader = HistoryReader(dec_dir)
        try:
            chats = reader.list_chats(limit=100)
            count = len(chats)
            return {
                "schema": "wechat.core.verify.v1",
                "ok": count > 0,
                "source": "demo",
                "sessions_found": count,
                "sample_count": min(count, 5),
                "error": None if count > 0 else "Demo workspace contains no readable sessions.",
            }
        except Exception as exc:
            return {
                "schema": "wechat.core.verify.v1",
                "ok": False,
                "source": "demo",
                "sessions_found": 0,
                "sample_count": 0,
                "error": redact_sensitive(str(exc) or type(exc).__name__),
            }
        finally:
            reader.shards.close()

    try:
        fallback_cfg = load_send_config_fallback(
            config_file=config_file,
            require_explicit=config_file is not None,
        )
    except WeChatConfigError as exc:
        return {
            "schema": "wechat.core.verify.v1",
            "ok": False,
            "source": "none",
            "sessions_found": 0,
            "sample_count": 0,
            "error": redact_sensitive(str(exc)),
        }

    cfg = None
    load_error: Optional[str] = None
    try:
        cfg = load_config(config_file=config_file, db_dir=db_dir)
    except Exception as exc:
        cfg = fallback_cfg
        err_str = str(exc) or type(exc).__name__
        if "No WeChat accounts found" not in err_str:
            load_error = redact_sensitive(err_str)

    dec_dir = cfg.decrypted_dir
    has_decrypted = (dec_dir / "session" / "session.db").is_file() or (
        (dec_dir / "message").is_dir() and any((dec_dir / "message").glob("*.db"))
    )
    if has_decrypted:
        reader = HistoryReader(dec_dir)
        try:
            chats = reader.list_chats(limit=100)
            count = len(chats)
            if count > 0:
                return {
                    "schema": "wechat.core.verify.v1",
                    "ok": True,
                    "source": "decrypted",
                    "sessions_found": count,
                    "sample_count": min(count, 5),
                    "error": None,
                }
        except Exception as exc:
            return {
                "schema": "wechat.core.verify.v1",
                "ok": False,
                "source": "decrypted",
                "sessions_found": 0,
                "sample_count": 0,
                "error": redact_sensitive(str(exc) or type(exc).__name__),
            }
        finally:
            reader.shards.close()

    try:
        archive_path = resolve_imported_archive_path(cfg)
    except WeChatConfigError as exc:
        return {
            "schema": "wechat.core.verify.v1",
            "ok": False,
            "source": "imported_archive",
            "sessions_found": 0,
            "sample_count": 0,
            "error": redact_sensitive(str(exc)),
        }

    if archive_path is not None:
        arch = ImportedArchiveReader(archive_path)
        if arch.available():
            try:
                sessions = arch.list_sessions()
                count = len(sessions)
                return {
                    "schema": "wechat.core.verify.v1",
                    "ok": count > 0,
                    "source": "imported_archive",
                    "sessions_found": count,
                    "sample_count": min(count, 5),
                    "error": None if count > 0 else "Imported archive contains 0 sessions.",
                }
            except Exception as exc:
                return {
                    "schema": "wechat.core.verify.v1",
                    "ok": False,
                    "source": "imported_archive",
                    "sessions_found": 0,
                    "sample_count": 0,
                    "error": redact_sensitive(str(exc) or type(exc).__name__),
                }

    return {
        "schema": "wechat.core.verify.v1",
        "ok": False,
        "source": "none",
        "sessions_found": 0,
        "sample_count": 0,
        "error": load_error or "No decrypted snapshots or imported archive sessions found yet.",
    }


def write_outbound_config(
    *,
    api_url: str,
    mode: str = "ilink",
    approval_mode: str = "non_allowlist",
    allowed_targets: Optional[Sequence[str]] = None,
    config_path: Optional[Path] = None,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Safely configure outbound bridge settings in `config.json` with 0600 permissions."""
    clean_url = validate_outbound_url(api_url)
    norm_mode = str(mode or "ilink").strip().lower()
    if norm_mode not in OUTBOUND_MODES:
        raise ValueError(
            f"Unsupported outbound mode: {mode!r} (expected one of {OUTBOUND_MODES})"
        )
    norm_approval = str(approval_mode or "non_allowlist").strip().lower()
    if norm_approval not in APPROVAL_MODES:
        raise ValueError(
            f"Unsupported approval mode: {approval_mode!r} (expected one of {APPROVAL_MODES})"
        )

    if config_path is not None:
        raw_target = Path(config_path).expanduser()
    else:
        user_home = Path(home).expanduser() if home is not None else get_user_home()
        raw_target = user_home / ".config/wechat-mcp/config.json"

    if raw_target.is_symlink():
        raise ValueError(f"Refusing to follow symlink config path: {raw_target}")
    try:
        target = _reject_path_symlinks(raw_target, check_leaf=True)
    except OSError as exc:
        raise ValueError(f"Refusing symlink or unsafe config path: {raw_target}") from exc
    if target.is_symlink():
        raise ValueError(f"Refusing to follow symlink config path: {target}")

    data: Dict[str, Any] = {}
    raw_text: Optional[str] = None
    backup_path: Optional[Path] = None
    if os.path.lexists(target):
        if target.is_symlink():
            raise ValueError(f"Refusing to follow symlink config path: {target}")
        if target.is_dir():
            raise ValueError(f"Refusing to overwrite non-file path: {target}")
        try:
            with open_private_input(target, mode="r") as src:
                raw_text = src.read()
            loaded = json.loads(raw_text)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            raise ValueError(
                f"Refusing to overwrite unreadable or corrupt JSON config: {target}"
            ) from exc
        if not isinstance(loaded, dict):
            raise ValueError(f"Refusing to overwrite non-object JSON config: {target}")
        data = loaded

    if allowed_targets is not None:
        resolved_targets = [str(t).strip() for t in allowed_targets if str(t).strip()]
    else:
        existing_targets = data.get("send_allowed_targets")
        if isinstance(existing_targets, list):
            cleaned_existing = [str(t).strip() for t in existing_targets if str(t).strip()]
            resolved_targets = cleaned_existing or ["filehelper"]
        else:
            resolved_targets = ["filehelper"]

    try:
        if raw_text is not None:
            backup_path = target.with_name(target.name + ".bak")
            with private_output(backup_path, "w") as bak:
                bak.write(raw_text)

        data["send_api_url"] = clean_url
        data["send_outbound_mode"] = norm_mode
        data["send_require_allowlist"] = True
        data["send_approval_mode"] = norm_approval
        data["send_allowed_targets"] = resolved_targets

        with private_output(target, "w") as out:
            json.dump(data, out, indent=2, ensure_ascii=False)
            out.write("\n")
    except OSError as exc:
        raise ValueError(f"Failed writing private outbound config {target}: {exc}") from exc

    return {
        "config_path": str(target),
        "backup_path": str(backup_path) if backup_path else None,
        "mode": norm_mode,
        "send_api_url": clean_url,
        "send_outbound_mode": norm_mode,
        "send_require_allowlist": True,
        "send_approval_mode": norm_approval,
        "send_allowed_targets": resolved_targets,
    }


def build_onboarding_steps(doctor_report: Dict[str, Any]) -> List[str]:
    """Build an ordered, plain-English onboarding checklist from a `run_doctor()` report."""
    by_id = _index_doctor_checks(doctor_report)
    rec = recommend_onboarding_path(doctor_report)
    raw_steps: List[str] = []

    fda = by_id.get("full_disk_access", {})
    if fda.get("status") in ("fail", "warn"):
        raw_steps.append(
            "Grant Full Disk Access to your terminal/IDE in System Settings -> Privacy & Security -> Full Disk Access (and sign into WeChat 4.x once)."
        )

    keys = by_id.get("keys_file", {})
    if keys.get("status") in ("fail", "warn"):
        strategy = rec["key_strategy"]
        if strategy == "byok_import":
            raw_steps.append(
                "Import detected external BYOK keys without disabling SIP: `wechat-mcp keys --discover-external` (or `wechat-mcp keys --import <keys.json>`)."
            )
        elif strategy == "lldb_direct":
            raw_steps.append(
                "Extract database & V2 image keys while WeChat is open: `wechat-mcp keys`."
            )
        else:
            raw_steps.append(
                "Obtain keys without disabling SIP: run zero-SIP shadow bootstrap (`wechat-mcp keys --shadow-bootstrap`) or import existing BYOK keys (`wechat-mcp keys --discover-external`), or skip decryption altogether via forwarded ZIP import (`wechat-mcp import-zip <export.zip>`)."
            )

    snaps = by_id.get("decrypted_snapshots", {})
    if snaps.get("status") in ("fail", "warn"):
        raw_steps.append("Decrypt and snapshot local WeChat history: `wechat-mcp sync`.")

    if raw_steps:
        numbered = [f"{idx}. {text}" for idx, text in enumerate(raw_steps, start=1)]
        numbered.append(
            "Shortcut (30s zero-risk trial): run `wechat-mcp mcp --demo` or `wechat-mcp setup --client claude-desktop --demo --write` to test every tool on synthetic data first."
        )
        return numbered
    return [
        "All prerequisites look ready. Connect your AI client with `wechat-mcp setup --client <client> --write` (or `--print`)."
    ]
