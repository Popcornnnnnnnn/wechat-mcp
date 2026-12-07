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

"""Read-only environment, permission, key, and decoder diagnostics (`wechat-mcp doctor`)."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

from wechat_mcp import __version__
from wechat_mcp.config import Config, discover_accounts, get_user_home, load_config
from wechat_mcp.crypto.image_keys import derive_v2_image_keys
from wechat_mcp.crypto.lldb_keys import find_wechat_pid
from wechat_mcp.db.multimodal_index import MultimodalIndex, select_ocr_backend, select_transcriber
from wechat_mcp.mcp.errors import redact_sensitive
from wechat_mcp.send import SendAdapterConfig

_DEFAULT_WECHAT_APP = Path("/Applications/WeChat.app")


def _make_check(
    check_id: str,
    title: str,
    status: str,
    summary: str,
    *,
    hint: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "id": check_id,
        "title": title,
        "status": status,
        "summary": summary,
    }
    if hint:
        item["hint"] = hint
    if details:
        item["details"] = details
    return item


def _check_wechat_app(wechat_app: Path) -> Dict[str, Any]:
    pid = find_wechat_pid()
    if not wechat_app.is_dir():
        return _make_check(
            "wechat_app",
            "WeChat Client",
            "warn",
            "WeChat.app not found in /Applications",
            hint="Install macOS WeChat 4.x under /Applications/WeChat.app.",
            details={"installed": False, "running": pid is not None},
        )
    short_ver = None
    build_ver = None
    plist_path = wechat_app / "Contents" / "Info.plist"
    if plist_path.is_file():
        try:
            with plist_path.open("rb") as fh:
                info = plistlib.load(fh)
            short_ver = str(info.get("CFBundleShortVersionString") or "") or None
            build_ver = str(info.get("CFBundleVersion") or "") or None
        except Exception:
            pass
    ver_label = f"{short_ver or 'unknown'}" + (f" ({build_ver})" if build_ver else "")
    run_label = "running" if pid is not None else "not running"
    return _make_check(
        "wechat_app",
        "WeChat Client",
        "ok",
        f"WeChat {ver_label}, {run_label}",
        details={
            "installed": True,
            "version": short_ver,
            "build": build_ver,
            "running": pid is not None,
        },
    )


def _check_full_disk_access(home: Path, cfg: Optional[Config]) -> Dict[str, Any]:
    if sys.platform != "darwin":
        return _make_check(
            "full_disk_access",
            "Storage Permissions",
            "info",
            f"Platform {sys.platform}; macOS Full Disk Access not applicable",
            details={"platform": sys.platform},
        )

    container_root = home / "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"
    resolved_container = container_root.expanduser().resolve()

    candidates: List[Path] = []
    if cfg is not None and cfg.db_dir:
        db_resolved = cfg.db_dir.expanduser().resolve()
        in_container = (
            db_resolved == resolved_container or resolved_container in db_resolved.parents
        )
        if cfg.db_dir.name == "db_storage" or in_container:
            candidates.append(cfg.db_dir)
    candidates.append(container_root)

    seen: set[Path] = set()
    for target in candidates:
        if target in seen:
            continue
        seen.add(target)
        try:
            if not target.exists():
                continue
            entries = os.listdir(target)
            target_resolved = target.expanduser().resolve()
            target_in_container = (
                target_resolved == resolved_container
                or resolved_container in target_resolved.parents
            )
            if target_in_container:
                accounts = discover_accounts()
                if accounts:
                    return _make_check(
                        "full_disk_access",
                        "Full Disk Access",
                        "ok",
                        f"Container readable ({len(accounts)} account(s) discovered)",
                        details={"readable": True, "account_count": len(accounts)},
                    )
                return _make_check(
                    "full_disk_access",
                    "Full Disk Access",
                    "warn",
                    "WeChat container directory is readable, but no WeChat 4.x accounts were discovered",
                    hint="Launch and sign into WeChat 4.x once, or pass --db-dir pointing to db_storage.",
                    details={"readable": True, "account_count": 0},
                )
            if entries:
                return _make_check(
                    "full_disk_access",
                    "Full Disk Access",
                    "ok",
                    "Explicit db_storage directory readable",
                    details={"readable": True, "explicit_db_storage": True},
                )
            return _make_check(
                "full_disk_access",
                "Full Disk Access",
                "warn",
                "Explicit db_storage directory is empty",
                details={"readable": True, "explicit_db_storage": True, "empty": True},
            )
        except PermissionError:
            return _make_check(
                "full_disk_access",
                "Full Disk Access",
                "fail",
                "Permission denied reading WeChat storage directory",
                hint="Grant Full Disk Access to your terminal/IDE in System Settings -> Privacy & Security -> Full Disk Access.",
                details={"readable": False},
            )
        except OSError as exc:
            return _make_check(
                "full_disk_access",
                "Full Disk Access",
                "warn",
                redact_sensitive(f"Storage check error: {exc}"),
                details={"readable": False},
            )

    return _make_check(
        "full_disk_access",
        "Full Disk Access",
        "warn",
        "WeChat data container directory not found yet",
        hint="Launch and sign into WeChat 4.x once, or pass --db-dir explicitly.",
        details={"readable": False, "account_count": 0},
    )


def _check_sip_and_lldb() -> Dict[str, Any]:
    if sys.platform != "darwin":
        return _make_check(
            "sip_and_lldb",
            "SIP & LLDB",
            "info",
            "macOS-only check skipped",
        )

    csr_text = ""
    dev_text = ""
    sip_enabled: Optional[bool] = None
    sip_debugging_relaxed: Optional[bool] = None
    dev_enabled: Optional[bool] = None

    csr_bin = shutil.which("csrutil") or "/usr/bin/csrutil"
    if Path(csr_bin).is_file():
        try:
            res = subprocess.run([csr_bin, "status"], capture_output=True, text=True, timeout=5, check=False)
            csr_text = (res.stdout or res.stderr or "").strip()
            low = csr_text.lower()
            if "status: disabled" in low:
                sip_enabled = False
                sip_debugging_relaxed = True
            elif "status: enabled" in low:
                sip_enabled = True
                if "debugging restrictions: disabled" in low:
                    sip_debugging_relaxed = True
                elif "debugging restrictions: enabled" in low or "custom configuration" not in low:
                    sip_debugging_relaxed = False
            elif "debugging restrictions: disabled" in low:
                sip_debugging_relaxed = True
            elif "debugging restrictions: enabled" in low:
                sip_debugging_relaxed = False
        except (OSError, subprocess.SubprocessError):
            pass

    dev_bin = shutil.which("DevToolsSecurity") or "/usr/sbin/DevToolsSecurity"
    if Path(dev_bin).is_file():
        try:
            res = subprocess.run([dev_bin, "-status"], capture_output=True, text=True, timeout=5, check=False)
            dev_text = (res.stdout or res.stderr or "").strip()
            low = dev_text.lower()
            if "enabled" in low:
                dev_enabled = True
            elif "disabled" in low:
                dev_enabled = False
        except (OSError, subprocess.SubprocessError):
            pass

    lldb_bin = shutil.which("lldb") or "/usr/bin/lldb"
    lldb_avail = Path(lldb_bin).is_file()
    details = {
        "sip_enabled": sip_enabled,
        "sip_debugging_relaxed": sip_debugging_relaxed,
        "devtools_enabled": dev_enabled,
        "lldb_available": lldb_avail,
    }

    if not lldb_avail:
        return _make_check(
            "sip_and_lldb",
            "SIP & LLDB",
            "warn",
            "lldb not found (Xcode Command Line Tools missing)",
            hint="Install Xcode CLT (`xcode-select --install`) only if extracting new keys; existing keys.json still works.",
            details=details,
        )

    if sip_enabled is False:
        sip_str = "disabled"
    elif sip_enabled is True and sip_debugging_relaxed is True:
        sip_str = "enabled (debugging relaxed)"
    elif sip_enabled is True:
        sip_str = "enabled"
    else:
        sip_str = "unknown"
    dev_str = "enabled" if dev_enabled is True else ("disabled" if dev_enabled is False else "unknown")

    if sip_debugging_relaxed is True and dev_enabled is True:
        return _make_check(
            "sip_and_lldb",
            "SIP & LLDB",
            "ok",
            f"SIP={sip_str} and DevToolsSecurity=enabled for key extraction",
            details=details,
        )

    if sip_debugging_relaxed is False or dev_enabled is False:
        return _make_check(
            "sip_and_lldb",
            "SIP & LLDB",
            "info",
            f"SIP={sip_str}, DevToolsSecurity={dev_str}",
            hint="Normal reading/syncing works with SIP enabled. To run `wechat-mcp keys` against stock Hardened Runtime WeChat, enable DevToolsSecurity (`sudo DevToolsSecurity -enable`) and relax SIP debugging or attach to a debug-signed copy.",
            details=details,
        )

    return _make_check(
        "sip_and_lldb",
        "SIP & LLDB",
        "info",
        f"Could not determine SIP/DevToolsSecurity status (SIP={sip_str}, DevToolsSecurity={dev_str})",
        hint="Run `csrutil status` and `DevToolsSecurity -status` manually before running `wechat-mcp keys`.",
        details=details,
    )


def _check_keys_file(
    keys_path: Path,
    cfg: Optional[Config],
    wechat_base_dir: Optional[Path],
) -> Dict[str, Any]:
    has_env_or_cfg_img = bool(
        (cfg is not None and cfg.image_aes_key)
        or os.environ.get("WECHAT_IMAGE_AES_KEY")
    )
    if not keys_path.is_file():
        derived_img = (
            derive_v2_image_keys(wechat_base_dir, wxid=cfg.wxid if cfg else None)
            if (not has_env_or_cfg_img and wechat_base_dir is not None)
            else None
        )
        image_keys_available = has_env_or_cfg_img or bool(derived_img)
        img_source = (
            "configured"
            if has_env_or_cfg_img
            else ("derivable_offline" if derived_img else "not_found")
        )
        return _make_check(
            "keys_file",
            "Encryption Keys",
            "warn",
            f"keys.json not found yet (V2 image keys: {img_source})",
            hint="Run `wechat-mcp keys` (for DB keys) or `wechat-mcp keys --image-keys-only` (offline V2 image keys).",
            details={
                "exists": False,
                "db_key_count": 0,
                "image_keys_available": image_keys_available,
                "image_key_source": img_source,
            },
        )

    try:
        mode = keys_path.stat().st_mode & 0o777
    except OSError:
        mode = 0o600
    perms_ok = (mode & 0o077) == 0

    raw: Dict[str, Any] = {}
    parse_ok = True
    try:
        loaded = json.loads(keys_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            raw = loaded
        else:
            parse_ok = False
    except (OSError, ValueError):
        parse_ok = False

    if not parse_ok:
        return _make_check(
            "keys_file",
            "Encryption Keys",
            "fail",
            "keys.json could not be parsed as JSON",
            hint="Regenerate keys.json with `wechat-mcp keys`.",
            details={"exists": True, "parse_ok": False},
        )

    db_key_count = sum(1 for k in raw if not str(k).startswith("_"))
    has_cfg_img = bool(
        (cfg is not None and cfg.image_aes_key)
        or os.environ.get("WECHAT_IMAGE_AES_KEY")
        or raw.get("_image_aes_key")
        or raw.get("image_aes_key")
    )
    derived_img = None
    if not has_cfg_img and wechat_base_dir is not None:
        derived_img = derive_v2_image_keys(wechat_base_dir, wxid=cfg.wxid if cfg else None)

    image_keys_available = has_cfg_img or bool(derived_img)
    img_source = (
        "configured"
        if has_cfg_img
        else ("derivable_offline" if derived_img else "not_found")
    )

    if db_key_count == 0:
        return _make_check(
            "keys_file",
            "Encryption Keys",
            "warn",
            f"keys.json contains 0 database keys (image keys: {img_source})",
            hint="Run `wechat-mcp keys` while WeChat is active to extract SQLCipher DB keys.",
            details={
                "exists": True,
                "permissions_ok": perms_ok,
                "db_key_count": 0,
                "image_keys_available": image_keys_available,
                "image_key_source": img_source,
            },
        )

    if not perms_ok:
        return _make_check(
            "keys_file",
            "Encryption Keys",
            "warn",
            f"{db_key_count} DB key(s) present, but file permissions {oct(mode)} are wider than 0600",
            hint=f"Run `chmod 600 ~/.config/wechat-mcp/keys.json` to restrict access.",
            details={
                "exists": True,
                "permissions_ok": False,
                "db_key_count": db_key_count,
                "image_keys_available": image_keys_available,
                "image_key_source": img_source,
            },
        )

    return _make_check(
        "keys_file",
        "Encryption Keys",
        "ok",
        f"{db_key_count} DB key(s) stored cleanly (0600); V2 image keys: {img_source}",
        details={
            "exists": True,
            "permissions_ok": True,
            "db_key_count": db_key_count,
            "image_keys_available": image_keys_available,
            "image_key_source": img_source,
        },
    )


def _check_decrypted_snapshots(dec_dir: Path) -> Dict[str, Any]:
    if not dec_dir.is_dir():
        return _make_check(
            "decrypted_snapshots",
            "Decrypted Snapshots",
            "warn",
            "Decrypted database directory does not exist yet",
            hint="Run `wechat-mcp sync` to decrypt SQLCipher shards locally.",
            details={"exists": False, "message_shards": 0},
        )

    msg_shards = sorted((dec_dir / "message").glob("message_*.db")) if (dec_dir / "message").is_dir() else []
    media_shards = sorted((dec_dir / "message").glob("media_*.db")) if (dec_dir / "message").is_dir() else []
    presence = {
        "message_shards": len(msg_shards),
        "media_shards": len(media_shards),
        "contact": (dec_dir / "contact" / "contact.db").is_file(),
        "session": (dec_dir / "session" / "session.db").is_file(),
        "favorite": (dec_dir / "favorite" / "favorite.db").is_file(),
        "moments": (dec_dir / "sns" / "sns.db").is_file(),
        "hardlink": (dec_dir / "hardlink" / "hardlink.db").is_file(),
    }

    if len(msg_shards) == 0 and not presence["contact"]:
        return _make_check(
            "decrypted_snapshots",
            "Decrypted Snapshots",
            "warn",
            "No decrypted message or contact databases found",
            hint="Run `wechat-mcp sync` after extracting keys.json.",
            details={"exists": True, **presence},
        )

    latest_mtime = 0.0
    for p in [*msg_shards, dec_dir / "contact" / "contact.db", dec_dir / "session" / "session.db"]:
        try:
            if p.is_file():
                latest_mtime = max(latest_mtime, p.stat().st_mtime)
        except OSError:
            pass
    age_hours = round(max(0.0, time.time() - latest_mtime) / 3600.0, 1) if latest_mtime > 0 else None

    return _make_check(
        "decrypted_snapshots",
        "Decrypted Snapshots",
        "ok",
        (
            f"{len(msg_shards)} message shard(s), "
            f"contact={'yes' if presence['contact'] else 'no'}, "
            f"favorites={'yes' if presence['favorite'] else 'no'}, "
            f"moments={'yes' if presence['moments'] else 'no'}"
        ),
        details={"exists": True, **presence, "age_hours": age_hours},
    )


def _check_media_decoders(cfg: Optional[Config]) -> Dict[str, Any]:
    pilk_avail = importlib.util.find_spec("pilk") is not None
    ocr = select_ocr_backend()
    stt = select_transcriber(
        model_path=cfg.whisper_model_path if cfg else None,
        transcribe_cmd=cfg.transcribe_cmd if cfg else None,
    )
    details = {
        "pilk_available": pilk_avail,
        "ocr_backend": ocr.name,
        "ocr_available": ocr.available(),
        "stt_backend": stt.name,
        "stt_available": stt.available(),
    }
    if not pilk_avail and not ocr.available():
        return _make_check(
            "media_decoders",
            "Media Decoders",
            "warn",
            "pilk and local OCR unavailable",
            hint="Install `wechat-mcp[media]` for SILK voice decode; Apple Vision OCR requires macOS /usr/bin/swift.",
            details=details,
        )
    if not pilk_avail:
        return _make_check(
            "media_decoders",
            "Media Decoders",
            "warn",
            f"OCR={ocr.name}, pilk=missing (voice SILK->WAV disabled), STT={stt.name}",
            hint="Upgrade via Homebrew (v0.2.1+ bundles pilk) or install `wechat-mcp[media]`.",
            details=details,
        )
    return _make_check(
        "media_decoders",
        "Media Decoders",
        "ok",
        f"pilk=ready, OCR={ocr.name}, STT={stt.name if stt.available() else 'unconfigured'}",
        hint=None if stt.available() else stt.reason(),
        details=details,
    )


def _check_multimodal_index(dec_dir: Path) -> Dict[str, Any]:
    idx = MultimodalIndex(dec_dir)
    st = idx.stats()
    if not st.get("exists"):
        return _make_check(
            "multimodal_index",
            "Multimodal Index",
            "info",
            "Multimodal FTS5 index not built yet",
            hint="Run `wechat-mcp index --images` (or add `--voice` when Whisper is configured).",
            details={"exists": False, "total": 0},
        )
    return _make_check(
        "multimodal_index",
        "Multimodal Index",
        "ok",
        f"{st.get('total', 0)} indexed item(s) ({st.get('by_kind', {})})",
        details={"exists": True, "total": st.get("total", 0), "by_kind": st.get("by_kind", {})},
    )


def _check_outbound_send(cfg: Optional[Config]) -> Dict[str, Any]:
    send_cfg = SendAdapterConfig.from_env_and_config(cfg)
    configured = bool(send_cfg.api_url)
    return _make_check(
        "outbound_send",
        "Outbound Send Adapter",
        "ok" if configured else "info",
        (
            f"Configured ({send_cfg.send_scope}, token={'yes' if send_cfg.token else 'no'})"
            if configured
            else "Not configured (read-only mode)"
        ),
        details={
            "configured": configured,
            "send_scope": send_cfg.send_scope,
            "token_configured": bool(send_cfg.token),
        },
    )


def run_doctor(
    config_file: Optional[str] = None,
    db_dir: Optional[str] = None,
    *,
    wechat_app_path: Path = _DEFAULT_WECHAT_APP,
) -> Dict[str, Any]:
    """Run all read-only environment, permission, key, and decoder checks."""
    home = get_user_home()
    explicit_cfg = config_file or os.environ.get("WECHAT_CONFIG_FILE")
    default_cfg = home / ".config/wechat-mcp/config.json"
    pre_checks: List[Dict[str, Any]] = []
    json_cfg: Dict[str, Any] = {}
    config_invalid = False

    target_cfg_path: Optional[Path] = None
    require_exists = False
    if explicit_cfg:
        target_cfg_path = Path(explicit_cfg).expanduser()
        require_exists = True
    elif default_cfg.is_file():
        target_cfg_path = default_cfg

    if target_cfg_path is not None:
        if require_exists and not target_cfg_path.is_file():
            pre_checks.append(
                _make_check(
                    "config_file",
                    "Config File",
                    "fail",
                    "Specified config file not found",
                    hint="Pass an existing JSON file to --config or omit --config to use defaults.",
                    details={"exists": False, "parse_ok": False},
                )
            )
            config_invalid = True
        elif target_cfg_path.is_file():
            try:
                loaded = json.loads(target_cfg_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    json_cfg = loaded
                    bad_fields = [
                        k
                        for k in ("db_dir", "keys_file", "decrypted_dir", "decoded_image_dir", "runtime_dir", "wxid")
                        if k in json_cfg and json_cfg[k] is not None and not isinstance(json_cfg[k], str)
                    ]
                    if bad_fields:
                        pre_checks.append(
                            _make_check(
                                "config_file",
                                "Config File",
                                "fail",
                                f"Invalid config field type for {', '.join(bad_fields)} (expected string)",
                                hint="Verify config.json fields (`db_dir`, `wxid`, `keys_file`, `decrypted_dir`) are strings.",
                                details={"exists": True, "parse_ok": True, "load_ok": False},
                            )
                        )
                        config_invalid = True
                else:
                    pre_checks.append(
                        _make_check(
                            "config_file",
                            "Config File",
                            "fail",
                            "Config file is not a JSON object",
                            hint="Fix the config JSON object or remove the invalid config file.",
                            details={"exists": True, "parse_ok": False},
                        )
                    )
                    config_invalid = True
            except (OSError, ValueError):
                pre_checks.append(
                    _make_check(
                        "config_file",
                        "Config File",
                        "fail",
                        "Config file could not be read or parsed as JSON",
                        hint="Fix the config file syntax/permissions or remove the invalid config file.",
                        details={"exists": True, "parse_ok": False},
                    )
                )
                config_invalid = True

    cfg: Optional[Config] = None
    if not config_invalid:
        try:
            cfg = load_config(config_file=config_file, db_dir=db_dir)
        except Exception as exc:
            cfg = None
            err_msg = str(exc)
            if explicit_cfg and "No WeChat accounts found" not in err_msg:
                pre_checks.append(
                    _make_check(
                        "config_file",
                        "Config File",
                        "fail",
                        redact_sensitive(f"Invalid configuration: {err_msg}"),
                        hint="Verify config.json fields (`db_dir`, `wxid`, `keys_file`, `decrypted_dir`).",
                        details={"exists": True, "parse_ok": True, "load_ok": False},
                    )
                )

    raw_cfg_keys = json_cfg.get("keys_file")
    cfg_keys_str = raw_cfg_keys.strip() if isinstance(raw_cfg_keys, str) and raw_cfg_keys.strip() else None
    raw_keys = (
        str(cfg.keys_file)
        if cfg is not None
        else (os.environ.get("WECHAT_KEYS_FILE") or cfg_keys_str)
    )
    keys_path = (
        Path(raw_keys).expanduser().resolve()
        if raw_keys
        else (home / ".config/wechat-mcp/keys.json").resolve()
    )
    raw_cfg_dec = json_cfg.get("decrypted_dir")
    cfg_dec_str = raw_cfg_dec.strip() if isinstance(raw_cfg_dec, str) and raw_cfg_dec.strip() else None
    raw_dec = (
        str(cfg.decrypted_dir)
        if cfg is not None
        else (os.environ.get("WECHAT_DECRYPTED_DIR") or cfg_dec_str)
    )
    dec_dir = (
        Path(raw_dec).expanduser().resolve()
        if raw_dec
        else (home / ".local/share/wechat-mcp/decrypted").resolve()
    )
    wechat_base_dir: Optional[Path] = cfg.wechat_base_dir if cfg is not None else None
    if wechat_base_dir is None:
        if db_dir:
            p = Path(db_dir).expanduser().resolve()
            wechat_base_dir = p.parent if p.name == "db_storage" else p
        else:
            accounts = discover_accounts()
            if accounts:
                wechat_base_dir = accounts[0].account_dir

    checks = pre_checks + [
        _check_wechat_app(wechat_app_path),
        _check_full_disk_access(home, cfg),
        _check_sip_and_lldb(),
        _check_keys_file(keys_path, cfg, wechat_base_dir),
        _check_decrypted_snapshots(dec_dir),
        _check_media_decoders(cfg),
        _check_multimodal_index(dec_dir),
        _check_outbound_send(cfg),
    ]

    counts = {"ok": 0, "warn": 0, "fail": 0, "info": 0}
    for chk in checks:
        st = chk["status"]
        counts[st] = counts.get(st, 0) + 1

    if counts["fail"] > 0:
        overall = "fail"
    elif counts["warn"] > 0:
        overall = "warn"
    else:
        overall = "ok"

    return {
        "schema": "wechat.core.doctor.v1",
        "version": __version__,
        "overall": overall,
        "counts": counts,
        "checks": checks,
    }


def format_doctor_report(report: Dict[str, Any]) -> str:
    """Format doctor report as a clean, human-readable terminal checklist."""
    lines = [
        f"wechat-mcp doctor (v{report.get('version', __version__)}) — overall: {str(report.get('overall', 'ok')).upper()}",
        "=" * 60,
    ]
    for chk in report.get("checks", []):
        badge = f"[{str(chk.get('status', 'info')).upper():4s}]"
        lines.append(f"{badge} {chk.get('title')}: {chk.get('summary')}")
        if chk.get("hint"):
            lines.append(f"       -> {chk['hint']}")
    return "\n".join(lines)
