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
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from wechat_mcp import __version__
from wechat_mcp.bridge_client import derive_bridge_base_url, fetch_bridge_status
from wechat_mcp.config import (
    Config,
    WeChatConfigError,
    _validate_imported_archive_path_str,
    discover_accounts,
    get_user_home,
    load_config,
    load_send_config_fallback,
    resolve_imported_archive_path,
)
from wechat_mcp.crypto.decrypt import SQLITE_HDR, verify_page1_hmac
from wechat_mcp.crypto.image_keys import (
    collect_v2_dat_samples,
    derive_v2_image_keys,
    discover_kvcomm_uins,
)
from wechat_mcp.crypto.kdf import _read_page1_safe, _resolve_contained_db
from wechat_mcp.crypto.byok_import import discover_external_key_sources
from wechat_mcp.platform.process import find_wechat_pid
from wechat_mcp.platform.secrets import has_saved_passphrase
from wechat_mcp.db.multimodal_index import MultimodalIndex, select_ocr_backend, select_transcriber
from wechat_mcp.db.opus_audio import find_libopus
from wechat_mcp.importers.forward_zip import ImportedArchiveReader
from wechat_mcp.privacy import PrivacyPolicy, redact_sensitive
from wechat_mcp.send import SendAdapterConfig, resolve_outbound_ledger_path
from wechat_mcp.send_policy import SendSafetyPolicy
from wechat_mcp.setup_wizard import classify_wechat_series

_DEFAULT_WECHAT_APP = Path("/Applications/WeChat.app")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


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


def _derive_image_keys(
    wechat_base_dir: Optional[Path],
    wxid: Optional[str],
) -> tuple[Optional[Dict[str, Any]], str]:
    """Derive V2 image keys once and explain a failure instead of a bare not_found."""
    if wechat_base_dir is None:
        return None, "not_found"
    base = Path(wechat_base_dir).expanduser()
    if base.is_symlink() or not base.is_dir():
        return None, "not_found"
    samples = collect_v2_dat_samples(base)
    if not samples:
        return None, "no_v2_samples"
    derived = derive_v2_image_keys(base, wxid=wxid, samples=samples)
    if derived:
        return derived, "derivable_offline"
    if not discover_kvcomm_uins(base, wxid=wxid):
        return None, "account_not_logged_in"
    return None, "not_found"


def _verify_keys_against_db_dir(
    raw: Dict[str, Any],
    db_dir: Optional[Path],
) -> Tuple[int, int, List[str]]:
    """Verify existing encrypted DB Page 1 HMACs without touching or writing DB files."""
    if db_dir is None or db_dir.is_symlink() or not db_dir.is_dir():
        return 0, 0, []

    checked = 0
    verified = 0
    mismatched: List[str] = []
    for rel_path in sorted(str(k) for k in raw if not str(k).startswith("_")):
        db_path = _resolve_contained_db(db_dir, rel_path)
        if db_path is None:
            continue
        page1 = _read_page1_safe(db_path)
        if page1 is None or page1.startswith(SQLITE_HDR):
            continue
        checked += 1
        entry = raw.get(rel_path)
        raw_key = entry.get("enc_key") if isinstance(entry, dict) else entry
        if not isinstance(raw_key, str):
            mismatched.append(rel_path)
            continue
        cleaned = raw_key.strip()
        if not _HEX64_RE.fullmatch(cleaned):
            mismatched.append(rel_path)
            continue
        try:
            key_bytes = bytes.fromhex(cleaned)
        except ValueError:
            mismatched.append(rel_path)
            continue
        if verify_page1_hmac(page1, key_bytes):
            verified += 1
        else:
            mismatched.append(rel_path)

    return checked, verified, mismatched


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
        if has_env_or_cfg_img:
            derived_img, img_source = None, "configured"
        else:
            derived_img, img_source = _derive_image_keys(
                wechat_base_dir, cfg.wxid if cfg else None
            )
        image_keys_available = has_env_or_cfg_img or bool(derived_img)
        return _make_check(
            "keys_file",
            "Encryption Keys",
            "warn",
            f"keys.json not found yet (V2 image keys: {img_source})",
            hint=(
                "Log in to the WeChat desktop client once (a logged-out client clears its "
                "kvcomm UIN), then rerun `wechat-mcp keys --image-keys-only`."
                if img_source == "account_not_logged_in"
                else "Run `wechat-mcp keys` (for DB keys) or `wechat-mcp keys --image-keys-only` (offline V2 image keys)."
            ),
            details={
                "exists": False,
                "db_key_count": 0,
                "checked_db_count": 0,
                "verified_db_count": 0,
                "mismatched_dbs": [],
                "passphrase_saved": False,
                "image_keys_available": image_keys_available,
                "image_key_source": img_source,
            },
        )

    try:
        mode = keys_path.stat().st_mode & 0o777
    except OSError:
        mode = 0o600
    perms_ok = True if os.name == "nt" else ((mode & 0o077) == 0)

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
            details={"exists": True, "parse_ok": False, "passphrase_saved": False},
        )

    db_key_count = sum(1 for k in raw if not str(k).startswith("_"))
    has_cfg_img = bool(
        (cfg is not None and cfg.image_aes_key)
        or os.environ.get("WECHAT_IMAGE_AES_KEY")
        or raw.get("_image_aes_key")
        or raw.get("image_aes_key")
    )
    if has_cfg_img:
        derived_img, img_source = None, "configured"
    else:
        derived_img, img_source = _derive_image_keys(
            wechat_base_dir, cfg.wxid if cfg else None
        )

    image_keys_available = has_cfg_img or bool(derived_img)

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
                "checked_db_count": 0,
                "verified_db_count": 0,
                "mismatched_dbs": [],
                "passphrase_saved": False,
                "image_keys_available": image_keys_available,
                "image_key_source": img_source,
            },
        )

    try:
        passphrase_saved = has_saved_passphrase(
            wxid=cfg.wxid if cfg is not None else None,
            keys_file=keys_path,
        )
    except Exception:
        passphrase_saved = False

    db_dir: Optional[Path] = None
    if cfg is not None and cfg.db_dir is not None and not cfg.db_dir.is_symlink() and cfg.db_dir.is_dir():
        db_dir = cfg.db_dir
    elif wechat_base_dir is not None:
        candidate = wechat_base_dir / "db_storage"
        if not candidate.is_symlink() and candidate.is_dir():
            db_dir = candidate

    checked_db_count, verified_db_count, mismatched_dbs = _verify_keys_against_db_dir(raw, db_dir)
    hmac_suffix = f" ({verified_db_count}/{checked_db_count} HMAC verified)" if checked_db_count > 0 else ""
    pp_suffix = "; passphrase auto-heal: ready" if passphrase_saved else ""

    if mismatched_dbs:
        preview = ", ".join(mismatched_dbs[:3])
        extra = f" (+{len(mismatched_dbs) - 3} more)" if len(mismatched_dbs) > 3 else ""
        perm_note = f"; file permissions {oct(mode)} are wider than 0600" if not perms_ok else ""
        summary = redact_sensitive(
            f"{db_key_count} DB key(s) present, {len(mismatched_dbs)} Page 1 HMAC mismatch(es) "
            f"({verified_db_count}/{checked_db_count} HMAC verified: {preview}{extra}){perm_note}"
        )
        return _make_check(
            "keys_file",
            "Encryption Keys",
            "fail",
            summary,
            hint=(
                "Re-extract mismatched keys (`wechat-mcp keys --save-passphrase` or "
                "`wechat-mcp keys --shadow-bootstrap --save-passphrase`) to refresh rotated database salts."
            ),
            details={
                "exists": True,
                "permissions_ok": perms_ok,
                "db_key_count": db_key_count,
                "checked_db_count": checked_db_count,
                "verified_db_count": verified_db_count,
                "mismatched_dbs": mismatched_dbs,
                "passphrase_saved": passphrase_saved,
                "image_keys_available": image_keys_available,
                "image_key_source": img_source,
            },
        )

    if not perms_ok:
        return _make_check(
            "keys_file",
            "Encryption Keys",
            "warn",
            f"{db_key_count} DB key(s) present, but file permissions {oct(mode)} are wider than 0600{hmac_suffix}{pp_suffix}",
            hint="Run `chmod 600 ~/.config/wechat-mcp/keys.json` to restrict access.",
            details={
                "exists": True,
                "permissions_ok": False,
                "db_key_count": db_key_count,
                "checked_db_count": checked_db_count,
                "verified_db_count": verified_db_count,
                "mismatched_dbs": [],
                "passphrase_saved": passphrase_saved,
                "image_keys_available": image_keys_available,
                "image_key_source": img_source,
            },
        )

    return _make_check(
        "keys_file",
        "Encryption Keys",
        "ok",
        f"{db_key_count} DB key(s) stored cleanly (0600){hmac_suffix}; V2 image keys: {img_source}{pp_suffix}",
        details={
            "exists": True,
            "permissions_ok": True,
            "db_key_count": db_key_count,
            "checked_db_count": checked_db_count,
            "verified_db_count": verified_db_count,
            "mismatched_dbs": [],
            "passphrase_saved": passphrase_saved,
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
    libopus_path = find_libopus()
    libopus_avail = bool(libopus_path)
    ocr = select_ocr_backend()
    stt = select_transcriber(
        model_path=cfg.whisper_model_path if cfg else None,
        transcribe_cmd=cfg.transcribe_cmd if cfg else None,
    )
    details = {
        "pilk_available": pilk_avail,
        "libopus_available": libopus_avail,
        "libopus_path": redact_sensitive(libopus_path) if libopus_path else None,
        "ocr_backend": ocr.name,
        "ocr_available": ocr.available(),
        "stt_backend": stt.name,
        "stt_available": stt.available(),
    }
    opus_label = "ready" if libopus_avail else "missing"
    if not pilk_avail and not ocr.available():
        return _make_check(
            "media_decoders",
            "Media Decoders",
            "warn",
            f"pilk and local OCR unavailable (libopus={opus_label})",
            hint="Install `popcornnn-wechat-mcp[media]` for SILK voice decode; Apple Vision OCR requires macOS /usr/bin/swift.",
            details=details,
        )
    if not pilk_avail:
        return _make_check(
            "media_decoders",
            "Media Decoders",
            "warn",
            f"OCR={ocr.name}, pilk=missing (voice SILK->WAV disabled), libopus={opus_label}, STT={stt.name}",
            hint="Upgrade via Homebrew (v0.2.1+ bundles pilk) or install `popcornnn-wechat-mcp[media]`.",
            details=details,
        )
    return _make_check(
        "media_decoders",
        "Media Decoders",
        "ok",
        f"pilk=ready, libopus={opus_label}, OCR={ocr.name}, STT={stt.name if stt.available() else 'unconfigured'}",
        hint=None if stt.available() else stt.reason(),
        details=details,
    )


def _check_imported_archive(
    cfg: Optional[Config],
    *,
    json_cfg: Optional[Dict[str, Any]] = None,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Check imported forward-ZIP SQLite presence and 0600 permissions strictly read-only."""
    try:
        if cfg is not None:
            archive_path = resolve_imported_archive_path(cfg)
        else:
            raw_env = os.environ.get("WECHAT_IMPORTED_ARCHIVE_PATH")
            raw_json = (json_cfg or {}).get("imported_archive_path")
            if raw_env is not None and raw_env != "":
                validated = _validate_imported_archive_path_str(
                    raw_env, source="WECHAT_IMPORTED_ARCHIVE_PATH"
                )
                assert validated is not None
                archive_path = validated
            elif isinstance(raw_json, str) and raw_json.strip():
                validated = _validate_imported_archive_path_str(
                    raw_json, source="imported_archive_path"
                )
                assert validated is not None
                archive_path = validated
            else:
                base_home = home or get_user_home()
                raw_rt = os.environ.get("WECHAT_RUNTIME_DIR") or (
                    json_cfg.get("runtime_dir") if isinstance((json_cfg or {}).get("runtime_dir"), str) else None
                )
                rt_dir = (
                    Path(raw_rt).expanduser().resolve()
                    if raw_rt
                    else (base_home / ".local/share/wechat-mcp/runtime").resolve()
                )
                imported_dir = rt_dir / "imported"
                if imported_dir.is_symlink():
                    raise WeChatConfigError(
                        "Invalid imported archive directory: symlink is not permitted"
                    )
                archive_path = imported_dir / "imported.sqlite"
    except (WeChatConfigError, OSError, ValueError) as exc:
        return _make_check(
            "imported_archive",
            "Imported ZIP Archive",
            "warn",
            redact_sensitive(str(exc)),
            details={"exists": False, "valid": False},
        )

    if archive_path.is_symlink() or (
        archive_path.parent.name
        and str(archive_path.parent) not in {"/tmp", "/var", "/etc"}
        and archive_path.parent.is_symlink()
    ):
        return _make_check(
            "imported_archive",
            "Imported ZIP Archive",
            "warn",
            "Imported archive path is a symlink (refused for security)",
            hint="Use a regular owner-only file path for imported_archive_path.",
            details={"exists": True, "is_symlink": True},
        )

    if not archive_path.is_file():
        return _make_check(
            "imported_archive",
            "Imported ZIP Archive",
            "info",
            "No imported forward-ZIP archive initialized yet",
            hint="Import exported WeChat ZIP chats with `wechat-mcp import-zip <zip_path>`.",
            details={"exists": False},
        )

    try:
        mode = archive_path.stat().st_mode & 0o777
    except OSError:
        mode = 0o600
    perms_ok = True if os.name == "nt" else ((mode & 0o077) == 0)
    sessions = ImportedArchiveReader(archive_path).list_sessions()
    details = {
        "exists": True,
        "permissions_ok": perms_ok,
        "mode": oct(mode),
        "sessions_count": len(sessions),
    }
    if not perms_ok:
        return _make_check(
            "imported_archive",
            "Imported ZIP Archive",
            "warn",
            f"Imported archive exists ({len(sessions)} session(s)), but permissions {oct(mode)} are wider than 0600",
            hint="Restrict permissions to 0600 (`chmod 600`) on your imported archive SQLite file.",
            details=details,
        )
    return _make_check(
        "imported_archive",
        "Imported ZIP Archive",
        "ok",
        f"Imported archive ready (0600, {len(sessions)} session(s))",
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


def _read_existing_outbound_state(ledger_path: Path) -> Optional[Dict[str, Any]]:
    """Inspect an existing outbound ledger strictly read-only without creating files."""
    if not ledger_path.is_file():
        return None
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(f"{ledger_path.as_uri()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(queue_state);").fetchall()
        }
        paused = False
        paused_reason: Optional[str] = None
        consecutive_failures = 0
        if "paused" in cols:
            select_cols = ["paused"]
            if "paused_reason" in cols:
                select_cols.append("paused_reason")
            if "consecutive_failures" in cols:
                select_cols.append("consecutive_failures")
            q_row = conn.execute(
                f"SELECT {', '.join(select_cols)} FROM queue_state WHERE id = 1;"
            ).fetchone()
            if q_row:
                paused = bool(q_row["paused"])
                if "paused_reason" in cols and q_row["paused_reason"]:
                    paused_reason = redact_sensitive(str(q_row["paused_reason"]))
                if "consecutive_failures" in cols:
                    consecutive_failures = int(q_row["consecutive_failures"] or 0)
        awaiting_approval = 0
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM outbound_ledger WHERE state = 'awaiting_approval';"
        ).fetchone()
        if row:
            awaiting_approval = int(row["n"] or 0)
        return {
            "unreadable": False,
            "paused": paused,
            "paused_reason": paused_reason,
            "consecutive_failures": consecutive_failures,
            "awaiting_approval": awaiting_approval,
        }
    except sqlite3.Error as exc:
        return {
            "unreadable": True,
            "error": redact_sensitive(str(exc)),
        }
    finally:
        if conn is not None:
            conn.close()


def _check_outbound_send(
    cfg: Optional[Config],
    *,
    wechat_version: Optional[str] = None,
    outbound_mode: Optional[str] = None,
) -> Dict[str, Any]:
    try:
        send_cfg = SendAdapterConfig.from_env_and_config(cfg)
        policy = SendSafetyPolicy.from_env_and_config(cfg)
    except (ValueError, WeChatConfigError) as exc:
        return _make_check(
            "outbound_send",
            "Outbound Send Adapter",
            "fail",
            redact_sensitive(f"Invalid outbound send configuration: {exc}"),
            hint="Fix WECHAT_SEND_* / WECHAT_REPLY_* environment variables or config.json send_* fields.",
            details={"configured": False, "valid": False},
        )
    configured = bool(send_cfg.api_url)
    ledger_path = resolve_outbound_ledger_path(config=cfg)
    ledger_state = _read_existing_outbound_state(ledger_path)
    wechat_series = classify_wechat_series(wechat_version)

    quotas = {
        "min_target_interval_seconds": policy.min_target_interval_seconds,
        "min_global_interval_seconds": policy.min_global_interval_seconds,
        "max_per_minute": policy.max_per_minute,
        "max_per_hour": policy.max_per_hour,
        "max_per_day": policy.max_per_day,
        "max_body_length": policy.max_body_length,
        "dedupe_window_seconds": policy.dedupe_window_seconds,
        "max_identical_targets_in_window": policy.max_identical_targets_in_window,
    }
    details: Dict[str, Any] = {
        "configured": configured,
        "send_scope": send_cfg.send_scope,
        "token_configured": bool(send_cfg.token),
        "require_allowlist": policy.require_allowlist,
        "allowlist_count": len(policy.allowed_targets),
        "allow_groups": policy.allow_groups,
        "quotas": quotas,
        "circuit_breaker_threshold": policy.circuit_breaker_threshold,
        "approval_mode": policy.approval_mode,
        "quiet_hours": policy.quiet_hours,
        "ledger_exists": ledger_state is not None,
        "wechat_series": wechat_series,
    }
    if outbound_mode:
        details["outbound_mode"] = outbound_mode
    if ledger_state is not None and ledger_state.get("unreadable"):
        details["ledger_unreadable"] = True
        details["ledger_error"] = ledger_state.get("error")
        return _make_check(
            "outbound_send",
            "Outbound Send Adapter",
            "warn",
            f"Outbound ledger exists but is unreadable ({ledger_state.get('error')})",
            hint="Check file permissions and SQLite integrity of outbound.sqlite.",
            details=details,
        )

    if ledger_state is not None:
        details["paused"] = ledger_state["paused"]
        details["paused_reason"] = ledger_state["paused_reason"]
        details["consecutive_failures"] = ledger_state["consecutive_failures"]
        details["awaiting_approval"] = ledger_state["awaiting_approval"]

    bridge_status: Optional[Dict[str, Any]] = None
    if configured and send_cfg.api_url:
        try:
            derive_bridge_base_url(send_cfg.api_url, require_loopback=True)
        except ValueError:
            bridge_status = None
        else:
            bridge_status = fetch_bridge_status(
                send_cfg.api_url,
                token=send_cfg.token,
                timeout=1.0,
            )
            details["bridge"] = bridge_status

    if ledger_state is not None and ledger_state["paused"]:
        reason = ledger_state["paused_reason"] or "manual pause"
        return _make_check(
            "outbound_send",
            "Outbound Send Adapter",
            "warn",
            f"Outbound queue paused ({reason})",
            hint="Inspect queue with `wechat-mcp send-queue status` and run `wechat-mcp send-queue resume` after fixing the adapter.",
            details=details,
        )

    if bridge_status and bridge_status.get("reachable"):
        transport = bridge_status.get("transport")
        if transport == "wxsend" and wechat_series == "4.2+":
            return _make_check(
                "outbound_send",
                "Outbound Send Adapter",
                "warn",
                "Loopback bridge uses GUI `wxsend` while WeChat 4.2+ enables NSWindowSharingNone and risks forced re-login",
                hint="Switch `wechat-send-bridge` to official iLink Bot (`BRIDGE_TRANSPORT=ilink`) and configure `wechat-mcp setup --outbound --outbound-mode ilink`.",
                details=details,
            )
        if transport == "ilink" and not bridge_status.get("ilink_authenticated"):
            return _make_check(
                "outbound_send",
                "Outbound Send Adapter",
                "warn",
                "Loopback iLink bridge is running but not QR-authenticated yet",
                hint="Authorize iLink Bot by running `ILINK_TOKEN_FILE=./ilink-token.json python3 src/ilink.py qr-login --open` in `wechat-send-bridge`.",
                details=details,
            )
        if bridge_status.get("paused"):
            b_reason = bridge_status.get("paused_reason") or "paused"
            return _make_check(
                "outbound_send",
                "Outbound Send Adapter",
                "warn",
                f"Loopback bridge guard is paused ({b_reason})",
                hint="Inspect with `wechat-mcp send-queue bridge-status` or the bridge localhost dashboard.",
                details=details,
            )

    if configured and not policy.require_allowlist and not policy.allowed_targets:
        return _make_check(
            "outbound_send",
            "Outbound Send Adapter",
            "warn",
            f"Configured ({send_cfg.send_scope}, allowlist disabled and empty)",
            hint="Set WECHAT_SEND_REQUIRE_ALLOWLIST=1 or configure WECHAT_SEND_ALLOWED_TARGETS to restrict recipients.",
            details=details,
        )

    if configured:
        bridge_note = ""
        if bridge_status is not None:
            if bridge_status.get("reachable"):
                bridge_note = (
                    f", bridge={bridge_status.get('transport')}/{bridge_status.get('send_mode')}"
                )
            else:
                bridge_note = ", bridge=unreachable"
        return _make_check(
            "outbound_send",
            "Outbound Send Adapter",
            "ok",
            (
                f"Configured ({send_cfg.send_scope}, "
                f"allowlist={'required' if policy.require_allowlist else 'optional'}, "
                f"token={'yes' if send_cfg.token else 'no'}"
                f"{bridge_note})"
            ),
            details=details,
        )

    return _make_check(
        "outbound_send",
        "Outbound Send Adapter",
        "info",
        "Not configured (read-only mode)",
        details=details,
    )


def _check_external_key_sources(home: Path) -> Dict[str, Any]:
    """Summarize external BYOK key/passphrase sources without reading secret material."""
    discovered = discover_external_key_sources(home=home)
    summaries = [
        {
            "source_format": item["source_format"],
            "material_type": item["material_type"],
            "exists": bool(item["exists"]),
            "valid_format": bool(item["valid_format"]),
            "entry_count": int(item["entry_count"]),
        }
        for item in discovered
    ]
    available = [s for s in summaries if s["exists"] and s["valid_format"] and s["entry_count"] > 0]
    details = {"available_count": len(available), "sources": summaries}
    if available:
        desc = ", ".join(f"{s['source_format']}:{s['entry_count']}" for s in available)
        return _make_check(
            "external_byok_sources",
            "External BYOK Sources",
            "ok",
            f"{len(available)} external BYOK source(s) detected ({desc})",
            hint="Import into keys.json with `wechat-mcp keys --import <path>`.",
            details=details,
        )
    return _make_check(
        "external_byok_sources",
        "External BYOK Sources",
        "info",
        "No external BYOK key sources detected",
        details=details,
    )


def _check_privacy_policy(cfg: Optional[Config]) -> Dict[str, Any]:
    """Report active PrivacyPolicy hide-list rule counts without exposing names or values."""
    policy = PrivacyPolicy.from_env_and_config(cfg)
    summary_dict = policy.summary()
    if summary_dict["active"]:
        return _make_check(
            "privacy_policy",
            "Privacy Hide-List",
            "ok",
            (
                f"Active ({summary_dict['excluded_contacts_count']} contact(s), "
                f"{summary_dict['excluded_groups_count']} group(s), "
                f"{summary_dict['excluded_tags_count']} tag(s))"
            ),
            details=summary_dict,
        )
    return _make_check(
        "privacy_policy",
        "Privacy Hide-List",
        "info",
        "No privacy hide-list rules configured (0 contacts, 0 groups, 0 tags)",
        details=summary_dict,
    )


def _check_agent_skill(home: Path) -> Dict[str, Any]:
    """Check whether wechat-mcp agent SKILL.md is present in repo or local agent skill dirs."""
    repo_skill = Path(__file__).resolve().parents[2] / "skills" / "wechat-mcp" / "SKILL.md"
    installed_candidates = (
        home / ".agents" / "skills" / "wechat-mcp" / "SKILL.md",
        home / ".claude" / "skills" / "wechat-mcp" / "SKILL.md",
        home / ".codex" / "skills" / "wechat-mcp" / "SKILL.md",
    )
    repo_present = repo_skill.is_file()
    installed_count = sum(1 for p in installed_candidates if p.is_file())
    details = {"repo_skill": repo_present, "installed_count": installed_count}
    if repo_present or installed_count > 0:
        parts = []
        if repo_present:
            parts.append("bundled")
        if installed_count > 0:
            parts.append(f"{installed_count} user install(s)")
        return _make_check(
            "agent_skill",
            "Agent Skill (SKILL.md)",
            "ok",
            f"Agent SKILL.md present ({', '.join(parts)})",
            details=details,
        )
    return _make_check(
        "agent_skill",
        "Agent Skill (SKILL.md)",
        "info",
        "Agent SKILL.md not installed locally",
        hint="Install via `npx skills add Popcornnnnnnnn/wechat-mcp`.",
        details=details,
    )


def _is_env_only_config_error(msg: str) -> bool:
    """Return True when a config validation error comes from env vars rather than config.json."""
    return any(
        token in msg
        for token in (
            "WECHAT_SEND_",
            "WECHAT_REPLY_",
            "ONEBOT_",
            "WECHAT_LIVE_SQLCIPHER",
            "WECHAT_EXCLUDED_",
            "WECHAT_IMPORTED_ARCHIVE_PATH",
        )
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
                        for k in (
                            "db_dir",
                            "keys_file",
                            "decrypted_dir",
                            "decoded_image_dir",
                            "media_export_dir",
                            "audio_export_dir",
                            "recall_archive_path",
                            "imported_archive_path",
                            "runtime_dir",
                            "wxid",
                        )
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
            if "No WeChat accounts found" in err_msg:
                try:
                    cfg = load_send_config_fallback(config_file=config_file)
                except Exception as fb_exc:
                    cfg = None
                    fb_msg = str(fb_exc)
                    if (
                        (target_cfg_path is not None or explicit_cfg)
                        and not _is_env_only_config_error(fb_msg)
                    ):
                        pre_checks.append(
                            _make_check(
                                "config_file",
                                "Config File",
                                "fail",
                                redact_sensitive(f"Invalid configuration: {fb_msg}"),
                                hint="Verify config.json fields (`db_dir`, `wxid`, `keys_file`, `decrypted_dir`, `send_*`).",
                                details={"exists": True, "parse_ok": True, "load_ok": False},
                            )
                        )
            elif (
                (explicit_cfg or (target_cfg_path is not None and target_cfg_path.is_file()))
                and not _is_env_only_config_error(err_msg)
            ):
                pre_checks.append(
                    _make_check(
                        "config_file",
                        "Config File",
                        "fail",
                        redact_sensitive(f"Invalid configuration: {err_msg}"),
                        hint="Verify config.json fields (`db_dir`, `wxid`, `keys_file`, `decrypted_dir`, `send_*`).",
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

    wechat_app_chk = _check_wechat_app(wechat_app_path)
    wechat_version = (wechat_app_chk.get("details") or {}).get("version")
    raw_mode = json_cfg.get("send_outbound_mode")
    outbound_mode = raw_mode.strip().lower() if isinstance(raw_mode, str) and raw_mode.strip() else None
    checks = pre_checks + [
        wechat_app_chk,
        _check_full_disk_access(home, cfg),
        _check_sip_and_lldb(),
        _check_keys_file(keys_path, cfg, wechat_base_dir),
        _check_decrypted_snapshots(dec_dir),
        _check_media_decoders(cfg),
        _check_multimodal_index(dec_dir),
        _check_imported_archive(cfg, json_cfg=json_cfg, home=home),
        _check_outbound_send(cfg, wechat_version=wechat_version, outbound_mode=outbound_mode),
        _check_external_key_sources(home),
        _check_privacy_policy(cfg),
        _check_agent_skill(home),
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
