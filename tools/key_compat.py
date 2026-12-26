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

"""Maintainer tool: check WeChat version x key-extraction method compatibility."""
from __future__ import annotations

import argparse
import json
import os
import platform
import plistlib
import re
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

MATRIX_PATH = ROOT / "docs" / "key-compatibility.json"
DEFAULT_WECHAT_APP = Path("/Applications/WeChat.app")
SCHEMA_MATRIX = "chatvault.key-compatibility.v1"
SCHEMA_STATUS = "chatvault.key-compat-status.v1"
SCHEMA_CHECK = "chatvault.key-compat-check.v1"
METHODS = ("lldb", "vm", "shadow")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_CODE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_METHOD_FIELDS = (
    "status",
    "checked_at",
    "chatvault_version",
    "verified_dbs",
    "total_dbs",
    "duration_seconds",
    "error_code",
    "notes",
)


def get_chatvault_version() -> str:
    """Read the package version without importing optional runtime dependencies."""
    try:
        from chatvault_mcp import __version__

        if isinstance(__version__, str) and __version__.strip():
            return __version__.strip()
    except Exception:
        pass
    try:
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
        if match:
            return match.group(1)
    except OSError:
        pass
    return "unknown"


def current_platform() -> Tuple[str, Optional[str]]:
    """Return normalized platform name and OS version; never raises on non-macOS."""
    raw_platform = sys.platform or "unknown"
    if raw_platform == "darwin":
        try:
            version = platform.mac_ver()[0]
        except Exception:
            version = ""
        if not version:
            try:
                version = platform.release()
            except Exception:
                version = ""
        return "macos", version or None
    if raw_platform in ("win32", "cygwin"):
        name = "windows"
    elif raw_platform.startswith("linux"):
        name = "linux"
    else:
        name = raw_platform
    try:
        version = platform.release()
    except Exception:
        version = ""
    return name, version or None


def read_wechat_bundle(app_path: Path = DEFAULT_WECHAT_APP) -> Dict[str, Any]:
    """Read CFBundleShortVersionString and CFBundleVersion from a WeChat app bundle."""
    path = Path(app_path).expanduser()
    info: Dict[str, Any] = {
        "path": str(path),
        "found": path.is_dir(),
        "version": None,
        "build": None,
        "error": None,
    }
    info_plist = path / "Contents" / "Info.plist"
    if not path.is_dir():
        info["error"] = "wechat_app_not_found"
        return info
    if not info_plist.is_file():
        info["error"] = "info_plist_not_found"
        return info
    try:
        with info_plist.open("rb") as source:
            plist = plistlib.load(source)
    except Exception as exc:
        info["error"] = type(exc).__name__
        return info
    if not isinstance(plist, dict):
        info["error"] = "invalid_info_plist"
        return info
    for field, key in (("version", "CFBundleShortVersionString"), ("build", "CFBundleVersion")):
        value = plist.get(key)
        if value is not None:
            text = str(value).strip()
            if text:
                info[field] = text
    if info["version"] is None and info["build"] is None:
        info["error"] = "bundle_version_missing"
    return info


def _matrix_path(matrix_path: Optional[Path] = None) -> Path:
    return Path(matrix_path) if matrix_path is not None else MATRIX_PATH


def load_matrix(matrix_path: Optional[Path] = None) -> Tuple[Dict[str, Any], List[str]]:
    """Load the matrix; return an empty matrix plus warning codes on missing/invalid input."""
    path = _matrix_path(matrix_path)
    empty: Dict[str, Any] = {"schema": SCHEMA_MATRIX, "entries": []}
    warnings: List[str] = []
    if not path.is_file():
        return empty, ["matrix_missing"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return empty, ["matrix_invalid_json"]
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return empty, ["matrix_invalid_schema"]
    if data.get("schema") != SCHEMA_MATRIX:
        warnings.append("matrix_schema_mismatch")
    return data, warnings


def _normalize_platform(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text == "darwin":
        return "macos"
    if text in ("win32", "cygwin"):
        return "windows"
    return text


def _normalize_platform_version(value: Any) -> Optional[str]:
    text = str(value).strip() if value is not None else ""
    return text or None


def find_entry(
    matrix: Dict[str, Any],
    platform_name: str,
    wechat_version: Optional[str],
    wechat_build: Optional[str],
    platform_version: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Find a matrix entry by platform/version/build, matching OS version strictly.

    Exact platform_version matches win; entries recorded without a platform_version
    (historical records) remain a compatibility fallback. Entries pinned to another
    OS version never match.
    """
    if not wechat_version or not wechat_build:
        return None
    entries = matrix.get("entries")
    if not isinstance(entries, list):
        return None
    candidates: List[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if _normalize_platform(entry.get("platform")) != _normalize_platform(platform_name):
            continue
        if str(entry.get("wechat_version") or "").strip() != str(wechat_version).strip():
            continue
        if str(entry.get("wechat_build") or "").strip() != str(wechat_build).strip():
            continue
        candidates.append(entry)
    if not candidates:
        return None
    target_version = _normalize_platform_version(platform_version)
    if target_version is not None:
        for entry in candidates:
            if _normalize_platform_version(entry.get("platform_version")) == target_version:
                return entry
    for entry in candidates:
        if _normalize_platform_version(entry.get("platform_version")) is None:
            return entry
    return None


def _method_record(entry: Optional[Dict[str, Any]], method: str) -> Dict[str, Any]:
    if isinstance(entry, dict):
        methods = entry.get("methods")
        if isinstance(methods, dict):
            record = methods.get(method)
            if isinstance(record, dict):
                return record
    return {"status": "unverified", "checked_at": None, "chatvault_version": None,
            "verified_dbs": None, "total_dbs": None, "notes": None}


def build_status(
    wechat_app: Path = DEFAULT_WECHAT_APP,
    matrix_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build the read-only key-compatibility status payload."""
    platform_name, platform_version = current_platform()
    bundle = read_wechat_bundle(wechat_app)
    chatvault_version = get_chatvault_version()
    matrix, warnings = load_matrix(matrix_path)
    entry = find_entry(
        matrix,
        platform_name,
        bundle.get("version"),
        bundle.get("build"),
        platform_version,
    )
    methods: Dict[str, Dict[str, Any]] = {}
    for method in METHODS:
        record = _method_record(entry, method)
        methods[method] = {field: record.get(field) for field in _METHOD_FIELDS if field != "duration_seconds"}
    verified_methods = [method for method in METHODS if methods[method].get("status") == "pass"]
    if not bundle.get("found") or bundle.get("error"):
        warnings.append(str(bundle.get("error") or "wechat_app_not_found"))
    if entry is None:
        warnings.append("build_not_in_matrix")
    status = "verified" if verified_methods else "unverified"
    if status == "verified":
        reverify_required = False
        message = "取钥方法已验证：" + ", ".join(verified_methods)
    else:
        reverify_required = True
        message = "取钥待重新验证：当前平台/微信版本/build 在矩阵中没有 pass 方法。"
    return {
        "schema": SCHEMA_STATUS,
        "platform": platform_name,
        "platform_version": platform_version,
        "wechat_app": str(Path(wechat_app).expanduser()),
        "wechat_app_found": bool(bundle.get("found")),
        "wechat_version": bundle.get("version"),
        "wechat_build": bundle.get("build"),
        "chatvault_version": chatvault_version,
        "status": status,
        "verified_methods": verified_methods,
        "methods": methods,
        "matched": entry is not None,
        "reverify_required": reverify_required,
        "message": message,
        "warnings": sorted(set(warnings)),
    }


def _load_config():
    from chatvault_mcp.config import load_config

    return load_config()


def _discover_db_dir():
    from chatvault_mcp.config import discover_wechat_db_dir

    return discover_wechat_db_dir()


def resolve_db_dir(explicit: Optional[Path] = None) -> Optional[Path]:
    """Resolve db_storage: explicit --db-dir, then load_config, then discovery."""
    if explicit is not None:
        return Path(explicit).expanduser()
    try:
        config = _load_config()
        candidate = getattr(config, "db_dir", None)
        if candidate is not None:
            path = Path(candidate).expanduser()
            if path.is_dir():
                return path
    except Exception:
        pass
    try:
        candidate = _discover_db_dir()
        if candidate is not None:
            path = Path(candidate).expanduser()
            if path.is_dir():
                return path
    except Exception:
        pass
    return None


def _collect_target_pages(db_dir: Path) -> Dict[str, bytes]:
    from chatvault_mcp.crypto.lldb_keys import collect_target_databases

    return collect_target_databases(db_dir)


def _verify_hmac(page1: bytes, key_bytes: bytes) -> bool:
    from chatvault_mcp.crypto.decrypt import verify_page1_hmac

    return verify_page1_hmac(page1, key_bytes)


def _extract_lldb(db_dir: Path, keys_path: Path, timeout: int) -> Any:
    from chatvault_mcp.crypto.lldb_keys import run_lldb_extraction

    return run_lldb_extraction(
        db_dir=db_dir,
        output_keys_file=keys_path,
        timeout_seconds=timeout,
    )


def _extract_vm(db_dir: Path) -> Any:
    from chatvault_mcp.crypto.vm_scan import scan_process_keys

    return scan_process_keys(db_dir=db_dir)


def _extract_shadow(db_dir: Path, keys_path: Path, timeout: int, wechat_app: Path) -> Any:
    from chatvault_mcp.platform.macos.shadow_bootstrap import ShadowWeChatBootstrap

    account_dir = db_dir.parent if db_dir.name == "db_storage" else db_dir
    bootstrap = ShadowWeChatBootstrap()
    return bootstrap.run_shadow_passphrase_capture(
        account_dir,
        output_keys_file=keys_path,
        source_app=Path(wechat_app).expanduser(),
        db_dir=db_dir,
        timeout_seconds=timeout,
    )


def _extract_key_bytes(value: Any) -> Optional[bytes]:
    raw = value.get("enc_key") if isinstance(value, dict) else value
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not _HEX64_RE.fullmatch(text):
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def _normalize_keys_mapping(raw: Any) -> Tuple[Dict[str, bytes], List[str]]:
    mapping: Dict[str, bytes] = {}
    bad: List[str] = []
    if not isinstance(raw, dict):
        return mapping, bad
    for rel, value in raw.items():
        if not isinstance(rel, str) or not rel or rel.startswith("_"):
            continue
        normalized = rel.replace("\\", "/")
        key_bytes = _extract_key_bytes(value)
        if key_bytes is None:
            bad.append(normalized)
            continue
        mapping[normalized] = key_bytes
    return mapping, bad


def _read_keys_file(keys_path: Path) -> Any:
    try:
        if not keys_path.is_file() or keys_path.is_symlink():
            return {}
        return json.loads(keys_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write_keys_file(keys_path: Path, mapping: Dict[str, bytes]) -> None:
    payload = {rel: {"enc_key": key.hex()} for rel, key in sorted(mapping.items())}
    keys_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(keys_path, 0o600)
    except OSError:
        pass


_CORE_DIRECT_DBS = ("contact/contact.db", "session/session.db")
_CORE_MESSAGE_DB_RE = re.compile(r"^message_[0-9]+\.db$")


def _is_core_db(rel_path: str) -> bool:
    normalized = rel_path.replace("\\", "/")
    if normalized in _CORE_DIRECT_DBS:
        return True
    parts = normalized.split("/")
    return (
        normalized.startswith("message/")
        and len(parts) >= 2
        and bool(_CORE_MESSAGE_DB_RE.fullmatch(parts[-1]))
    )


def _message_shard_has_content(db_dir: Path, rel_path: str) -> bool:
    normalized = rel_path.replace("\\", "/")
    db_path = db_dir / normalized
    if db_path.is_symlink() or not db_path.is_file():
        return False
    try:
        if db_path.stat().st_size > 4096:
            return True
        wal_path = db_dir / (normalized + "-wal")
        if wal_path.is_symlink() or not wal_path.is_file():
            return False
        return wal_path.stat().st_size > 0
    except OSError:
        return True


def _required_core_dbs(db_dir: Path, target_pages: Dict[str, bytes]) -> List[str]:
    """Core DBs present in targets whose Page 1 HMAC must verify for a pass.

    contact/contact.db and session/session.db are always required when present.
    message/message_<N>.db shards are required when non-empty (>1 page or non-empty -wal);
    single-page unopened shards are treated as empty and do not block a pass. Auxiliary
    message libraries such as message_fts.db/message_resource.db are not core.
    """
    required: List[str] = []
    for rel in target_pages:
        normalized = rel.replace("\\", "/")
        if not _is_core_db(normalized):
            continue
        if normalized in _CORE_DIRECT_DBS or _message_shard_has_content(db_dir, normalized):
            required.append(normalized)
    return sorted(required)


def _safe_code(value: Any, fallback: str) -> str:
    text = str(value or "").strip()
    return text if _SAFE_CODE_RE.fullmatch(text) else fallback


def _today_local() -> str:
    return datetime.now().date().isoformat()


def _upsert_method_record(matrix: Dict[str, Any], payload: Dict[str, Any], notes_text: str) -> Dict[str, Any]:
    entries = matrix.get("entries")
    if not isinstance(entries, list):
        entries = []
        matrix["entries"] = entries
    platform = payload.get("platform")
    platform_version = _normalize_platform_version(payload.get("platform_version"))
    wechat_version = payload.get("wechat_version")
    wechat_build = payload.get("wechat_build")
    entry: Optional[Dict[str, Any]] = None
    for candidate in entries:
        if not isinstance(candidate, dict):
            continue
        if _normalize_platform(candidate.get("platform")) != _normalize_platform(platform):
            continue
        if _normalize_platform_version(candidate.get("platform_version")) != platform_version:
            continue
        if str(candidate.get("wechat_version") or "").strip() != str(wechat_version or "").strip():
            continue
        if str(candidate.get("wechat_build") or "").strip() != str(wechat_build or "").strip():
            continue
        entry = candidate
        break
    if entry is None:
        entry = {
            "platform": platform,
            "platform_version": platform_version,
            "wechat_version": wechat_version,
            "wechat_build": wechat_build,
            "methods": {},
        }
        entries.append(entry)
    methods = entry.get("methods")
    if not isinstance(methods, dict):
        methods = {}
        entry["methods"] = methods
    methods[str(payload.get("method"))] = {
        "status": "pass",
        "checked_at": payload.get("checked_at"),
        "chatvault_version": payload.get("chatvault_version"),
        "verified_dbs": payload.get("verified_dbs"),
        "total_dbs": payload.get("total_dbs"),
        "duration_seconds": payload.get("duration_seconds"),
        "error_code": None,
        "notes": notes_text,
    }
    matrix["schema"] = SCHEMA_MATRIX
    return matrix


def _read_matrix_for_update(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"schema": SCHEMA_MATRIX, "entries": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError("invalid compatibility matrix")
    data.setdefault("schema", SCHEMA_MATRIX)
    return data


def _write_matrix_atomic(matrix: Dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(matrix, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".key-compat-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def run_check(
    *,
    method: str = "lldb",
    timeout: int = 60,
    wechat_app: Path = DEFAULT_WECHAT_APP,
    db_dir: Optional[Path] = None,
    notes: Optional[str] = None,
    write: bool = False,
    matrix_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Attempt key extraction, verify HMACs, and optionally update the matrix on pass."""
    start = time.monotonic()
    platform_name, platform_version = current_platform()
    app_path = Path(wechat_app).expanduser()
    bundle = read_wechat_bundle(app_path)
    chatvault_version = get_chatvault_version()
    checked_at = _today_local()
    timeout_value = max(1, int(timeout))

    total_dbs = 0
    verified_names: List[str] = []
    required_core: List[str] = []
    error_code: Optional[str] = None
    diagnostics: Optional[str] = None

    try:
        resolved_db = resolve_db_dir(db_dir)
        if resolved_db is None or resolved_db.is_symlink() or not resolved_db.is_dir():
            error_code = "db_dir_not_found"
        else:
            target_pages = _collect_target_pages(resolved_db)
            total_dbs = len(target_pages)
            required_core = _required_core_dbs(resolved_db, target_pages)
            if not target_pages:
                error_code = "no_target_databases"
            else:
                with tempfile.TemporaryDirectory(prefix="chatvault-key-compat-") as work_dir:
                    keys_path = Path(work_dir) / "keys.json"
                    mapping: Dict[str, bytes] = {}
                    bad_entries: List[str] = []
                    shadow_verified: Optional[List[str]] = None

                    if method == "lldb":
                        raw = _extract_lldb(resolved_db, keys_path, timeout_value)
                        mapping, bad_entries = _normalize_keys_mapping(raw)
                        if not mapping and not bad_entries:
                            mapping, bad_entries = _normalize_keys_mapping(_read_keys_file(keys_path))
                    elif method == "vm":
                        raw = _extract_vm(resolved_db)
                        mapping, bad_entries = _normalize_keys_mapping(raw)
                        if mapping:
                            _write_keys_file(keys_path, mapping)
                    elif method == "shadow":
                        raw = _extract_shadow(resolved_db, keys_path, timeout_value, app_path)
                        mapping, bad_entries = _normalize_keys_mapping(_read_keys_file(keys_path))
                        if not mapping and not bad_entries and isinstance(raw, dict):
                            mapping, bad_entries = _normalize_keys_mapping(raw.get("keys"))
                        if isinstance(raw, dict):
                            diagnostics = raw.get("diagnostic_code")
                            raw_verified = raw.get("verified_dbs")
                            if isinstance(raw_verified, Iterable) and not isinstance(raw_verified, (str, bytes)):
                                shadow_verified = [
                                    str(item).replace("\\", "/")
                                    for item in raw_verified
                                    if isinstance(item, str) and item
                                ]
                    else:
                        error_code = "unsupported_method"

                    if error_code is None:
                        failed_names: List[str] = []
                        if mapping:
                            for rel, key_bytes in mapping.items():
                                page1 = target_pages.get(rel)
                                if page1 is None:
                                    failed_names.append(rel)
                                    continue
                                if _verify_hmac(page1, key_bytes):
                                    verified_names.append(rel)
                                else:
                                    failed_names.append(rel)
                        elif shadow_verified is not None:
                            for rel in shadow_verified:
                                if rel in target_pages:
                                    verified_names.append(rel)
                                else:
                                    failed_names.append(rel)

                        verified_core = {rel.replace("\\", "/") for rel in verified_names}
                        missing_core = [rel for rel in required_core if rel not in verified_core]
                        all_ok = not bad_entries and not failed_names
                        if all_ok and required_core and not missing_core:
                            pass
                        else:
                            if bad_entries:
                                error_code = "invalid_key_entry"
                            elif failed_names:
                                missing = any(rel not in target_pages for rel in failed_names)
                                error_code = "key_for_unknown_database" if missing else "hmac_mismatch"
                            elif not verified_names:
                                error_code = "no_verified_db_keys"
                            elif not required_core:
                                error_code = "no_core_db_key"
                            else:
                                error_code = "core_db_keys_missing"
                            if diagnostics and not verified_names:
                                error_code = _safe_code(diagnostics, error_code)
    except Exception as exc:
        # Never echo raw exception text: it can contain paths, keys or account ids.
        error_code = type(exc).__name__
        verified_names = []

    if error_code is None and not verified_names:
        error_code = "no_verified_db_keys"
    if error_code is not None and not verified_names and diagnostics:
        error_code = _safe_code(diagnostics, error_code)

    status = "pass" if error_code is None else "fail"
    duration_seconds = round(time.monotonic() - start, 3)
    verified_count = len(verified_names)
    if notes and notes.strip():
        notes_text = notes.strip()
    elif status == "pass":
        notes_text = f"check --method {method} 通过（HMAC {verified_count}/{total_dbs}）。"
    else:
        notes_text = ""

    payload: Dict[str, Any] = {
        "schema": SCHEMA_CHECK,
        "status": status,
        "method": method,
        "platform": platform_name,
        "platform_version": platform_version,
        "wechat_version": bundle.get("version"),
        "wechat_build": bundle.get("build"),
        "wechat_app": str(app_path),
        "chatvault_version": chatvault_version,
        "checked_at": checked_at,
        "verified_dbs": verified_count,
        "total_dbs": total_dbs,
        "duration_seconds": duration_seconds,
        "error_code": error_code,
        "notes": notes_text,
        "matrix_updated": False,
        "write_error": None,
    }

    if status == "pass" and write:
        try:
            target_matrix_path = _matrix_path(matrix_path)
            matrix = _read_matrix_for_update(target_matrix_path)
            _upsert_method_record(matrix, payload, notes_text)
            _write_matrix_atomic(matrix, target_matrix_path)
            payload["matrix_updated"] = True
        except Exception as exc:
            payload["write_error"] = type(exc).__name__
    return payload


def _emit_json(payload: Dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _print_status(payload: Dict[str, Any]) -> None:
    os_label = payload.get("platform")
    if payload.get("platform_version"):
        os_label = f"{os_label} {payload['platform_version']}"
    wechat_version = payload.get("wechat_version") or "unknown"
    wechat_build = payload.get("wechat_build") or "unknown"
    print(f"Platform: {os_label}")
    print(f"WeChat: {wechat_version} ({wechat_build})")
    print(f"ChatVault MCP: {payload.get('chatvault_version')}")
    methods = payload.get("verified_methods") or []
    print("Verified methods: " + (", ".join(methods) if methods else "none"))
    print(payload.get("message", ""))


def _print_check(payload: Dict[str, Any]) -> None:
    line = (
        f"status={payload['status']} method={payload['method']} "
        f"verified_dbs={payload['verified_dbs']} total_dbs={payload['total_dbs']} "
        f"duration={payload['duration_seconds']}s"
    )
    if payload.get("error_code"):
        line += f" error_code={payload['error_code']}"
    print(line)
    if payload.get("matrix_updated"):
        print("Matrix updated.")
    elif payload.get("write_error"):
        print(f"Matrix write failed: {payload['write_error']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="key_compat.py",
        description="Check WeChat version x key-extraction method compatibility.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    status = sub.add_parser("status", help="Read-only compatibility check for this machine.")
    status.add_argument("--json", action="store_true", help="Emit stable JSON.")
    status.add_argument("--wechat-app", default=str(DEFAULT_WECHAT_APP), help="Path to WeChat.app.")
    check = sub.add_parser("check", help="Attempt key extraction and verify HMACs.")
    check.add_argument("--method", choices=METHODS, default="lldb")
    check.add_argument("--timeout", type=int, default=60)
    check.add_argument("--wechat-app", default=str(DEFAULT_WECHAT_APP), help="Path to WeChat.app.")
    check.add_argument("--db-dir", default=None, help="Path to WeChat db_storage.")
    check.add_argument("--json", action="store_true", help="Emit stable JSON.")
    check.add_argument("--write", action="store_true", help="Update the matrix on pass.")
    check.add_argument("--notes", default=None, help="Notes stored with a passing record.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "status":
        payload = build_status(wechat_app=Path(args.wechat_app))
        if args.json:
            _emit_json(payload)
        else:
            _print_status(payload)
        return 0 if payload.get("status") == "verified" else 2

    payload = run_check(
        method=args.method,
        timeout=args.timeout,
        wechat_app=Path(args.wechat_app),
        db_dir=Path(args.db_dir) if args.db_dir else None,
        notes=args.notes,
        write=args.write,
    )
    if args.json:
        _emit_json(payload)
    else:
        _print_check(payload)
    if payload.get("write_error"):
        return 1
    return 0 if payload.get("status") == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
