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

"""Cross-platform BYOK key discovery, offline shard derivation, and key-file import."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re
import stat
from typing import Any, Callable, Dict, List, Optional, Tuple, TypedDict, Union

from wechat_mcp.crypto.decrypt import PAGE_SZ, SALT_SZ, SQLITE_HDR, verify_page1_hmac
from wechat_mcp.crypto.kdf import derive_db_key_from_passphrase, parse_passphrase_bytes
from wechat_mcp.platform.paths import get_user_home
from wechat_mcp.private_files import cross_process_file_lock, invoking_user_owner, private_output

logger = logging.getLogger("wechat_mcp.crypto.byok_import")

_MAX_KEY_SOURCE_BYTES = 10 * 1024 * 1024
_IGNORED_DB_SUFFIXES = (
    "-wal",
    "-shm",
    "-journal",
    "-first.material",
    "-incremental.material",
    "-last.material",
    ".kvdb",
    "-wal.db",
    "-shm.db",
    ".kvdb.db",
)
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_32_RE = re.compile(r"^[0-9a-fA-F]{32}$")

_DEFAULT_EXTERNAL_SOURCES = (
    ("wxkey", "per_db_keys", (".config", "wxcli", "config.json")),
    ("wechat-cli", "per_db_keys", (".wechat-cli", "all_keys.json")),
    ("wcdb-key-tool", "passphrase", (".wcdb-key-tool", "wechat-passphrase.json")),
    ("greenbubbles", "passphrase", (".greenbubbles-acquire", "passphrase.txt")),
)


class ExternalKeySource(TypedDict):
    """Metadata describing a probed external BYOK key source without secret values."""

    source_format: str
    material_type: str
    path: str
    exists: bool
    readable: bool
    valid_format: bool
    entry_count: int


def _collect_real_db_pages(db_dir: Path) -> Dict[str, bytes]:
    """Walk *db_dir* without following symlinks and read 4096-byte page 1 for real .db shards."""
    pages: Dict[str, bytes] = {}
    if not db_dir.is_dir():
        return pages

    for root, dirs, files in os.walk(db_dir, followlinks=False):
        root_path = Path(root)
        dirs[:] = sorted(d for d in dirs if not (root_path / d).is_symlink())
        for fname in sorted(files):
            if not fname.endswith(".db") or fname.endswith(_IGNORED_DB_SUFFIXES):
                continue
            abs_p = root_path / fname
            if abs_p.is_symlink() or not abs_p.is_file():
                continue
            try:
                if abs_p.stat().st_size < PAGE_SZ:
                    continue
                with abs_p.open("rb") as fh:
                    page1 = fh.read(PAGE_SZ)
                if len(page1) == PAGE_SZ and not page1.startswith(SQLITE_HDR):
                    rel_p = abs_p.relative_to(db_dir).as_posix()
                    pages[rel_p] = page1
            except OSError:
                continue
    return pages


def derive_all_db_keys_from_passphrase(
    passphrase: Union[bytes, str],
    db_dir: Path,
) -> Dict[str, Dict[str, str]]:
    """Derive and HMAC-verify per-shard encryption keys across *db_dir* offline."""
    passphrase_bytes = parse_passphrase_bytes(passphrase)
    root = Path(db_dir).expanduser()
    if not root.is_dir():
        return {}

    db_pages = _collect_real_db_pages(root)
    derived_by_salt: Dict[bytes, bytes] = {}
    verified: Dict[str, Dict[str, str]] = {}

    for rel_path, page1 in db_pages.items():
        salt = page1[:SALT_SZ]
        enc_key = derived_by_salt.get(salt)
        if enc_key is None:
            enc_key = derive_db_key_from_passphrase(passphrase_bytes, salt)
            derived_by_salt[salt] = enc_key
        if verify_page1_hmac(page1, enc_key):
            verified[rel_path] = {"enc_key": enc_key.hex()}

    return verified


def _read_regular_text(path: Path) -> str:
    """Read bounded UTF-8 text from a non-symlink regular file without mutating permissions."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Expected regular file: {path}")
        raw = fh.read(_MAX_KEY_SOURCE_BYTES + 1)
    if len(raw) > _MAX_KEY_SOURCE_BYTES:
        raise ValueError(f"Key source file exceeds maximum allowed size: {path}")
    return raw.decode("utf-8-sig")


def _load_existing_keys_json(keys_file: Path) -> Dict[str, Any]:
    """Load an existing keys.json strictly without following symlinks or overwriting invalid JSON."""
    if keys_file.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink keys file: {keys_file}")
    if not keys_file.exists():
        return {}
    if not keys_file.is_file():
        raise ValueError(f"Keys file path is not a regular file: {keys_file}")
    try:
        raw_text = _read_regular_text(keys_file)
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON in existing keys file: {keys_file}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Existing keys file must contain a JSON object: {keys_file}")
    return data


def _merge_and_write_keys_json(
    keys_file: Path,
    verified_keys: Dict[str, Dict[str, str]],
) -> None:
    """Safely merge verified keys into *keys_file* using cross-process lock + owner-only 0600 atomic writes."""
    with cross_process_file_lock(keys_file):
        existing = _load_existing_keys_json(keys_file)
        for rel_path, info in verified_keys.items():
            cur_entry = existing.get(rel_path)
            if isinstance(cur_entry, dict):
                updated_entry = dict(cur_entry)
                updated_entry["enc_key"] = info["enc_key"]
                existing[rel_path] = updated_entry
            else:
                existing[rel_path] = {"enc_key": info["enc_key"]}
        with private_output(keys_file, "w", owner=invoking_user_owner()) as out_f:
            json.dump(existing, out_f, indent=2)


def _normalize_hex_key(raw: Any) -> Optional[bytes]:
    """Return 32-byte key from a dict/string entry or None if invalid (never raises with secrets)."""
    val = raw.get("enc_key") if isinstance(raw, dict) else raw
    if not isinstance(val, str):
        return None
    cleaned = val.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not _HEX_64_RE.fullmatch(cleaned):
        return None
    return bytes.fromhex(cleaned)


def _normalize_rel_db_path(raw_key: str) -> str:
    """Normalize an imported relative database path to POSIX form relative to db_storage."""
    norm = raw_key.replace("\\", "/").strip()
    if norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    marker = "db_storage/"
    if marker in norm:
        norm = norm.split(marker, 1)[1]
    return norm


def _extract_wcdb_tool_passphrases(data: Any) -> Tuple[List[str], List[str]]:
    """Extract (primary_candidates, secondary_candidates) from wcdb-key-tool JSON structures."""
    primary: List[str] = []
    secondary: List[str] = []
    if isinstance(data, str):
        primary.append(data)
        return primary, secondary
    if not isinstance(data, dict):
        return primary, secondary

    primary_fields = ("passphrase", "passphrase_hex", "master_key", "raw_passphrase")
    for field in primary_fields:
        val = data.get(field)
        if isinstance(val, str) and val.strip():
            primary.append(val)

    sec_val = data.get("key")
    if isinstance(sec_val, str) and sec_val.strip():
        secondary.append(sec_val)

    accounts = data.get("accounts")
    if isinstance(accounts, dict):
        sub_p, sub_s = _extract_wcdb_tool_passphrases(accounts)
        primary.extend(sub_p)
        secondary.extend(sub_s)

    for k, v in data.items():
        if k in (*primary_fields, "key", "accounts"):
            continue
        if isinstance(v, dict):
            sub_p, sub_s = _extract_wcdb_tool_passphrases(v)
            primary.extend(sub_p)
            secondary.extend(sub_s)
        elif isinstance(k, str) and k.startswith("wxid_") and isinstance(v, str) and v.strip():
            primary.append(v)

    return primary, secondary


def _extract_greenbubbles_passphrase(text: str) -> str:
    """Parse greenbubbles passphrase.txt content without leaking raw content in errors."""
    lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not lines:
        raise ValueError("Empty greenbubbles passphrase file")

    for ln in lines:
        candidate = ln
        if "=" in ln:
            _, rhs = ln.split("=", 1)
            candidate = rhs.strip()
        elif ":" in ln:
            _, rhs = ln.split(":", 1)
            candidate = rhs.strip()
        try:
            parse_passphrase_bytes(candidate)
            return candidate
        except ValueError:
            continue

    raise ValueError("No valid 64-character hex passphrase found in passphrase.txt")


def _extract_wxkey_map(data: Dict[str, Any]) -> Dict[str, Any]:
    """Extract salt/path key map from wxkey nested or flat config structures."""
    key_map: Dict[str, Any] = {}
    if isinstance(data.get("keys"), dict):
        key_map.update(data["keys"])
    if isinstance(data.get("salt_keys"), dict):
        key_map.update(data["salt_keys"])
    if not key_map:
        key_map = {
            k: v
            for k, v in data.items()
            if isinstance(k, str)
            and (_HEX_32_RE.fullmatch(k.strip()) or k.strip().endswith(".db"))
        }
    return key_map


def _count_source_entries(path: Path, source_format: str) -> Tuple[bool, int]:
    """Inspect format validity and entry count without exposing or retaining secret values."""
    try:
        raw_text = _read_regular_text(path)
    except (OSError, UnicodeDecodeError, ValueError):
        return False, 0

    if source_format == "greenbubbles":
        try:
            _extract_greenbubbles_passphrase(raw_text)
            return True, 1
        except ValueError:
            return False, 0

    try:
        data = json.loads(raw_text)
    except ValueError:
        return False, 0

    if source_format == "wcdb-key-tool":
        primary, secondary = _extract_wcdb_tool_passphrases(data)
        valid_count = 0
        for cand in (*primary, *secondary):
            try:
                parse_passphrase_bytes(cand)
                valid_count += 1
            except ValueError:
                pass
        return valid_count > 0, valid_count

    if not isinstance(data, dict):
        return False, 0

    if source_format == "wxkey":
        key_map = _extract_wxkey_map(data)
        valid_count = sum(1 for v in key_map.values() if _normalize_hex_key(v) is not None)
        return valid_count > 0, valid_count

    flattened: Dict[str, Any] = {}
    for k, v in data.items():
        if k == "salt_keys" and isinstance(v, dict):
            flattened.update(v)
        elif not str(k).startswith("_"):
            flattened[str(k)] = v
    valid_count = sum(1 for v in flattened.values() if _normalize_hex_key(v) is not None)
    return valid_count > 0, valid_count


def discover_external_key_sources(home: Optional[Path] = None) -> List[ExternalKeySource]:
    """Probe default external tool key locations, returning presence and format metadata ONLY."""
    base_home = Path(home).expanduser() if home is not None else get_user_home()
    discovered: List[ExternalKeySource] = []

    for source_format, material_type, rel_parts in _DEFAULT_EXTERNAL_SOURCES:
        candidate = base_home.joinpath(*rel_parts)
        is_symlink = candidate.is_symlink()
        exists = not is_symlink and candidate.is_file()
        readable = bool(exists and os.access(candidate, os.R_OK))
        valid_format = False
        entry_count = 0
        if readable:
            valid_format, entry_count = _count_source_entries(candidate, source_format)

        discovered.append(
            {
                "source_format": source_format,
                "material_type": material_type,
                "path": str(candidate),
                "exists": exists,
                "readable": readable,
                "valid_format": valid_format,
                "entry_count": entry_count,
            }
        )

    return discovered


def _detect_external_format(
    source_path: Path, raw_text: str, explicit_format: Optional[str]
) -> Tuple[str, Any]:
    """Detect source format and return (source_format, parsed_payload)."""
    if explicit_format is not None:
        if explicit_format == "greenbubbles":
            return "greenbubbles", raw_text
        try:
            payload = json.loads(raw_text)
        except ValueError as exc:
            raise ValueError(f"Invalid JSON in key source: {source_path}") from exc
        return explicit_format, payload

    if source_path.suffix.lower() == ".txt" or source_path.name == "passphrase.txt":
        return "greenbubbles", raw_text

    try:
        payload = json.loads(raw_text)
    except ValueError as exc:
        raise ValueError(f"Invalid JSON in key source: {source_path}") from exc

    if isinstance(payload, str):
        return "wcdb-key-tool", payload

    if not isinstance(payload, dict):
        raise ValueError(f"Unsupported key source structure in: {source_path}")

    if (
        source_path.name == "wechat-passphrase.json"
        or any(
            k in payload for k in ("passphrase", "passphrase_hex", "master_key", "raw_passphrase")
        )
        or (isinstance(payload.get("accounts"), dict) and "keys" not in payload)
        or (
            bool(payload)
            and all(
                isinstance(k, str) and k.startswith("wxid_") and isinstance(v, str)
                for k, v in payload.items()
            )
        )
    ):
        return "wcdb-key-tool", payload

    if isinstance(payload.get("keys"), dict):
        return "wxkey", payload

    if source_path.name == "all_keys.json" or ".wechat-cli" in source_path.parts:
        return "wechat-cli", payload

    if isinstance(payload.get("salt_keys"), dict):
        return "wxkey", payload

    return "keys.json", payload


def _verify_salt_or_path_entries(
    entries: Dict[str, Any],
    db_pages: Dict[str, bytes],
    salt_to_rels: Dict[bytes, List[str]],
) -> Tuple[Dict[str, Dict[str, str]], int]:
    """Verify key mappings (keyed by 32-hex salt or relative db path) against page-1 HMAC."""
    verified: Dict[str, Dict[str, str]] = {}
    skipped = 0

    for raw_k, raw_v in entries.items():
        if not isinstance(raw_k, str) or raw_k.startswith("_"):
            continue
        key_bytes = _normalize_hex_key(raw_v)
        if key_bytes is None:
            skipped += 1
            continue

        clean_k = raw_k.strip()
        clean_salt = clean_k[2:] if clean_k.startswith(("0x", "0X")) else clean_k
        if _HEX_32_RE.fullmatch(clean_salt):
            salt_bytes = bytes.fromhex(clean_salt)
            rels = salt_to_rels.get(salt_bytes, [])
            if not rels:
                skipped += 1
                continue
            matched_for_salt = False
            for rel in rels:
                if verify_page1_hmac(db_pages[rel], key_bytes):
                    verified[rel] = {"enc_key": key_bytes.hex()}
                    matched_for_salt = True
            if not matched_for_salt:
                skipped += 1
            continue

        rel_path = _normalize_rel_db_path(clean_k)
        page1 = db_pages.get(rel_path)
        if page1 is not None and verify_page1_hmac(page1, key_bytes):
            verified[rel_path] = {"enc_key": key_bytes.hex()}
        else:
            skipped += 1

    return verified, skipped


def import_external_keys(
    source_path: Path,
    db_dir: Path,
    output_keys_file: Optional[Path] = None,
    *,
    source_format: Optional[str] = None,
    on_passphrase: Optional[Callable[[bytes], None]] = None,
) -> Dict[str, Any]:
    """Import, verify against page-1 HMAC, and optionally merge external BYOK keys/passphrase.

    Supports wxkey (`config.json`), wechat-cli (`all_keys.json`), wcdb-key-tool
    (`wechat-passphrase.json`), greenbubbles (`passphrase.txt`), and native `keys.json`.
    Returns redacted summary metadata without exposing raw passphrases or key values.
    """
    src = Path(source_path).expanduser()
    if src.is_symlink():
        raise ValueError(f"Refusing symlink key source: {src}")
    if not src.is_file():
        raise FileNotFoundError(f"Key source file not found: {src}")

    target_db_dir = Path(db_dir).expanduser()
    if not target_db_dir.is_dir():
        raise FileNotFoundError(f"Database storage directory not found: {target_db_dir}")

    target_output: Optional[Path] = None
    if output_keys_file is not None:
        target_output = Path(output_keys_file).expanduser()
        _load_existing_keys_json(target_output)

    try:
        raw_text = _read_regular_text(src)
    except UnicodeDecodeError as exc:
        raise ValueError(f"Key source file is not valid UTF-8 text: {src}") from exc
    detected_format, payload = _detect_external_format(src, raw_text, source_format)

    db_pages = _collect_real_db_pages(target_db_dir)
    salt_to_rels: Dict[bytes, List[str]] = {}
    for rel, page1 in db_pages.items():
        salt_to_rels.setdefault(page1[:SALT_SZ], []).append(rel)

    verified_keys: Dict[str, Dict[str, str]] = {}
    imported_count = 0
    derived_count = 0
    skipped_count = 0

    matched_passphrase: Optional[bytes] = None

    if detected_format == "greenbubbles":
        pp_str = _extract_greenbubbles_passphrase(payload)
        pp_bytes = parse_passphrase_bytes(pp_str)
        verified_keys = derive_all_db_keys_from_passphrase(pp_bytes, target_db_dir)
        derived_count = len(verified_keys)
        skipped_count = max(0, len(db_pages) - derived_count)
        if verified_keys:
            matched_passphrase = pp_bytes

    elif detected_format == "wcdb-key-tool":
        primary_cands, secondary_cands = _extract_wcdb_tool_passphrases(payload)
        if not primary_cands and not secondary_cands:
            raise ValueError(f"No passphrase found in wcdb-key-tool file: {src}")
        parsed_candidates: List[bytes] = []
        for cand in (*primary_cands, *secondary_cands):
            try:
                parsed_candidates.append(parse_passphrase_bytes(cand))
            except ValueError:
                pass
        if not parsed_candidates:
            raise ValueError(f"No valid 32-byte passphrase found in wcdb-key-tool file: {src}")
        for pp_bytes in parsed_candidates:
            derived = derive_all_db_keys_from_passphrase(pp_bytes, target_db_dir)
            if derived:
                matched_passphrase = pp_bytes
            verified_keys.update(derived)
        derived_count = len(verified_keys)
        skipped_count = max(0, len(db_pages) - derived_count)

    elif detected_format == "wxkey":
        if not isinstance(payload, dict):
            raise ValueError(f"Invalid wxkey JSON object in: {src}")
        key_map = _extract_wxkey_map(payload)
        verified_keys, skipped_count = _verify_salt_or_path_entries(
            key_map, db_pages, salt_to_rels
        )
        imported_count = len(verified_keys)

    elif detected_format in ("wechat-cli", "keys.json"):
        if not isinstance(payload, dict):
            raise ValueError(f"Invalid keys JSON object in: {src}")
        flattened: Dict[str, Any] = {}
        for k, v in payload.items():
            if k == "salt_keys" and isinstance(v, dict):
                flattened.update(v)
            else:
                flattened[k] = v
        verified_keys, skipped_count = _verify_salt_or_path_entries(
            flattened, db_pages, salt_to_rels
        )
        imported_count = len(verified_keys)

    else:
        raise ValueError(f"Unsupported key source format: {detected_format}")

    if target_output is not None and verified_keys:
        _merge_and_write_keys_json(target_output, verified_keys)

    if matched_passphrase is not None and on_passphrase is not None:
        try:
            on_passphrase(matched_passphrase)
        except Exception as exc:
            logger.warning("Passphrase callback failed after external import (%s)", type(exc).__name__)

    return {
        "source_format": detected_format,
        "imported_count": imported_count,
        "derived_count": derived_count,
        "verified_dbs": sorted(verified_keys.keys()),
        "skipped_count": skipped_count,
    }


__all__ = [
    "ExternalKeySource",
    "derive_all_db_keys_from_passphrase",
    "discover_external_key_sources",
    "import_external_keys",
]
