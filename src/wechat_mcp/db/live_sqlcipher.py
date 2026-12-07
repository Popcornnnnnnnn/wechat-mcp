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

"""Read-only live SQLCipher query pool with mtime/WAL fingerprint invalidation."""
from __future__ import annotations

import importlib
import json
import math
from pathlib import Path
import re
import shutil
import subprocess
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

Fingerprint = Tuple[Tuple[int, int], Tuple[int, int]]

_ALLOWED_START_KEYWORDS = frozenset({"SELECT", "WITH", "EXPLAIN"})
_FORBIDDEN_SQL_KEYWORDS = frozenset({
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "VACUUM",
    "REINDEX",
    "ANALYZE",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "TRIGGER",
    "RETURNING",
    "LOAD_EXTENSION",
    "UPSERT",
})
_KEY_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,128}$")


def _normalize_key_hex(raw_val: Any) -> str:
    raw = raw_val.get("enc_key") if isinstance(raw_val, Mapping) else raw_val
    if not isinstance(raw, str):
        raise ValueError("Encryption key must be a hex string")
    cleaned = raw.strip()
    if (cleaned.startswith("x'") or cleaned.startswith("X'")) and cleaned.endswith("'"):
        cleaned = cleaned[2:-1]
    if not _KEY_HEX_RE.fullmatch(cleaned) or len(cleaned) % 2 != 0:
        raise ValueError("Invalid SQLCipher hex key format")
    return cleaned.lower()


def _format_sql_literal(value: Any) -> str:
    """Format a scalar parameter as a safe SQL literal for read-only CLI execution."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float parameter is not permitted")
        return repr(value)
    if isinstance(value, (bytes, bytearray)):
        return f"X'{bytes(value).hex()}'"
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL bytes are not permitted in SQL string parameters")
        return "'" + value.replace("'", "''") + "'"
    raise ValueError(f"Unsupported SQL parameter type: {type(value).__name__}")


def _scan_and_validate_readonly_sql(sql: str) -> Tuple[str, List[Tuple[int, int, str]]]:
    """Validate SQL is a single read-only SELECT/WITH/EXPLAIN statement.

    Returns ``(clean_sql_without_trailing_semicolon, placeholder_spans)``.
    """
    if not isinstance(sql, str) or not sql.strip():
        raise ValueError("SQL query must be a non-empty string")
    if "\x00" in sql:
        raise ValueError("NUL bytes are not permitted in SQL queries")

    n = len(sql)
    i = 0
    word_tokens: List[str] = []
    placeholders: List[Tuple[int, int, str]] = []
    semicolon_positions: List[int] = []
    trailing_content_after_semi = False

    while i < n:
        ch = sql[i]

        if ch.isspace():
            i += 1
            continue

        # Line comment: -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i + 2)
            i = n if end == -1 else end + 1
            continue

        # Block comment: /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise ValueError("Unclosed block comment in SQL query")
            i = end + 2
            continue

        if semicolon_positions:
            trailing_content_after_semi = True

        # Single-quoted string literal
        if ch == "'":
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise ValueError("Unclosed string literal in SQL query")
            continue

        # Double-quoted or backtick-quoted identifier
        if ch in ('"', "`"):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise ValueError("Unclosed quoted identifier in SQL query")
            continue

        # Bracketed identifier: [...]
        if ch == "[":
            end = sql.find("]", i + 1)
            if end == -1:
                raise ValueError("Unclosed bracket identifier in SQL query")
            i = end + 1
            continue

        if ch == ";":
            semicolon_positions.append(i)
            i += 1
            continue

        if ch == "?":
            placeholders.append((i, i + 1, "?"))
            i += 1
            continue

        if ch in (":", "@", "$") and i + 1 < n and (sql[i + 1].isalpha() or sql[i + 1] == "_"):
            start = i
            i += 2
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            placeholders.append((start, i, sql[start:i]))
            continue

        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            word_tokens.append(sql[start:i].upper())
            continue

        i += 1

    if len(semicolon_positions) > 1 or trailing_content_after_semi:
        raise ValueError("Multiple SQL statements are not allowed")

    if not word_tokens or word_tokens[0] not in _ALLOWED_START_KEYWORDS:
        raise ValueError("Only read-only SELECT, WITH, or EXPLAIN queries are permitted")

    if word_tokens[0] == "EXPLAIN":
        idx = 1
        if len(word_tokens) >= 4 and word_tokens[1:3] == ["QUERY", "PLAN"]:
            idx = 3
        if idx >= len(word_tokens) or word_tokens[idx] not in ("SELECT", "WITH"):
            raise ValueError("EXPLAIN queries must wrap SELECT or WITH")

    for pos, tok in enumerate(word_tokens):
        if tok in _FORBIDDEN_SQL_KEYWORDS:
            raise ValueError(f"Mutating or restricted SQL keyword rejected: {tok}")
        if tok == "REPLACE" and pos + 1 < len(word_tokens) and word_tokens[pos + 1] == "INTO":
            raise ValueError("Mutating SQL statement rejected: REPLACE INTO")

    if semicolon_positions:
        semi_idx = semicolon_positions[0]
        clean_sql = sql[:semi_idx].strip()
        placeholders = [p for p in placeholders if p[1] <= semi_idx]
    else:
        clean_sql = sql.strip()

    return clean_sql, placeholders


def _bind_sql_for_cli(
    clean_sql: str,
    placeholders: List[Tuple[int, int, str]],
    params: Union[Sequence[Any], Mapping[str, Any]],
) -> str:
    """Substitute validated parameters into SQL literals for read-only CLI execution."""
    if not placeholders:
        if params:
            raise ValueError("SQL query has no placeholders for supplied parameters")
        return clean_sql

    out_parts: List[str] = []
    last = 0
    positional_idx = 0

    if isinstance(params, Mapping):
        for start, end, token in placeholders:
            if token == "?":
                raise ValueError("Positional '?' placeholder requires a sequence of parameters")
            key = token[1:]
            if key not in params:
                raise ValueError(f"Missing SQL parameter: {key}")
            out_parts.append(clean_sql[last:start])
            out_parts.append(_format_sql_literal(params[key]))
            last = end
    else:
        seq = list(params)
        for start, end, token in placeholders:
            if token != "?":
                raise ValueError("Named parameter placeholder requires a mapping")
            if positional_idx >= len(seq):
                raise ValueError("Insufficient positional SQL parameters")
            out_parts.append(clean_sql[last:start])
            out_parts.append(_format_sql_literal(seq[positional_idx]))
            last = end
            positional_idx += 1
        if positional_idx != len(seq):
            raise ValueError("Too many positional SQL parameters")

    out_parts.append(clean_sql[last:])
    return "".join(out_parts)


def _parse_cli_json_rows(stdout: str) -> List[Dict[str, Any]]:
    """Decode sqlcipher -json output, stripping leading PRAGMA key ok-envelope if present."""
    text = (stdout or "").strip()
    if not text:
        return []

    decoder = json.JSONDecoder()
    idx = 0
    chunks: List[Any] = []
    n = len(text)
    while idx < n:
        while idx < n and text[idx].isspace():
            idx += 1
        if idx >= n:
            break
        obj, end_idx = decoder.raw_decode(text, idx)
        chunks.append(obj)
        idx = end_idx

    if not chunks:
        return []

    if len(chunks) >= 2 and chunks[0] == [{"ok": "ok"}]:
        result = chunks[-1]
    elif len(chunks) == 1 and chunks[0] == [{"ok": "ok"}]:
        return []
    else:
        result = chunks[-1]

    if isinstance(result, list):
        return [dict(item) if isinstance(item, Mapping) else {"value": item} for item in result]
    return []


class LiveSQLCipherPool:
    """Read-only live SQLCipher query pool supporting native drivers and CLI fallback."""

    def __init__(
        self,
        db_dir: Union[str, Path],
        keys_map: Mapping[str, Any],
    ) -> None:
        self.db_dir = Path(db_dir)
        self._lock = threading.RLock()
        self._keys_map: Dict[str, str] = {}
        for rel, val in (keys_map or {}).items():
            rel_norm = Path(str(rel)).as_posix().lstrip("/")
            if rel_norm.startswith("_"):
                continue
            self._keys_map[rel_norm] = _normalize_key_hex(val)

        self._driver_mod: Optional[Any] = None
        self._cli_path: Optional[Path] = None
        self._backend_name: str = "none"
        self._connections: Dict[str, Tuple[Any, Fingerprint]] = {}
        self._fingerprints: Dict[str, Fingerprint] = {}

        self._detect_backend()

    def _detect_backend(self) -> None:
        for mod_name in ("sqlcipher3", "pysqlcipher3"):
            mod = self._try_import_driver(mod_name)
            if mod is not None:
                self._driver_mod = mod
                self._backend_name = mod_name
                return

        cli = shutil.which("sqlcipher")
        if cli:
            self._cli_path = Path(cli)
            self._backend_name = "sqlcipher_cli"

    @staticmethod
    def _try_import_driver(mod_name: str) -> Optional[Any]:
        try:
            mod = importlib.import_module(mod_name)
            if hasattr(mod, "connect"):
                return mod
        except ImportError:
            return None
        try:
            sub = importlib.import_module(f"{mod_name}.dbapi2")
            if hasattr(sub, "connect"):
                return sub
        except ImportError:
            pass
        return None

    def is_available(self) -> bool:
        """Return True when a native SQLCipher driver or sqlcipher CLI binary is available."""
        return self._driver_mod is not None or self._cli_path is not None

    def _resolve_rel_path(self, rel_path: str) -> Tuple[str, Path]:
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise ValueError("rel_path must be a non-empty relative path")
        candidate = Path(rel_path)
        if candidate.is_absolute():
            raise ValueError("rel_path must be relative to db_dir")
        root = self.db_dir.resolve()
        resolved = (root / candidate).resolve()
        try:
            norm_rel = resolved.relative_to(root).as_posix()
        except ValueError as exc:
            raise ValueError(f"Path escapes db_dir: {rel_path}") from exc
        return norm_rel, resolved

    def fingerprint(self, rel_path: str) -> Optional[Fingerprint]:
        """Return ``((db_mtime_ns, db_size), (wal_mtime_ns, wal_size))`` or None if missing."""
        _, db_path = self._resolve_rel_path(rel_path)
        if not db_path.is_file():
            return None
        db_st = db_path.stat()
        wal_path = Path(str(db_path) + "-wal")
        if wal_path.is_file():
            wal_st = wal_path.stat()
            wal_fp = (wal_st.st_mtime_ns, wal_st.st_size)
        else:
            wal_fp = (0, 0)
        return ((db_st.st_mtime_ns, db_st.st_size), wal_fp)

    def status(self) -> Dict[str, Any]:
        """Return non-secret pool status and cached shard metadata."""
        with self._lock:
            return {
                "available": self.is_available(),
                "backend": self._backend_name,
                "driver": self._backend_name,
                "cli_path": str(self._cli_path) if self._cli_path else None,
                "db_dir": str(self.db_dir),
                "configured_keys": len(self._keys_map),
                "open_connections": len(self._connections),
                "cached_shards": sorted(self._fingerprints.keys()),
                "read_only": True,
            }

    def _open_native_connection(self, db_path: Path, key_hex: str) -> Any:
        assert self._driver_mod is not None
        uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
        try:
            conn = self._driver_mod.connect(uri, uri=True, check_same_thread=False)
        except TypeError:
            conn = self._driver_mod.connect(str(db_path))

        try:
            conn.execute(f"PRAGMA key = \"x'{key_hex}'\";")
            conn.execute("PRAGMA query_only = ON;")
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
            raise
        return conn

    def _get_native_connection(self, norm_rel: str, db_path: Path, key_hex: str, fp: Fingerprint) -> Any:
        cached = self._connections.get(norm_rel)
        if cached is not None:
            conn, cached_fp = cached
            if cached_fp == fp:
                return conn
            try:
                conn.close()
            except Exception:
                pass
            self._connections.pop(norm_rel, None)

        conn = self._open_native_connection(db_path, key_hex)
        self._connections[norm_rel] = (conn, fp)
        self._fingerprints[norm_rel] = fp
        return conn

    def _query_native(
        self,
        norm_rel: str,
        db_path: Path,
        key_hex: str,
        fp: Fingerprint,
        clean_sql: str,
        params: Union[Sequence[Any], Mapping[str, Any]],
    ) -> List[Dict[str, Any]]:
        conn = self._get_native_connection(norm_rel, db_path, key_hex, fp)
        try:
            bind_arg: Any = dict(params) if isinstance(params, Mapping) else tuple(params)
            cur = conn.execute(clean_sql, bind_arg) if bind_arg else conn.execute(clean_sql)
            rows = cur.fetchall()
            desc = getattr(cur, "description", None)
        except Exception:
            self._evict_connection(norm_rel)
            raise

        if not rows:
            return []

        if desc:
            cols = [col[0] for col in desc]
            out: List[Dict[str, Any]] = []
            for row in rows:
                if isinstance(row, Mapping):
                    out.append(dict(row))
                elif hasattr(row, "keys"):
                    out.append({k: row[k] for k in row.keys()})
                else:
                    out.append(dict(zip(cols, row)))
            return out

        return [
            dict(row) if isinstance(row, Mapping) else {"value": row}
            for row in rows
        ]

    def _query_cli(
        self,
        norm_rel: str,
        db_path: Path,
        key_hex: str,
        fp: Fingerprint,
        clean_sql: str,
        placeholders: List[Tuple[int, int, str]],
        params: Union[Sequence[Any], Mapping[str, Any]],
    ) -> List[Dict[str, Any]]:
        assert self._cli_path is not None
        final_sql = _bind_sql_for_cli(clean_sql, placeholders, params)
        script = (
            f"PRAGMA key = \"x'{key_hex}'\";\n"
            "PRAGMA query_only = ON;\n"
            f"{final_sql};\n"
        )
        res = subprocess.run(
            [str(self._cli_path), "-readonly", "-batch", "-bail", "-noinit", "-json", str(db_path)],
            input=script,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip() or f"exit code {res.returncode}"
            raise RuntimeError(f"SQLCipher CLI query failed for {norm_rel}: {err}")

        self._fingerprints[norm_rel] = fp
        return _parse_cli_json_rows(res.stdout)

    def _evict_connection(self, norm_rel: str) -> None:
        cached = self._connections.pop(norm_rel, None)
        if cached is not None:
            conn, _ = cached
            try:
                conn.close()
            except Exception:
                pass

    def query(
        self,
        rel_path: str,
        sql: str,
        params: Union[Sequence[Any], Mapping[str, Any]] = (),
    ) -> List[Dict[str, Any]]:
        """Execute a strictly read-only SQL query against an encrypted shard."""
        clean_sql, placeholders = _scan_and_validate_readonly_sql(sql)

        with self._lock:
            if not self.is_available():
                raise RuntimeError(
                    "No SQLCipher driver (sqlcipher3, pysqlcipher3, or sqlcipher CLI) is available"
                )

            norm_rel, db_path = self._resolve_rel_path(rel_path)
            if norm_rel not in self._keys_map:
                raise KeyError(f"No SQLCipher key configured for {norm_rel}")

            fp = self.fingerprint(norm_rel)
            if fp is None:
                raise FileNotFoundError(f"Encrypted database not found: {norm_rel}")

            key_hex = self._keys_map[norm_rel]
            if self._driver_mod is not None:
                return self._query_native(norm_rel, db_path, key_hex, fp, clean_sql, params)
            return self._query_cli(norm_rel, db_path, key_hex, fp, clean_sql, placeholders, params)

    def close_all(self) -> None:
        """Close all cached SQLCipher connections and clear fingerprint cache."""
        with self._lock:
            for norm_rel in list(self._connections.keys()):
                self._evict_connection(norm_rel)
            self._fingerprints.clear()

    def __enter__(self) -> LiveSQLCipherPool:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close_all()
