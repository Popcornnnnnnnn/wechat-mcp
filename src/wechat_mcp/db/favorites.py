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

"""Read-only reader for decrypted WeChat favorite/favorite.db."""
from __future__ import annotations

import contextlib
import logging
from pathlib import Path
import sqlite3
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import xml.etree.ElementTree as ET

logger = logging.getLogger("wechat_mcp.db.favorites")
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1

FAV_TYPE_NAMES: Dict[int, str] = {
    1: "text",
    2: "image",
    3: "voice",
    4: "video",
    5: "link",
    6: "location",
    7: "music",
    8: "file",
    14: "chat_log",
    16: "app_msg",
    17: "chat_record",
    18: "note",
    19: "miniprogram",
}

_FAV_NAME_TO_TYPE: Dict[str, int] = {name: tid for tid, name in FAV_TYPE_NAMES.items()}

_SENSITIVE_QUERY_KEYS = frozenset({
    "token",
    "key",
    "enc_key",
    "thumb_token",
    "access_token",
    "auth",
    "authkey",
    "auth_key",
    "sig",
    "sign",
    "signature",
    "cdn_datakey",
    "cdn_thumbkey",
    "aeskey",
    "encfilekey",
    "wxfilekey",
    "filekey",
    "pass_ticket",
    "chksm",
    "exportkey",
    "ticket",
    "secret",
    "session",
    "session_id",
    "uin",
})

_SENSITIVE_KEY_SUBSTRINGS = ("key", "token", "secret", "ticket", "auth", "sig", "chksm")
_CDN_MEDIA_HOST_SUFFIXES = (".qq.com", ".qpic.cn", ".qlogo.cn")


def _is_sensitive_query_key(param_name: str) -> bool:
    low = param_name.strip().lower()
    if low in _SENSITIVE_QUERY_KEYS:
        return True
    return any(sub in low for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _strip_sensitive_url(url: str, *, strip_all_query: bool = False) -> str:
    """Strip sensitive auth/key query params and fragments from URLs."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        drop_query = strip_all_query or any(
            host == sfx.lstrip(".") or host.endswith(sfx)
            for sfx in _CDN_MEDIA_HOST_SUFFIXES
        )
        if drop_query or not parts.query:
            return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        safe_q = [
            (k, v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if not _is_sensitive_query_key(k)
        ]
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(safe_q), ""))
    except Exception:
        return raw.split("?", 1)[0].split("#", 1)[0]


def _coerce_text(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _safe_int(val: Any, default: Optional[int] = None) -> Optional[int]:
    if val is None or isinstance(val, bool) or val == "":
        return default
    if isinstance(val, bytes):
        val = val.decode("utf-8", errors="replace")
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return default


def _parse_fav_xml(content: Any) -> Dict[str, Any]:
    """Parse WeChat <favitem> XML defensively without exposing CDN/encryption keys."""
    result: Dict[str, Any] = {
        "title": "",
        "description": "",
        "url": "",
        "source_name": "",
        "data_format": "",
        "file_size": None,
        "duration": None,
        "full_md5": "",
        "msg_id": "",
        "from_user": "",
        "chat": "",
        "location": None,
        "inline_tags": [],
        "items": [],
        "parse_error": False,
    }
    raw = _coerce_text(content).strip()
    if not raw:
        return result

    xml_body = ""
    if raw.startswith("<"):
        xml_body = raw
    else:
        idx = raw.find("<")
        if idx > 0 and raw[:idx].rstrip().endswith(":"):
            xml_body = raw[idx:]

    if not xml_body:
        result["description"] = raw
        return result

    try:
        root = ET.fromstring(xml_body)
    except (ET.ParseError, ValueError, RecursionError):
        result["parse_error"] = True
        return result

    titles: List[str] = []
    descs: List[str] = []
    urls: List[str] = []
    inline_tags: List[str] = []

    def _add_unique(target: List[str], val: Optional[str]) -> None:
        text = (val or "").strip()
        if text and text not in target:
            target.append(text)

    for tag in ("title", "datatitle", "pagetitle", "poiname"):
        for el in root.iter(tag):
            _add_unique(titles, el.text)

    for tag in ("desc", "datadesc", "pagedesc", "label"):
        for el in root.iter(tag):
            _add_unique(descs, el.text)

    for tag in ("link", "stream_weburl"):
        for el in root.iter(tag):
            cleaned = _strip_sensitive_url(
                el.text or "", strip_all_query=(tag == "stream_weburl")
            )
            if cleaned and cleaned not in urls:
                urls.append(cleaned)

    for el in root.findall(".//taglist/tag"):
        _add_unique(inline_tags, el.text)

    src_el = root.find(".//srcdisplayname")
    if src_el is not None and (src_el.text or "").strip():
        result["source_name"] = src_el.text.strip()

    from_el = root.find(".//fromusr")
    if from_el is not None and (from_el.text or "").strip():
        result["from_user"] = from_el.text.strip()

    chat_el = root.find(".//realchatname")
    if chat_el is not None and (chat_el.text or "").strip():
        result["chat"] = chat_el.text.strip()

    msg_el = root.find(".//msgid")
    if msg_el is None or not (msg_el.text or "").strip():
        msg_el = root.find(".//fromnewmsgid")
    if msg_el is not None and (msg_el.text or "").strip():
        result["msg_id"] = msg_el.text.strip()

    fmt_el = root.find(".//datafmt")
    if fmt_el is not None and (fmt_el.text or "").strip():
        result["data_format"] = fmt_el.text.strip()

    size_el = root.find(".//fullsize")
    if size_el is not None:
        result["file_size"] = _safe_int(size_el.text)

    dur_el = root.find(".//duration")
    if dur_el is not None:
        result["duration"] = _safe_int(dur_el.text)

    md5_el = root.find(".//fullmd5")
    if md5_el is not None and (md5_el.text or "").strip():
        result["full_md5"] = md5_el.text.strip()

    loc_el = root.find(".//locitem")
    if loc_el is not None:
        poiname = (loc_el.findtext("poiname") or "").strip()
        label = (loc_el.findtext("label") or "").strip()
        lat = (loc_el.findtext("lat") or "").strip()
        lng = (loc_el.findtext("lng") or "").strip()
        if poiname or label or (lat and lng):
            result["location"] = {
                "name": poiname,
                "label": label,
                "lat": lat,
                "lng": lng,
            }

    sub_items: List[Dict[str, Any]] = []
    for di in root.findall(".//datalist/dataitem"):
        item_title = (di.findtext("datatitle") or di.attrib.get("title") or "").strip()
        item_desc = (di.findtext("datadesc") or "").strip()
        item_fmt = (di.findtext("datafmt") or "").strip()
        item_md5 = (di.findtext("fullmd5") or "").strip()
        if item_title or item_desc or item_fmt:
            sub_items.append(
                {
                    "title": item_title,
                    "description": item_desc,
                    "data_format": item_fmt,
                    "full_md5": item_md5,
                }
            )

    result["title"] = titles[0] if titles else ""
    desc_parts = [d for d in descs if d != result["title"]]
    if len(titles) > 1:
        extra_titles = [t for t in titles[1:] if t not in desc_parts]
        desc_parts = extra_titles + desc_parts
    result["description"] = " | ".join(desc_parts) if len(desc_parts) > 1 else (desc_parts[0] if desc_parts else "")
    result["url"] = urls[0] if urls else ""
    result["inline_tags"] = inline_tags
    result["items"] = sub_items
    return result


class FavoritesReader:
    """Read-only reader for decrypted WeChat favorite/favorite.db."""

    def __init__(
        self,
        decrypted_dir: Union[str, Path],
        sender: Optional[Any] = None,
        reader: Optional[Any] = None,
    ) -> None:
        base = Path(decrypted_dir)
        self.db_path = base if base.suffix == ".db" else base / "favorite" / "favorite.db"
        self.sender = sender if sender is not None else getattr(reader, "sender", None)

    def available(self) -> bool:
        """Return True when decrypted favorite.db exists on disk."""
        return (
            not self.db_path.is_symlink()
            and not self.db_path.parent.is_symlink()
            and self.db_path.is_file()
        )

    def _connect(self) -> sqlite3.Connection:
        if self.db_path.is_symlink() or self.db_path.parent.is_symlink():
            raise sqlite3.OperationalError("Symlinked favorite.db is not permitted")
        conn = sqlite3.connect(
            f"{self.db_path.resolve().as_uri()}?mode=ro",
            uri=True,
        )
        conn.row_factory = sqlite3.Row
        return conn

    def _resolve_type_filter(self, type_filter: Optional[Union[int, str]]) -> Optional[int]:
        if type_filter is None or isinstance(type_filter, bool) or type_filter == "":
            return None
        if isinstance(type_filter, int):
            return type_filter if (_INT64_MIN <= type_filter <= _INT64_MAX) else None
        raw = _coerce_text(type_filter).strip().lower()
        digits = raw[1:] if raw[:1] in ("+", "-") else raw
        if digits and digits.isascii() and digits.isdigit():
            try:
                val = int(raw)
            except ValueError:
                return None
            return val if (_INT64_MIN <= val <= _INT64_MAX) else None
        return _FAV_NAME_TO_TYPE.get(raw)

    def _resolve_name(self, username: str) -> str:
        if not username:
            return ""
        if self.sender is not None and hasattr(self.sender, "resolve_display_name"):
            try:
                return str(self.sender.resolve_display_name(username) or username)
            except Exception:
                return username
        return username

    def _load_tag_map(self, conn: sqlite3.Connection, tables: set[str]) -> Dict[int, List[str]]:
        if "fav_tag_db_item" not in tables or "fav_bind_tag_db_item" not in tables:
            return {}
        tag_map: Dict[int, List[str]] = {}
        try:
            rows = conn.execute(
                """
                SELECT b.fav_local_id, t.name
                FROM fav_bind_tag_db_item b
                JOIN fav_tag_db_item t
                  ON t.local_id = b.tag_local_id
                  OR (b.tag_server_id > 0 AND t.server_id = b.tag_server_id)
                WHERE t.name IS NOT NULL AND t.name != '';
                """
            ).fetchall()
            for r in rows:
                lid = _safe_int(r[0])
                if lid is None:
                    continue
                name = _coerce_text(r[1]).strip()
                if name:
                    bucket = tag_map.setdefault(lid, [])
                    if name not in bucket:
                        bucket.append(name)
        except sqlite3.Error as exc:
            logger.debug("Tag lookup failed on favorite.db: %s", exc)
        return tag_map

    def _row_to_item(self, row: sqlite3.Row, tag_map: Dict[int, List[str]]) -> Dict[str, Any]:
        cols = set(row.keys())
        local_id = (_safe_int(row["local_id"], 0) or 0) if "local_id" in cols else 0
        server_id = (_safe_int(row["server_id"], 0) or 0) if "server_id" in cols else 0
        fav_type = (_safe_int(row["type"], 0) or 0) if "type" in cols else 0
        type_name = FAV_TYPE_NAMES.get(fav_type, f"type_{fav_type}")
        update_time = (_safe_int(row["update_time"], 0) or 0) if "update_time" in cols else 0
        content = row["content"] if "content" in cols else ""

        parsed = _parse_fav_xml(content)
        raw_from = _coerce_text(row["fromusr"] if "fromusr" in cols else None).strip()
        from_user = raw_from or parsed["from_user"] or ""
        raw_chat = _coerce_text(row["realchatname"] if "realchatname" in cols else None).strip()
        chat = raw_chat or parsed["chat"] or ""

        tags = list(tag_map.get(local_id, []))
        for t in parsed["inline_tags"]:
            if t not in tags:
                tags.append(t)

        title = parsed["title"]
        description = parsed["description"]
        url = parsed["url"]
        source_col = _coerce_text(row["source_id"] if "source_id" in cols else None)
        source_val = parsed["source_name"] or source_col
        loc = parsed["location"]

        url_for_index = _strip_sensitive_url(url, strip_all_query=True) if url else ""

        text_parts: List[str] = []
        for piece in (
            title,
            description,
            " ".join(tags),
            source_val,
            loc.get("name", "") if loc else "",
            loc.get("label", "") if loc else "",
            url_for_index,
        ):
            p = (piece or "").strip()
            if p and p not in text_parts:
                text_parts.append(p)

        return {
            "local_id": local_id,
            "server_id": server_id,
            "type": fav_type,
            "type_name": type_name,
            "title": title,
            "description": description,
            "text": "\n".join(text_parts),
            "url": url,
            "tags": tags,
            "source": source_val,
            "from_user": from_user,
            "from_name": self._resolve_name(from_user),
            "chat": chat,
            "chat_name": self._resolve_name(chat),
            "update_time": update_time,
            "starred": bool(row["star"]) if "star" in cols else False,
            "data_format": parsed["data_format"],
            "file_size": parsed["file_size"],
            "duration": parsed["duration"],
            "full_md5": parsed["full_md5"],
            "msg_id": parsed["msg_id"],
            "location": loc,
            "items": parsed["items"],
            "parse_error": parsed["parse_error"],
        }

    def _load_filtered_items(
        self,
        type_filter: Optional[Union[int, str]] = None,
        tag: Optional[str] = None,
        since: Optional[int] = None,
        until: Optional[int] = None,
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        if not self.available():
            return False, []

        resolved_type = self._resolve_type_filter(type_filter)
        if type_filter is not None and type_filter != "" and resolved_type is None:
            return True, []

        try:
            with contextlib.closing(self._connect()) as conn:
                tables = {
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table';"
                    ).fetchall()
                }
                if "fav_db_item" not in tables:
                    return True, []

                col_info = conn.execute("PRAGMA table_info(fav_db_item);").fetchall()
                existing_cols = {r[1] for r in col_info}

                where: List[str] = []
                params: List[Any] = []
                if resolved_type is not None and "type" in existing_cols:
                    where.append("type = ?")
                    params.append(resolved_type)
                since_int = _safe_int(since)
                until_int = _safe_int(until)
                if since_int is not None:
                    if since_int > _INT64_MAX:
                        return True, []
                    since_int = max(_INT64_MIN, since_int)
                if until_int is not None:
                    if until_int < _INT64_MIN:
                        return True, []
                    until_int = min(_INT64_MAX, until_int)
                if since_int is not None and "update_time" in existing_cols:
                    where.append("update_time >= ?")
                    params.append(since_int)
                if until_int is not None and "update_time" in existing_cols:
                    where.append("update_time <= ?")
                    params.append(until_int)

                where_sql = (" WHERE " + " AND ".join(where)) if where else ""
                order_col = "update_time DESC, local_id DESC" if "update_time" in existing_cols else "local_id DESC"
                rows = conn.execute(
                    f"SELECT * FROM fav_db_item{where_sql} ORDER BY {order_col};",
                    params,
                ).fetchall()
                tag_map = self._load_tag_map(conn, tables)
                items = [self._row_to_item(row, tag_map) for row in rows]
        except sqlite3.Error as exc:
            logger.debug("Error reading favorite.db: %s", exc)
            return False, []

        if tag:
            needle = tag.strip().lower()
            items = [
                item
                for item in items
                if any(needle in t.lower() for t in item["tags"])
            ]

        return True, items

    def list_favorites(
        self,
        limit: int = 20,
        offset: int = 0,
        type_filter: Optional[Union[int, str]] = None,
        tag: Optional[str] = None,
        since: Optional[int] = None,
        until: Optional[int] = None,
    ) -> Dict[str, Any]:
        """List saved favorites with optional type, tag, and time filtering."""
        limit = max(1, min(_safe_int(limit, 20) or 20, 500))
        offset = max(0, _safe_int(offset, 0) or 0)
        available, items = self._load_filtered_items(
            type_filter=type_filter, tag=tag, since=since, until=until
        )
        total = len(items)
        page = items[offset : offset + limit]
        return {
            "schema": "wechat.core.v1",
            "available": available,
            "favorites": page,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": (offset + len(page)) < total,
            "freshness": int(time.time()),
        }

    def search_favorites(
        self,
        query: str,
        limit: int = 20,
        offset: int = 0,
        type_filter: Optional[Union[int, str]] = None,
        tag: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Search parsed text, titles, descriptions, tags, URLs, and senders in favorites."""
        limit = max(1, min(_safe_int(limit, 20) or 20, 500))
        offset = max(0, _safe_int(offset, 0) or 0)
        needle = (query or "").strip().lower()
        if not needle:
            return self.list_favorites(limit=limit, offset=offset, type_filter=type_filter, tag=tag)

        available, items = self._load_filtered_items(type_filter=type_filter, tag=tag)
        matched: List[Dict[str, Any]] = []
        for item in items:
            haystack = "\n".join([
                item.get("title", ""),
                item.get("description", ""),
                " ".join(item.get("tags", [])),
                item.get("url", ""),
                item.get("source", ""),
                item.get("from_name", ""),
                item.get("chat_name", ""),
                item.get("text", ""),
            ]).lower()
            if needle in haystack:
                matched.append(item)

        total = len(matched)
        page = matched[offset : offset + limit]
        return {
            "schema": "wechat.core.v1",
            "available": available,
            "query": query,
            "favorites": page,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": (offset + len(page)) < total,
            "freshness": int(time.time()),
        }

    def iter_all(self, batch_size: int = 200) -> Iterator[Dict[str, Any]]:
        """Yield all favorite items in single pass for indexing."""
        _available, items = self._load_filtered_items()
        for item in items:
            yield item
