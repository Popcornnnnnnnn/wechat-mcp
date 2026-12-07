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

"""Emoticon resolver and safe rich XML / SysMsg classifier for WeChat 4.x messages."""
from __future__ import annotations

import contextlib
import logging
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, List, Optional, Sequence
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat

from wechat_mcp.db.doc_parser import safe_xml_fromstring
from wechat_mcp.db.favorites import _strip_sensitive_url

logger = logging.getLogger("wechat_mcp.db.emoticons")

_MAX_RECORD_DEPTH = 5
_SQLITE_IN_BATCH = 500

_MD5_COL_CANDIDATES = ("md5", "emoticon_md5", "file_md5", "full_md5")
_DESC_COL_CANDIDATES = ("description", "desc", "caption", "meaning", "name", "title", "text")
_PACK_NAME_COL_CANDIDATES = ("pack_name", "package_name", "album_name", "panel_name")
_PACK_ID_COL_CANDIDATES = ("product_id", "pack_id", "package_id", "pid")
_WIDTH_COL_CANDIDATES = ("width", "w")
_HEIGHT_COL_CANDIDATES = ("height", "h")

_RECORD_TYPE_NAMES: Dict[str, str] = {
    "1": "text",
    "2": "image",
    "3": "voice",
    "4": "video",
    "5": "link",
    "8": "file",
    "17": "merged_forward",
    "19": "mini_program",
}

_URL_TEXT_RE = re.compile(r"^https?://", re.IGNORECASE)


def _quote_ident(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _clean_text(value: Optional[str]) -> str:
    text = (value or "").strip()
    if not text or _URL_TEXT_RE.match(text):
        return ""
    return text


def _el_text(el: Optional[ET.Element], path: str) -> str:
    if el is None:
        return ""
    return (el.findtext(path) or "").strip()


def _first_found(*pairs: tuple[ET.Element, str]) -> Optional[ET.Element]:
    for base, path in pairs:
        el = base.find(path)
        if el is not None:
            return el
    return None


def _pick_col(columns: Sequence[str], candidates: Sequence[str]) -> Optional[str]:
    lower_map = {c.lower(): c for c in columns}
    for cand in candidates:
        if cand in lower_map:
            return lower_map[cand]
    return None


class EmoticonResolver:
    """Read-only dynamic metadata resolver for decrypted ``emoticon/emoticon.db``."""

    def __init__(self, db_dir: Path | str) -> None:
        base = Path(db_dir)
        self.db_path = base if base.suffix == ".db" else base / "emoticon" / "emoticon.db"

    def available(self) -> bool:
        """Return True when a non-symlink emoticon.db exists on disk."""
        return self.db_path.is_file() and not self.db_path.is_symlink()

    def _connect_ro(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            f"file:{self.db_path.resolve().as_posix()}?mode=ro",
            uri=True,
        )
        conn.row_factory = sqlite3.Row
        return conn

    def _load_pack_map(self, conn: sqlite3.Connection, tables: Sequence[str]) -> Dict[str, str]:
        pack_map: Dict[str, str] = {}
        for tbl in tables:
            cols = [r[1] for r in conn.execute(f"PRAGMA table_info({_quote_ident(tbl)});").fetchall()]
            if not cols:
                continue
            has_md5 = _pick_col(cols, _MD5_COL_CANDIDATES) is not None
            if has_md5 and "pack" not in tbl.lower() and "album" not in tbl.lower():
                continue
            key_col = _pick_col(cols, (*_PACK_ID_COL_CANDIDATES, "id"))
            name_col = _pick_col(cols, (*_PACK_NAME_COL_CANDIDATES, "name", "title", "desc"))
            if not key_col or not name_col:
                continue
            try:
                rows = conn.execute(
                    f"SELECT {_quote_ident(key_col)}, {_quote_ident(name_col)} FROM {_quote_ident(tbl)};"
                ).fetchall()
                for row in rows:
                    pid = str(row[0] or "").strip()
                    pname = _clean_text(str(row[1] or ""))
                    if pid and pname and pid not in pack_map:
                        pack_map[pid] = pname
            except sqlite3.Error:
                continue
        return pack_map

    def resolve_many(self, md5_list: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        """Resolve multiple sticker MD5 hashes safely, stripping all URLs and keys."""
        normalized = []
        seen: set[str] = set()
        for raw in md5_list:
            m = str(raw or "").strip().lower()
            if m and m not in seen:
                seen.add(m)
                normalized.append(m)

        if not normalized or not self.available():
            return {}

        resolved: Dict[str, Dict[str, Any]] = {}
        try:
            with contextlib.closing(self._connect_ro()) as conn:
                tables = [
                    str(r[0])
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table';"
                    ).fetchall()
                ]
                pack_map = self._load_pack_map(conn, tables)

                for tbl in tables:
                    cols = [
                        str(r[1])
                        for r in conn.execute(f"PRAGMA table_info({_quote_ident(tbl)});").fetchall()
                    ]
                    md5_col = _pick_col(cols, _MD5_COL_CANDIDATES)
                    if not md5_col:
                        continue

                    desc_col = _pick_col(cols, _DESC_COL_CANDIDATES)
                    pack_name_col = _pick_col(cols, _PACK_NAME_COL_CANDIDATES)
                    pack_id_col = _pick_col(cols, _PACK_ID_COL_CANDIDATES)
                    width_col = _pick_col(cols, _WIDTH_COL_CANDIDATES)
                    height_col = _pick_col(cols, _HEIGHT_COL_CANDIDATES)

                    select_cols = [_quote_ident(md5_col) + " AS _md5"]
                    if desc_col:
                        select_cols.append(_quote_ident(desc_col) + " AS _desc")
                    if pack_name_col:
                        select_cols.append(_quote_ident(pack_name_col) + " AS _pack_name")
                    if pack_id_col:
                        select_cols.append(_quote_ident(pack_id_col) + " AS _pack_id")
                    if width_col:
                        select_cols.append(_quote_ident(width_col) + " AS _width")
                    if height_col:
                        select_cols.append(_quote_ident(height_col) + " AS _height")

                    pending = [m for m in normalized if m not in resolved]
                    if not pending:
                        break
                    rows: List[sqlite3.Row] = []
                    query_failed = False
                    for start in range(0, len(pending), _SQLITE_IN_BATCH):
                        chunk = pending[start : start + _SQLITE_IN_BATCH]
                        placeholders = ",".join("?" for _ in chunk)
                        try:
                            rows.extend(
                                conn.execute(
                                    f"SELECT {', '.join(select_cols)} FROM {_quote_ident(tbl)} "
                                    f"WHERE LOWER({_quote_ident(md5_col)}) IN ({placeholders});",
                                    chunk,
                                ).fetchall()
                            )
                        except sqlite3.Error:
                            query_failed = True
                            break
                    if query_failed and not rows:
                        continue

                    for row in rows:
                        keys = set(row.keys())
                        md5_val = str(row["_md5"] or "").strip().lower()
                        if not md5_val or md5_val in resolved:
                            continue
                        desc = _clean_text(str(row["_desc"] or "")) if "_desc" in keys else ""
                        pack_name = (
                            _clean_text(str(row["_pack_name"] or ""))
                            if "_pack_name" in keys
                            else ""
                        )
                        if not pack_name and "_pack_id" in keys:
                            pid = str(row["_pack_id"] or "").strip()
                            pack_name = pack_map.get(pid, "")
                        width = _safe_int(row["_width"]) if "_width" in keys else 0
                        height = _safe_int(row["_height"]) if "_height" in keys else 0
                        resolved[md5_val] = {
                            "md5": md5_val,
                            "description": desc,
                            "pack_name": pack_name,
                            "width": width,
                            "height": height,
                        }
        except sqlite3.Error as exc:
            logger.debug("Emoticon DB lookup failed: %s", exc)
        return resolved

    def resolve(self, md5: str) -> Optional[Dict[str, Any]]:
        """Resolve a single sticker MD5 to safe display metadata."""
        m = str(md5 or "").strip().lower()
        if not m:
            return None
        return self.resolve_many([m]).get(m)


def _strip_sender_prefix(content: str) -> tuple[str, str]:
    raw = (content or "").strip()
    if not raw or raw.startswith("<"):
        return "", raw
    m = re.match(r"^([^\s:<>\n]{1,128}):\s*(<[\s\S]+)$", raw)
    if m:
        return m.group(1), m.group(2).strip()
    idx = raw.find("<")
    if idx > 0 and raw[idx:].startswith(("<msg", "<sysmsg", "<voip", "<appmsg", "<emoji", "<?xml")):
        return raw[:idx].rstrip(":\r\n "), raw[idx:].strip()
    return "", raw


def _parse_recordinfo_node(
    recordinfo: ET.Element, *, depth: int = 0
) -> tuple[List[Dict[str, Any]], bool]:
    if depth >= _MAX_RECORD_DEPTH:
        return [], False
    items: List[Dict[str, Any]] = []
    had_error = False

    datalist = recordinfo.find("datalist")
    if datalist is None:
        datalist = recordinfo.find(".//datalist")
    candidates = datalist.findall("dataitem") if datalist is not None else recordinfo.findall(".//dataitem")

    for di in candidates:
        dtype = (di.get("datatype") or di.findtext("datatype") or "").strip()
        sender = (di.findtext("sourcename") or di.get("sourcename") or "").strip()
        ts_str = (di.findtext("sourcetime") or "").strip()
        title = (di.findtext("datatitle") or di.get("title") or "").strip()
        desc = (di.findtext("datadesc") or "").strip()
        datafmt = (di.findtext("datafmt") or "").strip()

        item: Dict[str, Any] = {
            "type": dtype or "1",
            "type_name": _RECORD_TYPE_NAMES.get(dtype or "1", f"type_{dtype}" if dtype else "text"),
            "sender": sender,
            "time": ts_str,
            "title": title,
            "text": desc,
        }
        if datafmt:
            item["data_format"] = datafmt

        nested_ri = di.find("recordinfo")
        if nested_ri is not None:
            nested_items, nested_err = _parse_recordinfo_node(nested_ri, depth=depth + 1)
            had_error = had_error or nested_err
            if nested_items:
                item["items"] = nested_items
        else:
            nested_rec = di.find("recorditem")
            if nested_rec is not None:
                sub_items, sub_err = _extract_recorditem(nested_rec, depth=depth + 1)
                had_error = had_error or sub_err
                if sub_items:
                    item["items"] = sub_items

        items.append(item)
    return items, had_error


def _extract_recorditem(
    recorditem_el: ET.Element, *, depth: int = 0
) -> tuple[List[Dict[str, Any]], bool]:
    if depth >= _MAX_RECORD_DEPTH:
        return [], False
    ri = recorditem_el.find("recordinfo")
    if ri is not None:
        return _parse_recordinfo_node(ri, depth=depth)

    raw_inner = (recorditem_el.text or "").strip()
    if raw_inner and "<" in raw_inner:
        inner_idx = raw_inner.find("<")
        try:
            inner_root = safe_xml_fromstring(raw_inner[inner_idx:])
        except (ET.ParseError, expat.ExpatError, ValueError):
            return [], True
        if inner_root.tag == "recordinfo":
            return _parse_recordinfo_node(inner_root, depth=depth)
        sub_ri = inner_root.find(".//recordinfo")
        if sub_ri is not None:
            return _parse_recordinfo_node(sub_ri, depth=depth)
        return _parse_recordinfo_node(inner_root, depth=depth)

    return [], False


def _sanitize_pagepath(path: str) -> str:
    raw = (path or "").strip()
    if not raw:
        return ""
    if "?" not in raw:
        return raw
    base, _, _ = raw.partition("?")
    return base


def _classify_sysmsg(
    root: ET.Element, msg_type: int, sender_prefix: str
) -> Dict[str, Any]:
    sys_root = root if root.tag == "sysmsg" else _first_found((root, ".//sysmsg"))
    if sys_root is None:
        sys_root = root
    sys_type = (sys_root.get("type") or "").strip().lower()

    # 1. Pat (拍一拍)
    pat_el = sys_root if sys_root.tag == "pat" else sys_root.find(".//pat")
    if sys_type == "pat" or pat_el is not None:
        node = pat_el if pat_el is not None else sys_root
        from_user = (node.findtext("fromusername") or "").strip()
        patted_user = (node.findtext("pattedusername") or "").strip()
        chat_user = (node.findtext("chatusername") or "").strip()
        template = (node.findtext("template") or "").strip()
        pat_suffix = (node.findtext("patsuffix") or "").strip()
        meta = {
            "from_user": from_user,
            "patted_user": patted_user,
            "chat_user": chat_user,
            "template": template,
            "pat_suffix": pat_suffix,
        }
        return {
            "kind": "pat",
            "msg_type": msg_type,
            "title": "pat",
            "summary": template or f"{from_user} patted {patted_user}".strip(),
            "parse_error": False,
            "metadata": meta,
            **meta,
        }

    # 2. Recall (撤回)
    revoke_el = sys_root if sys_root.tag == "revokemsg" else sys_root.find(".//revokemsg")
    if sys_type == "revokemsg" or revoke_el is not None:
        node = revoke_el if revoke_el is not None else sys_root
        session = (node.findtext("session") or "").strip()
        msgid = (node.findtext("msgid") or "").strip()
        newmsgid = (node.findtext("newmsgid") or "").strip()
        replacemsg = (node.findtext("replacemsg") or "").strip()
        meta = {
            "session": session,
            "msgid": msgid,
            "newmsgid": newmsgid,
            "replacemsg": replacemsg,
        }
        return {
            "kind": "recall",
            "msg_type": msg_type,
            "title": "recall",
            "summary": replacemsg or "Message recalled",
            "parse_error": False,
            "metadata": meta,
            **meta,
        }

    # 3. Pin (置顶)
    top_el = sys_root if sys_root.tag == "topmsg" else sys_root.find(".//topmsg")
    if sys_type in ("topmsg", "mmchatroomtopmsg") or top_el is not None:
        node = top_el if top_el is not None else sys_root
        pinned_svrid = (
            node.findtext(".//svrid")
            or node.findtext("topmsgid")
            or node.findtext("msgid")
            or ""
        ).strip()
        operator = (
            node.findtext(".//fromusername")
            or node.findtext("operator")
            or node.findtext("username")
            or ""
        ).strip()
        op_type = (node.findtext("op") or node.findtext(".//op") or "").strip()
        summary = (
            node.findtext(".//content")
            or node.findtext(".//title")
            or node.findtext("summary")
            or f"Pinned message {pinned_svrid}".strip()
        ).strip()
        meta = {
            "pinned_svrid": pinned_svrid,
            "operator": operator,
            "op_type": op_type,
        }
        return {
            "kind": "pin",
            "msg_type": msg_type,
            "title": "pin",
            "summary": summary,
            "parse_error": False,
            "metadata": meta,
            **meta,
        }

    # 4. VoIP multi-talk sysmsg
    if sys_type in ("voipmt", "voip"):
        txt = "".join(t.strip() for t in sys_root.itertext() if t and t.strip())
        kind = "video_call" if ("视频" in txt or "video" in txt.lower()) else "voice_call"
        meta = {"call_kind": "video" if kind == "video_call" else "voice", "status_text": txt}
        return {
            "kind": kind,
            "msg_type": msg_type,
            "title": kind,
            "summary": txt or kind,
            "parse_error": False,
            "metadata": meta,
            **meta,
        }

    # 5. PayMsg sysmsg (red packet / transfer notification)
    if sys_type == "paymsg":
        pay_el = _first_found((sys_root, ".//paymsg")) or sys_root
        pay_type = (pay_el.findtext("PayMsgType") or "").strip()
        text = " ".join(t.strip() for t in pay_el.itertext() if t and t.strip())
        kind = "transfer" if ("转账" in text or "transfer" in text.lower()) else "red_packet"
        meta = {"pay_msg_type": pay_type, "text": text}
        return {
            "kind": kind,
            "msg_type": msg_type,
            "title": kind,
            "summary": text or kind,
            "parse_error": False,
            "metadata": meta,
        }

    # 6. Group event templates & notices
    group_sys_types = {
        "sysmsgtemplate",
        "chatroomnotice",
        "groupnotice",
        "delchatroommember",
        "addchatroommember",
        "modchatroomtopic",
        "mmchatroombarannouncememt",
        "roomtoolstips",
    }
    if (
        sys_type in group_sys_types
        or sys_root.tag == "sysmsgtemplate"
        or sys_root.find(".//sysmsgtemplate") is not None
    ):
        tmpl = (sys_root.findtext(".//template") or "").strip()
        sub_type = sys_type or "group_event"
        ct = sys_root.find(".//content_template")
        if ct is not None and ct.get("type"):
            sub_type = str(ct.get("type"))
        members: List[Dict[str, str]] = []
        for member_el in sys_root.findall(".//memberlist/member"):
            uname = (member_el.findtext("username") or "").strip()
            nick = (member_el.findtext("nickname") or "").strip()
            if uname or nick:
                members.append({"username": uname, "nickname": nick})
        plain = tmpl or " ".join(t.strip() for t in sys_root.itertext() if t and t.strip())
        meta = {
            "event_subtype": sub_type,
            "template": tmpl,
            "members": members,
            "sender_prefix": sender_prefix,
        }
        return {
            "kind": "group_event",
            "msg_type": msg_type,
            "title": sub_type,
            "summary": plain,
            "parse_error": False,
            "metadata": meta,
            "event_subtype": sub_type,
            "members": members,
        }

    plain = " ".join(t.strip() for t in sys_root.itertext() if t and t.strip())
    return {
        "kind": "group_event" if plain else "unknown",
        "msg_type": msg_type,
        "title": sys_type or "sysmsg",
        "summary": plain,
        "parse_error": False,
        "metadata": {"sys_type": sys_type, "sender_prefix": sender_prefix},
    }


def _summarize_quoted_xml_node(q_root: ET.Element) -> Optional[str]:
    if q_root.tag not in ("msg", "appmsg", "emoji", "img", "videomsg", "voicemsg", "voipmsg", "sysmsg"):
        return None
    if q_root.tag == "appmsg" or q_root.find(".//appmsg") is not None:
        inner = _classify_appmsg(q_root, 49, "")
        return inner.get("summary") or inner.get("title") or "[appmsg]"
    if q_root.tag == "emoji" or q_root.find(".//emoji") is not None:
        return "[sticker]"
    if q_root.tag == "img" or q_root.find(".//img") is not None:
        return "[image]"
    if q_root.tag == "videomsg" or q_root.find(".//videomsg") is not None:
        return "[video]"
    if q_root.tag == "voicemsg" or q_root.find(".//voicemsg") is not None:
        return "[voice]"
    if q_root.tag == "voipmsg" or q_root.find(".//VoIPBubbleMsg") is not None:
        return _classify_voip(q_root, "", 50).get("summary") or "[call]"
    if q_root.tag == "sysmsg":
        return _classify_sysmsg(q_root, 10000, "").get("summary") or "[sysmsg]"
    plain_q = " ".join(t.strip() for t in q_root.itertext() if t and t.strip())
    return re.sub(
        r"https?://[^\s<>'\"]+",
        lambda m: _strip_sensitive_url(m.group(0)),
        plain_q,
    )


def _sanitize_quoted_content(content: str) -> str:
    """Strip embedded XML credentials/CDN URLs if <refermsg><content> embeds raw XML."""
    raw = (content or "").strip()
    if not raw:
        return ""
    _, candidate = _strip_sender_prefix(raw)
    if candidate.startswith("<"):
        try:
            q_root = safe_xml_fromstring(candidate)
        except (ET.ParseError, expat.ExpatError, ValueError):
            pass
        else:
            summarized = _summarize_quoted_xml_node(q_root)
            if summarized is not None:
                return summarized
    if "http://" in raw.lower() or "https://" in raw.lower():
        return re.sub(
            r"https?://[^\s<>'\"]+",
            lambda m: _strip_sensitive_url(m.group(0)),
            raw,
        )
    return raw


def _extract_refer_content(refer: ET.Element) -> str:
    content_el = refer.find("content")
    if content_el is None:
        return ""
    if len(content_el) > 0:
        parts: List[str] = []
        if (content_el.text or "").strip():
            parts.append(_sanitize_quoted_content(content_el.text or ""))
        for child in content_el:
            summarized = _summarize_quoted_xml_node(child)
            if summarized is not None:
                parts.append(summarized)
            else:
                txt = " ".join(t.strip() for t in child.itertext() if t and t.strip())
                if txt:
                    parts.append(_sanitize_quoted_content(txt))
        return " ".join(p for p in parts if p).strip()
    return _sanitize_quoted_content(content_el.text or "")


def _classify_appmsg(root: ET.Element, msg_type: int, sender_prefix: str) -> Dict[str, Any]:
    appmsg = root if root.tag == "appmsg" else root.find(".//appmsg")
    if appmsg is None:
        appmsg = root

    app_type = (appmsg.findtext("type") or "").strip()
    title = (appmsg.findtext("title") or "").strip()
    desc = (appmsg.findtext("des") or "").strip()

    # 1. Quote reply (type 57 or <refermsg>)
    refer = _first_found((appmsg, "refermsg"), (root, ".//refermsg"))
    if app_type == "57" or refer is not None:
        quoted_sender = ""
        quoted_text = ""
        quoted_svrid = ""
        quoted_type = ""
        if refer is not None:
            quoted_sender = (
                refer.findtext("displayname") or refer.findtext("fromusr") or ""
            ).strip()
            quoted_text = _extract_refer_content(refer)
            quoted_svrid = (refer.findtext("svrid") or "").strip()
            quoted_type = (refer.findtext("type") or "").strip()
        meta = {
            "reply_text": title,
            "quoted_sender": quoted_sender,
            "quoted_text": quoted_text,
            "quoted_svrid": quoted_svrid,
            "quoted_type": quoted_type,
            "sender_prefix": sender_prefix,
        }
        return {
            "kind": "quote_reply",
            "msg_type": msg_type,
            "title": title,
            "summary": f"{title} [replying to {quoted_sender}: {quoted_text[:60]}]".strip(),
            "parse_error": False,
            "metadata": meta,
            "reply_text": title,
            "quoted_sender": quoted_sender,
            "quoted_text": quoted_text,
            "quoted_svrid": quoted_svrid,
        }

    # 2. Merged forward (type 19 or <recorditem>)
    recorditem = _first_found((appmsg, "recorditem"), (root, ".//recorditem"))
    if app_type == "19" or recorditem is not None:
        items: List[Dict[str, Any]] = []
        rec_err = False
        if recorditem is not None:
            items, rec_err = _extract_recorditem(recorditem, depth=0)
        meta = {
            "title": title,
            "description": desc,
            "items": items,
            "item_count": len(items),
            "sender_prefix": sender_prefix,
        }
        return {
            "kind": "merged_forward",
            "msg_type": msg_type,
            "title": title,
            "summary": f"{title} ({len(items)} items)" if title else f"Merged forward ({len(items)} items)",
            "parse_error": rec_err,
            "metadata": meta,
            "items": items,
        }

    # 3. Channels video / live (type 51, 63, or <finderFeed>/<finderLive>)
    finder_feed = _first_found((appmsg, "finderFeed"), (root, ".//finderFeed"))
    finder_live = _first_found((appmsg, "finderLive"), (root, ".//finderLive"))
    finder_card = _first_found((appmsg, "findernamecard"), (root, ".//findernamecard"))
    if app_type in ("51", "63") or finder_feed is not None or finder_live is not None or finder_card is not None:
        node = finder_live if finder_live is not None else (finder_feed if finder_feed is not None else finder_card)
        feed_type = "live" if (app_type == "63" or finder_live is not None) else "video"
        author = _el_text(node, "nickname")
        fdesc = _el_text(node, "desc") or desc or title
        object_id = _el_text(node, "objectId")
        media_count = _safe_int(_el_text(node, "mediaCount"))
        meta = {
            "feed_type": feed_type,
            "author": author,
            "description": fdesc,
            "object_id": object_id,
            "media_count": media_count,
        }
        return {
            "kind": "channels_video",
            "msg_type": msg_type,
            "title": title or fdesc,
            "summary": f"[{feed_type}] {author}: {fdesc}".strip(": "),
            "parse_error": False,
            "metadata": meta,
        }

    # 4. Mini program (type 33, 36, 44 or <weappinfo>)
    weapp = _first_found((appmsg, "weappinfo"), (root, ".//weappinfo"))
    if app_type in ("33", "36", "44") or weapp is not None:
        app_name = (appmsg.findtext("sourcedisplayname") or "").strip() or _el_text(
            weapp, "sourcedisplayname"
        )
        appid = _el_text(weapp, "appid")
        username = _el_text(weapp, "username")
        page_path = _sanitize_pagepath(_el_text(weapp, "pagepath"))
        meta = {
            "title": title,
            "description": desc,
            "app_name": app_name,
            "appid": appid,
            "username": username,
            "page_path": page_path,
        }
        return {
            "kind": "mini_program",
            "msg_type": msg_type,
            "title": title,
            "summary": f"[{app_name}] {title}".strip() if app_name else title,
            "parse_error": False,
            "metadata": meta,
        }

    # 5. Transfer (type 2000) & Red Packet (type 2001)
    wcpay = _first_found((appmsg, "wcpayinfo"), (root, ".//wcpayinfo"))
    if app_type == "2000" or (
        wcpay is not None
        and app_type != "2001"
        and (
            wcpay.find("feedesc") is not None
            or wcpay.find("transferid") is not None
            or wcpay.find("paysubtype") is not None
        )
    ):
        amount = _el_text(wcpay, "feedesc")
        memo = _el_text(wcpay, "pay_memo")
        pay_subtype = _el_text(wcpay, "paysubtype")
        transfer_id = _el_text(wcpay, "transferid") or _el_text(wcpay, "transcationid")
        meta = {
            "amount": amount,
            "memo": memo,
            "pay_subtype": pay_subtype,
            "transfer_id": transfer_id,
            "status_text": desc or title,
        }
        return {
            "kind": "transfer",
            "msg_type": msg_type,
            "title": title or "Transfer",
            "summary": f"Transfer {amount} {memo}".strip(),
            "parse_error": False,
            "metadata": meta,
        }

    if app_type == "2001" or wcpay is not None:
        sender_title = _el_text(wcpay, "sendertitle")
        receiver_title = _el_text(wcpay, "receivertitle")
        wishing = _el_text(wcpay, "scenetext")
        scene_id = _el_text(wcpay, "sceneid")
        display_title = sender_title or receiver_title or title or "Red Packet"
        meta = {
            "title": display_title,
            "sender_title": sender_title,
            "receiver_title": receiver_title,
            "wishing": wishing or desc,
            "scene_id": scene_id,
        }
        return {
            "kind": "red_packet",
            "msg_type": msg_type,
            "title": display_title,
            "summary": display_title,
            "parse_error": False,
            "metadata": meta,
        }

    # 6. Group notice / pin inside appmsg
    if app_type == "87":
        meta = {"event_subtype": "group_announcement", "title": title, "text": desc}
        return {
            "kind": "group_event",
            "msg_type": msg_type,
            "title": title or "Group Announcement",
            "summary": desc or title,
            "parse_error": False,
            "metadata": meta,
        }

    # 7. File (type 6) & Link (type 5)
    if app_type == "6":
        appattach = appmsg.find("appattach")
        file_ext = _el_text(appattach, "fileext")
        total_len = _safe_int(_el_text(appattach, "totallen"))
        file_md5 = _el_text(appattach, "md5")
        meta = {"title": title, "file_ext": file_ext, "size": total_len, "md5": file_md5}
        return {
            "kind": "file",
            "msg_type": msg_type,
            "title": title,
            "summary": title,
            "parse_error": False,
            "metadata": meta,
        }

    if app_type == "5":
        safe_url = _strip_sensitive_url(appmsg.findtext("url") or "")
        meta = {"title": title, "description": desc, "url": safe_url}
        return {
            "kind": "link",
            "msg_type": msg_type,
            "title": title,
            "summary": title or safe_url,
            "parse_error": False,
            "metadata": meta,
        }

    return {
        "kind": "unknown",
        "msg_type": msg_type,
        "title": title,
        "summary": title or desc,
        "parse_error": False,
        "metadata": {"app_type": app_type, "description": desc},
    }


def _classify_sticker(
    root: ET.Element,
    msg_type: int,
    emoticon_resolver: Optional[EmoticonResolver],
) -> Dict[str, Any]:
    emoji_el = root if root.tag == "emoji" else root.find(".//emoji")
    md5 = (
        (emoji_el.get("md5") if emoji_el is not None else "")
        or root.findtext(".//md5")
        or ""
    ).strip().lower()
    width = _safe_int(emoji_el.get("width") if emoji_el is not None else 0)
    height = _safe_int(emoji_el.get("height") if emoji_el is not None else 0)
    product_id = (emoji_el.get("productid") if emoji_el is not None else "") or ""
    product_id = product_id.strip()
    xml_desc = _clean_text(emoji_el.get("desc") if emoji_el is not None else "")

    resolved: Optional[Dict[str, Any]] = None
    if emoticon_resolver is not None and md5:
        resolved = emoticon_resolver.resolve(md5)

    description = (resolved.get("description") if resolved else "") or xml_desc
    pack_name = resolved.get("pack_name", "") if resolved else ""
    if resolved and resolved.get("width"):
        width = resolved["width"]
    if resolved and resolved.get("height"):
        height = resolved["height"]

    meta = {
        "md5": md5,
        "description": description,
        "pack_name": pack_name,
        "product_id": product_id,
        "width": width,
        "height": height,
        "resolved": resolved is not None,
    }
    return {
        "kind": "sticker",
        "msg_type": msg_type,
        "title": description or "sticker",
        "summary": description or (f"sticker:{md5}" if md5 else "sticker"),
        "parse_error": False,
        "metadata": meta,
        "md5": md5,
        "description": description,
        "pack_name": pack_name,
        "width": width,
        "height": height,
    }


def _classify_voip(root: Optional[ET.Element], raw_text: str, msg_type: int) -> Dict[str, Any]:
    room_type = ""
    invite_type = ""
    bubble_msg = ""
    if root is not None:
        bubble = root.find(".//VoIPBubbleMsg")
        if bubble is not None:
            bubble_msg = (bubble.findtext("msg") or "").strip()
            room_type = (bubble.findtext("room_type") or bubble.findtext("roomtype") or "").strip()
        inv = root if root.tag == "voipinvitemsg" else root.find(".//voipinvitemsg")
        if inv is not None:
            invite_type = (inv.findtext("invitetype") or inv.findtext("invite_type") or "").strip()
        if not room_type:
            room_type = (root.findtext(".//room_type") or root.findtext(".//roomtype") or "").strip()
        if not bubble_msg:
            bubble_msg = " ".join(t.strip() for t in root.itertext() if t and t.strip())

    probe = (bubble_msg or raw_text).lower()
    if room_type == "0" or invite_type == "0" or "视频" in probe or "video" in probe:
        kind = "video_call"
    elif room_type == "1" or invite_type == "1" or "语音" in probe or "voice" in probe or "audio" in probe:
        kind = "voice_call"
    else:
        kind = "voice_call"

    meta = {
        "call_kind": "video" if kind == "video_call" else "voice",
        "room_type": room_type or invite_type,
        "status_text": bubble_msg or raw_text,
    }
    return {
        "kind": kind,
        "msg_type": msg_type,
        "title": kind,
        "summary": bubble_msg or raw_text or kind,
        "parse_error": False,
        "metadata": meta,
        **meta,
    }


def _classify_plain_or_fallback(
    msg_type: int, raw_text: str, parse_error: bool
) -> Dict[str, Any]:
    text = raw_text.strip()
    low = text.lower()

    if msg_type == 1 and not parse_error:
        return {
            "kind": "text",
            "msg_type": msg_type,
            "title": "text",
            "summary": text[:200],
            "parse_error": False,
            "metadata": {"text": raw_text},
        }
    if msg_type == 50:
        res = _classify_voip(None, text, msg_type)
        res["parse_error"] = parse_error
        return res
    if msg_type == 47:
        return {
            "kind": "sticker",
            "msg_type": msg_type,
            "title": "sticker",
            "summary": text or "sticker",
            "parse_error": parse_error,
            "metadata": {},
        }

    if msg_type in (0, 10000, 10002):
        if msg_type == 10002 or "撤回了一条消息" in text or "recalled a message" in low:
            return {
                "kind": "recall",
                "msg_type": msg_type,
                "title": "recall",
                "summary": text,
                "parse_error": parse_error,
                "metadata": {"replacemsg": text},
            }
        if "拍了拍" in text or "tickled" in low or "patted" in low:
            return {
                "kind": "pat",
                "msg_type": msg_type,
                "title": "pat",
                "summary": text,
                "parse_error": parse_error,
                "metadata": {"template": text},
            }
        if "置顶了" in text or "设为了置顶" in text or "pinned a message" in low:
            return {
                "kind": "pin",
                "msg_type": msg_type,
                "title": "pin",
                "summary": text,
                "parse_error": parse_error,
                "metadata": {"summary": text},
            }
        if any(
            cue in text or cue in low
            for cue in (
                "加入了群聊",
                "移出了群聊",
                "邀请",
                "修改群名为",
                "群公告",
                "joined the group",
                "invited",
                "changed the group name",
                "group announcement",
            )
        ):
            return {
                "kind": "group_event",
                "msg_type": msg_type,
                "title": "group_event",
                "summary": text,
                "parse_error": parse_error,
                "metadata": {"text": text},
            }
        if "微信红包" in text or ("领取了" in text and "红包" in text) or "red packet" in low:
            return {
                "kind": "red_packet",
                "msg_type": msg_type,
                "title": "red_packet",
                "summary": text,
                "parse_error": parse_error,
                "metadata": {"text": text},
            }
        if "微信转账" in text or "已收款" in text:
            return {
                "kind": "transfer",
                "msg_type": msg_type,
                "title": "transfer",
                "summary": text,
                "parse_error": parse_error,
                "metadata": {"text": text},
            }

    return {
        "kind": "unknown",
        "msg_type": msg_type,
        "title": "unknown",
        "summary": text[:200],
        "parse_error": parse_error,
        "metadata": {},
    }


def parse_rich_message(
    msg_type: int,
    content: str,
    *,
    emoticon_resolver: Optional[EmoticonResolver] = None,
) -> Dict[str, Any]:
    """Classify and safely extract structured metadata from WeChat XML/SysMsg messages."""
    mtype = int(msg_type or 0)
    raw = content if isinstance(content, str) else str(content or "")

    # Plain text messages (type=1) must never be parsed as XML or misclassified as sysmsg.
    if mtype == 1:
        return _classify_plain_or_fallback(mtype, raw, parse_error=False)

    sender_prefix, xml_body = _strip_sender_prefix(raw)

    if xml_body.startswith("<"):
        try:
            root = safe_xml_fromstring(xml_body)
        except (ET.ParseError, expat.ExpatError, ValueError):
            return _classify_plain_or_fallback(mtype, xml_body if mtype else raw, parse_error=True)

        sys_node = root if root.tag == "sysmsg" else root.find(".//sysmsg")
        if (
            sys_node is not None
            or root.tag in ("pat", "revokemsg", "topmsg", "sysmsgtemplate")
            or root.find(".//pat") is not None
            or root.find(".//revokemsg") is not None
            or root.find(".//topmsg") is not None
            or root.find(".//sysmsgtemplate") is not None
        ):
            return _classify_sysmsg(sys_node if sys_node is not None else root, mtype, sender_prefix)

        if (
            mtype == 50
            or root.tag in ("voipmsg", "voipinvitemsg", "voiplocalinfo")
            or root.find(".//VoIPBubbleMsg") is not None
            or root.find(".//voipinvitemsg") is not None
        ):
            return _classify_voip(root, xml_body, mtype)

        if mtype == 47 or root.tag == "emoji" or root.find(".//emoji") is not None:
            return _classify_sticker(root, mtype, emoticon_resolver)

        if root.tag == "appmsg" or root.find(".//appmsg") is not None:
            return _classify_appmsg(root, mtype, sender_prefix)

        return _classify_plain_or_fallback(mtype, raw, parse_error=False)

    return _classify_plain_or_fallback(mtype, raw, parse_error=False)
