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

"""Privacy hide-list policy and PII/secret text redaction helpers."""
from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import os
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union
import unicodedata

_GROUP_SUFFIXES = ("@chatroom", "@im.chatroom")
_REFERMSG_BLOCK_RE = re.compile(r"<refermsg\b[^>]*>.*?</refermsg>", re.DOTALL | re.IGNORECASE)
_REFERMSG_FROM_RE = re.compile(
    r"<fromusr>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</fromusr>", re.DOTALL | re.IGNORECASE
)
_REFERMSG_DISP_RE = re.compile(
    r"<displayname>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</displayname>", re.DOTALL | re.IGNORECASE
)
_SESSION_SUMMARY_SPEAKER_RE = re.compile(r"^([^:\n：]{1,80})[:：]\s*")


def _strip_quoted_reply_prefix(text: str, *, replacement: str = "[回复 已隐藏]") -> str:
    """Replace leading or inline ``[回复 ...]`` blocks (supporting nested brackets like ``[图片]``)."""
    out: List[str] = []
    pos = 0
    n = len(text)
    marker = "[回复"
    while pos < n:
        idx = text.find(marker, pos)
        if idx < 0:
            out.append(text[pos:])
            break
        # Verify the char right after "[回复" is whitespace, ':', or ']' so prose is untouched.
        after_idx = idx + len(marker)
        if after_idx < n and text[after_idx] not in (" ", "\t", ":", "]", "："):
            out.append(text[pos:after_idx])
            pos = after_idx
            continue
        depth = 0
        end = idx
        while end < n:
            ch = text[end]
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    end += 1
                    break
            end += 1
        out.append(text[pos:idx])
        out.append(replacement)
        pos = end
    return "".join(out)

# Ordered from most specific/structural secrets down to general PII identifiers.
_PEM_BEGIN_RE = re.compile(r"-----BEGIN\s+(?:[A-Z0-9]{1,20}\s+){0,4}PRIVATE\s+KEY-----")
_PEM_END_RE = re.compile(r"-----END\s+(?:[A-Z0-9]{1,20}\s+){0,4}PRIVATE\s+KEY-----")
_SQLCIPHER_KEY_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])x'[0-9a-f]{16,}'")
_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}")
_API_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-(?:proj-|ant-|live_|test_)?[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9]{16,}|"
    r"AIza[0-9A-Za-z_-]{16,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[0-9A-Za-z-]{10,64}"
    r")(?![A-Za-z0-9_])"
)
_URL_RE = re.compile(r"https?://[^\s<>'\"\]]+")
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
)
_CN_ID_RE = re.compile(
    r"(?<![0-9A-Za-z_-])(?<!\d\.)"
    r"[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]"
    r"(?!\.\d)(?![0-9A-Za-z_-])"
)
_CN_MOBILE_RE = re.compile(
    r"(?<![0-9A-Za-z_-])(?<!\d\.)"
    r"(?:(?:\+|00)86[\s-]?)?1[3-9]\d(?:[\s-]?\d{4}){2}"
    r"(?!\.\d)(?![0-9A-Za-z_-])"
)
_INTL_PHONE_RE = re.compile(
    r"(?<![0-9A-Za-z_-])(?:"
    r"\+[1-9]\d{0,2}(?:[\s.-]?\(?\d{1,4}\)?){2,5}|"
    r"\(\d{3}\)\s?\d{3}[\s-]\d{4}"
    r")(?!\.\d)(?![0-9A-Za-z_-])"
)
_CARD_OR_ACCOUNT_RE = re.compile(
    r"(?<![0-9A-Za-z_-])(?<!\d\.)"
    r"(?:\d{13,19}|(?:\d{4,6}[ -]){2,4}\d{1,5})"
    r"(?!\.\d)(?![0-9A-Za-z_-])"
)

_COMPACT_DT14_RE = re.compile(
    r"^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:[01]\d|2[0-3])[0-5]\d[0-5]\d$"
)
_MESSAGE_TEXT_FIELDS = ("content", "body", "text", "summary", "title", "description", "snippet")


def _normalize_text(value: Any) -> str:
    """Normalize identifier/display text for exact case-insensitive matching."""
    if value is None:
        return ""
    text = unicodedata.normalize("NFKC", str(value))
    return " ".join(text.strip().split()).casefold()


def _parse_entries(raw: Any) -> Tuple[str, ...]:
    """Parse comma-separated strings or iterables into deduplicated clean entries."""
    if raw is None:
        return ()
    items: List[str] = []
    if isinstance(raw, str):
        candidates: Iterable[Any] = raw.split(",")
    elif isinstance(raw, Iterable):
        candidates = raw
    else:
        return ()

    seen_norm: set[str] = set()
    for item in candidates:
        if item is None:
            continue
        cleaned = " ".join(unicodedata.normalize("NFKC", str(item)).strip().split())
        if not cleaned:
            continue
        norm = cleaned.casefold()
        if norm not in seen_norm:
            seen_norm.add(norm)
            items.append(cleaned)
    return tuple(items)


def _is_group_session_id(session_id: str) -> bool:
    low = (session_id or "").strip().lower()
    return low.endswith(_GROUP_SUFFIXES)


def _table_hashes_for_entries(entries: Iterable[str]) -> set[str]:
    hashes: set[str] = set()
    for entry in entries:
        cleaned = entry.strip()
        if not cleaned:
            continue
        for candidate in {cleaned, cleaned.lower()}:
            digest = hashlib.md5(candidate.encode("utf-8")).hexdigest().lower()
            hashes.add(f"msg_{digest}")
    return hashes


def _looks_like_timestamp_digits(digits: str, *, has_separators: bool) -> bool:
    """Guard 13-19 digit runs against ordinary epoch ms/us/ns or compact YYYYMMDDHHMMSS stamps."""
    if has_separators:
        return False
    n = len(digits)
    if n == 13:
        val = int(digits)
        if 1_400_000_000_000 <= val <= 2_200_000_000_000:
            return True
    elif n == 16:
        val = int(digits)
        if 1_400_000_000_000_000 <= val <= 2_200_000_000_000_000:
            return True
    elif n == 19:
        val = int(digits)
        if 1_400_000_000_000_000_000 <= val <= 2_200_000_000_000_000_000:
            return True
    elif n == 14 and _COMPACT_DT14_RE.match(digits):
        return True
    elif n == 17 and _COMPACT_DT14_RE.match(digits[:14]):
        return True
    return False


@dataclass(frozen=True)
class PrivacyPolicy:
    """Privacy exclusion policy hiding specified contacts, groups, or tags."""

    excluded_contacts: Tuple[str, ...] = ()
    excluded_groups: Tuple[str, ...] = ()
    excluded_tags: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        contacts = _parse_entries(self.excluded_contacts)
        groups = _parse_entries(self.excluded_groups)
        tags = _parse_entries(self.excluded_tags)
        object.__setattr__(self, "excluded_contacts", contacts)
        object.__setattr__(self, "excluded_groups", groups)
        object.__setattr__(self, "excluded_tags", tags)
        object.__setattr__(self, "_contacts_norm", frozenset(_normalize_text(x) for x in contacts))
        object.__setattr__(self, "_groups_norm", frozenset(_normalize_text(x) for x in groups))
        object.__setattr__(self, "_tags_norm", frozenset(_normalize_text(x) for x in tags))
        table_hashes = _table_hashes_for_entries(contacts) | _table_hashes_for_entries(groups)
        object.__setattr__(self, "_excluded_table_hashes", frozenset(table_hashes))

    @classmethod
    def from_env_and_config(
        cls,
        config_dict: Optional[Any] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> PrivacyPolicy:
        """Build PrivacyPolicy using precedence: env vars > config_dict > empty defaults."""
        env_map: Mapping[str, str] = os.environ if env is None else env

        def _from_cfg(key: str) -> Any:
            if config_dict is None:
                return None
            if isinstance(config_dict, Mapping):
                if key in config_dict and config_dict[key] is not None:
                    return config_dict[key]
                nested = config_dict.get("privacy")
                if isinstance(nested, Mapping) and key in nested:
                    return nested[key]
                return None
            return getattr(config_dict, key, None)

        def _pick(env_key: str, cfg_key: str) -> Any:
            if env_key in env_map and env_map[env_key] is not None:
                return env_map[env_key]
            return _from_cfg(cfg_key)

        return cls(
            excluded_contacts=_parse_entries(_pick("WECHAT_EXCLUDED_CONTACTS", "excluded_contacts")),
            excluded_groups=_parse_entries(_pick("WECHAT_EXCLUDED_GROUPS", "excluded_groups")),
            excluded_tags=_parse_entries(_pick("WECHAT_EXCLUDED_TAGS", "excluded_tags")),
        )

    @property
    def is_empty(self) -> bool:
        """Return True when no contacts, groups, or tags are excluded."""
        return not (self.excluded_contacts or self.excluded_groups or self.excluded_tags)

    def summary(self) -> Dict[str, Any]:
        """Return rule counts only without exposing any excluded names or values."""
        return {
            "active": not self.is_empty,
            "excluded_contacts_count": len(self.excluded_contacts),
            "excluded_groups_count": len(self.excluded_groups),
            "excluded_tags_count": len(self.excluded_tags),
            "total_rules": (
                len(self.excluded_contacts)
                + len(self.excluded_groups)
                + len(self.excluded_tags)
            ),
        }

    def is_excluded(
        self,
        session_id: str,
        display_name: str = "",
        remark: str = "",
        tags: Optional[Union[str, Iterable[str]]] = None,
        *,
        nick_name: str = "",
        alias: str = "",
        is_group: Optional[bool] = None,
    ) -> bool:
        """Return True if the session matches excluded contacts, groups, tags, or Msg_<md5> hashes."""
        if self.is_empty:
            return False

        contacts_norm: frozenset[str] = getattr(self, "_contacts_norm")
        groups_norm: frozenset[str] = getattr(self, "_groups_norm")
        tags_norm: frozenset[str] = getattr(self, "_tags_norm")
        table_hashes: frozenset[str] = getattr(self, "_excluded_table_hashes")

        if tags_norm and tags is not None:
            for tag in _parse_entries(tags):
                if _normalize_text(tag) in tags_norm:
                    return True

        sid_norm = _normalize_text(session_id)
        if sid_norm:
            canonical_table = sid_norm[2:] if sid_norm.startswith("v_msg_") else sid_norm
            if (
                sid_norm in contacts_norm
                or sid_norm in groups_norm
                or canonical_table in table_hashes
            ):
                return True

        group_flag = bool(is_group) if is_group is not None else _is_group_session_id(session_id)
        candidate_names = [
            _normalize_text(val)
            for val in (display_name, remark, nick_name, alias)
            if val
        ]
        if group_flag:
            return any(name in groups_norm for name in candidate_names)
        return any(name in contacts_norm for name in candidate_names)

    def sanitize_session(
        self,
        sess: Mapping[str, Any],
        session_meta_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
        *,
        _name_index: Optional[Mapping[str, List[Mapping[str, Any]]]] = None,
    ) -> Dict[str, Any]:
        """Scrub excluded sender names and message previews from a visible session summary."""
        out = dict(sess)
        if self.is_empty:
            return out
        meta_lookup = session_meta_map or {}
        name_index = (
            _name_index if _name_index is not None else self.build_name_meta_index(meta_lookup)
        )
        last_sender = str(out.get("last_msg_sender") or "").strip()
        summary = str(out.get("summary") or "")
        hide_preview = False
        if last_sender and self._is_person_excluded(
            last_sender, last_sender, meta_lookup, name_index
        ):
            hide_preview = True
        if not hide_preview and summary:
            m = _SESSION_SUMMARY_SPEAKER_RE.match(summary)
            if m:
                speaker = m.group(1).strip()
                if speaker and self._is_person_excluded(
                    speaker, speaker, meta_lookup, name_index
                ):
                    hide_preview = True
        if hide_preview:
            if summary:
                out["summary"] = "[已隐藏]"
            if last_sender:
                out["last_msg_sender"] = ""
        return out

    def filter_sessions(
        self,
        sessions: Iterable[Mapping[str, Any]],
        session_meta_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """Filter session dictionaries, removing excluded ones and scrubbing preview leaks."""
        if self.is_empty:
            return [dict(sess) for sess in sessions]
        sess_list = list(sessions)
        if session_meta_map is not None:
            meta_lookup = session_meta_map
        else:
            meta_lookup = {
                str(s.get("username") or s.get("session_id") or s.get("session") or ""): s
                for s in sess_list
                if str(s.get("username") or s.get("session_id") or s.get("session") or "")
            }
        name_index = self.build_name_meta_index(meta_lookup)
        kept: List[Dict[str, Any]] = []
        for sess in sess_list:
            sid = str(sess.get("username") or sess.get("session_id") or sess.get("session") or "")
            display = str(sess.get("display_name") or "")
            remark = str(sess.get("remark") or "")
            nick_name = str(sess.get("nick_name") or sess.get("nickname") or "")
            alias = str(sess.get("alias") or "")
            tags = sess.get("tags") if sess.get("tags") is not None else sess.get("labels")
            is_grp = sess.get("is_group")
            if not self.is_excluded(
                sid,
                display_name=display,
                remark=remark,
                tags=tags,
                nick_name=nick_name,
                alias=alias,
                is_group=is_grp if isinstance(is_grp, bool) else None,
            ):
                kept.append(
                    self.sanitize_session(
                        sess, session_meta_map=meta_lookup, _name_index=name_index
                    )
                )
        return kept

    def build_name_meta_index(
        self, session_meta_map: Optional[Mapping[str, Mapping[str, Any]]]
    ) -> Dict[str, List[Mapping[str, Any]]]:
        """Build an O(1) lowercase lookup index from contact names/ids to metadata rows."""
        meta_lookup = session_meta_map or {}
        name_index: Dict[str, List[Mapping[str, Any]]] = {}
        seen_by_key: Dict[str, set[str]] = {}
        for meta_val in meta_lookup.values():
            if not isinstance(meta_val, Mapping) or meta_val.get("is_group") is True:
                continue
            uname = str(meta_val.get("username") or "").strip()
            dedup_id = uname or str(id(meta_val))
            for key in ("username", "display_name", "remark", "nick_name", "nickname", "alias"):
                val = str(meta_val.get(key) or "").strip().casefold()
                if not val:
                    continue
                seen = seen_by_key.setdefault(val, set())
                if dedup_id in seen:
                    continue
                seen.add(dedup_id)
                name_index.setdefault(val, []).append(meta_val)
        return name_index

    def _is_person_excluded(
        self,
        wxid: str,
        name: str,
        meta_lookup: Mapping[str, Mapping[str, Any]],
        name_index: Mapping[str, List[Mapping[str, Any]]],
    ) -> bool:
        """Check whether a sender or quoted author is excluded by id or display name."""
        uid = wxid.strip()
        disp = name.strip()
        if not uid and not disp:
            return False
        if uid:
            meta = meta_lookup.get(uid) or {}
            if self.is_excluded(
                uid,
                display_name=disp or str(meta.get("display_name") or ""),
                remark=str(meta.get("remark") or ""),
                tags=meta.get("tags"),
                nick_name=str(meta.get("nick_name") or meta.get("nickname") or ""),
                alias=str(meta.get("alias") or ""),
                is_group=False,
            ):
                return True
        if disp:
            if self.is_excluded("", display_name=disp, is_group=False):
                return True
            for cand in name_index.get(disp.casefold(), ()):
                c_uid = str(cand.get("username") or "").strip()
                if self.is_excluded(
                    c_uid,
                    display_name=str(cand.get("display_name") or disp),
                    remark=str(cand.get("remark") or ""),
                    tags=cand.get("tags"),
                    nick_name=str(cand.get("nick_name") or cand.get("nickname") or ""),
                    alias=str(cand.get("alias") or ""),
                    is_group=False,
                ):
                    return True
        return False

    def filter_message(
        self,
        msg: Mapping[str, Any],
        session_meta_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
        *,
        _name_index: Optional[Mapping[str, List[Mapping[str, Any]]]] = None,
        query: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Filter one message dictionary and redact nested quoted replies from excluded authors."""
        meta_lookup = session_meta_map or {}
        name_index = (
            _name_index if _name_index is not None else self.build_name_meta_index(meta_lookup)
        )

        sid = str(
            msg.get("session")
            or msg.get("session_id")
            or msg.get("username")
            or msg.get("chat")
            or msg.get("chatroom")
            or msg.get("chatroom_id")
            or msg.get("table")
            or ""
        )
        meta = meta_lookup.get(sid) or {}
        display = str(
            msg.get("session_display_name")
            or msg.get("display_name")
            or meta.get("display_name")
            or ""
        )
        remark = str(msg.get("remark") or meta.get("remark") or "")
        nick_name = str(
            msg.get("nick_name")
            or msg.get("nickname")
            or meta.get("nick_name")
            or meta.get("nickname")
            or ""
        )
        alias = str(msg.get("alias") or meta.get("alias") or "")
        tags = msg.get("tags") if msg.get("tags") is not None else meta.get("tags")
        is_grp = msg.get("is_group") if msg.get("is_group") is not None else meta.get("is_group")

        if sid and self.is_excluded(
            sid,
            display_name=display,
            remark=remark,
            tags=tags,
            nick_name=nick_name,
            alias=alias,
            is_group=is_grp if isinstance(is_grp, bool) else None,
        ):
            return None

        sender_wxid = str(msg.get("sender_wxid") or "").strip()
        sender_name = str(msg.get("sender") or msg.get("sender_name") or "").strip()
        if sender_wxid or sender_name:
            if sender_wxid:
                sender_meta: Mapping[str, Any] = meta_lookup.get(sender_wxid) or {}
                s_remark = str(
                    sender_meta.get("remark") or ("" if sid else (msg.get("remark") or ""))
                )
                s_nick = str(
                    sender_meta.get("nick_name")
                    or sender_meta.get("nickname")
                    or ("" if sid else (msg.get("nick_name") or msg.get("nickname") or ""))
                )
                s_alias = str(
                    sender_meta.get("alias") or ("" if sid else (msg.get("alias") or ""))
                )
                s_tags = sender_meta.get("tags")
                if s_tags is None and not sid:
                    s_tags = msg.get("tags")
                if self.is_excluded(
                    sender_wxid,
                    display_name=sender_name,
                    remark=s_remark,
                    tags=s_tags,
                    nick_name=s_nick,
                    alias=s_alias,
                    is_group=False,
                ):
                    return None
            if sender_name and self._is_person_excluded("", sender_name, meta_lookup, name_index):
                return None

        out = dict(msg)
        if self.is_empty:
            return out

        quote_redacted = False
        quoted_obj = out.get("quoted")
        if isinstance(quoted_obj, Mapping):
            q_wxid = str(quoted_obj.get("sender_wxid") or "").strip()
            q_name = str(quoted_obj.get("sender") or "").strip()
            if (q_wxid or q_name) and self._is_person_excluded(
                q_wxid, q_name, meta_lookup, name_index
            ):
                out.pop("quoted", None)
                quote_redacted = True

        content_val = out.get("content")
        if isinstance(content_val, str) and "<refermsg" in content_val.lower():
            def _scrub_refermsg(match: re.Match[str]) -> str:
                nonlocal quote_redacted
                block = match.group(0)
                from_m = _REFERMSG_FROM_RE.search(block)
                disp_m = _REFERMSG_DISP_RE.search(block)
                q_from = from_m.group(1).strip() if from_m else ""
                q_disp = disp_m.group(1).strip() if disp_m else ""
                if (q_from or q_disp) and self._is_person_excluded(
                    q_from, q_disp, meta_lookup, name_index
                ):
                    quote_redacted = True
                    return "<refermsg/>"
                return block

            content_val = _REFERMSG_BLOCK_RE.sub(_scrub_refermsg, content_val)
            out["content"] = content_val

        if quote_redacted:
            if isinstance(out.get("content"), str) and "[回复" in out["content"]:
                out["content"] = _strip_quoted_reply_prefix(out["content"])
            q_str = query.strip() if isinstance(query, str) else ""
            if q_str and q_str.casefold() not in str(out.get("content") or "").casefold():
                return None
            if "snippet" in out and isinstance(out.get("snippet"), str):
                scrubbed_content = str(out.get("content") or "")
                if q_str:
                    from wechat_mcp.db.message_format import extract_match_snippet

                    out["snippet"] = extract_match_snippet(scrubbed_content, q_str)
                else:
                    out["snippet"] = (
                        scrubbed_content[:200] + "…"
                        if len(scrubbed_content) > 200
                        else scrubbed_content
                    )

        return out

    def filter_messages(
        self,
        messages: Iterable[Mapping[str, Any]],
        session_meta_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
        *,
        query: Optional[str] = None,
        name_index: Optional[Mapping[str, List[Mapping[str, Any]]]] = None,
    ) -> List[Dict[str, Any]]:
        """Filter message dictionaries using message fields and optional session_meta_map."""
        resolved_name_index = (
            name_index
            if name_index is not None
            else self.build_name_meta_index(session_meta_map)
        )
        kept: List[Dict[str, Any]] = []
        for msg in messages:
            filtered = self.filter_message(
                msg,
                session_meta_map=session_meta_map,
                _name_index=resolved_name_index,
                query=query,
            )
            if filtered is not None:
                kept.append(filtered)
        return kept

    def is_index_hit_excluded(
        self,
        hit: Mapping[str, Any],
        session_meta_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
        *,
        _name_index: Optional[Mapping[str, List[Mapping[str, Any]]]] = None,
    ) -> bool:
        """Return True if a multimodal index entry belongs to an excluded contact, group, or tag."""
        if self.is_empty:
            return False
        meta_lookup = session_meta_map or {}
        name_index = (
            _name_index if _name_index is not None else self.build_name_meta_index(meta_lookup)
        )
        meta = hit.get("metadata") if isinstance(hit.get("metadata"), Mapping) else {}
        sess_id = str(hit.get("session") or meta.get("table") or "").strip()
        if sess_id:
            s_meta = meta_lookup.get(sess_id) or {}
            if self.is_excluded(
                sess_id,
                display_name=str(s_meta.get("display_name") or ""),
                remark=str(s_meta.get("remark") or ""),
                tags=s_meta.get("tags"),
                nick_name=str(s_meta.get("nick_name") or s_meta.get("nickname") or ""),
                alias=str(s_meta.get("alias") or ""),
                is_group=s_meta.get("is_group"),
            ):
                return True
        for wk, nk in (("sender_wxid", "sender"), ("from_user", "from_name")):
            uid = str(meta.get(wk) or "").strip()
            uname = str(meta.get(nk) or "").strip()
            if (uid or uname) and self._is_person_excluded(
                uid, uname, meta_lookup, name_index
            ):
                return True
        for disp_key in ("chat_name", "session_display_name"):
            disp = str(hit.get(disp_key) or meta.get(disp_key) or "").strip()
            if disp and self.is_excluded("", display_name=disp, is_group=None):
                return True
        return False

    def filter_index_results(
        self,
        hits: Iterable[Mapping[str, Any]],
        session_meta_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """Filter multimodal index search hits against excluded sessions and contacts."""
        if self.is_empty:
            return [dict(h) for h in hits]
        meta_lookup = session_meta_map or {}
        name_index = self.build_name_meta_index(meta_lookup)
        return [
            dict(h)
            for h in hits
            if not self.is_index_hit_excluded(
                h, session_meta_map=meta_lookup, _name_index=name_index
            )
        ]


def _record_hit(counts: Dict[str, int], category: str) -> None:
    counts[category] = counts.get(category, 0) + 1


def _redact_pem_blocks(text: str, counts: Dict[str, int]) -> str:
    """Linear-time O(N) scan for PEM private key blocks without backtracking."""
    out: List[str] = []
    pos = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if begin is None:
            break
        end = _PEM_END_RE.search(text, begin.end())
        if end is None:
            break
        nxt_begin = _PEM_BEGIN_RE.search(text, begin.end())
        if nxt_begin is not None and nxt_begin.start() < end.start():
            out.append(text[pos : nxt_begin.start()])
            pos = nxt_begin.start()
            continue
        out.append(text[pos : begin.start()])
        out.append("[REDACTED_PRIVATE_KEY]")
        _record_hit(counts, "private_key")
        pos = end.end()
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def redact_text(text: Any, *, redact_urls: bool = False) -> Tuple[str, Dict[str, int]]:
    """Redact PII, phones, emails, CN IDs, card/account runs, and secrets from text.

    Returns ``(redacted_text, counts_by_category)``.
    """
    if text is None:
        return "", {}
    out = text if isinstance(text, str) else str(text)
    if not out:
        return "", {}

    counts: Dict[str, int] = {}
    out = _redact_pem_blocks(out, counts)

    def _sub_sqlcipher(_match: re.Match[str]) -> str:
        _record_hit(counts, "sqlcipher_key")
        return "[REDACTED_KEY]"

    out = _SQLCIPHER_KEY_RE.sub(_sub_sqlcipher, out)

    if redact_urls:
        def _sub_url(match: re.Match[str]) -> str:
            raw = match.group(0)
            trailing = ""
            while raw and raw[-1] in ".,;:!?)" and (raw[-1] != ")" or raw.count(")") > raw.count("(")):
                trailing = raw[-1] + trailing
                raw = raw[:-1]
            _record_hit(counts, "url")
            return "[REDACTED_URL]" + trailing

        out = _URL_RE.sub(_sub_url, out)

    def _sub_bearer(_match: re.Match[str]) -> str:
        _record_hit(counts, "token")
        return "Bearer [REDACTED_TOKEN]"

    out = _BEARER_TOKEN_RE.sub(_sub_bearer, out)

    def _sub_token(_match: re.Match[str]) -> str:
        _record_hit(counts, "token")
        return "[REDACTED_TOKEN]"

    out = _API_TOKEN_RE.sub(_sub_token, out)

    def _sub_email(match: re.Match[str]) -> str:
        val = match.group(0)
        if val.lower().endswith(".chatroom"):
            return val
        _record_hit(counts, "email")
        return "[REDACTED_EMAIL]"

    out = _EMAIL_RE.sub(_sub_email, out)

    def _sub_cn_id(_match: re.Match[str]) -> str:
        _record_hit(counts, "cn_id")
        return "[REDACTED_ID]"

    out = _CN_ID_RE.sub(_sub_cn_id, out)

    def _sub_cn_mobile(_match: re.Match[str]) -> str:
        _record_hit(counts, "phone")
        return "[REDACTED_PHONE]"

    out = _CN_MOBILE_RE.sub(_sub_cn_mobile, out)

    def _sub_intl_phone(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = "".join(ch for ch in raw if ch.isdigit())
        if not (8 <= len(digits) <= 15):
            return raw
        _record_hit(counts, "phone")
        return "[REDACTED_PHONE]"

    out = _INTL_PHONE_RE.sub(_sub_intl_phone, out)

    def _sub_card(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = "".join(ch for ch in raw if ch.isdigit())
        if not (13 <= len(digits) <= 19):
            return raw
        has_sep = any(ch in (" ", "-") for ch in raw)
        if _looks_like_timestamp_digits(digits, has_separators=has_sep):
            return raw
        _record_hit(counts, "card")
        return "[REDACTED_CARD]"

    out = _CARD_OR_ACCOUNT_RE.sub(_sub_card, out)

    return out, counts


_PATH_PATTERN = re.compile(r"/Users/[^/\s'\"]+")
_HOME_PATH_PATTERN = re.compile(r"/home/[^/\s'\"]+")
_WIN_PATH_PATTERN = re.compile(r"[A-Za-z]:\\Users\\[^\\\s'\"]+")
_WXID_PATTERN = re.compile(r"wxid_[a-zA-Z0-9_-]{6,}")
_ERR_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+\S+")
_QUERY_TOKEN_PATTERN = re.compile(r"(?i)([?&](?:token|key|access_token|auth)=)[^&\s'\"]+")


def redact_sensitive(text: str) -> str:
    """Redact personal WeChat IDs, private paths, and authentication tokens."""
    if not text:
        return ""
    text = _WXID_PATTERN.sub("[REDACTED_WXID]", text)
    text = _PATH_PATTERN.sub("/Users/[USER]", text)
    text = _HOME_PATH_PATTERN.sub("/home/[USER]", text)
    text = _WIN_PATH_PATTERN.sub(r"C:\\Users\\[USER]", text)
    text = _ERR_BEARER_PATTERN.sub("Bearer [REDACTED_TOKEN]", text)
    text = _QUERY_TOKEN_PATTERN.sub(r"\1[REDACTED]", text)
    return text


def redact_data(data: Any) -> Any:
    """Recursively redact sensitive strings within collections and values."""
    if isinstance(data, str):
        return redact_sensitive(data)
    if isinstance(data, dict):
        return {
            (redact_sensitive(k) if isinstance(k, str) else k): redact_data(v)
            for k, v in data.items()
        }
    if isinstance(data, list):
        return [redact_data(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_data(item) for item in data)
    if isinstance(data, set):
        return {redact_data(item) for item in data}
    return data


def redact_message(
    msg: Mapping[str, Any],
    *,
    redact_urls: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """Return a deep-copied message dict with text payload fields redacted."""
    copied: Dict[str, Any] = copy.deepcopy(dict(msg))
    total_counts: Dict[str, int] = {}

    for field_name in _MESSAGE_TEXT_FIELDS:
        val = copied.get(field_name)
        if isinstance(val, str) and val:
            redacted_val, field_counts = redact_text(val, redact_urls=redact_urls)
            copied[field_name] = redacted_val
            for k, v in field_counts.items():
                total_counts[k] = total_counts.get(k, 0) + v

    return copied, total_counts
