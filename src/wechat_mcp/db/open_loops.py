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

"""Cross-session open-loops tracker (unanswered DMs, group @mentions, commitments)."""
from __future__ import annotations

from datetime import datetime
import re
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from wechat_mcp.db.dossier import (
    _COMMITMENT_PATTERNS,
    _QUESTION_RE,
    _coerce_text,
    _safe_int,
)
from wechat_mcp.privacy import PrivacyPolicy
from wechat_mcp.privacy_scope import SessionMetaIndex, is_session_excluded

_AT_USERLIST_RE = re.compile(
    r"<atuserlist>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</atuserlist>",
    re.DOTALL | re.IGNORECASE,
)
_WXID_SUFFIX_RE = re.compile(r"^(wxid_.+)_[0-9a-f]{4}$", re.IGNORECASE)
_CLOSURE_RE = re.compile(
    r"(?:已发|发你了|发过去了|已传|传你了|已发送|搞定|完成了|做好了|发出来了|收到了|好的收到|收到谢谢|"
    r"\bsent\b|\bdone\b|\bresolved\b|\bcompleted\b|\bfixed\b|\buploaded\b)",
    re.IGNORECASE,
)
_KIND_PRIORITY: Dict[str, int] = {
    "unanswered_question": 0,
    "group_mention": 1,
    "my_commitment": 2,
    "their_commitment": 3,
}


def extract_at_userlist(source_xml: Any) -> List[str]:
    """Extract comma-separated wxid targets from a WeChat message `source` XML."""
    raw = _coerce_text(source_xml)
    if not raw or "atuserlist" not in raw.lower():
        return []
    match = _AT_USERLIST_RE.search(raw)
    if not match:
        return []
    return [part.strip() for part in match.group(1).split(",") if part.strip()]


def canonical_self_wxids(self_wxid: str) -> Tuple[str, ...]:
    """Return exact self_wxid plus base wxid if WeChat 4.x appended a _4hex account suffix."""
    clean = (self_wxid or "").strip()
    if not clean:
        return ()
    m = _WXID_SUFFIX_RE.match(clean)
    if m:
        return (clean, m.group(1))
    return (clean,)


def message_mentions_self(
    msg: Mapping[str, Any],
    *,
    self_wxid: str = "",
    self_names: Sequence[str] = (),
) -> bool:
    """Return True if a message directly @mentions the owner via <atuserlist> or @name text."""
    self_wxids_low = {w.lower() for w in canonical_self_wxids(self_wxid)}
    if self_wxids_low:
        at_users = {u.lower() for u in extract_at_userlist(msg.get("source"))}
        if self_wxids_low & at_users:
            return True

    text = _coerce_text(msg.get("content"))
    if text and self_names:
        text_cf = text.casefold()
        for name in self_names:
            clean = str(name or "").strip().casefold()
            if not clean:
                continue
            token = f"@{clean}"
            idx = text_cf.find(token)
            while idx >= 0:
                after = idx + len(token)
                # Require delimiter/space/punctuation after @name to avoid prefix collisions
                if after >= len(text_cf) or text_cf[after] in (
                    " ",
                    "\t",
                    "\n",
                    "\u2005",
                    ",",
                    "，",
                    ":",
                    "：",
                    ".",
                    "。",
                    "!",
                    "！",
                    "?",
                    "？",
                ):
                    return True
                idx = text_cf.find(token, idx + 1)
    return False


def _format_ts(ts: int) -> str:
    if ts <= 0:
        return ""
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return ""


def resolve_self_names(
    reader: Any,
    self_wxid: str,
    explicit: Sequence[str] = (),
) -> Tuple[str, ...]:
    """Collect display/nick/remark names associated with self_wxid for @mention detection."""
    names: Set[str] = {str(n).strip() for n in explicit if str(n).strip()}
    cands = canonical_self_wxids(self_wxid)
    cand_low = {w.lower() for w in cands}
    if cands and hasattr(reader, "list_contacts"):
        for q_id in reversed(cands):
            try:
                for row in reader.list_contacts(query=q_id, limit=5) or ():
                    if str(row.get("username") or "").strip().lower() in cand_low:
                        for key in ("nick_name", "remark", "alias", "display_name"):
                            val = str(row.get(key) or "").strip()
                            if val:
                                names.add(val)
            except Exception:
                pass
    return tuple(sorted(names))


class OpenLoopsTracker:
    """Scan recent authorized chats to surface unanswered questions, @mentions, and open commitments."""

    def __init__(
        self,
        reader: Any,
        *,
        self_wxid: Optional[str] = None,
        self_names: Sequence[str] = (),
    ) -> None:
        self.reader = reader
        self.self_wxid = (self_wxid or getattr(reader, "wxid", "") or "").strip()
        self._self_wxids_low = {w.lower() for w in canonical_self_wxids(self.self_wxid)}
        self.self_names = resolve_self_names(reader, self.self_wxid, self_names)
        self._self_names_cf = {n.casefold() for n in self.self_names}

    def _is_self_message(
        self, msg: Mapping[str, Any], session_id: str, *, is_group: bool
    ) -> bool:
        sender_wxid = _coerce_text(msg.get("sender_wxid")).strip()
        sender_name = _coerce_text(msg.get("sender")).strip()
        if self._self_wxids_low:
            if sender_wxid and sender_wxid.lower() in self._self_wxids_low:
                return True
            if sender_wxid and not is_group and sender_wxid.lower() == session_id.lower():
                return False
        if sender_name and sender_name.casefold() in self._self_names_cf:
            return True
        return False

    def scan(
        self,
        *,
        days: int = 14,
        limit: int = 30,
        session_limit: int = 40,
        messages_per_session: int = 60,
        include_groups: bool = True,
        privacy_policy: Optional[PrivacyPolicy] = None,
        session_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Scan recent sessions within `days` and extract still-open conversational loops."""
        eff_days = max(1, min(_safe_int(days, 14), 365))
        eff_limit = max(1, min(_safe_int(limit, 30), 200))
        eff_sess_lim = max(1, min(_safe_int(session_limit, 40), 200))
        eff_msg_lim = max(1, min(_safe_int(messages_per_session, 60), 500))
        cutoff = int(time.time()) - eff_days * 86400

        raw_chats = self.reader.list_chats(limit=eff_sess_lim * 2 if privacy_policy else eff_sess_lim)
        chats = [dict(c) for c in (raw_chats or []) if isinstance(c, Mapping)]
        if session_filter:
            filt = session_filter.strip()
            filt_cf = filt.casefold()
            chats = [
                c
                for c in chats
                if str(c.get("username") or "").strip().casefold() == filt_cf
                or filt_cf in str(c.get("display_name") or "").casefold()
                or filt_cf in str(c.get("remark") or "").casefold()
                or filt_cf in str(c.get("nick_name") or "").casefold()
            ]

        meta_map: Dict[str, Dict[str, Any]] = {}
        name_index: Dict[str, List[Mapping[str, Any]]] = {}
        if privacy_policy is not None and not privacy_policy.is_empty:
            meta_index = SessionMetaIndex.build(
                self.reader, include_chats=True, policy=privacy_policy
            )
            meta_map = meta_index.meta_map
            name_index = meta_index.name_index
            chats = [
                c
                for c in chats
                if not is_session_excluded(
                    privacy_policy,
                    str(c.get("username") or "").strip(),
                    meta_index,
                    extra_display=str(c.get("display_name") or ""),
                    extra_remark=str(c.get("remark") or ""),
                    extra_nick=str(c.get("nick_name") or c.get("nickname") or ""),
                    extra_alias=str(c.get("alias") or ""),
                    extra_tags=(
                        None
                        if str(c.get("username") or "").strip() in meta_map
                        else (c.get("tags") or None)
                    ),
                    is_group=c.get("is_group") if isinstance(c.get("is_group"), bool) else None,
                )
            ]

        items: List[Dict[str, Any]] = []
        scanned_sessions = 0

        for chat in chats[:eff_sess_lim]:
            uname = str(chat.get("username") or "").strip()
            if not uname:
                continue
            last_ts = _safe_int(chat.get("last_timestamp"), 0)
            if last_ts > 0 and last_ts < cutoff:
                continue
            is_group = bool(chat.get("is_group")) or uname.lower().endswith(
                ("@chatroom", "@im.chatroom")
            )
            if is_group and not include_groups:
                continue

            display_name = str(chat.get("display_name") or uname).strip() or uname
            try:
                resp = self.reader.get_messages(
                    uname,
                    limit=eff_msg_lim,
                    since_time=cutoff,
                    latest=True,
                    compact=True,
                )
            except Exception:
                continue

            raw_msgs = list(resp.get("messages", []) if isinstance(resp, Mapping) else [])
            if privacy_policy is not None and not privacy_policy.is_empty:
                raw_msgs = privacy_policy.filter_messages(
                    raw_msgs,
                    session_meta_map=meta_map,
                    name_index=name_index,
                )
            if not raw_msgs:
                continue

            scanned_sessions += 1
            msgs = sorted(
                raw_msgs,
                key=lambda m: (_safe_int(m.get("create_time")), _safe_int(m.get("server_id"))),
            )
            n = len(msgs)
            session_loops: List[Dict[str, Any]] = []

            # Precompute if owner spoke after index i
            has_self_after: List[bool] = [False] * n
            seen_self = False
            for idx in range(n - 1, -1, -1):
                has_self_after[idx] = seen_self
                if self._is_self_message(msgs[idx], uname, is_group=is_group):
                    seen_self = True

            # 1. Track DM unanswered question (latest unanswered question from contact)
            if not is_group:
                for idx in range(n - 1, -1, -1):
                    msg = msgs[idx]
                    ts = _safe_int(msg.get("create_time"))
                    if ts < cutoff:
                        continue
                    if has_self_after[idx]:
                        # Owner already replied after all older DM questions
                        break
                    if self._is_self_message(msg, uname, is_group=False):
                        continue
                    text = _coerce_text(msg.get("content")).strip()
                    if text and _QUESTION_RE.search(text):
                        speaker = (
                            _coerce_text(msg.get("sender")).strip()
                            or display_name
                        )
                        speaker_wxid = _coerce_text(msg.get("sender_wxid")).strip() or uname
                        session_loops.append(
                            {
                                "kind": "unanswered_question",
                                "session": uname,
                                "session_display_name": display_name,
                                "is_group": False,
                                "speaker": speaker,
                                "speaker_wxid": speaker_wxid,
                                "text": text[:200],
                                "timestamp": ts,
                                "time": _coerce_text(msg.get("time")) or _format_ts(ts),
                                "server_id": _safe_int(msg.get("server_id")),
                                "reason": "Direct question awaiting your reply",
                            }
                        )
                        break

            # 2. Track unaddressed group @mentions
            if is_group and (self.self_wxid or self.self_names):
                for idx in range(n - 1, -1, -1):
                    msg = msgs[idx]
                    ts = _safe_int(msg.get("create_time"))
                    if ts < cutoff or has_self_after[idx]:
                        continue
                    if self._is_self_message(msg, uname, is_group=True):
                        continue
                    if not message_mentions_self(
                        msg, self_wxid=self.self_wxid, self_names=self.self_names
                    ):
                        continue
                    speaker = _coerce_text(msg.get("sender")).strip()
                    speaker_wxid = _coerce_text(msg.get("sender_wxid")).strip()
                    if privacy_policy is not None and not privacy_policy.is_empty:
                        if privacy_policy._is_person_excluded(
                            speaker_wxid, speaker, meta_map, name_index
                        ):
                            continue
                    text = _coerce_text(msg.get("content")).strip()
                    session_loops.append(
                        {
                            "kind": "group_mention",
                            "session": uname,
                            "session_display_name": display_name,
                            "is_group": True,
                            "speaker": speaker or speaker_wxid or "member",
                            "speaker_wxid": speaker_wxid,
                            "text": text[:200],
                            "timestamp": ts,
                            "time": _coerce_text(msg.get("time")) or _format_ts(ts),
                            "server_id": _safe_int(msg.get("server_id")),
                            "reason": "Group @mention awaiting your response",
                        }
                    )
                    break

            # 3. Track open commitments with closure detection
            seen_commitment_keys: Set[Tuple[str, int]] = set()
            for idx in range(n - 1, -1, -1):
                msg = msgs[idx]
                ts = _safe_int(msg.get("create_time"))
                if ts < cutoff:
                    continue
                text = _coerce_text(msg.get("content")).strip()
                if not text:
                    continue
                matched_cue: Optional[str] = None
                for cue_name, pat in _COMMITMENT_PATTERNS:
                    if pat.search(text):
                        matched_cue = cue_name
                        break
                if matched_cue is None:
                    continue

                by_self = self._is_self_message(msg, uname, is_group=is_group)
                kind = "my_commitment" if by_self else "their_commitment"
                if (kind, _safe_int(msg.get("server_id"))) in seen_commitment_keys:
                    continue

                # Check if a later message from the same speaker side indicates closure
                closed = False
                for later in msgs[idx + 1 :]:
                    later_text = _coerce_text(later.get("content")).strip()
                    if not later_text:
                        continue
                    later_self = self._is_self_message(later, uname, is_group=is_group)
                    if later_self == by_self and _CLOSURE_RE.search(later_text):
                        closed = True
                        break
                if closed:
                    continue

                speaker = _coerce_text(msg.get("sender")).strip() or (
                    "me" if by_self else display_name
                )
                speaker_wxid = _coerce_text(msg.get("sender_wxid")).strip()
                if (
                    not by_self
                    and privacy_policy is not None
                    and not privacy_policy.is_empty
                    and privacy_policy._is_person_excluded(
                        speaker_wxid, speaker, meta_map, name_index
                    )
                ):
                    continue

                seen_commitment_keys.add((kind, _safe_int(msg.get("server_id"))))
                session_loops.append(
                    {
                        "kind": kind,
                        "session": uname,
                        "session_display_name": display_name,
                        "is_group": is_group,
                        "speaker": speaker,
                        "speaker_wxid": speaker_wxid,
                        "text": text[:200],
                        "timestamp": ts,
                        "time": _coerce_text(msg.get("time")) or _format_ts(ts),
                        "server_id": _safe_int(msg.get("server_id")),
                        "cue": matched_cue,
                        "reason": (
                            "Your open commitment / follow-up"
                            if by_self
                            else "Contact commitment awaiting follow-through"
                        ),
                    }
                )
                # Keep at most 1 open commitment per side per session to avoid flooding
                if sum(1 for it in session_loops if "commitment" in it["kind"]) >= 2:
                    break

            items.extend(session_loops)

        items.sort(
            key=lambda it: (
                -_safe_int(it.get("timestamp")),
                _KIND_PRIORITY.get(str(it.get("kind")), 9),
                -_safe_int(it.get("server_id")),
            )
        )
        truncated = items[:eff_limit]
        counts = {
            "total": len(truncated),
            "unanswered_questions": sum(
                1 for it in truncated if it["kind"] == "unanswered_question"
            ),
            "group_mentions": sum(1 for it in truncated if it["kind"] == "group_mention"),
            "my_commitments": sum(1 for it in truncated if it["kind"] == "my_commitment"),
            "their_commitments": sum(
                1 for it in truncated if it["kind"] == "their_commitment"
            ),
        }
        return {
            "schema": "wechat.core.open-loops.v1",
            "window_days": eff_days,
            "scanned_sessions": scanned_sessions,
            "summary": counts,
            "items": truncated,
        }


def format_open_loops_markdown(data: Mapping[str, Any]) -> str:
    """Render OpenLoopsTracker output as concise markdown for MCP resources/prompts."""
    summary = data.get("summary") if isinstance(data.get("summary"), Mapping) else {}
    items = list(data.get("items") or [])
    days = _safe_int(data.get("window_days"), 14)
    lines = [
        f"# Open Loops ({days}d window)",
        "",
        f"- Scanned sessions: {_safe_int(data.get('scanned_sessions'))}",
        f"- Unanswered DM questions: {_safe_int(summary.get('unanswered_questions'))}",
        f"- Unaddressed group @mentions: {_safe_int(summary.get('group_mentions'))}",
        f"- My commitments: {_safe_int(summary.get('my_commitments'))}",
        f"- Their commitments: {_safe_int(summary.get('their_commitments'))}",
        "",
    ]
    if not items:
        lines.append("_No open loops detected in this window._")
        return "\n".join(lines)

    headings = (
        ("unanswered_question", "## Unanswered DM Questions"),
        ("group_mention", "## Unaddressed Group @Mentions"),
        ("my_commitment", "## Your Open Commitments"),
        ("their_commitment", "## Their Open Commitments"),
    )
    for kind_key, title in headings:
        group = [it for it in items if it.get("kind") == kind_key]
        if not group:
            continue
        lines.append(title)
        for it in group:
            sess_disp = it.get("session_display_name") or it.get("session") or ""
            speaker = it.get("speaker") or ""
            who = f"{sess_disp} ({speaker})" if speaker and speaker != sess_disp else sess_disp
            ts_str = it.get("time") or str(it.get("timestamp") or "")
            snippet = str(it.get("text") or "").replace("\n", " ")
            lines.append(f"- [{ts_str}] **{who}**: {snippet}")
        lines.append("")
    return "\n".join(lines).rstrip()
