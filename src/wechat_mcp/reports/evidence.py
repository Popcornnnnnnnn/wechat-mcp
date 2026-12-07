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

"""Deterministic verbatim citation verifier for LLM claims against WeChat messages."""
from __future__ import annotations

import datetime
import math
import re
import unicodedata
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_WHITESPACE_RE = re.compile(r"\s+")
_SELF_ALIASES = frozenset({"me", "self", "我", "owner"})


def _normalize_text(value: Any) -> str:
    """Normalize Unicode NFC and collapse whitespace runs for verbatim quote checks."""
    if value is None:
        return ""
    text = unicodedata.normalize("NFC", str(value))
    return _WHITESPACE_RE.sub(" ", text).strip()


def _normalize_speaker(value: Any) -> str:
    """Normalize a speaker identifier or display name for exact comparison."""
    return _normalize_text(value).casefold()


def _parse_optional_bool(value: Any) -> Optional[bool]:
    """Parse tri-state boolean values without treating explicit False/0/'false' as True."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("false", "0", "no", "off", ""):
        return False
    if text in ("true", "1", "yes", "on"):
        return True
    return None


def _parse_numeric_ts(value: Any) -> Optional[float]:
    """Parse Unix epoch timestamps (seconds or milliseconds) into seconds."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
    else:
        raw = str(value).strip()
        if not raw:
            return None
        try:
            num = float(raw)
        except ValueError:
            return None
    if not math.isfinite(num):
        return None
    return num / 1000.0 if abs(num) > 10_000_000_000 else num


def _parse_datetime_string(value: str) -> Optional[Tuple[datetime.datetime, bool]]:
    """Parse ISO or common datetime string, returning (datetime, has_seconds)."""
    raw = _normalize_text(value)
    if not raw:
        return None
    has_seconds = bool(re.search(r":\d{2}:\d{2}", raw))
    iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        return datetime.datetime.fromisoformat(iso_candidate), has_seconds
    except ValueError:
        pass
    for fmt, sec_flag in (
        ("%Y-%m-%d %H:%M:%S", True),
        ("%Y/%m/%d %H:%M:%S", True),
        ("%Y-%m-%d %H:%M", False),
        ("%Y/%m/%d %H:%M", False),
    ):
        try:
            return datetime.datetime.strptime(raw, fmt), sec_flag
        except ValueError:
            continue
    return None


def _extract_msg_numeric_ts(msg: Dict[str, Any]) -> Optional[float]:
    for key in ("create_time", "ts"):
        parsed = _parse_numeric_ts(msg.get(key))
        if parsed is not None:
            return parsed
    raw_time = msg.get("time")
    if raw_time is not None and str(raw_time).strip():
        num_time = _parse_numeric_ts(raw_time)
        if num_time is not None:
            return num_time
        dt_parsed = _parse_datetime_string(str(raw_time))
        if dt_parsed is not None:
            dt, _ = dt_parsed
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt.timestamp()
    return None


def _format_ts_candidates(ts: float) -> Set[str]:
    """Build normalized UTC and local datetime/time strings for an epoch timestamp."""
    candidates: Set[str] = set()
    for tz in (datetime.timezone.utc, None):
        try:
            dt = (
                datetime.datetime.fromtimestamp(ts, tz=tz)
                if tz is not None
                else datetime.datetime.fromtimestamp(ts)
            )
        except (OverflowError, OSError, ValueError):
            continue
        for fmt in (
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M",
            "%Y-%m-%d",
            "%H:%M:%S",
            "%H:%M",
        ):
            candidates.add(dt.strftime(fmt))
    return candidates


def _extract_body(msg: Dict[str, Any]) -> str:
    """Extract raw message text body across WeChat message dict conventions."""
    for key in ("content", "text", "body"):
        val = msg.get(key)
        if val is not None:
            return str(val)
    return ""


def _msg_session(msg: Dict[str, Any]) -> str:
    return str(msg.get("session") or msg.get("chat") or msg.get("username") or "").strip()


class EvidenceValidator:
    """Verify cited LLM claims deterministically against source WeChat messages."""

    def __init__(
        self,
        messages: Sequence[Dict[str, Any]],
        *,
        owner_aliases: Optional[Sequence[str]] = None,
        self_wxid: Optional[str] = None,
    ) -> None:
        self._messages: List[Dict[str, Any]] = [
            dict(m) for m in messages if isinstance(m, dict)
        ]
        self._owner_aliases: Set[str] = {
            _normalize_speaker(alias)
            for alias in (owner_aliases or ())
            if _normalize_speaker(alias)
        }
        self._self_wxid = _normalize_speaker(self_wxid) if self_wxid else ""

        self._by_explicit_id: Dict[str, List[Dict[str, Any]]] = {}
        self._by_composite_id: Dict[str, List[Dict[str, Any]]] = {}
        self._by_server_id: Dict[str, List[Dict[str, Any]]] = {}
        self._by_local_id: Dict[str, List[Dict[str, Any]]] = {}

        for msg in self._messages:
            raw_explicit = msg.get("msg_id")
            explicit_id = str(raw_explicit).strip() if raw_explicit is not None else ""
            if explicit_id:
                self._by_explicit_id.setdefault(explicit_id, []).append(msg)

            server_id = msg.get("server_id")
            if server_id is not None:
                sid = str(server_id).strip()
                if sid and sid != "0":
                    self._by_server_id.setdefault(sid, []).append(msg)

            local_id = msg.get("local_id")
            lid = str(local_id).strip() if local_id is not None else ""
            if lid:
                self._by_local_id.setdefault(lid, []).append(msg)
                session = _msg_session(msg)
                if session:
                    self._by_composite_id.setdefault(f"{session}:{lid}", []).append(msg)

    def _lookup_candidates(
        self, msg_id: str, session_hint: str = ""
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Collect unique matching message candidates across ID indexes.

        Returns ``(candidates, had_unfiltered_hits)`` so callers can distinguish
        a missing ID from a session mismatch.
        """
        seen: Set[int] = set()
        ordered: List[Dict[str, Any]] = []
        lookup_keys: List[str] = []
        if session_hint and ":" not in msg_id:
            lookup_keys.append(f"{session_hint}:{msg_id}")
        lookup_keys.append(msg_id)

        for key in lookup_keys:
            for index in (
                self._by_explicit_id,
                self._by_composite_id,
                self._by_server_id,
                self._by_local_id,
            ):
                for msg in index.get(key, ()):
                    obj_id = id(msg)
                    if obj_id not in seen:
                        seen.add(obj_id)
                        ordered.append(msg)

        had_hits = bool(ordered)
        if session_hint:
            hint_norm = session_hint.casefold()
            ordered = [
                m for m in ordered
                if _msg_session(m).casefold() == hint_norm
            ]
        return ordered, had_hits

    def _allowed_speakers(self, msg: Dict[str, Any]) -> Set[str]:
        tokens: Set[str] = set()
        for field in ("sender", "sender_name", "sender_wxid", "author", "from_user", "from_name"):
            norm = _normalize_speaker(msg.get(field))
            if norm:
                tokens.add(norm)

        sender_wxid = _normalize_speaker(msg.get("sender_wxid"))
        is_sender_flag = _parse_optional_bool(msg.get("is_sender"))
        if is_sender_flag is not None:
            is_self = is_sender_flag
        else:
            is_self = False
            if self._self_wxid and sender_wxid == self._self_wxid:
                is_self = True
            elif tokens & (_SELF_ALIASES | self._owner_aliases):
                is_self = True

        if is_self:
            tokens.update(_SELF_ALIASES)
            tokens.update(self._owner_aliases)

        return tokens

    def _timestamp_matches(self, msg: Dict[str, Any], citation: Dict[str, Any]) -> bool:
        """Verify optional numeric or formatted timestamps on citation against source msg."""
        raw_num = None
        has_num = False
        for key in ("create_time", "ts"):
            if key in citation and citation[key] is not None and str(citation[key]).strip() != "":
                raw_num = citation[key]
                has_num = True
                break

        msg_num = _extract_msg_numeric_ts(msg)
        if has_num:
            cit_num = _parse_numeric_ts(raw_num)
            if cit_num is None or msg_num is None or abs(cit_num - msg_num) > 1.0:
                return False

        raw_time = citation.get("time")
        if raw_time is not None and str(raw_time).strip() != "":
            cit_time = _normalize_text(raw_time)
            candidates: Set[str] = set()
            if msg.get("time") is not None and str(msg.get("time")).strip():
                candidates.add(_normalize_text(msg.get("time")))
            if msg_num is not None:
                candidates.update(_format_ts_candidates(msg_num))

            if not candidates:
                return False

            matched = False
            for cand in candidates:
                if cit_time == cand:
                    matched = True
                    break
                if len(cit_time) >= 10 and cand.startswith(cit_time):
                    matched = True
                    break

            if not matched and msg_num is not None:
                parsed_dt = _parse_datetime_string(cit_time)
                if parsed_dt is not None:
                    dt, has_sec = parsed_dt
                    tol = 1.0 if has_sec else 60.0
                    if dt.tzinfo is not None:
                        if abs(dt.timestamp() - msg_num) <= tol:
                            matched = True
                    else:
                        utc_ts = dt.replace(tzinfo=datetime.timezone.utc).timestamp()
                        local_ts = dt.timestamp()
                        if abs(utc_ts - msg_num) <= tol or abs(local_ts - msg_num) <= tol:
                            matched = True

            if not matched:
                return False

        return True

    def _check_against_message(
        self,
        msg: Dict[str, Any],
        speaker_norm: str,
        quote_norm: str,
        citation: Dict[str, Any],
    ) -> Tuple[bool, str]:
        body_norm = _normalize_text(_extract_body(msg))
        if not body_norm or quote_norm not in body_norm:
            return False, "quote_mismatch"

        allowed = self._allowed_speakers(msg)
        if not speaker_norm or speaker_norm not in allowed:
            return False, "speaker_mismatch"

        if not self._timestamp_matches(msg, citation):
            return False, "timestamp_mismatch"

        return True, "ok"

    def validate_citation(self, citation: Any) -> Dict[str, Any]:
        """Validate a single citation dict against indexed source messages."""
        if not isinstance(citation, dict):
            return {
                "valid": False,
                "reason": "invalid_citation_type",
                "msg_id": "",
                "speaker": "",
                "quote": "",
            }

        raw_msg_id = citation.get("msg_id")
        msg_id = str(raw_msg_id).strip() if raw_msg_id is not None else ""
        speaker = str(citation.get("speaker") or "").strip()
        quote = str(citation.get("quote") or "")
        session_hint = str(
            citation.get("session") or citation.get("chat") or citation.get("username") or ""
        ).strip()

        if not msg_id:
            return {
                "valid": False,
                "reason": "missing_msg_id",
                "msg_id": "",
                "speaker": speaker,
                "quote": quote,
            }

        candidates, had_hits = self._lookup_candidates(msg_id, session_hint=session_hint)
        if not candidates:
            return {
                "valid": False,
                "reason": "session_mismatch" if had_hits and session_hint else "msg_id_not_found",
                "msg_id": msg_id,
                "speaker": speaker,
                "quote": quote,
            }

        quote_norm = _normalize_text(quote)
        if not quote_norm:
            return {
                "valid": False,
                "reason": "empty_quote",
                "msg_id": msg_id,
                "speaker": speaker,
                "quote": quote,
            }

        speaker_norm = _normalize_speaker(speaker)
        if not speaker_norm:
            return {
                "valid": False,
                "reason": "missing_speaker",
                "msg_id": msg_id,
                "speaker": speaker,
                "quote": quote,
            }

        reason_priority = {
            "quote_mismatch": 0,
            "speaker_mismatch": 1,
            "timestamp_mismatch": 2,
        }
        best_reason = "quote_mismatch"
        for msg in candidates:
            ok, reason = self._check_against_message(msg, speaker_norm, quote_norm, citation)
            if ok:
                return {
                    "valid": True,
                    "reason": "ok",
                    "msg_id": msg_id,
                    "speaker": speaker,
                    "quote": quote,
                    "matched_message": msg,
                }
            if reason_priority.get(reason, -1) > reason_priority.get(best_reason, -1):
                best_reason = reason

        return {
            "valid": False,
            "reason": best_reason,
            "msg_id": msg_id,
            "speaker": speaker,
            "quote": quote,
        }

    def validate_claims(self, claims: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        """Validate claims and their verbatim citations against source messages."""
        verified_claims: List[Dict[str, Any]] = []
        rejected_claims: List[Dict[str, Any]] = []
        rejected_citations: List[Dict[str, Any]] = []

        total_citations = 0
        verified_citation_count = 0
        uncited_claims_count = 0

        for idx, raw_claim in enumerate(claims or ()):
            if not isinstance(raw_claim, dict):
                uncited_claims_count += 1
                rejected_claims.append(
                    {
                        "index": idx,
                        "claim": str(raw_claim),
                        "reason": "invalid_claim_type",
                        "citations": [],
                    }
                )
                continue

            claim_text = str(raw_claim.get("claim") or "").strip()
            raw_citations = raw_claim.get("citations")
            if not isinstance(raw_citations, Sequence) or isinstance(raw_citations, (str, bytes)):
                raw_citations = []

            if len(raw_citations) == 0:
                uncited_claims_count += 1
                rejected_claims.append(
                    {
                        "index": idx,
                        "claim": claim_text,
                        "reason": "no_citations",
                        "citations": [],
                    }
                )
                continue

            valid_cits: List[Dict[str, Any]] = []
            claim_reject_reasons: List[str] = []

            for cit_idx, raw_cit in enumerate(raw_citations):
                total_citations += 1
                res = self.validate_citation(raw_cit)
                if res["valid"]:
                    verified_citation_count += 1
                    valid_cits.append(dict(raw_cit))
                else:
                    claim_reject_reasons.append(res["reason"])
                    rejected_citations.append(
                        {
                            "claim_index": idx,
                            "citation_index": cit_idx,
                            "claim": claim_text,
                            "msg_id": res["msg_id"],
                            "speaker": res["speaker"],
                            "quote": res["quote"],
                            "reason": res["reason"],
                            "citation": dict(raw_cit) if isinstance(raw_cit, dict) else raw_cit,
                        }
                    )

            if valid_cits:
                kept = dict(raw_claim)
                kept["citations"] = valid_cits
                verified_claims.append(kept)
            else:
                rejected_claims.append(
                    {
                        "index": idx,
                        "claim": claim_text,
                        "reason": claim_reject_reasons[0] if claim_reject_reasons else "all_citations_rejected",
                        "reasons": claim_reject_reasons,
                        "citations": [
                            dict(c) if isinstance(c, dict) else c for c in raw_citations
                        ],
                    }
                )

        total_checks = total_citations + uncited_claims_count
        pass_rate = (verified_citation_count / total_checks) if total_checks > 0 else 1.0
        valid = len(rejected_claims) == 0 and len(rejected_citations) == 0

        return {
            "valid": valid,
            "verified_claims": verified_claims,
            "rejected_claims": rejected_claims,
            "rejected_citations": rejected_citations,
            "pass_rate": round(pass_rate, 6),
        }

    def filter_verified_claims(self, claims: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Drop unverified citations and drop claims with zero surviving citations."""
        return self.validate_claims(claims)["verified_claims"]
