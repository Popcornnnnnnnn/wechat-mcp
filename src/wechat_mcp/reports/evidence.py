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


def _extract_body(msg: Dict[str, Any]) -> str:
    """Extract raw message text body across WeChat message dict conventions."""
    for key in ("content", "text", "body"):
        val = msg.get(key)
        if val is not None:
            return str(val)
    return ""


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
            explicit_id = str(msg.get("msg_id") or "").strip()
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
                session = str(
                    msg.get("session") or msg.get("chat") or msg.get("username") or ""
                ).strip()
                if session:
                    self._by_composite_id.setdefault(f"{session}:{lid}", []).append(msg)

    def _lookup_candidates(self, msg_id: str) -> List[Dict[str, Any]]:
        for index in (
            self._by_explicit_id,
            self._by_composite_id,
            self._by_server_id,
            self._by_local_id,
        ):
            if msg_id in index:
                return index[msg_id]
        return []

    def _allowed_speakers(self, msg: Dict[str, Any]) -> Set[str]:
        tokens: Set[str] = set()
        for field in ("sender", "sender_name", "sender_wxid", "author", "from_user", "from_name"):
            norm = _normalize_speaker(msg.get(field))
            if norm:
                tokens.add(norm)

        sender_wxid = _normalize_speaker(msg.get("sender_wxid"))
        is_sender_flag = msg.get("is_sender")
        is_self = (
            bool(is_sender_flag)
            if is_sender_flag is not None
            else False
        )
        if not is_self and self._self_wxid and sender_wxid == self._self_wxid:
            is_self = True
        if not is_self and (tokens & (_SELF_ALIASES | self._owner_aliases)):
            is_self = True

        if is_self:
            tokens.update(_SELF_ALIASES)
            tokens.update(self._owner_aliases)

        return tokens

    def _check_against_message(
        self,
        msg: Dict[str, Any],
        speaker_norm: str,
        quote_norm: str,
    ) -> Tuple[bool, str]:
        body_norm = _normalize_text(_extract_body(msg))
        if not body_norm or quote_norm not in body_norm:
            return False, "quote_mismatch"

        allowed = self._allowed_speakers(msg)
        if not speaker_norm or speaker_norm not in allowed:
            return False, "speaker_mismatch"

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

        if not msg_id:
            return {
                "valid": False,
                "reason": "missing_msg_id",
                "msg_id": "",
                "speaker": speaker,
                "quote": quote,
            }

        candidates = self._lookup_candidates(msg_id)
        if not candidates:
            return {
                "valid": False,
                "reason": "msg_id_not_found",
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

        last_reason = "quote_mismatch"
        for msg in candidates:
            ok, reason = self._check_against_message(msg, speaker_norm, quote_norm)
            if ok:
                return {
                    "valid": True,
                    "reason": "ok",
                    "msg_id": msg_id,
                    "speaker": speaker,
                    "quote": quote,
                    "matched_message": msg,
                }
            last_reason = reason

        return {
            "valid": False,
            "reason": last_reason,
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
