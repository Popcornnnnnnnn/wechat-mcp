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

"""Deterministic rule extraction and pluggable extractor hook for the memory graph."""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple
import unicodedata

NODE_KINDS = frozenset(
    {
        "person",
        "org",
        "project",
        "sku",
        "quote",
        "commitment",
        "decision",
        "preference",
    }
)
FACT_KINDS = frozenset({"commitment", "decision", "preference"})
TOPIC_KINDS = frozenset({"person", "org", "project", "sku", "quote"})
RELATION_BY_KIND: Dict[str, str] = {
    "commitment": "made_commitment",
    "decision": "made_decision",
    "preference": "has_preference",
}
FACT_RELATIONS = frozenset(RELATION_BY_KIND.values())


def kind_for_relation(relation: str) -> str:
    """Map a fact edge relation back to its node kind."""
    for kind, rel in RELATION_BY_KIND.items():
        if rel == relation:
            return kind
    return ""


@dataclass
class FactCandidate:
    """One extracted fact proposal emitted by an extractor hook."""

    kind: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    summary: str = ""
    topics: List[Tuple[str, str]] = field(default_factory=list)
    correction: bool = False
    correction_field: Optional[str] = None
    old_value: Any = None
    new_value: Any = None
    confidence: float = 0.8
    relation: str = ""

    def __post_init__(self) -> None:
        self.kind = (self.kind or "").strip().lower()
        if not self.relation:
            self.relation = RELATION_BY_KIND.get(self.kind, "asserted")
        self.topics = [
            (str(kind).strip().lower(), str(name).strip())
            for kind, name in self.topics
            if str(kind).strip() and str(name).strip()
        ]


class FactExtractor(Protocol):
    """Pluggable extraction hook; the default offline path is deterministic rules.

    A future LLM implementation can implement this protocol and be passed to
    ``MemoryGraphStore(extractor=...)`` or ``ingest(..., extractor=...)`` without
    changing storage or query code. The core path never calls the network.
    """

    name: str
    version: str

    def extract(self, message: Mapping[str, Any]) -> Sequence[FactCandidate]:
        ...


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        try:
            return unicodedata.normalize("NFKC", value.decode("utf-8", errors="replace")).strip()
        except Exception:
            return ""
    return unicodedata.normalize("NFKC", str(value)).strip()


def _trim(text: str, limit: int = 240) -> str:
    single = " ".join(text.split())
    if len(single) <= limit:
        return single
    return single[: limit - 1] + "…"


_NUMERIC_RE = re.compile(r"-?\d+(?:\.\d+)?")
_MONTH_DAY_PLACEHOLDER = (
    r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+\d{1,2}(?:,\s*\d{4})?"
)
_ISO_DATE_PLACEHOLDER = r"\d{4}-\d{2}-\d{2}"
_WEEKDAY_PLACEHOLDER = r"(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday|tomorrow|next\s+week)"
_CN_DATE_PLACEHOLDER = r"(?:周[一二三四五六日天]|下周[一二三四五六日天]?|明天|后天|月底)"

_EN_MONTH_DAY_RE = re.compile(rf"(?i)\b{_MONTH_DAY_PLACEHOLDER}\b")
_EN_ISO_DATE_RE = re.compile(rf"\b{_ISO_DATE_PLACEHOLDER}\b")
_EN_WEEKDAY_RE = re.compile(rf"(?i)\b{_WEEKDAY_PLACEHOLDER}\b")
_CN_DATE_RE = re.compile(rf"{_CN_DATE_PLACEHOLDER}")
_SKU_RE = re.compile(r"(?i)\bSKU[\s_-]*([A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)\b")
_PROJECT_RE = re.compile(r"\bProject\s+([A-Z][A-Za-z0-9_-]*)\b")
_CN_PROJECT_RE = re.compile(r"项目\s*[：:]\s*([A-Za-z0-9\u4e00-\u9fff_-]{2,})")
_CN_PLAN_RE = re.compile(r"(方案|计划)\s+([A-Za-z0-9\u4e00-\u9fff_-]+)")

_QTY_UNIT_RE = re.compile(
    r"(?i)(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>units?|boxes?|pieces?|pcs|件|套|台|箱|个|份|盒|瓶)"
)
_QTY_KEY_RE = re.compile(
    r"(?i)(?:quantity|qty|数量)\s*[:=]?\s*(?P<num>\d+(?:\.\d+)?)\s*"
    r"(?P<unit>units?|boxes?|pieces?|pcs|件|套|台|箱|个|份|盒|瓶)?"
)

_EN_DUE_RE = re.compile(
    r"(?i)\bby\s+(today|tomorrow|next\s+week|monday|tuesday|wednesday|thursday|friday|saturday|sunday|"
    r"\d{4}-\d{2}-\d{2})\b"
)
_CN_DUE_RE = re.compile(r"(今天|明天|后天|下周[一二三四五六日天]?|周[一二三四五六日天]|月底)(?:之前|前)?")

_EN_COMMITMENT_RE = re.compile(
    r"(?i)\b(?:i(?:'ll| will)|we(?:'ll| will)|i(?: am|'m) going to|we(?: are|'re) going to|shall)\s+"
    r"(?:send|deliver|ship|provide|prepare|finish|complete|share|pay|return|follow\s+up|get\s+back|"
    r"hand\s+over|transfer|bring)\b"
    r"|\b(?:committed|promised|agreed)\s+to\s+"
    r"(?:send|deliver|ship|provide|finish|complete|share|follow\s+up)\b"
    r"|\bcommitment\s*[:\-]\s*"
)
_CN_COMMITMENT_RE = re.compile(
    r"(?:我|我们)[^。！？\n]{0,24}?(?:发你|发给你|交付|提供|完成|跟进|确认一下|安排|寄出|寄|送|付款|付你)"
    r"|(?:承诺|答应|保证)[^。！？\n]{0,24}?(?:交付|完成|提供|发送|发你|做好)"
    r"|(?:明天|后天|下周[一二三四五六日天]?|周[一二三四五六日天])[^。！？\n]{0,16}?(?:交付|发送|发你|完成)"
)

_EN_DECISION_RE = re.compile(
    r"(?i)\b(?:we|i|team|management|leadership|they)\s+(?:have\s+|had\s+)?(?:decided|agreed|chose|choose)\b"
    r"|\b(?:final\s+)?decision\s*[:\-]\s*"
    r"|\bwe(?:'ll| will)\s+go\s+with\b"
    r"|\blet'?s\s+(?:freeze|use|adopt|pick|choose|go\s+with|launch|ship)\b"
)
_CN_DECISION_RE = re.compile(
    r"(?:我们|我|团队)(?:已)?(?:决定|确定|敲定|定下|采用)"
    r"|(?:决定|决策|采用)\s*[：:]\s*\S+"
)
_EN_DECIDED_ACTION_RE = re.compile(r"(?i)\b(?:decided|agreed|chose|choose)\s+to\s+([a-z]+)")
_EN_LETS_ACTION_RE = re.compile(r"(?i)\blet'?s\s+(freeze|use|adopt|launch|ship|pick|choose)\b")
_CN_ACTION_RE = re.compile(r"(采用|使用|发布|上线|迁移|推迟|取消|切换到|改用)")

_EN_PREFERENCE_RE = re.compile(
    r"(?i)\b(?:i|we|they)\s+(?:prefer|like|love|hate|dislike|favor)\s+(?P<rest>.+?)\s*[.!?。！？]?\s*$"
    r"|\bpreference\s*[:\-]\s*(?P<rest_colon>.+?)\s*[.!?。！？]?\s*$"
)
_CN_PREFERENCE_RE = re.compile(
    r"(?:更喜欢|喜欢|不喜欢|偏好|偏爱|讨厌|习惯)\s*[：:]?\s*(?P<rest>.+?)\s*[。！？.!?]?\s*$"
)

_CORRECTION_MARKER_RE = re.compile(
    r"(?i)\b(?:actually|correction|update|sorry|instead|amend|revise|revised)\b|更正|纠正|更新|修改|其实是|改为|改成"
)

_FIELD_ALIASES = {
    "quantity": "quantity",
    "qty": "quantity",
    "units": "quantity",
    "unit": "quantity",
    "number": "quantity",
    "count": "quantity",
    "amount": "quantity",
    "数量": "quantity",
    "件数": "quantity",
    "个数": "quantity",
    "price": "price",
    "报价": "price",
    "价格": "price",
    "金额": "price",
    "date": "date",
    "time": "date",
    "due": "due",
    "日期": "date",
    "时间": "date",
    "交期": "date",
    "交货日期": "date",
    "preference": "preferred",
    "preferred": "preferred",
    "偏好": "preferred",
    "topic": "topic",
    "project": "topic",
    "item": "item",
    "sku": "item",
}
_FIELD_GROUP = (
    r"quantity|qty|units?|amount|price|date|time|due|preference|preferred|"
    r"topic|project|item|sku|数量|件数|个数|报价|价格|金额|日期|时间|交期|交货日期|偏好"
)

_EN_CHANGE_BEFORE_FROM_TO_RE = re.compile(
    rf"(?i)(?P<field>{_FIELD_GROUP})\s+"
    rf"(?:changed|updated|corrected|adjusted|revised|was\s+changed)\s+"
    rf"from\s+(?P<old>.+?)\s+to\s+(?P<new>.+?)"
    rf"(?:\s+(?:instead|now|please)\b)?\s*(?:[.!?,;。！？]|$)"
)
_EN_CHANGE_FROM_TO_RE = re.compile(
    rf"(?i)\b(?:change|changed|update|updated|correct|corrected|adjust|adjusted|amend|amended|"
    rf"revise|revised)\b\s*(?:the\s+)?(?:(?:\w+\s+){{0,2}}(?P<field>{_FIELD_GROUP})\s+)?"
    rf"from\s+(?P<old>.+?)\s+to\s+(?P<new>.+?)"
    rf"(?:\s+(?:instead|now|please)\b)?\s*(?:[.!?,;。！？]|$)"
)
_EN_CHANGE_BEFORE_TO_RE = re.compile(
    rf"(?i)(?P<field>{_FIELD_GROUP})\s+"
    rf"(?:changed|updated|corrected|adjusted|revised|was\s+changed)\s+"
    rf"(?:to\s+|as\s+)(?P<new>.+?)"
    rf"(?:\s+(?:instead|now|please)\b)?\s*(?:[.!?,;。！？]|$)"
)
_EN_CHANGE_TO_RE = re.compile(
    rf"(?i)\b(?:change|changed|update|updated|correct|corrected|adjust|adjusted|amend|amended|"
    rf"revise|revised)\b\s*(?:the\s+)?(?:(?:\w+\s+){{0,2}}(?P<field>{_FIELD_GROUP})\s+)?"
    rf"(?:to|as)\s+(?P<new>.+?)"
    rf"(?:\s+(?:instead|now|please)\b)?\s*(?:[.!?,;。！？]|$)"
)
_EN_UPDATE_IS_RE = re.compile(
    rf"(?i)\b(?P<field>{_FIELD_GROUP})\s+(?:is\s+now|should\s+be|is)\s+(?P<new>.+?)"
    rf"(?:\s+(?:instead|now|please)\b)?\s*(?:[.!?,;。！？]|$)"
)
_ARROW_CHANGE_RE = re.compile(
    rf"(?:(?P<field>{_FIELD_GROUP})\s+[:：]?\s*)?(?P<old>\S+?)\s*(?:->|→|=>|⇒)\s*(?P<new>\S+)"
)
_CN_CHANGE_FIELD_RE = re.compile(
    rf"(?P<field>{_FIELD_GROUP})\s*从\s*(?P<old>.+?)\s*"
    rf"(?:改为|改成|更正为|调整为|变成|更新为|到)\s*(?P<new>.+?)"
    rf"(?:\s*(?:吧|了|呢|谢谢|请知悉))?\s*(?:[。！？,，.;]|$)"
)
_CN_CHANGE_STMT_RE = re.compile(
    rf"(?:更正|纠正|更新|修改)\s*[：:,，]?\s*(?:(?P<field>{_FIELD_GROUP})\s*)?"
    rf"(?:从\s*(?P<old>.+?)\s*)?(?:改为|改成|更正为|调整为|变成|更新为|为|是|到)\s*(?P<new>.+?)"
    rf"(?:\s*(?:吧|了|呢|谢谢|请知悉))?\s*(?:[。！？,，.;]|$)"
)
_CN_VERB_CHANGE_RE = re.compile(
    rf"(?:(?P<field>{_FIELD_GROUP})\s*)?从\s*(?P<old>.+?)\s*"
    rf"(?:改为|改成|更正为|调整为|变成|更新为)\s*(?P<new>.+?)"
    rf"(?:\s*(?:吧|了|呢|谢谢|请知悉))?\s*(?:[。！？,，.;]|$)"
)


def _extract_topics(text: str) -> List[Tuple[str, str]]:
    topics: List[Tuple[str, str]] = []
    seen: set[Tuple[str, str]] = set()

    def add(kind: str, name: str) -> None:
        key = (kind, name.casefold())
        if name and key not in seen:
            seen.add(key)
            topics.append((kind, name))

    for match in _SKU_RE.finditer(text):
        add("sku", "SKU-" + match.group(1).upper())
    for match in _PROJECT_RE.finditer(text):
        add("project", "Project " + match.group(1))
    for match in _CN_PROJECT_RE.finditer(text):
        add("project", match.group(1).strip())
    for match in _CN_PLAN_RE.finditer(text):
        add("project", f"{match.group(1)} {match.group(2)}".strip())
    return topics


def _extract_quantity(text: str) -> Tuple[Optional[Any], str]:
    match = _QTY_KEY_RE.search(text) or _QTY_UNIT_RE.search(text)
    if not match:
        return None, ""
    raw = match.group("num")
    value: Any = float(raw) if "." in raw else int(raw)
    unit = ""
    try:
        unit = (match.group("unit") or "").strip().lower()
    except IndexError:
        unit = ""
    return value, unit


def _extract_due(text: str) -> Optional[str]:
    match = _EN_DUE_RE.search(text) or _CN_DUE_RE.search(text)
    if not match:
        return None
    return " ".join(match.group(1).split())


def _extract_decision_date(text: str) -> Optional[str]:
    for pattern in (_EN_ISO_DATE_RE, _EN_MONTH_DAY_RE, _EN_WEEKDAY_RE, _CN_DATE_RE):
        match = pattern.search(text)
        if match:
            return " ".join(match.group(0).split())
    return None


def _extract_decision_action(text: str) -> Optional[str]:
    for pattern in (_EN_DECIDED_ACTION_RE, _EN_LETS_ACTION_RE, _CN_ACTION_RE):
        match = pattern.search(text)
        if match:
            return match.group(1).strip().lower() if pattern is not _CN_ACTION_RE else match.group(1)
    return None


def _normalize_value(raw: Any) -> Any:
    if raw is None or isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return raw
    text = unicodedata.normalize("NFKC", str(raw)).strip()
    text = text.strip("\"'“”‘’「」『』()（）")
    text = re.sub(r"\s+(?:instead|now|please|谢谢|吧|了|呢)$", "", text, flags=re.IGNORECASE).strip()
    text = text.rstrip(".!?,;。！？，；").strip()
    text = " ".join(text.split())
    if _NUMERIC_RE.fullmatch(text):
        return float(text) if "." in text else int(text)
    return text


def _map_field(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    key = raw.strip().casefold()
    return _FIELD_ALIASES.get(key) or _FIELD_ALIASES.get(raw.strip())


def _infer_field(old_value: Any, new_value: Any) -> Optional[str]:
    def is_numeric(value: Any) -> bool:
        return isinstance(value, (int, float)) and not isinstance(value, bool)

    if is_numeric(old_value) and is_numeric(new_value):
        return "quantity"
    for value in (new_value, old_value):
        if isinstance(value, str) and (
            _EN_MONTH_DAY_RE.fullmatch(value)
            or _EN_ISO_DATE_RE.fullmatch(value)
            or _EN_WEEKDAY_RE.fullmatch(value)
            or _CN_DATE_RE.fullmatch(value)
        ):
            return "date"
    return None


def _finish_change(
    field_raw: Optional[str], old_raw: Optional[str], new_raw: Optional[str]
) -> Optional[Tuple[Optional[str], Any, Any]]:
    new_value = _normalize_value(new_raw)
    if new_value is None or new_value == "":
        return None
    old_value = _normalize_value(old_raw) if old_raw is not None and str(old_raw).strip() else None
    field = _map_field(field_raw)
    if field is None:
        field = _infer_field(old_value, new_value)
    return field, old_value, new_value


def _parse_change(text: str) -> Optional[Tuple[Optional[str], Any, Any]]:
    marker = bool(_CORRECTION_MARKER_RE.search(text))
    patterns = (
        _EN_CHANGE_BEFORE_FROM_TO_RE,
        _EN_CHANGE_FROM_TO_RE,
        _EN_CHANGE_BEFORE_TO_RE,
        _EN_CHANGE_TO_RE,
    )
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            parsed = _finish_change(
                match.groupdict().get("field"),
                match.groupdict().get("old"),
                match.groupdict().get("new"),
            )
            if parsed is not None:
                return parsed
    match = _EN_UPDATE_IS_RE.search(text)
    if match and marker:
        parsed = _finish_change(match.group("field"), None, match.group("new"))
        if parsed is not None:
            return parsed
    match = _ARROW_CHANGE_RE.search(text)
    if match and (marker or match.groupdict().get("field")):
        parsed = _finish_change(
            match.groupdict().get("field"), match.groupdict().get("old"), match.groupdict().get("new")
        )
        if parsed is not None:
            return parsed
    for pattern in (_CN_CHANGE_FIELD_RE, _CN_CHANGE_STMT_RE, _CN_VERB_CHANGE_RE):
        match = pattern.search(text)
        if match:
            parsed = _finish_change(
                match.groupdict().get("field"),
                match.groupdict().get("old"),
                match.groupdict().get("new"),
            )
            if parsed is not None:
                return parsed
    return None


def _kind_for_field(field: Optional[str]) -> str:
    if field == "quantity":
        return "commitment"
    if field == "price":
        return "commitment"
    if field == "preferred":
        return "preference"
    return "decision"


def _primary_field(kind: str, attributes: Mapping[str, Any]) -> Optional[str]:
    order_by_kind = {
        "commitment": ("quantity", "due", "item"),
        "decision": ("date", "action", "topic"),
        "preference": ("preferred",),
    }
    for key in order_by_kind.get(kind, ()):
        if key in attributes:
            return key
    return next(iter(attributes), None)


def _split_preference_rest(rest: str) -> Dict[str, Any]:
    cleaned = _trim(rest, 160)
    if not cleaned:
        return {}
    match = re.match(r"(?i)^(.+?)\s+(?:over|instead\s+of)\s+(.+?)$", cleaned)
    if match:
        return {
            "preferred": _normalize_value(match.group(1)),
            "over": _normalize_value(match.group(2)),
        }
    return {"preferred": _normalize_value(cleaned)}


def _extract_preference_attributes(text: str) -> Dict[str, Any]:
    match = _EN_PREFERENCE_RE.search(text)
    if match:
        rest = match.group("rest") or match.group("rest_colon") or ""
        return _split_preference_rest(rest)
    match = _CN_PREFERENCE_RE.search(text)
    if match:
        return _split_preference_rest(match.group("rest"))
    return {}


def _extract_commitment(text: str, summary: str) -> Optional[FactCandidate]:
    if not (_EN_COMMITMENT_RE.search(text) or _CN_COMMITMENT_RE.search(text)):
        return None
    attributes: Dict[str, Any] = {}
    quantity, unit = _extract_quantity(text)
    if quantity is not None:
        attributes["quantity"] = quantity
    if unit:
        attributes["unit"] = unit
    due = _extract_due(text)
    if due:
        attributes["due"] = due
    topics = _extract_topics(text)
    if topics:
        attributes["item"] = topics[0][1]
    return FactCandidate(
        kind="commitment", attributes=attributes, summary=summary, topics=topics, confidence=0.85
    )


def _extract_decision(text: str, summary: str) -> Optional[FactCandidate]:
    if not (_EN_DECISION_RE.search(text) or _CN_DECISION_RE.search(text)):
        return None
    attributes: Dict[str, Any] = {}
    action = _extract_decision_action(text)
    if action:
        attributes["action"] = action
    date = _extract_decision_date(text)
    if date:
        attributes["date"] = date
    topics = _extract_topics(text)
    if topics:
        attributes["topic"] = topics[0][1]
    return FactCandidate(
        kind="decision", attributes=attributes, summary=summary, topics=topics, confidence=0.85
    )


def _extract_preference(text: str, summary: str) -> Optional[FactCandidate]:
    if not (_EN_PREFERENCE_RE.search(text) or _CN_PREFERENCE_RE.search(text)):
        return None
    attributes = _extract_preference_attributes(text)
    if not attributes:
        return None
    topics = _extract_topics(text)
    return FactCandidate(
        kind="preference", attributes=attributes, summary=summary, topics=topics, confidence=0.85
    )


class DeterministicExtractor:
    """Offline regex extractor for Commitment, Decision, and Preference facts."""

    name = "deterministic"
    version = "1"

    def extract(self, message: Mapping[str, Any]) -> List[FactCandidate]:
        if not isinstance(message, Mapping):
            return []
        raw_content = message.get("content")
        if raw_content is None:
            raw_content = message.get("text")
        text = _clean_text(raw_content)
        if not text:
            return []
        summary = _trim(text)
        marker = bool(_CORRECTION_MARKER_RE.search(text))
        change = _parse_change(text)
        if change is not None:
            field, old_value, new_value = change
            kind = _kind_for_field(field)
            attributes: Dict[str, Any] = {field: new_value} if field else {"value": new_value}
            if field == "quantity":
                _, unit = _extract_quantity(text)
                if unit:
                    attributes["unit"] = unit
            return [
                FactCandidate(
                    kind=kind,
                    attributes=attributes,
                    summary=summary,
                    topics=_extract_topics(text),
                    correction=True,
                    correction_field=field,
                    old_value=old_value,
                    new_value=new_value,
                    confidence=0.9,
                )
            ]
        facts: List[FactCandidate] = []
        for fact in (
            _extract_commitment(text, summary),
            _extract_decision(text, summary),
            _extract_preference(text, summary),
        ):
            if fact is None:
                continue
            if marker:
                fact.correction = True
                field = _primary_field(fact.kind, fact.attributes)
                fact.correction_field = field
                fact.new_value = fact.attributes.get(field) if field else None
            facts.append(fact)
        return facts

    def extract_batch(self, messages: Sequence[Mapping[str, Any]]) -> List[FactCandidate]:
        """Convenience helper for callers that want a flat list across messages."""
        out: List[FactCandidate] = []
        for message in messages:
            out.extend(self.extract(message))
        return out
