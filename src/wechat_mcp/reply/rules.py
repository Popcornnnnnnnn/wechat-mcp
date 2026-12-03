# Copyright (C) 2026 wechat-mcp contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or later.

"""Deterministic reply rules: match inbound text and render an outbound body."""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Union

from wechat_mcp.reply.models import IncomingMessage

logger = logging.getLogger("wechat_mcp.reply.rules")

_MATCH_KINDS = {"any", "contains", "exact", "regex"}


@dataclass(frozen=True)
class ReplyRule:
    """One declarative rule. First match (by priority) wins per message."""

    name: str
    body: str
    session: Optional[str] = None
    target_name: Optional[str] = None
    match: str = "contains"
    pattern: str = ""
    reply_quote: bool = False
    allow_group: bool = False
    enabled: bool = True
    priority: int = 0

    def matches_text(self, text: str) -> bool:
        if not self.enabled or self.match not in _MATCH_KINDS:
            return False
        if self.match == "any":
            return True
        if self.match == "exact":
            return text == self.pattern
        if self.match == "contains":
            return self.pattern in text
        try:
            return re.search(self.pattern, text) is not None
        except re.error:
            logger.warning("Invalid regex in rule %s: %r", self.name, self.pattern)
            return False


@dataclass(frozen=True)
class RuleMatch:
    rule: ReplyRule
    body: str


class RuleSet:
    def __init__(self, rules: Optional[List[ReplyRule]] = None):
        self._rules = list(rules or [])

    @classmethod
    def from_config(
        cls, data: Union[None, Dict[str, Any], List[Dict[str, Any]]]
    ) -> "RuleSet":
        if data is None:
            return cls([])
        raw = data.get("rules", []) if isinstance(data, dict) else data
        rules: List[ReplyRule] = []
        for i, entry in enumerate(raw or []):
            if not isinstance(entry, dict):
                logger.warning("Skipping non-dict reply rule at index %d", i)
                continue
            rules.append(
                ReplyRule(
                    name=str(entry.get("name") or f"rule{i}"),
                    body=str(entry.get("body", "")),
                    session=entry.get("session"),
                    target_name=entry.get("target_name"),
                    match=str(entry.get("match", "contains")),
                    pattern=str(entry.get("pattern", "")),
                    reply_quote=bool(entry.get("reply_quote", False)),
                    allow_group=bool(entry.get("allow_group", False)),
                    enabled=bool(entry.get("enabled", True)),
                    priority=int(entry.get("priority", 0)),
                )
            )
        return cls(rules)

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "RuleSet":
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_config(json.load(f))

    @property
    def rules(self) -> List[ReplyRule]:
        return list(self._rules)

    @property
    def sessions(self) -> set[str]:
        return {r.session for r in self._rules if r.session and r.enabled}

    @property
    def has_catch_all(self) -> bool:
        return any(r.enabled and not r.session for r in self._rules)

    def match(self, msg: IncomingMessage) -> Optional[RuleMatch]:
        ordered = sorted(self._rules, key=lambda r: (-r.priority, r.name))
        for rule in ordered:
            if not rule.enabled:
                continue
            if rule.session is not None and rule.session != msg.session:
                continue
            if msg.is_group and not rule.allow_group:
                continue
            if not rule.matches_text(msg.text):
                continue
            body = self._render(rule.body, msg)
            if not body:
                continue
            return RuleMatch(rule=rule, body=body)
        return None

    @staticmethod
    def _render(template: str, msg: IncomingMessage) -> str:
        if not template:
            return ""
        try:
            return template.format(
                body=msg.text,
                text=msg.text,
                sender=msg.sender_name,
                sender_wxid=msg.sender_wxid,
                session=msg.session,
                msg_id=msg.msg_id,
            )
        except (KeyError, IndexError, ValueError):
            return template
