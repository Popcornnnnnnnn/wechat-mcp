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

"""Outbound send safety guardrails, rate limits, quiet hours, and reply jitter.

These guardrails reduce accidental spam, burst traffic, XML/appmsg leaks, and
runaway failure loops when an optional external send adapter is configured.
They are operational safeguards rather than a guarantee against platform
enforcement or account restrictions.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import os
import random
import re
import time
from typing import TYPE_CHECKING, Any, Iterable, Optional, Tuple

if TYPE_CHECKING:
    from wechat_mcp.config import Config

VALID_APPROVAL_MODES = ("off", "non_allowlist", "all")

_QUIET_HOURS_RE = re.compile(r"^\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*$")
_XML_FULL_ELEMENT_RE = re.compile(
    r"^<([A-Za-z_][\w:.-]*)(?:\s[^>]*)?(?:>[\s\S]*</\1\s*>|/>)$"
)
_WECHAT_XML_ENVELOPE_RE = re.compile(
    r"<(msg|appmsg|sysmsg|revokemsg|xml)(?:\b[^>]*?(/?)>|\s*(/?)>)",
    re.IGNORECASE,
)


def parse_targets(raw: Any) -> Tuple[str, ...]:
    """Parse comma-separated string or iterable into a clean tuple of targets."""
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = [item.strip() for item in raw.split(",") if item.strip()]
    elif isinstance(raw, Iterable):
        items = [str(item).strip() for item in raw if str(item).strip()]
    else:
        return ()
    # Deduplicate while preserving order
    return tuple(dict.fromkeys(items))


def parse_bool_flag(raw: Any, *, name: str = "flag") -> bool:
    """Parse boolean config/environment flags strictly."""
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int) and raw in (0, 1):
        return bool(raw)
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in ("1", "true", "yes", "on"):
            return True
        if norm in ("0", "false", "no", "off"):
            return False
    raise ValueError(f"Invalid boolean value for {name}: {raw!r}")


def parse_non_negative_float(raw: Any, *, name: str = "value") -> float:
    """Parse a finite non-negative float, rejecting NaN, Inf, booleans, and negatives."""
    if isinstance(raw, bool):
        raise ValueError(f"Invalid float value for {name}: {raw!r}")
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid float value for {name}: {raw!r}") from exc
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"{name} must be a finite non-negative number, got {raw!r}")
    return val


def parse_non_negative_int(raw: Any, *, name: str = "value") -> int:
    """Parse a non-negative integer, rejecting booleans, floats/NaN/Inf, and negatives."""
    if isinstance(raw, bool):
        raise ValueError(f"Invalid integer value for {name}: {raw!r}")
    if isinstance(raw, float) and (not math.isfinite(raw) or not raw.is_integer()):
        raise ValueError(f"Invalid integer value for {name}: {raw!r}")
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid integer value for {name}: {raw!r}") from exc
    if val < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {raw!r}")
    return val


def parse_approval_mode(raw: Any) -> str:
    """Validate and normalize approval_mode ('off', 'non_allowlist', 'all')."""
    if raw is None:
        return "off"
    mode = str(raw).strip().lower()
    if mode not in VALID_APPROVAL_MODES:
        raise ValueError(
            f"Invalid approval_mode {raw!r}; expected one of {', '.join(VALID_APPROVAL_MODES)}"
        )
    return mode


def parse_quiet_hours(quiet_hours: Optional[str]) -> Optional[Tuple[int, int]]:
    """Parse ``'HH:MM-HH:MM'`` into ``(start_minutes, end_minutes)`` since midnight."""
    if quiet_hours is None:
        return None
    stripped = str(quiet_hours).strip()
    if not stripped:
        return None
    match = _QUIET_HOURS_RE.match(stripped)
    if not match:
        raise ValueError(
            f"Invalid quiet_hours format {quiet_hours!r}; expected 'HH:MM-HH:MM'"
        )
    sh, sm, eh, em = (int(g) for g in match.groups())
    if not (0 <= sh <= 23 and 0 <= sm <= 59 and 0 <= eh <= 23 and 0 <= em <= 59):
        raise ValueError(f"quiet_hours values out of range in {quiet_hours!r}")
    return sh * 60 + sm, eh * 60 + em


def normalize_body_hash(body: str) -> str:
    """Return a whitespace- and case-normalized SHA-256 digest of ``body``."""
    normalized = " ".join(str(body).split()).casefold()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def is_group_target(target: str) -> bool:
    """Return True if ``target`` refers to a WeChat/WeCom group chatroom."""
    clean = (target or "").strip().lower()
    return clean.endswith("@chatroom") or clean.endswith("@im.chatroom")


def is_xml_payload(body: str) -> bool:
    """Detect XML / WeChat appmsg / sysmsg envelopes while sparing plain text."""
    stripped = (body or "").strip()
    if not stripped:
        return False
    if stripped.startswith("<?xml"):
        return True
    if _XML_FULL_ELEMENT_RE.match(stripped):
        return True
    if stripped.startswith("<") and _WECHAT_XML_ENVELOPE_RE.match(stripped):
        return True
    # Also catch embedded WeChat XML envelopes (self-closing or with closing tag)
    for m in _WECHAT_XML_ENVELOPE_RE.finditer(stripped):
        if m.group(2) == "/" or m.group(3) == "/" or m.group(0).rstrip().endswith("/>"):
            return True
        tag = re.escape(m.group(1))
        if re.search(rf"</{tag}\s*>", stripped[m.end() :], re.IGNORECASE):
            return True
    return False


def is_in_quiet_hours(
    quiet_hours: Optional[str], local_tm: Optional[time.struct_time] = None
) -> bool:
    """Return True if ``local_tm`` (default: current local time) falls in ``quiet_hours``."""
    span = parse_quiet_hours(quiet_hours)
    if span is None:
        return False
    start_min, end_min = span
    if start_min == end_min:
        return False
    tm = local_tm if local_tm is not None else time.localtime()
    cur_min = tm.tm_hour * 60 + tm.tm_min
    if start_min < end_min:
        return start_min <= cur_min < end_min
    # Overnight span such as 23:30-07:30
    return cur_min >= start_min or cur_min < end_min


@dataclass(frozen=True)
class SendSafetyPolicy:
    """Outbound send safety policy enforced atomically in the SQLite ledger."""

    allowed_targets: tuple[str, ...] = ()
    blocked_targets: tuple[str, ...] = ()
    require_allowlist: bool = True
    allow_groups: bool = False
    min_target_interval_seconds: float = 10.0
    min_global_interval_seconds: float = 3.0
    max_per_minute: int = 3
    max_per_hour: int = 25
    max_per_day: int = 120
    max_body_length: int = 500
    block_xml_payloads: bool = True
    dedupe_window_seconds: float = 300.0
    max_identical_targets_in_window: int = 2
    quiet_hours: Optional[str] = None
    quiet_hours_exempt_self: bool = True
    circuit_breaker_threshold: int = 2
    approval_mode: str = "off"
    reply_jitter_min_seconds: float = 2.0
    reply_jitter_max_seconds: float = 6.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "allowed_targets", parse_targets(self.allowed_targets))
        object.__setattr__(self, "blocked_targets", parse_targets(self.blocked_targets))
        object.__setattr__(
            self,
            "require_allowlist",
            parse_bool_flag(self.require_allowlist, name="require_allowlist"),
        )
        object.__setattr__(
            self,
            "allow_groups",
            parse_bool_flag(self.allow_groups, name="allow_groups"),
        )
        object.__setattr__(
            self,
            "min_target_interval_seconds",
            parse_non_negative_float(
                self.min_target_interval_seconds, name="min_target_interval_seconds"
            ),
        )
        object.__setattr__(
            self,
            "min_global_interval_seconds",
            parse_non_negative_float(
                self.min_global_interval_seconds, name="min_global_interval_seconds"
            ),
        )
        object.__setattr__(
            self,
            "max_per_minute",
            parse_non_negative_int(self.max_per_minute, name="max_per_minute"),
        )
        object.__setattr__(
            self,
            "max_per_hour",
            parse_non_negative_int(self.max_per_hour, name="max_per_hour"),
        )
        object.__setattr__(
            self,
            "max_per_day",
            parse_non_negative_int(self.max_per_day, name="max_per_day"),
        )
        object.__setattr__(
            self,
            "max_body_length",
            parse_non_negative_int(self.max_body_length, name="max_body_length"),
        )
        object.__setattr__(
            self,
            "block_xml_payloads",
            parse_bool_flag(self.block_xml_payloads, name="block_xml_payloads"),
        )
        object.__setattr__(
            self,
            "dedupe_window_seconds",
            parse_non_negative_float(
                self.dedupe_window_seconds, name="dedupe_window_seconds"
            ),
        )
        object.__setattr__(
            self,
            "max_identical_targets_in_window",
            parse_non_negative_int(
                self.max_identical_targets_in_window,
                name="max_identical_targets_in_window",
            ),
        )
        parsed_qh = parse_quiet_hours(self.quiet_hours)
        norm_qh = (
            f"{parsed_qh[0] // 60:02d}:{parsed_qh[0] % 60:02d}-"
            f"{parsed_qh[1] // 60:02d}:{parsed_qh[1] % 60:02d}"
            if parsed_qh is not None
            else None
        )
        object.__setattr__(self, "quiet_hours", norm_qh)
        object.__setattr__(
            self,
            "quiet_hours_exempt_self",
            parse_bool_flag(self.quiet_hours_exempt_self, name="quiet_hours_exempt_self"),
        )
        object.__setattr__(
            self,
            "circuit_breaker_threshold",
            parse_non_negative_int(
                self.circuit_breaker_threshold, name="circuit_breaker_threshold"
            ),
        )
        object.__setattr__(
            self, "approval_mode", parse_approval_mode(self.approval_mode)
        )
        jmin = parse_non_negative_float(
            self.reply_jitter_min_seconds, name="reply_jitter_min_seconds"
        )
        jmax_raw = parse_non_negative_float(
            self.reply_jitter_max_seconds, name="reply_jitter_max_seconds"
        )
        jmax = max(jmin, jmax_raw)
        object.__setattr__(self, "reply_jitter_min_seconds", jmin)
        object.__setattr__(self, "reply_jitter_max_seconds", jmax)

    @classmethod
    def from_env_and_config(
        cls, config: Optional[Config] = None, **overrides: Any
    ) -> SendSafetyPolicy:
        """Resolve policy using precedence: explicit overrides > env vars > config > defaults."""
        defaults = cls()

        def _env(name: str) -> Optional[str]:
            val = os.environ.get(name)
            if val is None or val == "":
                return None
            return val

        def _pick_targets(ov_key: str, env_name: str, cfg_attr: str) -> Tuple[str, ...]:
            if ov_key in overrides and overrides[ov_key] is not None:
                return parse_targets(overrides[ov_key])
            env_raw = os.environ.get(env_name)
            if env_raw is not None:
                return parse_targets(env_raw)
            if config is not None:
                return parse_targets(getattr(config, cfg_attr, ()))
            return ()

        def _pick_bool(
            ov_key: str, env_name: str, cfg_attr: str, default: bool
        ) -> bool:
            if ov_key in overrides and overrides[ov_key] is not None:
                return parse_bool_flag(overrides[ov_key], name=ov_key)
            env_val = _env(env_name)
            if env_val is not None:
                return parse_bool_flag(env_val, name=env_name)
            if config is not None and hasattr(config, cfg_attr):
                return parse_bool_flag(getattr(config, cfg_attr), name=cfg_attr)
            return default

        def _pick_float(
            ov_key: str, env_name: str, cfg_attr: str, default: float
        ) -> float:
            if ov_key in overrides and overrides[ov_key] is not None:
                return parse_non_negative_float(overrides[ov_key], name=ov_key)
            env_val = _env(env_name)
            if env_val is not None:
                return parse_non_negative_float(env_val, name=env_name)
            if config is not None and hasattr(config, cfg_attr):
                val = getattr(config, cfg_attr)
                if val is not None:
                    return parse_non_negative_float(val, name=cfg_attr)
            return default

        def _pick_int(ov_key: str, env_name: str, cfg_attr: str, default: int) -> int:
            if ov_key in overrides and overrides[ov_key] is not None:
                return parse_non_negative_int(overrides[ov_key], name=ov_key)
            env_val = _env(env_name)
            if env_val is not None:
                return parse_non_negative_int(env_val, name=env_name)
            if config is not None and hasattr(config, cfg_attr):
                val = getattr(config, cfg_attr)
                if val is not None:
                    return parse_non_negative_int(val, name=cfg_attr)
            return default

        # quiet_hours: explicit "" disables quiet hours
        if "quiet_hours" in overrides and overrides["quiet_hours"] is not None:
            raw_qh: Optional[str] = str(overrides["quiet_hours"]).strip() or None
        elif "WECHAT_SEND_QUIET_HOURS" in os.environ:
            raw_qh = os.environ["WECHAT_SEND_QUIET_HOURS"].strip() or None
        elif config is not None and hasattr(config, "send_quiet_hours"):
            cfg_qh = getattr(config, "send_quiet_hours")
            raw_qh = str(cfg_qh).strip() or None if cfg_qh is not None else None
        else:
            raw_qh = defaults.quiet_hours

        if "approval_mode" in overrides and overrides["approval_mode"] is not None:
            raw_mode = overrides["approval_mode"]
        elif _env("WECHAT_SEND_APPROVAL_MODE") is not None:
            raw_mode = _env("WECHAT_SEND_APPROVAL_MODE")
        elif config is not None and hasattr(config, "send_approval_mode"):
            raw_mode = getattr(config, "send_approval_mode")
        else:
            raw_mode = defaults.approval_mode

        return cls(
            allowed_targets=_pick_targets(
                "allowed_targets", "WECHAT_SEND_ALLOWED_TARGETS", "send_allowed_targets"
            ),
            blocked_targets=_pick_targets(
                "blocked_targets", "WECHAT_SEND_BLOCKED_TARGETS", "send_blocked_targets"
            ),
            require_allowlist=_pick_bool(
                "require_allowlist",
                "WECHAT_SEND_REQUIRE_ALLOWLIST",
                "send_require_allowlist",
                defaults.require_allowlist,
            ),
            allow_groups=_pick_bool(
                "allow_groups",
                "WECHAT_SEND_ALLOW_GROUPS",
                "send_allow_groups",
                defaults.allow_groups,
            ),
            min_target_interval_seconds=_pick_float(
                "min_target_interval_seconds",
                "WECHAT_SEND_MIN_TARGET_INTERVAL",
                "send_min_target_interval_seconds",
                defaults.min_target_interval_seconds,
            ),
            min_global_interval_seconds=_pick_float(
                "min_global_interval_seconds",
                "WECHAT_SEND_MIN_GLOBAL_INTERVAL",
                "send_min_global_interval_seconds",
                defaults.min_global_interval_seconds,
            ),
            max_per_minute=_pick_int(
                "max_per_minute",
                "WECHAT_SEND_MAX_PER_MINUTE",
                "send_max_per_minute",
                defaults.max_per_minute,
            ),
            max_per_hour=_pick_int(
                "max_per_hour",
                "WECHAT_SEND_MAX_PER_HOUR",
                "send_max_per_hour",
                defaults.max_per_hour,
            ),
            max_per_day=_pick_int(
                "max_per_day",
                "WECHAT_SEND_MAX_PER_DAY",
                "send_max_per_day",
                defaults.max_per_day,
            ),
            max_body_length=_pick_int(
                "max_body_length",
                "WECHAT_SEND_MAX_BODY_LENGTH",
                "send_max_body_length",
                defaults.max_body_length,
            ),
            block_xml_payloads=_pick_bool(
                "block_xml_payloads",
                "WECHAT_SEND_BLOCK_XML",
                "send_block_xml_payloads",
                defaults.block_xml_payloads,
            ),
            dedupe_window_seconds=_pick_float(
                "dedupe_window_seconds",
                "WECHAT_SEND_DEDUPE_WINDOW_SECONDS",
                "send_dedupe_window_seconds",
                defaults.dedupe_window_seconds,
            ),
            max_identical_targets_in_window=_pick_int(
                "max_identical_targets_in_window",
                "WECHAT_SEND_MAX_IDENTICAL_TARGETS",
                "send_max_identical_targets_in_window",
                defaults.max_identical_targets_in_window,
            ),
            quiet_hours=raw_qh,
            quiet_hours_exempt_self=_pick_bool(
                "quiet_hours_exempt_self",
                "WECHAT_SEND_QUIET_HOURS_EXEMPT_SELF",
                "send_quiet_hours_exempt_self",
                defaults.quiet_hours_exempt_self,
            ),
            circuit_breaker_threshold=_pick_int(
                "circuit_breaker_threshold",
                "WECHAT_SEND_CIRCUIT_BREAKER_THRESHOLD",
                "send_circuit_breaker_threshold",
                defaults.circuit_breaker_threshold,
            ),
            approval_mode=parse_approval_mode(raw_mode),
            reply_jitter_min_seconds=_pick_float(
                "reply_jitter_min_seconds",
                "WECHAT_REPLY_JITTER_MIN_SECONDS",
                "send_reply_jitter_min_seconds",
                defaults.reply_jitter_min_seconds,
            ),
            reply_jitter_max_seconds=_pick_float(
                "reply_jitter_max_seconds",
                "WECHAT_REPLY_JITTER_MAX_SECONDS",
                "send_reply_jitter_max_seconds",
                defaults.reply_jitter_max_seconds,
            ),
        )

    @classmethod
    def unrestricted(cls, **overrides: Any) -> SendSafetyPolicy:
        """Create an explicit opt-out policy disabling allowlist, rate, quota, XML, and breaker guards."""
        params: dict[str, Any] = {
            "allowed_targets": (),
            "blocked_targets": (),
            "require_allowlist": False,
            "allow_groups": True,
            "min_target_interval_seconds": 0.0,
            "min_global_interval_seconds": 0.0,
            "max_per_minute": 0,
            "max_per_hour": 0,
            "max_per_day": 0,
            "max_body_length": 0,
            "block_xml_payloads": False,
            "dedupe_window_seconds": 0.0,
            "max_identical_targets_in_window": 0,
            "quiet_hours": None,
            "quiet_hours_exempt_self": True,
            "circuit_breaker_threshold": 0,
            "approval_mode": "off",
            "reply_jitter_min_seconds": 0.0,
            "reply_jitter_max_seconds": 0.0,
        }
        params.update(overrides)
        return cls(**params)

    def effective_allowlist(self) -> frozenset[str]:
        """Return allowlisted targets including ``filehelper`` unless explicitly blocked."""
        blocked = set(self.blocked_targets)
        return frozenset((set(self.allowed_targets) | {"filehelper"}) - blocked)

    def to_summary_dict(self) -> dict[str, Any]:
        """Return a non-secret policy summary safe for diagnostics and health endpoints."""
        return {
            "require_allowlist": self.require_allowlist,
            "allowlist_count": len(self.allowed_targets),
            "blocklist_count": len(self.blocked_targets),
            "allow_groups": self.allow_groups,
            "block_xml_payloads": self.block_xml_payloads,
            "max_body_length": self.max_body_length,
            "min_target_interval_seconds": self.min_target_interval_seconds,
            "min_global_interval_seconds": self.min_global_interval_seconds,
            "max_per_minute": self.max_per_minute,
            "max_per_hour": self.max_per_hour,
            "max_per_day": self.max_per_day,
            "dedupe_window_seconds": self.dedupe_window_seconds,
            "max_identical_targets_in_window": self.max_identical_targets_in_window,
            "quiet_hours": self.quiet_hours,
            "quiet_hours_exempt_self": self.quiet_hours_exempt_self,
            "circuit_breaker_threshold": self.circuit_breaker_threshold,
            "approval_mode": self.approval_mode,
            "reply_jitter_min_seconds": self.reply_jitter_min_seconds,
            "reply_jitter_max_seconds": self.reply_jitter_max_seconds,
        }


def compute_reply_jitter(
    policy: SendSafetyPolicy,
    body: str,
    rng: Optional[random.Random] = None,
) -> float:
    """Compute a bounded human-like delay in ``[reply_jitter_min_seconds, reply_jitter_max_seconds]``."""
    min_s = max(0.0, float(policy.reply_jitter_min_seconds))
    max_s = max(min_s, float(policy.reply_jitter_max_seconds))
    if max_s <= 0.0:
        return 0.0
    span = max_s - min_s
    if span <= 0.0:
        return min_s
    rand = rng if rng is not None else random
    length_cap = max(1, policy.max_body_length) if policy.max_body_length > 0 else 500
    len_factor = min(1.0, len((body or "").strip()) / float(length_cap))
    # Blend message length factor with uniform randomness, strictly within [min_s, max_s]
    delay = min_s + span * (0.3 * len_factor + 0.7 * rand.random())
    return max(min_s, min(max_s, delay))
