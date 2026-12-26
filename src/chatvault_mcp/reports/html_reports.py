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

"""Zero-dependency interactive HTML reports and deterministic style distillation."""
from __future__ import annotations

from collections import Counter, defaultdict
import datetime
import html
import json
import math
from pathlib import PurePosixPath
import re
import statistics
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from chatvault_mcp.db.favorites import FAV_TYPE_NAMES
from chatvault_mcp.reports.evidence import _parse_optional_bool

SESSION_GAP_SECONDS = 6 * 3600

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_DANGEROUS_SCHEME_RE = re.compile(r"^\s*(?:javascript|data|vbscript)\s*:", re.IGNORECASE)

_EN_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_'-]{1,}")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")
_UNICODE_EMOJI_RE = re.compile(
    r"[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U0001F1E6-\U0001F1FF]"
)
_WECHAT_STICKER_RE = re.compile(r"\[[\u4e00-\u9fffA-Za-z0-9_]{1,10}\]")

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?86[-\s]?)?1[3-9]\d{9}(?!\d)|(?<!\d)\+?\d{1,3}[-\s]\d{3,4}[-\s]\d{4}(?!\d)")
_LONG_DIGIT_RE = re.compile(r"(?<!\d)\d{11,}(?!\d)")
_WXID_RE = re.compile(r"\bwxid_[A-Za-z0-9_]{4,}\b", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s<>'\"`]+", re.IGNORECASE)

_EN_STOPWORDS = frozenset({
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "had",
    "her", "was", "one", "our", "out", "day", "get", "has", "him", "his",
    "how", "its", "may", "new", "now", "old", "see", "two", "way", "who",
    "did", "got", "let", "put", "say", "she", "too", "use", "with", "that",
    "this", "from", "they", "will", "have", "been", "what", "when", "make",
    "like", "time", "just", "know", "take", "into", "year", "your", "good",
    "some", "them", "than", "then", "look", "only", "come", "over", "also",
    "back", "work", "well", "even", "want", "give", "most", "very", "much",
    "here", "there", "where", "which", "about", "would", "could", "should",
    "yeah", "okay", "sure", "yes", "hey", "hello", "thanks", "thank",
})

_CJK_STOPCHARS = frozenset(
    "的了是在我有不人他她它们这那和也都很就吧吗呢啊呀哦哈啦嘛着过给被把让向从到对为与及或而"
)

_WEEKDAY_LABELS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_BASE_SELF_TOKENS = frozenset({"me", "self", "我", "owner"})
_SELF_WXIDS = frozenset({"wxid_self", "self"})


def _esc(value: Any) -> str:
    """Escape untrusted text for safe insertion into HTML bodies and attributes."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _safe_url(url: Any, *, allow_relative: bool = False) -> str:
    """Allow only http/https URLs (or safe relative paths when requested); block javascript:/data:."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", raw).strip()
    if not cleaned:
        return ""
    unescaped = _CONTROL_CHARS_RE.sub("", html.unescape(cleaned)).strip()
    if _DANGEROUS_SCHEME_RE.match(cleaned) or _DANGEROUS_SCHEME_RE.match(unescaped):
        return ""
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return ""
    scheme = (parts.scheme or "").lower()
    if scheme in ("http", "https") and parts.netloc:
        return cleaned
    if allow_relative and not scheme and not parts.netloc:
        if cleaned.startswith(("/", "//", "\\", "~")) or ":" in cleaned.split("/", 1)[0]:
            return ""
        posix_parts = PurePosixPath(cleaned).parts
        if ".." in posix_parts:
            return ""
        return cleaned
    return ""


def _sanitize_urls_in_obj(obj: Any) -> Any:
    """Recursively neutralize unsafe URL fields before embedding JSON into HTML."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in ("url", "href", "link") and isinstance(v, str):
                out[k] = _safe_url(v)
            else:
                out[k] = _sanitize_urls_in_obj(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [_sanitize_urls_in_obj(item) for item in obj]
    return obj


def _safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for inline <script> embedding without </script> breakout."""
    sanitized = _sanitize_urls_in_obj(data)
    raw = json.dumps(sanitized, ensure_ascii=False, default=str)
    escaped = (
        raw.replace("</", "<\\/")
        .replace("<!--", "\\u003c!--")
        .replace("\u0085", "\\u0085")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return re.sub(r"<(?=script\b)", r"\\u003c", escaped, flags=re.IGNORECASE)


def _safe_int(val: Any, default: int = 0) -> int:
    if type(val) is int:
        return val
    if val is None:
        return default
    if isinstance(val, bool):
        return int(val)
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def _is_text_msg_type(msg_type: Any) -> bool:
    if msg_type is None or msg_type == "":
        return True
    if type(msg_type) is int:
        return msg_type == 1
    if isinstance(msg_type, bool):
        return False
    if isinstance(msg_type, int):
        return msg_type == 1
    raw = str(msg_type).strip().lower()
    return raw in ("1", "text", "txt", "文本")


def _normalize_tags(raw_tags: Any, default: Optional[Sequence[str]] = None) -> List[str]:
    if raw_tags is None:
        return [str(t).strip() for t in (default or ()) if str(t).strip()]
    if isinstance(raw_tags, str):
        t = raw_tags.strip()
        return [t] if t else []
    if isinstance(raw_tags, Iterable) and not isinstance(raw_tags, (bytes, bytearray, dict)):
        return [str(t).strip() for t in raw_tags if str(t).strip()]
    return []


def _parse_ts(value: Any) -> int:
    if type(value) is int:
        return value // 1000 if value > 10_000_000_000 else value
    if value is None or value == "" or isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return 0
        try:
            ts = int(value)
        except (OverflowError, ValueError):
            return 0
        return ts // 1000 if ts > 10_000_000_000 else ts
    s = str(value).strip()
    if s.isdigit():
        ts = int(s)
        return ts // 1000 if ts > 10_000_000_000 else ts
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return int(dt.timestamp())
    except (ValueError, OverflowError):
        return 0


def _safe_dt_utc(ts: int) -> Optional[datetime.datetime]:
    if ts <= 0:
        return None
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _fmt_ts_utc(ts: int, fmt: str = "%Y-%m-%d %H:%M") -> str:
    if ts <= 0:
        return "—"
    dt = _safe_dt_utc(ts)
    if dt is None:
        return str(ts)
    return dt.strftime(fmt)


def _fmt_duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "—"
    sec = int(round(seconds))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        mins, rem = divmod(sec, 60)
        return f"{mins}m {rem}s" if rem else f"{mins}m"
    hours = sec / 3600.0
    return f"{hours:.1f}h"


def _extract_msg_text(msg: Dict[str, Any]) -> str:
    val = msg.get("content")
    if val is not None:
        return val if type(val) is str else str(val)
    val = msg.get("text")
    if val is not None:
        return val if type(val) is str else str(val)
    val = msg.get("body")
    if val is not None:
        return val if type(val) is str else str(val)
    return ""


def _msg_id_label(msg: Dict[str, Any], fallback_idx: int) -> str:
    raw_mid = msg.get("msg_id")
    if raw_mid is not None and str(raw_mid).strip() != "":
        return str(raw_mid).strip()
    sess = str(msg.get("session") or msg.get("chat") or msg.get("username") or "").strip()
    lid = msg.get("local_id")
    sid = msg.get("server_id")
    if sess and lid is not None:
        return f"{sess}:{lid}"
    if sid is not None and str(sid) not in ("", "0"):
        return str(sid)
    if lid is not None:
        return str(lid)
    return f"msg-{fallback_idx}"


def _is_self_message_with_tokens(
    msg: Dict[str, Any],
    self_tokens: frozenset[str],
    self_wxid_norm: str = "",
) -> bool:
    raw_flag = msg.get("is_sender")
    if raw_flag is not None:
        if type(raw_flag) is bool:
            return raw_flag
        if type(raw_flag) is int:
            return bool(raw_flag)
        parsed_flag = _parse_optional_bool(raw_flag)
        if parsed_flag is not None:
            return parsed_flag
    raw_wxid = msg.get("sender_wxid")
    if raw_wxid:
        wxid = str(raw_wxid).strip().casefold()
        if wxid:
            if self_wxid_norm:
                return wxid == self_wxid_norm
            if wxid in _SELF_WXIDS:
                return True
    for key in ("sender", "sender_name", "author"):
        raw_val = msg.get(key)
        if raw_val:
            val = str(raw_val).strip().casefold()
            if val:
                return val in self_tokens
    return msg.get("status") == 2


def _is_self_message(msg: Dict[str, Any], self_label: str = "Me", self_wxid: str = "") -> bool:
    label_norm = self_label.strip().casefold()
    self_tokens = _BASE_SELF_TOKENS if label_norm in _BASE_SELF_TOKENS else (_BASE_SELF_TOKENS | {label_norm})
    return _is_self_message_with_tokens(msg, self_tokens, self_wxid.strip().casefold())


def _render_kpi_strip(kpis: Sequence[Tuple[str, Any, str]]) -> str:
    cards: List[str] = []
    for label, val, sub in kpis:
        sub_html = f'<div class="kpi-sub">{_esc(sub)}</div>' if sub else ""
        cards.append(
            '<div class="kpi-card">'
            f'<div class="kpi-label">{_esc(label)}</div>'
            f'<div class="kpi-value">{_esc(val)}</div>'
            f"{sub_html}"
            "</div>"
        )
    return '<section class="kpi-strip">' + "".join(cards) + "</section>"


def _render_sparkline_svg(hourly_counts: Sequence[int], *, title: str = "Hourly Activity") -> str:
    counts = [max(0, _safe_int(c, 0)) for c in list(hourly_counts)[:24]]
    while len(counts) < 24:
        counts.append(0)
    max_val = max(counts) or 1
    width = 576
    height = 110
    pad_bottom = 22
    pad_top = 12
    plot_h = height - pad_bottom - pad_top
    bar_w = 18
    gap = 6

    bars: List[str] = []
    labels: List[str] = []
    for hr, cnt in enumerate(counts):
        x = 6 + hr * (bar_w + gap)
        bar_h = max(2, int(round((cnt / max_val) * plot_h))) if cnt > 0 else 2
        y = pad_top + plot_h - bar_h
        opacity = f"{0.25 + 0.75 * (cnt / max_val):.2f}" if cnt > 0 else "0.18"
        bars.append(
            f'<rect x="{x}" y="{y}" width="{bar_w}" height="{bar_h}" rx="3" '
            f'fill="var(--accent)" fill-opacity="{opacity}">'
            f"<title>{hr:02d}:00 — {cnt} messages</title></rect>"
        )
        if hr in (0, 6, 12, 18, 23):
            labels.append(
                f'<text x="{x + bar_w // 2}" y="{height - 5}" text-anchor="middle" '
                f'class="svg-label">{hr:02d}</text>'
            )
    return (
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" '
        f'aria-label="{_esc(title)}">'
        + "".join(bars)
        + "".join(labels)
        + "</svg>"
    )


def _render_monthly_bar_svg(
    monthly_counts: Sequence[Tuple[str, int]],
    *,
    title: str = "Monthly Activity",
) -> str:
    data = list(monthly_counts)[-12:]
    if not data:
        return '<div class="empty-note">No dated items for monthly chart.</div>'
    max_val = max(cnt for _, cnt in data) or 1
    slot_w = 56
    width = max(320, len(data) * slot_w + 24)
    height = 150
    pad_top = 20
    pad_bottom = 28
    plot_h = height - pad_top - pad_bottom
    bar_w = 30

    parts: List[str] = []
    for idx, (month, cnt) in enumerate(data):
        x = 16 + idx * slot_w
        bar_h = max(3, int(round((cnt / max_val) * plot_h))) if cnt > 0 else 2
        y = pad_top + plot_h - bar_h
        parts.append(
            f'<rect x="{x}" y="{y}" width="{bar_w}" height="{bar_h}" rx="4" fill="var(--accent)">'
            f"<title>{_esc(month)}: {cnt}</title></rect>"
        )
        parts.append(
            f'<text x="{x + bar_w // 2}" y="{y - 4}" text-anchor="middle" class="svg-label">{cnt}</text>'
        )
        short_m = month[2:] if len(month) == 7 and month[:2] == "20" else month
        parts.append(
            f'<text x="{x + bar_w // 2}" y="{height - 8}" text-anchor="middle" class="svg-label">{_esc(short_m)}</text>'
        )
    return (
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="{_esc(title)}">'
        + "".join(parts)
        + "</svg>"
    )


def _render_heatmap_svg(matrix: Sequence[Sequence[int]], *, title: str = "7x24 Activity Heatmap") -> str:
    max_val = max((cell for row in matrix for cell in row), default=0) or 1
    cell = 20
    gap = 4
    left_pad = 40
    top_pad = 22
    width = left_pad + 24 * (cell + gap) + 8
    height = top_pad + 7 * (cell + gap) + 12

    elems: List[str] = []
    for hr in range(24):
        if hr % 3 == 0:
            x = left_pad + hr * (cell + gap) + cell // 2
            elems.append(
                f'<text x="{x}" y="14" text-anchor="middle" class="svg-label">{hr:02d}</text>'
            )

    for dow in range(7):
        y = top_pad + dow * (cell + gap)
        elems.append(
            f'<text x="{left_pad - 8}" y="{y + 14}" text-anchor="end" class="svg-label">'
            f"{_WEEKDAY_LABELS[dow]}</text>"
        )
        row = matrix[dow] if dow < len(matrix) else [0] * 24
        for hr in range(24):
            cnt = int(row[hr]) if hr < len(row) else 0
            x = left_pad + hr * (cell + gap)
            if cnt == 0:
                fill = "var(--heatmap-empty)"
                opacity = "1"
            else:
                fill = "var(--accent)"
                opacity = f"{0.22 + 0.78 * (cnt / max_val):.2f}"
            elems.append(
                f'<rect x="{x}" y="{y}" width="{cell}" height="{cell}" rx="4" '
                f'fill="{fill}" fill-opacity="{opacity}">'
                f"<title>{_WEEKDAY_LABELS[dow]} {hr:02d}:00 — {cnt} messages</title></rect>"
            )

    return (
        f'<svg viewBox="0 0 {width} {height}" class="chart-svg" role="img" aria-label="{_esc(title)}">'
        + "".join(elems)
        + "</svg>"
    )


_BASE_CSS = """
:root {
  --bg: #f6f7f9;
  --surface: #ffffff;
  --surface-alt: #f0f2f5;
  --text: #181a1f;
  --muted: #5e6673;
  --border: #dfe3ea;
  --accent: #07c160;
  --accent-soft: rgba(7, 193, 96, 0.12);
  --warn: #d97706;
  --warn-soft: rgba(217, 119, 6, 0.14);
  --heatmap-empty: #ebedf0;
  --bubble-self: #95ec69;
  --bubble-self-text: #111827;
  --bubble-other: #ffffff;
}
[data-theme="dark"] {
  --bg: #0f1216;
  --surface: #171b22;
  --surface-alt: #1f252e;
  --text: #eceff4;
  --muted: #9aa4b2;
  --border: #2c3440;
  --accent: #18d471;
  --accent-soft: rgba(24, 212, 113, 0.16);
  --warn: #f59e0b;
  --warn-soft: rgba(245, 158, 11, 0.18);
  --heatmap-empty: #242b35;
  --bubble-self: #205c38;
  --bubble-self-text: #f3f4f6;
  --bubble-other: #1e242d;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}
.container { max-width: 1080px; margin: 0 auto; padding: 24px 18px 48px; }
.topbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 12px; margin-bottom: 18px;
}
.title-block h1 { margin: 0; font-size: 1.55rem; font-weight: 700; }
.subtitle { color: var(--muted); font-size: 0.9rem; margin-top: 2px; }
.controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.search-input {
  padding: 8px 12px; border-radius: 8px; border: 1px solid var(--border);
  background: var(--surface); color: var(--text); min-width: 220px; font-size: 0.92rem;
}
.btn, .pill {
  border: 1px solid var(--border); background: var(--surface); color: var(--text);
  border-radius: 999px; padding: 6px 13px; font-size: 0.84rem; cursor: pointer;
  transition: background 0.15s, border-color 0.15s;
}
.btn:hover, .pill:hover { border-color: var(--accent); }
.pill.active {
  background: var(--accent-soft); border-color: var(--accent); color: var(--accent); font-weight: 600;
}
.kpi-strip {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px; margin-bottom: 18px;
}
.kpi-card, .panel {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px;
}
.kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.kpi-value { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }
.kpi-sub { font-size: 0.8rem; color: var(--muted); margin-top: 2px; }
.panel { margin-bottom: 16px; }
.panel h2 { margin: 0 0 10px; font-size: 1.05rem; }
.filter-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; align-items: center; }
.filter-label { font-size: 0.8rem; color: var(--muted); margin-right: 4px; }
.card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 12px; }
.item-card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 14px 16px; display: flex; flex-direction: column; gap: 8px;
}
.item-head { display: flex; justify-content: space-between; gap: 8px; align-items: flex-start; }
.item-title { font-weight: 600; font-size: 1rem; word-break: break-word; }
.badge {
  display: inline-block; font-size: 0.74rem; padding: 2px 8px; border-radius: 999px;
  background: var(--surface-alt); color: var(--muted); border: 1px solid var(--border); white-space: nowrap;
}
.badge.accent { background: var(--accent-soft); color: var(--accent); border-color: transparent; }
.badge.warn { background: var(--warn-soft); color: var(--warn); border-color: transparent; }
.meta { font-size: 0.82rem; color: var(--muted); display: flex; flex-wrap: wrap; gap: 8px; }
.tag-list { display: flex; flex-wrap: wrap; gap: 5px; }
.tag { font-size: 0.75rem; padding: 2px 8px; border-radius: 6px; background: var(--surface-alt); color: var(--muted); }
a { color: var(--accent); text-decoration: none; word-break: break-all; }
a:hover { text-decoration: underline; }
details.cite-box {
  border-top: 1px dashed var(--border); padding-top: 8px; margin-top: 4px; font-size: 0.86rem;
}
details.cite-box summary { cursor: pointer; color: var(--muted); font-weight: 500; }
blockquote.quote {
  margin: 8px 0 4px; padding: 8px 10px; border-left: 3px solid var(--accent);
  background: var(--surface-alt); border-radius: 0 8px 8px 0; font-size: 0.86rem;
  white-space: pre-wrap; word-break: break-word;
}
.chart-svg { width: 100%; height: auto; display: block; }
.svg-label { fill: var(--muted); font-size: 10px; }
.empty-note { color: var(--muted); font-size: 0.9rem; padding: 12px 0; }
.hidden { display: none !important; }
"""

_INTERACTIVE_JS = """
(function() {
  var root = document.documentElement;
  var btn = document.getElementById("theme-toggle");
  try {
    var saved = localStorage.getItem("chatvault_mcp_theme");
    if (saved === "dark" || saved === "light") {
      root.setAttribute("data-theme", saved);
    }
  } catch (e) {}
  if (btn) {
    btn.addEventListener("click", function() {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("chatvault_mcp_theme", next); } catch (e) {}
    });
  }

  var activeFilters = {};
  var searchEl = document.getElementById("search-input");
  var items = Array.prototype.slice.call(document.querySelectorAll(".filterable-item"));

  function matchesSearch(el, q) {
    var meta = (el.getAttribute("data-search") || "").toLowerCase();
    if (meta.indexOf(q) !== -1) return true;
    var fields = el.querySelectorAll("[data-search-field]");
    if (fields.length > 0) {
      for (var i = 0; i < fields.length; i++) {
        if ((fields[i].textContent || "").toLowerCase().indexOf(q) !== -1) return true;
      }
      return false;
    }
    return !meta && (el.textContent || "").toLowerCase().indexOf(q) !== -1;
  }

  function applyFilters() {
    var q = searchEl ? searchEl.value.trim().toLowerCase() : "";
    items.forEach(function(el) {
      var visible = true;
      if (q && !matchesSearch(el, q)) {
        visible = false;
      }
      if (visible) {
        Object.keys(activeFilters).forEach(function(group) {
          var want = activeFilters[group];
          if (!want || want === "all") return;
          var attr = (el.getAttribute("data-" + group) || "").toLowerCase();
          if (group === "tag" || group === "tags") {
            var parts = attr.split("|").filter(Boolean);
            if (parts.indexOf(want) === -1) visible = false;
          } else if (attr !== want) {
            visible = false;
          }
        });
      }
      if (visible) el.classList.remove("hidden");
      else el.classList.add("hidden");
    });
  }

  var searchTimer = null;
  if (searchEl) {
    searchEl.addEventListener("input", function() {
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(function() {
        searchTimer = null;
        applyFilters();
      }, 150);
    });
  }

  var filterBtns = Array.prototype.slice.call(document.querySelectorAll("[data-filter-group]"));
  filterBtns.forEach(function(pill) {
    pill.addEventListener("click", function() {
      var grp = pill.getAttribute("data-filter-group");
      var val = (pill.getAttribute("data-filter-val") || "all").toLowerCase();
      activeFilters[grp] = val;
      filterBtns.forEach(function(other) {
        if (other.getAttribute("data-filter-group") === grp) {
          other.classList.toggle("active", other === pill);
        }
      });
      applyFilters();
    });
  });
"""

_STEERING_CSS = """
.container { min-height: 100vh; min-height: 100dvh; display: flex; flex-direction: column; padding-bottom: 0; }
.container > .panel { flex: 1; }
#steering {
  position: sticky; bottom: 0; padding: 12px 0 max(14px, env(safe-area-inset-bottom));
  background: var(--bg); border-top: 1px solid var(--border); font-size: .82rem; color: var(--muted);
}
#steering label { font-size: .94rem; font-weight: 600; color: var(--text); }
.steering-meta, .steering-row { display: flex; gap: 4px 12px; align-items: center; justify-content: space-between; }
.steering-meta { flex-wrap: wrap; }
#steering-status::before {
  content: ""; display: inline-block; width: 7px; height: 7px; margin-right: 6px;
  border-radius: 50%; background: currentColor; vertical-align: .08em;
}
#steering-status:is([data-status=ready], [data-status=accepted])::before { background: var(--accent); }
#steering-status:is([data-status=unknown], [data-status=failed], [data-status=offline])::before {
  background: var(--warn);
}
.steering-row {
  background: var(--surface); border-radius: 16px; border: 1px solid var(--border);
  margin: 8px 0; padding: 6px 6px 6px 14px;
}
.steering-row:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
#steering-input { flex: 1; min-width: 0; background: transparent; color: var(--text); font: inherit;
  font-size: 1rem; border: 0; outline: 0; padding: 6px 0; }
#steering-input::placeholder { color: var(--muted); }
#steering-send { min-height: 40px; border-radius: 11px; padding: 0 18px; font-weight: 600; }
#steering-send:enabled { background: var(--accent); border-color: transparent; color: #081e11; }
#steering-send:disabled { background: var(--surface-alt); color: var(--muted); cursor: default; }
#steering-count { font-variant-numeric: tabular-nums; }
#steering-count.over, #steering-error:not(:empty) { background: var(--warn-soft); color: var(--text); }
@media (max-width: 540px) {
  .container { padding-inline: 12px; }
  .controls { width: 100%; }
  .search-input { flex: 1; min-width: 0; }
}
"""

_STEERING_LABELS = {
    "inactive": ("Waiting for live audio", "等待通话接通"),
    "ready": ("Ready", "可以发送"),
    "queued": ("Queued", "已排队"),
    "sending": ("Sending", "发送中"),
    "sent": ("Sent · Awaiting confirmation", "已发送，等待确认"),
    "accepted": ("The service accepted your direction. The assistant may not say it aloud.", "服务已接收指示，助理不一定会说出这段话。"),
    "failed": ("Delivery failed", "发送失败"),
    "unknown": ("Delivery unconfirmed", "未能确认是否送达"),
    "paused": ("Paused", "已暂停"),
    "ended": ("Call ended", "通话已结束"),
}


def _steering_html(status: str, chinese: bool) -> str:
    label = ("Guide the assistant", "指导 AI 助理")[chinese]
    hint = ("What should the assistant do next?", "希望助理接下来怎么回应？")[chinese]
    notice = ("The caller may hear your direction. Up to 120 characters.",
              "来电人可能听到你的指示。最多 120 个字符。")[chinese]
    send = ("Send", "发送")[chinese]
    offline = ("Disconnected", "连接已断开")[chinese]
    invalid = ("Use one line of up to 120 printable characters.", "请输入一行可显示的文字，最多 120 个字符。")[chinese]
    busy = ("Unavailable · Direction not sent", "暂时无法发送，指示未送出")[chinese]
    disabled = "" if status in ("ready", "accepted", "failed", "unknown") else " disabled"
    return (
        f'<footer id="steering" data-offline="{offline}" data-invalid="{invalid}" data-busy="{busy}" '
        f'data-queued="{_STEERING_LABELS["queued"][chinese]}" data-unknown="{_STEERING_LABELS["unknown"][chinese]}">'
        '<div class="steering-meta">'
        f'<label for="steering-input">{label}</label>'
        f'<span role="status" id="steering-status" data-status="{status}">{_STEERING_LABELS[status][chinese]}</span>'
        '</div><div class="steering-row">'
        f'<input id="steering-input" type="text" autocomplete="off" spellcheck="false" autocorrect="off" '
        f'aria-describedby="steering-notice steering-count steering-error" placeholder="{hint}"{disabled}>'
        f'<button id="steering-send" class="btn" type="button" disabled>{send}</button></div>'
        f'<div class="steering-meta"><span id="steering-notice">{notice}</span>'
        '<span id="steering-count">0/120</span></div><div id="steering-error" role="alert"></div></footer>'
    )


_STEERING_JS = """
  const labels = document.getElementById("steering").dataset;
  const input = document.getElementById("steering-input");
  const send = document.getElementById("steering-send");
  const status = document.getElementById("steering-status");
  const count = document.getElementById("steering-count");
  const error = document.getElementById("steering-error");
  let composing = false;
  let posting = false;

  function validate() {
    const length = Array.from(input.value).length;
    count.textContent = length + "/120";
    count.classList.toggle("over", length > 120);
    send.disabled = posting || composing || input.disabled || !input.value.trim() || length > 120;
  }
  function showStatus(state, message, disabled) {
    if (status.dataset.status !== state) {
      status.dataset.status = state;
      status.textContent = message;
    }
    if (state === "ended") {
      input.value = "";
      error.textContent = "";
    }
    if (input.disabled !== disabled) input.disabled = disabled;
    validate();
  }
  updateStatus = function(page) {
    const next = page && page.getElementById("steering-status");
    if (!next) showStatus("offline", labels.offline, true);
    else if (!posting || next.dataset.status === "ended") {
      showStatus(next.dataset.status, next.textContent, page.getElementById("steering-input").disabled);
    }
  };

  async function submit() {
    if (send.disabled || posting || composing) return;
    posting = true;
    input.disabled = send.disabled = true;
    error.textContent = "";
    try {
      const response = await fetch(location.href, {
        method: "POST", mode: "same-origin", redirect: "error", cache: "no-store",
        // Send the Origin header without including the private viewer path in the referrer.
        referrerPolicy: "origin", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({text: input.value}),
        signal: AbortSignal.timeout(3500)
      });
      if (status.dataset.status === "ended") return;
      if (response.status === 202) {
        input.value = "";
        showStatus("queued", labels.queued, true);
      } else {
        error.textContent = response.status === 400 ? labels.invalid :
          response.status >= 500 ? labels.unknown : labels.busy;
      }
    } catch (_) {
      if (status.dataset.status !== "ended") {
        showStatus("offline", labels.offline, true);
        error.textContent = labels.unknown;
      }
    } finally {
      posting = false;
      generation++;
    }
  }
  input.addEventListener("input", () => { error.textContent = ""; validate(); });
  input.addEventListener("compositionstart", () => { composing = true; validate(); });
  input.addEventListener("compositionend", () => { composing = false; validate(); });
  input.addEventListener("keydown", event => {
    if (event.key === "Enter" && !event.isComposing && event.keyCode !== 229 && !event.repeat) {
      event.preventDefault();
      submit();
    }
  });
  send.addEventListener("click", submit);
  window.addEventListener("pagehide", () => { input.value = ""; validate(); });
  validate();
"""

_REFRESH_JS = """
  let updateStatus = null;
  let generation = 0;
  async function refresh() {
    const current = generation;
    try {
      const response = await fetch(location.href, {
        cache: "no-store", mode: "same-origin", redirect: "error", signal: updateStatus ? AbortSignal.timeout(3500) : undefined
      });
      if (!response.ok) throw new Error();
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      const scroll = document.scrollingElement;
      const follow = scroll.scrollHeight - scroll.scrollTop - innerHeight < 120;
      for (const selector of ["title", "h1", ".subtitle"]) {
        document.querySelector(selector).textContent = page.querySelector(selector).textContent;
      }
      const stream = document.querySelector(".chat-stream");
      stream.replaceChildren(...page.querySelector(".chat-stream").childNodes);
      items = Array.from(stream.querySelectorAll(".filterable-item"));
      applyFilters();
      if (follow) scroll.scrollTop = scroll.scrollHeight;
      const ended = response.headers.get("X-Call-Ended") === "1";
      if (updateStatus && (ended || current === generation)) updateStatus(page);
      if (ended) return;
    } catch (_) {
      if (updateStatus && current === generation) updateStatus(null);
    }
    setTimeout(refresh, 500);
  }
  setTimeout(refresh, 500);
"""


def _wrap_html_document(
    *,
    title: str,
    subtitle: str,
    body_html: str,
    embedded_json_id: str,
    embedded_data: Any,
    extra_css: str = "",
    show_search: bool = True,
    chinese: bool = False,
    refresh: bool = False,
    steering_status: str | None = None,
) -> str:
    placeholder = "搜索消息、姓名、标签…" if chinese else "Search messages, names, tags..."
    search_label = "搜索报告" if chinese else "Search report"
    theme = "切换主题" if chinese else "Toggle Theme"
    lang = "zh-CN" if chinese else "en"
    script = _INTERACTIVE_JS + (_REFRESH_JS if refresh else "")
    if steering_status is not None:
        extra_css += _STEERING_CSS
        body_html += _steering_html(steering_status, chinese)
        if refresh:
            script += _STEERING_JS
    script += "})();\n"
    search_html = (
        '<input type="search" id="search-input" class="search-input" '
        f'placeholder="{placeholder}" aria-label="{search_label}" />'
        if show_search
        else ""
    )
    return (
        "<!DOCTYPE html>\n"
        f'<html lang="{lang}" data-theme="light">\n'
        "<head>\n"
        '<meta charset="utf-8" />\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        f"<title>{_esc(title)}</title>\n"
        f"<style>{_BASE_CSS}{extra_css}</style>\n"
        "</head>\n"
        "<body>\n"
        '<div class="container">\n'
        '<header class="topbar">\n'
        '<div class="title-block">\n'
        f"<h1>{_esc(title)}</h1>\n"
        f'<div class="subtitle">{_esc(subtitle)}</div>\n'
        "</div>\n"
        '<div class="controls">\n'
        f"{search_html}\n"
        f'<button type="button" id="theme-toggle" class="btn">{theme}</button>\n'
        "</div>\n"
        "</header>\n"
        f"{body_html}\n"
        "</div>\n"
        f'<script type="application/json" id="{_esc(embedded_json_id)}">'
        f"{_safe_json_for_script(embedded_data)}</script>\n"
        f"<script>{script}</script>\n"
        "</body>\n"
        "</html>\n"
    )


def _render_citations_details(citations: Sequence[Dict[str, Any]], label: str = "Verbatim Evidence") -> str:
    valid_cits = [c for c in citations if isinstance(c, dict)]
    if not valid_cits:
        return ""
    blocks: List[str] = []
    for cit in valid_cits:
        speaker = cit.get("speaker") or cit.get("sender") or "Unknown"
        raw_mid = cit.get("msg_id")
        if raw_mid is None or str(raw_mid).strip() == "":
            raw_mid = cit.get("server_id")
        if raw_mid is None or str(raw_mid).strip() == "":
            raw_mid = cit.get("local_id")
        msg_id = str(raw_mid).strip() if raw_mid is not None else ""
        quote = cit.get("quote") or cit.get("text") or cit.get("content") or ""
        ts_str = cit.get("time") or ""
        id_badge = f' <span class="badge">#{_esc(msg_id)}</span>' if msg_id != "" else ""
        ts_badge = f' <span class="badge">{_esc(ts_str)}</span>' if ts_str else ""
        blocks.append(
            '<blockquote class="quote">'
            f"<div><strong>{_esc(speaker)}</strong>{id_badge}{ts_badge}</div>"
            f"<div>{_esc(quote)}</div>"
            "</blockquote>"
        )
    return (
        f'<details class="cite-box"><summary>{_esc(label)} ({len(valid_cits)})</summary>'
        + "".join(blocks)
        + "</details>"
    )


def _normalize_hourly_counts(digest_data: Dict[str, Any]) -> List[int]:
    raw = (
        digest_data.get("hourly_counts")
        or digest_data.get("hourly_activity")
        or digest_data.get("activity_by_hour")
    )
    counts = [0] * 24
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for hr, val in enumerate(raw[:24]):
            try:
                counts[hr] = max(0, int(val))
            except (TypeError, ValueError):
                pass
        return counts
    if isinstance(raw, dict):
        for k, val in raw.items():
            try:
                hr = int(k)
                if 0 <= hr < 24:
                    counts[hr] = max(0, int(val))
            except (TypeError, ValueError):
                pass
        return counts
    for sess in digest_data.get("sessions") or digest_data.get("chats") or []:
        if not isinstance(sess, dict):
            continue
        for cit in sess.get("citations") or sess.get("quotes") or []:
            if isinstance(cit, dict):
                ts = _parse_ts(cit.get("create_time") or cit.get("ts") or cit.get("time"))
                dt = _safe_dt_utc(ts)
                if dt is not None:
                    counts[dt.hour] += 1
    return counts


def _normalize_open_loops(digest_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw = digest_data.get("open_loops")
    if raw is None:
        raw = digest_data.get("unreplied") or []
    loops: List[Dict[str, Any]] = []
    if isinstance(raw, dict):
        for q in raw.get("unanswered_questions") or []:
            if isinstance(q, dict):
                item = dict(q)
                item.setdefault("kind", "unanswered_question")
                loops.append(item)
        for c in raw.get("commitments") or []:
            if isinstance(c, dict):
                item = dict(c)
                item.setdefault("kind", c.get("matched_cue") or "commitment")
                loops.append(item)
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for item in raw:
            if isinstance(item, dict):
                loops.append(dict(item))
    return loops


def render_daily_digest_html(digest_data: Dict[str, Any]) -> str:
    """Render a zero-dependency interactive daily digest HTML report."""
    data = digest_data if isinstance(digest_data, dict) else {}
    title = str(data.get("title") or data.get("headline") or "WeChat Daily Digest")
    date_label = str(data.get("date") or _fmt_ts_utc(_parse_ts(data.get("generated_at")), "%Y-%m-%d"))
    overview = str(data.get("summary") or data.get("overview") or "").strip()

    raw_sessions = (
        data.get("sessions")
        or data.get("chats")
        or data.get("conversations")
        or data.get("topics")
        or []
    )
    sessions = [dict(s) for s in raw_sessions if isinstance(s, dict)]
    open_loops = _normalize_open_loops(data)
    claims = [c for c in (data.get("claims") or data.get("verified_claims") or []) if isinstance(c, dict)]

    group_count = 0
    dm_count = 0
    msg_sum = 0
    for s in sessions:
        uname = str(s.get("username") or s.get("session") or s.get("chat") or "")
        is_grp = bool(s.get("is_group")) or "@chatroom" in uname or str(s.get("chat_type") or "").lower() == "group"
        s["_chat_kind"] = "group" if is_grp else "dm"
        if is_grp:
            group_count += 1
        else:
            dm_count += 1
        msg_sum += _safe_int(s.get("message_count") or s.get("count"), 0)

    stats = data.get("stats") or data.get("kpis") or data.get("metrics") or {}
    if not isinstance(stats, dict):
        stats = {}
    total_messages = (
        _safe_int(stats["total_messages"], msg_sum)
        if stats.get("total_messages") is not None
        else msg_sum
    )
    active_chats = (
        _safe_int(stats["active_chats"], len(sessions))
        if stats.get("active_chats") is not None
        else len(sessions)
    )
    unreplied_raw = (
        stats.get("unreplied_count")
        if stats.get("unreplied_count") is not None
        else stats.get("open_loops_count")
    )
    unreplied_count = (
        _safe_int(unreplied_raw, len(open_loops))
        if unreplied_raw is not None
        else len(open_loops)
    )

    kpis = [
        ("Messages", total_messages, f"Date: {date_label}" if date_label and date_label != "—" else ""),
        ("Active Chats", active_chats, f"{group_count} groups · {dm_count} DMs"),
        ("Open Loops", unreplied_count, "Unreplied / follow-ups"),
        ("Verified Claims", len(claims), "Evidence-checked"),
    ]

    hourly_counts = _normalize_hourly_counts(data)
    spark_panel = (
        '<section class="panel">'
        "<h2>Hourly Activity (UTC)</h2>"
        f"{_render_sparkline_svg(hourly_counts)}"
        "</section>"
    )

    overview_html = (
        f'<section class="panel"><h2>Overview</h2><p>{_esc(overview)}</p></section>'
        if overview
        else ""
    )

    tabs_html = (
        '<div class="filter-row">'
        '<span class="filter-label">Chat Scope:</span>'
        '<button type="button" class="pill active" data-filter-group="chat" data-filter-val="all">All</button>'
        '<button type="button" class="pill" data-filter-group="chat" data-filter-val="group">Groups</button>'
        '<button type="button" class="pill" data-filter-group="chat" data-filter-val="dm">DMs</button>'
        "</div>"
    )

    loop_cards: List[str] = []
    for lp in open_loops:
        speaker = lp.get("speaker") or lp.get("sender") or "Unknown"
        chat_name = lp.get("chat_name") or lp.get("session") or lp.get("chat") or ""
        kind = lp.get("kind") or lp.get("direction") or "open_loop"
        text = lp.get("text") or lp.get("content") or lp.get("question") or ""
        ts_val = lp.get("time") or _fmt_ts_utc(_parse_ts(lp.get("create_time") or lp.get("ts")))
        uname = str(lp.get("session") or lp.get("chat") or "")
        chat_kind = "group" if (lp.get("is_group") or "@chatroom" in uname) else "dm"

        cits = lp.get("citations") or []
        if not cits and (lp.get("quote") or text):
            lp_mid = lp.get("msg_id")
            cits = [
                {
                    "speaker": speaker,
                    "msg_id": lp_mid if lp_mid is not None else "",
                    "quote": lp.get("quote") or text,
                    "time": ts_val,
                }
            ]
        search_blob = " ".join(
            [str(speaker), str(chat_name), str(kind), str(text)]
            + [str(c.get("quote") or "") for c in cits if isinstance(c, dict)]
        ).lower()
        loop_cards.append(
            f'<article class="item-card filterable-item" data-chat="{_esc(chat_kind)}" data-search="{_esc(search_blob)}">'
            '<div class="item-head">'
            f'<div class="item-title">{_esc(chat_name or speaker)}</div>'
            f'<span class="badge warn">{_esc(kind)}</span>'
            "</div>"
            f'<div class="meta"><span>Speaker: {_esc(speaker)}</span><span>{_esc(ts_val)}</span></div>'
            f"<div>{_esc(text)}</div>"
            f"{_render_citations_details(cits, 'Source Quote')}"
            "</article>"
        )

    loops_section = (
        '<section class="panel">'
        f"<h2>Unreplied &amp; Open Loops ({len(loop_cards)})</h2>"
        + (f'<div class="card-grid">{"".join(loop_cards)}</div>' if loop_cards else '<div class="empty-note">No open loops detected.</div>')
        + "</section>"
    )

    sess_cards: List[str] = []
    for s in sessions:
        name = s.get("display_name") or s.get("name") or s.get("title") or s.get("session") or "Chat"
        chat_kind = s["_chat_kind"]
        cnt = _safe_int(s.get("message_count") or s.get("count"), 0)
        summary = s.get("summary") or ""
        raw_bullets = s.get("highlights") or s.get("bullets") or s.get("key_points")
        if isinstance(raw_bullets, str):
            bullets = [raw_bullets.strip()] if raw_bullets.strip() else []
        elif isinstance(raw_bullets, Sequence) and not isinstance(raw_bullets, (bytes, bytearray)):
            bullets = [str(b) for b in raw_bullets if b is not None and str(b).strip()]
        else:
            bullets = []
        cits = s.get("citations") or s.get("quotes") or s.get("evidence") or []
        safe_href = _safe_url(s.get("url"))

        bullet_html = ""
        if bullets:
            lis = "".join(f"<li>{_esc(b)}</li>" for b in bullets)
            bullet_html = f"<ul>{lis}</ul>"

        link_html = (
            f'<div><a href="{_esc(safe_href)}" target="_blank" rel="noopener noreferrer">{_esc(safe_href)}</a></div>'
            if safe_href
            else ""
        )
        search_blob = " ".join(
            [str(name), str(summary)]
            + bullets
            + [str(c.get("quote") or "") for c in cits if isinstance(c, dict)]
        ).lower()
        sess_cards.append(
            f'<article class="item-card filterable-item" data-chat="{_esc(chat_kind)}" data-search="{_esc(search_blob)}">'
            '<div class="item-head">'
            f'<div class="item-title">{_esc(name)}</div>'
            f'<span class="badge {"accent" if chat_kind == "dm" else ""}">{_esc(chat_kind.upper())} · {cnt}</span>'
            "</div>"
            f"<div>{_esc(summary)}</div>"
            f"{bullet_html}{link_html}"
            f"{_render_citations_details(cits, 'Verbatim Citations')}"
            "</article>"
        )

    sessions_section = (
        '<section class="panel">'
        f"<h2>Conversation Highlights ({len(sess_cards)})</h2>"
        + (f'<div class="card-grid">{"".join(sess_cards)}</div>' if sess_cards else '<div class="empty-note">No conversations in digest.</div>')
        + "</section>"
    )

    claims_section = ""
    if claims:
        claim_cards: List[str] = []
        for cl in claims:
            cl_text = cl.get("claim") or ""
            cits = cl.get("citations") or []
            search_blob = (str(cl_text) + " " + " ".join(str(c.get("quote") or "") for c in cits if isinstance(c, dict))).lower()
            claim_cards.append(
                f'<article class="item-card filterable-item" data-chat="all" data-search="{_esc(search_blob)}">'
                f'<div class="item-title">{_esc(cl_text)}</div>'
                f"{_render_citations_details(cits, 'Verified Citations')}"
                "</article>"
            )
        claims_section = (
            '<section class="panel">'
            f"<h2>Cited Claims ({len(claim_cards)})</h2>"
            f'<div class="card-grid">{"".join(claim_cards)}</div>'
            "</section>"
        )

    body = _render_kpi_strip(kpis) + overview_html + spark_panel + tabs_html + loops_section + sessions_section + claims_section
    subtitle = f"Daily Digest · {date_label}" if date_label and date_label != "—" else "Offline Daily Digest"
    return _wrap_html_document(
        title=title,
        subtitle=subtitle,
        body_html=body,
        embedded_json_id="digest-data",
        embedded_data=data,
    )


def _fav_type_label(item: Dict[str, Any]) -> str:
    if item.get("type_name"):
        return str(item["type_name"]).strip()
    raw_type = item.get("type")
    if isinstance(raw_type, int) or (isinstance(raw_type, str) and raw_type.strip().isdigit()):
        return FAV_TYPE_NAMES.get(_safe_int(raw_type), f"type_{raw_type}")
    return str(raw_type or "other").strip()


def render_favorites_html(items: Sequence[Dict[str, Any]], *, title: str = "WeChat Favorites") -> str:
    """Render a zero-dependency interactive HTML viewer for WeChat Favorites."""
    clean_items = [dict(it) for it in items if isinstance(it, dict)]
    type_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    tag_counts: Counter[str] = Counter()
    monthly_counts: Counter[str] = Counter()
    starred_count = 0

    for it in clean_items:
        tname = _fav_type_label(it)
        type_counts[tname] += 1
        src = str(it.get("source") or "").strip()
        if src:
            source_counts[src] += 1
        if it.get("starred"):
            starred_count += 1
        for tg_str in _normalize_tags(it.get("tags")):
            tag_counts[tg_str] += 1
        ts = _parse_ts(it.get("update_time") or it.get("create_time") or it.get("ts"))
        dt = _safe_dt_utc(ts)
        if dt is not None:
            monthly_counts[dt.strftime("%Y-%m")] += 1

    kpis = [
        ("Total Favorites", len(clean_items), "Indexed items"),
        ("Starred", starred_count, "Marked important"),
        ("Categories", len(type_counts), "Item types"),
        ("Tags", len(tag_counts), "Unique tags"),
    ]

    chart_html = (
        '<section class="panel">'
        "<h2>Monthly Saved Volume (UTC)</h2>"
        f"{_render_monthly_bar_svg(sorted(monthly_counts.items()))}"
        "</section>"
    )

    type_pills = [
        '<button type="button" class="pill active" data-filter-group="type" data-filter-val="all">'
        f"All ({len(clean_items)})</button>"
    ]
    for tname, cnt in type_counts.most_common(10):
        type_pills.append(
            f'<button type="button" class="pill" data-filter-group="type" '
            f'data-filter-val="{_esc(tname.lower())}">{_esc(tname)} ({cnt})</button>'
        )

    source_row = ""
    if source_counts:
        src_pills = [
            '<button type="button" class="pill active" data-filter-group="source" data-filter-val="all">All Sources</button>'
        ]
        for src, cnt in source_counts.most_common(10):
            src_pills.append(
                f'<button type="button" class="pill" data-filter-group="source" '
                f'data-filter-val="{_esc(src.lower())}">{_esc(src)} ({cnt})</button>'
            )
        source_row = '<div class="filter-row"><span class="filter-label">Source:</span>' + "".join(src_pills) + "</div>"

    tag_row = ""
    if tag_counts:
        t_pills = [
            '<button type="button" class="pill active" data-filter-group="tag" data-filter-val="all">All Tags</button>'
        ]
        for tg, cnt in tag_counts.most_common(15):
            t_pills.append(
                f'<button type="button" class="pill" data-filter-group="tag" '
                f'data-filter-val="{_esc(tg.lower())}">#{_esc(tg)} ({cnt})</button>'
            )
        tag_row = '<div class="filter-row"><span class="filter-label">Tags:</span>' + "".join(t_pills) + "</div>"

    filters_html = (
        '<div class="filter-row"><span class="filter-label">Type:</span>' + "".join(type_pills) + "</div>"
        + source_row
        + tag_row
    )

    cards: List[str] = []
    for it in clean_items:
        it_title = str(it.get("title") or _fav_type_label(it) or "Untitled")
        desc = str(it.get("description") or "")
        tname = _fav_type_label(it)
        src = str(it.get("source") or "").strip()
        from_name = str(it.get("from_name") or it.get("from_user") or "").strip()
        tags = _normalize_tags(it.get("tags"))
        ts = _parse_ts(it.get("update_time") or it.get("create_time") or it.get("ts"))
        date_str = _fmt_ts_utc(ts, "%Y-%m-%d %H:%M")
        raw_url = it.get("url") or ""
        safe_href = _safe_url(raw_url)

        link_html = ""
        if safe_href:
            link_html = (
                f'<div><a href="{_esc(safe_href)}" target="_blank" '
                f'rel="noopener noreferrer">{_esc(safe_href)}</a></div>'
            )
        elif str(raw_url).strip():
            link_html = '<div class="meta"><span>[Unsafe URL blocked]</span></div>'

        star_badge = '<span class="badge accent">Starred</span>' if it.get("starred") else ""
        tag_badges = "".join(f'<span class="tag">#{_esc(tg)}</span>' for tg in tags)
        meta_parts = [p for p in (date_str if date_str != "—" else "", f"From: {from_name}" if from_name else "", f"Source: {src}" if src else "") if p]
        meta_html = "".join(f"<span>{_esc(m)}</span>" for m in meta_parts)

        search_blob = " ".join([it_title, desc, tname, src, from_name, " ".join(tags), safe_href]).lower()
        tags_attr = "|".join(tg.lower() for tg in tags)

        cards.append(
            f'<article class="item-card filterable-item" '
            f'data-type="{_esc(tname.lower())}" '
            f'data-source="{_esc(src.lower())}" '
            f'data-tag="{_esc(tags_attr)}" '
            f'data-search="{_esc(search_blob)}">'
            '<div class="item-head">'
            f'<div class="item-title">{_esc(it_title)}</div>'
            f'<div>{star_badge} <span class="badge">{_esc(tname)}</span></div>'
            "</div>"
            f'<div class="meta">{meta_html}</div>'
            + (f"<div>{_esc(desc)}</div>" if desc else "")
            + link_html
            + (f'<div class="tag-list">{tag_badges}</div>' if tag_badges else "")
            + "</article>"
        )

    grid_html = (
        '<section class="panel">'
        f"<h2>Saved Items ({len(cards)})</h2>"
        + (f'<div class="card-grid">{"".join(cards)}</div>' if cards else '<div class="empty-note">No favorites found.</div>')
        + "</section>"
    )

    body = _render_kpi_strip(kpis) + chart_html + filters_html + grid_html
    return _wrap_html_document(
        title=title,
        subtitle=f"{len(clean_items)} saved WeChat favorites",
        body_html=body,
        embedded_json_id="favorites-data",
        embedded_data={"title": title, "items": clean_items},
    )


def _accumulate_terms(text: str, counts: defaultdict[str, int]) -> None:
    en_stopwords = _EN_STOPWORDS
    is_ascii = text.isascii()
    if is_ascii:
        for tok in _EN_WORD_RE.findall(text.lower()):
            if tok not in en_stopwords:
                counts[tok] += 1
        return
    for tok in _EN_WORD_RE.findall(text):
        low = tok.lower()
        if low not in en_stopwords:
            counts[low] += 1
    stopchars = _CJK_STOPCHARS
    for run in _CJK_RUN_RE.findall(text):
        run_len = len(run)
        if run_len == 2:
            if run[0] not in stopchars and run[1] not in stopchars:
                counts[run] += 1
        elif run_len == 3:
            c0 = run[0] not in stopchars
            c1 = run[1] not in stopchars
            c2 = run[2] not in stopchars
            if c0 and c1 and c2:
                counts[run] += 1
            else:
                if c0 and c1:
                    counts[run[:2]] += 1
                if c1 and c2:
                    counts[run[1:3]] += 1
        elif run_len == 4:
            c0 = run[0] not in stopchars
            c1 = run[1] not in stopchars
            c2 = run[2] not in stopchars
            c3 = run[3] not in stopchars
            if c0 and c1 and c2 and c3:
                counts[run] += 1
            else:
                if c0 and c1:
                    counts[run[:2]] += 1
                if c1 and c2:
                    counts[run[1:3]] += 1
                if c2 and c3:
                    counts[run[2:4]] += 1
        else:
            prev_ok = run[0] not in stopchars
            for i in range(1, run_len):
                cur_ok = run[i] not in stopchars
                if prev_ok and cur_ok:
                    counts[run[i - 1 : i + 1]] += 1
                prev_ok = cur_ok


def _build_portrait_excerpt(
    msg: Dict[str, Any],
    mid: str,
    is_self: bool,
    ts: int,
    quote: str,
    self_label: str,
    contact_name: str,
) -> Dict[str, Any]:
    return {
        "msg_id": mid,
        "speaker": self_label if is_self else contact_name,
        "is_self": is_self,
        "create_time": ts,
        "time": str(msg.get("time") or _fmt_ts_utc(ts)),
        "quote": quote,
    }


def compute_portrait_metrics(
    contact_name: str,
    messages: Sequence[Dict[str, Any]],
    *,
    self_label: str = "Me",
) -> Dict[str, Any]:
    """Compute deterministic behavioral portrait metrics from a 1:1 message history."""
    msgs: List[Dict[str, Any]] = []
    timestamps: List[int] = []
    in_order = True
    prev_ts_k: Optional[int] = None
    prev_raw: Optional[Dict[str, Any]] = None

    for raw in messages:
        if not isinstance(raw, dict):
            continue
        ts = _parse_ts(raw.get("create_time") or raw.get("ts") or raw.get("time"))
        if in_order and prev_ts_k is not None:
            if ts < prev_ts_k:
                in_order = False
            elif ts == prev_ts_k:
                prev_seq = _safe_int(prev_raw.get("sort_seq"), 0)  # type: ignore[union-attr]
                cur_seq = _safe_int(raw.get("sort_seq"), 0)
                if cur_seq < prev_seq or (
                    cur_seq == prev_seq
                    and _safe_int(raw.get("local_id"), 0)
                    < _safe_int(prev_raw.get("local_id"), 0)  # type: ignore[union-attr]
                ):
                    in_order = False
        prev_ts_k = ts
        prev_raw = raw
        msgs.append(raw)
        timestamps.append(ts)

    if not in_order:
        order = sorted(
            range(len(msgs)),
            key=lambda i: (
                timestamps[i],
                _safe_int(msgs[i].get("sort_seq"), 0),
                _safe_int(msgs[i].get("local_id"), 0),
            ),
        )
        msgs = [msgs[i] for i in order]
        timestamps = [timestamps[i] for i in order]

    total_messages = len(msgs)
    self_count = 0
    contact_count = 0
    self_chars = 0
    contact_chars = 0

    self_initiations = 0
    contact_initiations = 0
    self_reply_latencies: List[int] = []
    contact_reply_latencies: List[int] = []

    heatmap: List[List[int]] = [[0] * 24 for _ in range(7)]
    monthly_counts: Dict[Tuple[int, int], List[int]] = {}
    last_day = -1
    last_day_info: Optional[Tuple[List[int], List[int]]] = None

    label_norm = self_label.strip().casefold()
    self_tokens = _BASE_SELF_TOKENS if label_norm in _BASE_SELF_TOKENS else (_BASE_SELF_TOKENS | {label_norm})

    term_counts: defaultdict[str, int] = defaultdict(int)
    prev_ts: Optional[int] = None
    prev_is_self: Optional[bool] = None

    excerpt_count = 0
    first_12: List[Tuple[int, Dict[str, Any], bool, int, str]] = []
    top_longest: List[Tuple[int, int, int, Dict[str, Any], bool, int, str]] = []
    top_min_len = -1

    for idx, (msg, ts) in enumerate(zip(msgs, timestamps)):
        raw_flag = msg.get("is_sender")
        if type(raw_flag) is bool:
            is_self = raw_flag
        else:
            is_self = _is_self_message_with_tokens(msg, self_tokens)

        text = _extract_msg_text(msg).strip()
        text_len = len(text)

        if is_self:
            self_count += 1
            self_chars += text_len
        else:
            contact_count += 1
            contact_chars += text_len

        if ts > 0:
            day, rem = divmod(ts, 86400)
            if day == last_day:
                day_info = last_day_info
            else:
                dt = _safe_dt_utc(ts)
                if dt is None:
                    day_info = None
                else:
                    ym = (dt.year, dt.month)
                    bucket = monthly_counts.get(ym)
                    if bucket is None:
                        bucket = [0, 0, 0]
                        monthly_counts[ym] = bucket
                    day_info = (heatmap[dt.weekday()], bucket)
                last_day = day
                last_day_info = day_info

            if day_info is not None:
                heatmap_row, month_bucket = day_info
                heatmap_row[rem // 3600] += 1
                month_bucket[0] += 1
                month_bucket[1 if is_self else 2] += 1

            if prev_ts is None or (ts - prev_ts) > SESSION_GAP_SECONDS:
                if is_self:
                    self_initiations += 1
                else:
                    contact_initiations += 1
            elif prev_is_self is not None and is_self != prev_is_self:
                delta = ts - prev_ts
                if 0 <= delta <= SESSION_GAP_SECONDS:
                    if is_self:
                        self_reply_latencies.append(delta)
                    else:
                        contact_reply_latencies.append(delta)

            prev_ts = ts
            prev_is_self = is_self

        if text_len and text[0] != "<":
            msg_type = msg.get("type")
            if msg_type is None or (
                msg_type == 1 if type(msg_type) is int else _is_text_msg_type(msg_type)
            ):
                _accumulate_terms(text, term_counts)

            qlen = text_len if text_len < 280 else 280
            if excerpt_count < 12 or qlen > top_min_len:
                quote = text if text_len <= 280 else text[:280]
                if excerpt_count < 12:
                    first_12.append((idx, msg, is_self, ts, quote))
                if len(top_longest) < 4:
                    top_longest.append((qlen, excerpt_count, idx, msg, is_self, ts, quote))
                    top_longest.sort(key=lambda item: (-item[0], item[1]))
                    if len(top_longest) == 4:
                        top_min_len = top_longest[3][0]
                elif qlen > top_min_len:
                    top_longest.append((qlen, excerpt_count, idx, msg, is_self, ts, quote))
                    top_longest.sort(key=lambda item: (-item[0], item[1]))
                    top_longest.pop()
                    top_min_len = top_longest[3][0]
            excerpt_count += 1

    total_sessions = self_initiations + contact_initiations
    self_median = float(statistics.median(self_reply_latencies)) if self_reply_latencies else None
    contact_median = float(statistics.median(contact_reply_latencies)) if contact_reply_latencies else None

    selected_excerpts: List[Dict[str, Any]] = []
    if excerpt_count <= 12:
        selected_excerpts = [
            _build_portrait_excerpt(
                msg, _msg_id_label(msg, idx + 1), is_self, ts, quote, self_label, contact_name
            )
            for idx, msg, is_self, ts, quote in first_12
        ]
    else:
        last_4_rev: List[Tuple[int, Dict[str, Any], bool, int, str]] = []
        for idx in range(total_messages - 1, -1, -1):
            msg = msgs[idx]
            text = _extract_msg_text(msg).strip()
            if text and text[0] != "<":
                raw_flag = msg.get("is_sender")
                is_self = (
                    raw_flag
                    if type(raw_flag) is bool
                    else _is_self_message_with_tokens(msg, self_tokens)
                )
                quote = text if len(text) <= 280 else text[:280]
                last_4_rev.append((idx, msg, is_self, timestamps[idx], quote))
                if len(last_4_rev) == 4:
                    break
        last_4_rev.reverse()

        seen_ids: set[str] = set()
        candidates = (
            first_12[:4]
            + [(idx, msg, is_self, ts, quote) for _, _, idx, msg, is_self, ts, quote in top_longest]
            + last_4_rev
        )
        for idx, msg, is_self, ts, quote in candidates:
            mid = _msg_id_label(msg, idx + 1)
            if mid not in seen_ids:
                seen_ids.add(mid)
                selected_excerpts.append(
                    _build_portrait_excerpt(msg, mid, is_self, ts, quote, self_label, contact_name)
                )

    return {
        "contact_name": contact_name,
        "self_label": self_label,
        "total_messages": total_messages,
        "self_count": self_count,
        "contact_count": contact_count,
        "self_ratio": round(self_count / total_messages, 4) if total_messages else 0.0,
        "contact_ratio": round(contact_count / total_messages, 4) if total_messages else 0.0,
        "self_chars": self_chars,
        "contact_chars": contact_chars,
        "total_sessions": total_sessions,
        "self_initiations": self_initiations,
        "contact_initiations": contact_initiations,
        "self_initiator_ratio": round(self_initiations / total_sessions, 4) if total_sessions else 0.0,
        "contact_initiator_ratio": round(contact_initiations / total_sessions, 4) if total_sessions else 0.0,
        "self_median_reply_seconds": self_median,
        "contact_median_reply_seconds": contact_median,
        "heatmap_7x24": heatmap,
        "monthly_trend": [
            {"month": f"{y:04d}-{m:02d}", "total": b[0], "self": b[1], "contact": b[2]}
            for (y, m), b in sorted(monthly_counts.items())
        ],
        "top_terms": [{"term": term, "count": cnt} for term, cnt in Counter(term_counts).most_common(20)],
        "excerpts": selected_excerpts,
    }


def _render_portrait_html_from_metrics(metrics: Dict[str, Any]) -> str:
    """Render an interactive behavioral relationship portrait HTML report from precomputed metrics."""
    contact_name = metrics["contact_name"]
    self_label = metrics["self_label"]

    self_pct = int(round(metrics["self_ratio"] * 100))
    contact_pct = 100 - self_pct if metrics["total_messages"] else 0
    self_init_pct = int(round(metrics["self_initiator_ratio"] * 100))
    contact_init_pct = 100 - self_init_pct if metrics["total_sessions"] else 0

    kpis = [
        (
            "Message Balance",
            f"{metrics['self_count']} / {metrics['contact_count']}",
            f"{self_label} {self_pct}% · {contact_name} {contact_pct}%",
        ),
        (
            "Session Initiator (>6h)",
            f"{metrics['self_initiations']} / {metrics['contact_initiations']}",
            f"{self_label} {self_init_pct}% · {contact_name} {contact_init_pct}%",
        ),
        (
            f"{self_label} Median Reply",
            _fmt_duration(metrics["self_median_reply_seconds"]),
            "Time to respond",
        ),
        (
            f"{contact_name} Median Reply",
            _fmt_duration(metrics["contact_median_reply_seconds"]),
            "Time to respond",
        ),
    ]

    heatmap_panel = (
        '<section class="panel">'
        "<h2>7×24 Activity Heatmap (UTC)</h2>"
        f"{_render_heatmap_svg(metrics['heatmap_7x24'])}"
        "</section>"
    )

    monthly_pairs = [(m["month"], m["total"]) for m in metrics["monthly_trend"]]
    trend_panel = (
        '<section class="panel">'
        "<h2>Monthly Volume Trend</h2>"
        f"{_render_monthly_bar_svg(monthly_pairs, title='Monthly Volume Trend')}"
        "</section>"
    )

    term_pills = "".join(
        f'<span class="tag">{_esc(t["term"])} ({t["count"]})</span>'
        for t in metrics["top_terms"]
    )
    terms_panel = (
        '<section class="panel">'
        "<h2>Top Terms</h2>"
        + (f'<div class="tag-list">{term_pills}</div>' if term_pills else '<div class="empty-note">No significant terms extracted.</div>')
        + "</section>"
    )

    excerpt_cards: List[str] = []
    for ex in metrics["excerpts"]:
        search_blob = f"{ex['speaker']} {ex['msg_id']} {ex['quote']}".lower()
        side_cls = "accent" if ex["is_self"] else ""
        excerpt_cards.append(
            f'<article class="item-card filterable-item" data-search="{_esc(search_blob)}">'
            '<div class="item-head">'
            f'<div class="item-title">{_esc(ex["speaker"])}</div>'
            f'<span class="badge {side_cls}">#{_esc(ex["msg_id"])}</span>'
            "</div>"
            f'<div class="meta"><span>{_esc(ex["time"])}</span></div>'
            f'<blockquote class="quote">{_esc(ex["quote"])}</blockquote>'
            "</article>"
        )

    excerpts_panel = (
        '<section class="panel">'
        f"<h2>Cited Message Excerpts ({len(excerpt_cards)})</h2>"
        + (f'<div class="card-grid">{"".join(excerpt_cards)}</div>' if excerpt_cards else '<div class="empty-note">No text excerpts available.</div>')
        + "</section>"
    )

    body = _render_kpi_strip(kpis) + heatmap_panel + trend_panel + terms_panel + excerpts_panel
    return _wrap_html_document(
        title=f"Relationship Portrait · {contact_name}",
        subtitle=f"{metrics['total_messages']} messages across {metrics['total_sessions']} sessions (>6h gap)",
        body_html=body,
        embedded_json_id="portrait-data",
        embedded_data=metrics,
    )


def render_portrait_html(
    contact_name: str,
    messages: Sequence[Dict[str, Any]],
    *,
    self_label: str = "Me",
) -> str:
    """Render an interactive behavioral relationship portrait HTML report."""
    metrics = compute_portrait_metrics(contact_name, messages, self_label=self_label)
    return _render_portrait_html_from_metrics(metrics)


def _redact_exemplar_text(text: str) -> str:
    cleaned = _WXID_RE.sub("[WXID]", text)
    cleaned = _EMAIL_RE.sub("[EMAIL]", cleaned)
    cleaned = _PHONE_RE.sub("[PHONE]", cleaned)
    cleaned = _LONG_DIGIT_RE.sub("[ID]", cleaned)
    cleaned = _URL_RE.sub(lambda m: m.group(0).split("?", 1)[0], cleaned)
    return cleaned


def _extract_opening(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    first_chunk = re.split(r"[\n,，.。!！?？:：;；]+", stripped, maxsplit=1)[0].strip()
    if not first_chunk:
        return ""
    if re.search(r"[\u4e00-\u9fff]", first_chunk):
        return first_chunk[:6]
    words = first_chunk.split()
    return " ".join(words[:2]).lower()


def _extract_closing(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    parts = [p.strip() for p in re.split(r"[\n,，.。!！?？;；]+", stripped) if p.strip()]
    if not parts:
        return ""
    last = parts[-1]
    if re.search(r"[\u4e00-\u9fff]", last):
        return last[-4:]
    words = last.split()
    return " ".join(words[-2:]).lower()


def extract_style_profile(
    messages: Sequence[Dict[str, Any]],
    *,
    owner_aliases: Optional[Sequence[str]] = None,
    max_exemplars: int = 8,
    redact_pii: bool = True,
) -> Dict[str, Any]:
    """Distill deterministic messaging style stats, cadence, and few-shot exemplars."""
    aliases = [str(a).strip() for a in (owner_aliases or ()) if str(a).strip()]
    alias_norm = {a.casefold() for a in aliases}

    raw_dicts = [dict(m) for m in messages if isinstance(m, dict)]
    if alias_norm:
        selected = []
        include_is_sender = bool(alias_norm & {"me", "self", "我", "owner"})
        for m in raw_dicts:
            sender_vals = {
                str(m.get(k) or "").strip().casefold()
                for k in ("sender", "sender_name", "sender_wxid", "author")
                if str(m.get(k) or "").strip()
            }
            flag = _parse_optional_bool(m.get("is_sender"))
            if flag is False:
                if (sender_vals & alias_norm) and not include_is_sender:
                    selected.append(m)
            elif (sender_vals & alias_norm) or (include_is_sender and flag is True):
                selected.append(m)
    else:
        has_is_sender_markers = any(
            _parse_optional_bool(m.get("is_sender")) is not None for m in raw_dicts
        )
        self_marked = []
        for m in raw_dicts:
            flag = _parse_optional_bool(m.get("is_sender"))
            if flag is True:
                self_marked.append(m)
            elif flag is None and str(m.get("sender") or "").strip().casefold() in {"me", "self", "我"}:
                self_marked.append(m)
        selected = self_marked if (self_marked or has_is_sender_markers) else raw_dicts

    text_msgs: List[Tuple[int, str, str]] = []
    for m in selected:
        if not _is_text_msg_type(m.get("type")):
            continue
        body = _extract_msg_text(m).strip()
        if not body or body.startswith("<"):
            continue
        ts = _parse_ts(m.get("create_time") or m.get("ts") or m.get("time"))
        text_msgs.append((ts, body, str(m.get("time") or _fmt_ts_utc(ts))))

    text_msgs.sort(key=lambda item: item[0])
    n = len(text_msgs)
    if n == 0:
        return {
            "message_count": 0,
            "owner_aliases": aliases,
            "length_stats": {
                "count": 0,
                "min_chars": 0,
                "max_chars": 0,
                "mean_chars": 0.0,
                "median_chars": 0.0,
                "p90_chars": 0,
                "short_message_ratio": 0.0,
                "long_message_ratio": 0.0,
                "mean_tokens": 0.0,
            },
            "cadence": {
                "question_ratio": 0.0,
                "exclamation_ratio": 0.0,
                "trailing_period_ratio": 0.0,
                "ellipsis_ratio": 0.0,
                "emoji_ratio": 0.0,
                "emoji_per_message": 0.0,
                "burst_ratio": 0.0,
                "top_emojis": [],
            },
            "openings": [],
            "closings": [],
            "exemplars": [],
            "style_prompt": {
                "summary": "Insufficient text messages to distill style.",
                "tone_traits": [],
                "guidelines": [],
                "exemplars": [],
                "owner_aliases": aliases,
            },
        }

    lengths = [len(body) for _, body, _ in text_msgs]
    sorted_lengths = sorted(lengths)
    p90_idx = min(n - 1, int(0.9 * (n - 1)))
    token_counts = [len(body.split()) for _, body, _ in text_msgs]

    q_count = 0
    ex_count = 0
    period_count = 0
    ellipsis_count = 0
    emoji_msg_count = 0
    emoji_total = 0
    emoji_counter: Counter[str] = Counter()
    opening_counter: Counter[str] = Counter()
    closing_counter: Counter[str] = Counter()
    burst_count = 0
    prev_ts = 0

    for ts, body, _ in text_msgs:
        if "?" in body or "？" in body:
            q_count += 1
        if "!" in body or "！" in body:
            ex_count += 1
        if body.endswith((".", "。")):
            period_count += 1
        if "..." in body or "…" in body:
            ellipsis_count += 1

        emojis_found = _UNICODE_EMOJI_RE.findall(body) + _WECHAT_STICKER_RE.findall(body)
        if emojis_found:
            emoji_msg_count += 1
            emoji_total += len(emojis_found)
            emoji_counter.update(emojis_found)

        opening = _extract_opening(body)
        if opening:
            opening_counter[opening] += 1
        closing = _extract_closing(body)
        if closing:
            closing_counter[closing] += 1

        if ts > 0 and prev_ts > 0 and 0 <= (ts - prev_ts) <= 60:
            burst_count += 1
        if ts > 0:
            prev_ts = ts

    short_ratio = sum(1 for ln in lengths if ln <= 15) / n
    long_ratio = sum(1 for ln in lengths if ln >= 80) / n
    med_chars = float(statistics.median(lengths))
    mean_chars = round(sum(lengths) / n, 2)
    q_ratio = round(q_count / n, 4)
    ex_ratio = round(ex_count / n, 4)
    period_ratio = round(period_count / n, 4)
    emoji_ratio = round(emoji_msg_count / n, 4)
    burst_ratio = round(burst_count / max(1, n - 1), 4) if n > 1 else 0.0

    # Diverse representative few-shot exemplars
    cap = max(1, min(int(max_exemplars), 20))
    seen_ex: set[str] = set()
    exemplar_items: List[Dict[str, Any]] = []
    # Pick spread across quantiles of length + questions
    by_len_idx = sorted(range(n), key=lambda i: len(text_msgs[i][1]))
    pick_indices: List[int] = []
    if n <= cap:
        pick_indices = list(range(n))
    else:
        for step in range(cap):
            pos = round(step * (n - 1) / max(1, cap - 1))
            pick_indices.append(by_len_idx[pos])
        for i in range(n):
            if len(pick_indices) >= cap * 2:
                break
            if "?" in text_msgs[i][1] or "？" in text_msgs[i][1]:
                pick_indices.append(i)

    for i in pick_indices:
        ts, body, time_str = text_msgs[i]
        out_text = _redact_exemplar_text(body) if redact_pii else body
        if out_text in seen_ex:
            continue
        seen_ex.add(out_text)
        exemplar_items.append(
            {
                "text": out_text[:280],
                "length": len(body),
                "has_question": ("?" in body or "？" in body),
                "time": time_str,
            }
        )
        if len(exemplar_items) >= cap:
            break

    traits: List[str] = []
    guidelines: List[str] = []
    if med_chars <= 25:
        traits.append("concise")
        guidelines.append(f"Keep replies concise (median ~{int(round(med_chars))} chars).")
    elif med_chars >= 70:
        traits.append("detailed")
        guidelines.append(f"Write thorough responses (median ~{int(round(med_chars))} chars).")
    else:
        traits.append("balanced_length")
        guidelines.append(f"Target medium-length replies (median ~{int(round(med_chars))} chars).")

    if q_ratio >= 0.25:
        traits.append("inquisitive")
        guidelines.append("Ask clarifying follow-up questions frequently.")
    if period_ratio < 0.25:
        traits.append("casual_punctuation")
        guidelines.append("Often omit trailing periods on short chat lines.")
    else:
        traits.append("formal_punctuation")
        guidelines.append("Use complete sentence punctuation.")
    if emoji_ratio >= 0.2:
        traits.append("emoji_expressive")
        guidelines.append("Use occasional emojis or WeChat stickers to soften tone.")
    elif emoji_ratio == 0.0:
        traits.append("emoji_free")
        guidelines.append("Avoid emojis and stickers.")
    if burst_ratio >= 0.25:
        traits.append("multi_bubble")
        guidelines.append("Break thoughts across short consecutive bubbles when natural.")

    summary = (
        f"Analyzed {n} messages: median {int(round(med_chars))} chars "
        f"(mean {mean_chars}), questions {int(round(q_ratio * 100))}%, "
        f"emojis {int(round(emoji_ratio * 100))}%, trailing periods {int(round(period_ratio * 100))}%."
    )

    return {
        "message_count": n,
        "owner_aliases": aliases,
        "length_stats": {
            "count": n,
            "min_chars": sorted_lengths[0],
            "max_chars": sorted_lengths[-1],
            "mean_chars": mean_chars,
            "median_chars": med_chars,
            "p90_chars": sorted_lengths[p90_idx],
            "short_message_ratio": round(short_ratio, 4),
            "long_message_ratio": round(long_ratio, 4),
            "mean_tokens": round(sum(token_counts) / n, 2),
        },
        "cadence": {
            "question_ratio": q_ratio,
            "exclamation_ratio": ex_ratio,
            "trailing_period_ratio": period_ratio,
            "ellipsis_ratio": round(ellipsis_count / n, 4),
            "emoji_ratio": emoji_ratio,
            "emoji_per_message": round(emoji_total / n, 4),
            "burst_ratio": burst_ratio,
            "top_emojis": [{"emoji": em, "count": cnt} for em, cnt in emoji_counter.most_common(8)],
        },
        "openings": [{"phrase": p, "count": c} for p, c in opening_counter.most_common(8)],
        "closings": [{"phrase": p, "count": c} for p, c in closing_counter.most_common(8)],
        "exemplars": exemplar_items,
        "style_prompt": {
            "summary": summary,
            "tone_traits": traits,
            "guidelines": guidelines,
            "exemplars": [ex["text"] for ex in exemplar_items],
            "owner_aliases": aliases,
        },
    }
