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

"""Obsidian Markdown, offline HTML transcript, JSONL, and formula-safe CSV exporters."""
from __future__ import annotations

import csv
import datetime
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
import xml.etree.ElementTree as ET

from wechat_mcp.private_files import _make_private_directory, private_output
from wechat_mcp.reports.html_reports import (
    _esc,
    _extract_msg_text,
    _fmt_ts_utc,
    _is_self_message,
    _msg_id_label,
    _normalize_tags,
    _parse_ts,
    _safe_dt_utc,
    _safe_int,
    _safe_url,
    _wrap_html_document,
)

_UNSAFE_FILENAME_RE = re.compile(r"[\x00-\x1f\x7f/\\:*?\"<>|]+")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_ALLOWED_AUDIO_EXTS = frozenset({".wav", ".mp3", ".m4a", ".ogg", ".flac", ".aac"})
_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"})
_MAX_MEDIA_COPY_BYTES = 100 * 1024 * 1024

_STANDARD_CSV_COLUMNS = (
    "local_id",
    "server_id",
    "session",
    "create_time",
    "time",
    "sender",
    "sender_wxid",
    "type",
    "type_name",
    "content",
    "status",
)


def _safe_filename_stem(raw: str, fallback: str = "wechat-session") -> str:
    """Convert an arbitrary session name into a traversal-free single filename stem."""
    cleaned = _UNSAFE_FILENAME_RE.sub("_", str(raw or "")).strip()
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "_")
    cleaned = re.sub(r"_+", "_", cleaned).strip("._ ")
    if not cleaned or cleaned in (".", ".."):
        return fallback
    return cleaned[:96]


def _safe_wikilink_label(raw: str) -> str:
    cleaned = re.sub(r"[\[\]|#\r\n]+", " ", str(raw or "")).strip()
    return cleaned or "Unknown"


def _safe_relative_audio_path(raw_path: Any) -> str:
    """Allow only safe relative audio file paths (no traversal, absolute paths, or URIs)."""
    raw = str(raw_path or "").strip()
    if not raw or "\x00" in raw or "\\" in raw:
        return ""
    lowered = raw.lower()
    if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered:
        return ""
    if raw.startswith(("/", "~", "//")) or ":" in raw:
        return ""
    posix = PurePosixPath(raw)
    if posix.is_absolute():
        return ""
    parts = posix.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return ""
    if posix.suffix.lower() not in _ALLOWED_AUDIO_EXTS:
        return ""
    return posix.as_posix()


def _parse_rich_content(msg: Dict[str, Any]) -> Dict[str, Any]:
    """Extract structured reply quote, merged-forward items, or link info from XML/dict."""
    raw = _extract_msg_text(msg).strip()
    result: Dict[str, Any] = {
        "text": raw,
        "reply_to": None,
        "merged_title": "",
        "merged_items": [],
        "url": "",
    }

    if isinstance(msg.get("reply_to"), dict):
        rt = msg["reply_to"]
        result["reply_to"] = {
            "speaker": str(rt.get("speaker") or rt.get("sender") or "Unknown"),
            "quote": str(rt.get("quote") or rt.get("content") or rt.get("text") or ""),
        }

    raw_merged = msg.get("merged_messages")
    if isinstance(raw_merged, Sequence) and not isinstance(raw_merged, (str, bytes)):
        result["merged_title"] = str(msg.get("title") or msg.get("merged_title") or "Chat History")
        for item in raw_merged:
            if isinstance(item, dict):
                result["merged_items"].append(
                    {
                        "speaker": str(item.get("speaker") or item.get("sender") or "Unknown"),
                        "time": str(item.get("time") or ""),
                        "content": str(item.get("content") or item.get("text") or ""),
                    }
                )

    if not raw.startswith("<"):
        return result

    try:
        root = ET.fromstring(raw)
    except (ET.ParseError, ValueError):
        return result

    appmsg = root.find(".//appmsg")
    if appmsg is None and root.tag == "appmsg":
        appmsg = root
    if appmsg is None:
        return result

    app_type = (appmsg.findtext("type") or "").strip()
    title = (appmsg.findtext("title") or "").strip()
    des = (appmsg.findtext("des") or "").strip()
    url = _safe_url(appmsg.findtext("url") or "")
    if url:
        result["url"] = url

    refer = appmsg.find("refermsg")
    if refer is not None:
        ref_speaker = (
            refer.findtext("displayname")
            or refer.findtext("chatusr")
            or "Unknown"
        ).strip()
        ref_content = (refer.findtext("content") or "").strip()
        result["reply_to"] = {"speaker": ref_speaker, "quote": ref_content}
        result["text"] = title or des or raw
        return result

    record_xml = (appmsg.findtext("recorditem") or "").strip()
    dataitems = appmsg.findall(".//datalist/dataitem")
    if not dataitems and record_xml.startswith("<"):
        try:
            rec_root = ET.fromstring(record_xml)
            dataitems = rec_root.findall(".//datalist/dataitem")
        except (ET.ParseError, ValueError):
            dataitems = []

    if app_type == "19" or dataitems:
        result["merged_title"] = title or "Merged Forward"
        result["text"] = title or "Merged Forward"
        for di in dataitems:
            sp = (di.findtext("sourcename") or di.findtext("fromnewmsgid") or "Unknown").strip()
            tm = (di.findtext("sourcetime") or "").strip()
            body = (di.findtext("datadesc") or di.findtext("datatitle") or "").strip()
            if sp or body:
                result["merged_items"].append({"speaker": sp, "time": tm, "content": body})
        return result

    if title:
        result["text"] = f"{title} — {des}" if des else title
    return result


def _sort_messages_chronologically(messages: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    indexed: List[Tuple[Tuple[int, int, int, int], Dict[str, Any]]] = []
    for idx, raw in enumerate(messages):
        if not isinstance(raw, dict):
            continue
        ts = _parse_ts(raw.get("create_time") or raw.get("ts") or raw.get("time"))
        sort_seq = _safe_int(raw.get("sort_seq"), 0)
        lid = _safe_int(raw.get("local_id"), 0)
        indexed.append(((ts, sort_seq, lid, idx), dict(raw)))
    indexed.sort(key=lambda pair: pair[0])
    return [pair[1] for pair in indexed]


def _copy_safe_media_file(
    msg: Dict[str, Any],
    attachments_dir: Path,
    idx: int,
) -> Optional[str]:
    raw_path = None
    for key in ("media_path", "file_path", "local_path", "audio_path", "image_path"):
        if msg.get(key):
            raw_path = str(msg[key])
            break
    if not raw_path:
        return None
    src = Path(raw_path)
    if not src.exists() or src.is_symlink() or not src.is_file():
        return None
    try:
        size = src.stat().st_size
    except OSError:
        return None
    if size > _MAX_MEDIA_COPY_BYTES:
        return None

    ext = src.suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,10}", ext):
        ext = ""
    stem = _safe_filename_stem(src.stem, fallback=f"media_{idx}")
    dest = (attachments_dir / f"{stem}{ext}").resolve()
    attach_resolved = attachments_dir.resolve()
    if not dest.is_relative_to(attach_resolved):
        return None
    if dest.exists():
        dest = (attachments_dir / f"{stem}_{idx}{ext}").resolve()
        if not dest.is_relative_to(attach_resolved):
            return None

    data = src.read_bytes()
    with private_output(dest, "wb") as out:
        out.write(data)
    return dest.name


def export_obsidian_markdown(
    session_name: str,
    messages: Sequence[Dict[str, Any]],
    output_dir: Path | str,
    *,
    tags: Optional[Sequence[str] | str] = None,
    copy_media: bool = False,
    session_id: Optional[str] = None,
    filename_stem: Optional[str] = None,
) -> Dict[str, Any]:
    """Export a WeChat session to an Obsidian Markdown note with YAML frontmatter and callouts."""
    out_dir = Path(output_dir)
    _make_private_directory(out_dir, None)
    out_dir_resolved = out_dir.resolve()

    safe_stem = _safe_filename_stem(filename_stem or session_name, fallback="wechat-session")
    md_path = (out_dir_resolved / f"{safe_stem}.md").resolve()
    if not md_path.is_relative_to(out_dir_resolved):
        raise ValueError("Unsafe output path outside output_dir")

    sorted_msgs = _sort_messages_chronologically(messages)
    resolved_session = str(
        session_id
        or next((m.get("session") for m in sorted_msgs if m.get("session")), None)
        or session_name
    )
    tags_list = _normalize_tags(tags, default=["wechat"])
    exported_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines: List[str] = [
        "---",
        f"title: {json.dumps(str(session_name), ensure_ascii=False)}",
        f"session: {json.dumps(resolved_session, ensure_ascii=False)}",
        f"exported_at: {json.dumps(exported_at, ensure_ascii=False)}",
        f"message_count: {len(sorted_msgs)}",
        "tags:",
    ]
    if tags_list:
        for tg in tags_list:
            lines.append(f"  - {json.dumps(tg, ensure_ascii=False)}")
    else:
        lines.append("  []")
    heading_title = str(session_name).replace("\r", " ").replace("\n", " ").strip() or "WeChat Chat"
    lines.extend(["---", "", f"# {heading_title}", ""])

    grouped: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
    for idx, msg in enumerate(sorted_msgs, start=1):
        ts = _parse_ts(msg.get("create_time") or msg.get("ts") or msg.get("time"))
        dt = _safe_dt_utc(ts)
        date_key = dt.strftime("%Y-%m-%d") if dt is not None else "undated"
        grouped.setdefault(date_key, []).append((idx, msg))

    copied_media: List[str] = []
    attachments_dir = out_dir_resolved / "attachments"

    for date_key, entries in grouped.items():
        lines.append(f"## {date_key}")
        lines.append("")
        for idx, msg in entries:
            ts = _parse_ts(msg.get("create_time") or msg.get("ts") or msg.get("time"))
            dt = _safe_dt_utc(ts)
            hm = dt.strftime("%H:%M:%S") if dt is not None else (str(msg.get("time") or "--:--"))
            speaker_raw = str(msg.get("sender") or msg.get("sender_name") or msg.get("sender_wxid") or "Unknown")
            speaker_link = f"[[{_safe_wikilink_label(speaker_raw)}]]"
            parsed = _parse_rich_content(msg)
            body_text = parsed["text"].replace("\r\n", "\n").replace("\r", "\n")

            if "\n" in body_text:
                first_line, rest = body_text.split("\n", 1)
                lines.append(f"- **{hm}** {speaker_link}: {first_line}")
                for sub_line in rest.splitlines():
                    lines.append(f"  {sub_line}")
            else:
                lines.append(f"- **{hm}** {speaker_link}: {body_text}")

            if parsed["url"]:
                lines.append(f"  - Link: {parsed['url']}")

            if parsed["reply_to"]:
                rt = parsed["reply_to"]
                ref_link = f"[[{_safe_wikilink_label(rt['speaker'])}]]"
                lines.append(f"> [!quote] Reply to {ref_link}")
                for qline in (rt["quote"] or "").replace("\r\n", "\n").splitlines() or [""]:
                    lines.append(f"> {qline}")

            if parsed["merged_items"]:
                mtitle = parsed["merged_title"] or "Merged Forward"
                lines.append(f"> [!quote] Merged Forward: {mtitle}")
                for item in parsed["merged_items"]:
                    sp_link = f"[[{_safe_wikilink_label(item['speaker'])}]]"
                    t_label = f"[{item['time']}] " if item["time"] else ""
                    content_line = item["content"].replace("\r\n", " ").replace("\n", " ")
                    lines.append(f"> - {t_label}{sp_link}: {content_line}")

            if copy_media:
                copied_name = _copy_safe_media_file(msg, attachments_dir, idx)
                if copied_name:
                    copied_media.append(copied_name)
                    prefix = "!" if Path(copied_name).suffix.lower() in _IMAGE_EXTS else ""
                    lines.append(f"  {prefix}[[attachments/{copied_name}]]")

        lines.append("")

    with private_output(md_path, "w") as out:
        out.write("\n".join(lines))

    return {
        "path": str(md_path),
        "filename": md_path.name,
        "title": session_name,
        "session": resolved_session,
        "message_count": len(sorted_msgs),
        "date_sections": list(grouped.keys()),
        "copied_media": copied_media,
        "tags": tags_list,
    }


_TRANSCRIPT_CSS = """
.chat-stream { display: flex; flex-direction: column; gap: 10px; }
.msg-row { display: flex; flex-direction: column; max-width: 78%; }
.msg-row.self { align-self: flex-end; align-items: flex-end; }
.msg-row.other { align-self: flex-start; align-items: flex-start; }
.bubble {
  padding: 10px 14px; border-radius: 14px; border: 1px solid var(--border);
  background: var(--bubble-other); white-space: pre-wrap; word-break: break-word;
}
.msg-row.self .bubble {
  background: var(--bubble-self); color: var(--bubble-self-text); border-color: transparent;
}
.msg-meta { font-size: 0.76rem; color: var(--muted); margin-bottom: 3px; display: flex; gap: 6px; }
.reply-quote {
  font-size: 0.82rem; padding: 6px 10px; margin-bottom: 6px; border-left: 3px solid var(--accent);
  background: var(--surface-alt); border-radius: 0 8px 8px 0; color: var(--muted);
}
details.merged-forward {
  margin-top: 6px; padding: 6px 10px; background: var(--surface-alt);
  border-radius: 8px; border: 1px solid var(--border); font-size: 0.86rem;
}
details.merged-forward summary { cursor: pointer; font-weight: 600; }
.merged-item { padding: 4px 0; border-top: 1px dashed var(--border); }
audio { max-width: 100%; margin-top: 6px; height: 36px; }
"""


def _lookup_audio_for_message(
    msg: Dict[str, Any],
    audio_map: Dict[str, str],
) -> str:
    if not audio_map:
        return ""
    sess = str(msg.get("session") or msg.get("chat") or msg.get("username") or "").strip()
    lid = msg.get("local_id")
    sid = msg.get("server_id")
    candidates: List[str] = []
    if msg.get("msg_id") is not None:
        candidates.append(str(msg["msg_id"]))
    if sess and lid is not None:
        candidates.append(f"{sess}:{lid}")
    if sid is not None and str(sid) not in ("", "0"):
        candidates.append(str(sid))
    if lid is not None:
        candidates.append(str(lid))
    for key in candidates:
        if key in audio_map:
            return _safe_relative_audio_path(audio_map[key])
    return ""


def export_offline_html_transcript(
    session_name: str,
    messages: Sequence[Dict[str, Any]],
    output_path: Path | str,
    *,
    audio_map: Optional[Dict[str, str]] = None,
    self_label: str = "Me",
) -> Path:
    """Export an offline chat-bubble HTML transcript with search, theme toggle, audio, and merged forwards."""
    out_path = Path(output_path)
    sorted_msgs = _sort_messages_chronologically(messages)
    resolved_audio_map = dict(audio_map or {})

    rows_html: List[str] = []
    safe_records: List[Dict[str, Any]] = []

    for idx, msg in enumerate(sorted_msgs, start=1):
        is_self = _is_self_message(msg, self_label=self_label)
        side_cls = "self" if is_self else "other"
        speaker = str(
            msg.get("sender")
            or msg.get("sender_name")
            or (self_label if is_self else session_name)
        )
        ts = _parse_ts(msg.get("create_time") or msg.get("ts") or msg.get("time"))
        time_str = str(msg.get("time") or _fmt_ts_utc(ts, "%Y-%m-%d %H:%M:%S"))
        msg_id = _msg_id_label(msg, idx)
        parsed = _parse_rich_content(msg)

        quote_html = ""
        if parsed["reply_to"]:
            rt = parsed["reply_to"]
            quote_html = (
                '<div class="reply-quote">'
                f"<strong>{_esc(rt['speaker'])}</strong>: {_esc(rt['quote'])}"
                "</div>"
            )

        merged_html = ""
        if parsed["merged_items"]:
            item_divs = "".join(
                '<div class="merged-item">'
                f"<strong>{_esc(it['speaker'])}</strong> "
                + (f'<span class="badge">{_esc(it["time"])}</span> ' if it["time"] else "")
                + f"<div>{_esc(it['content'])}</div>"
                "</div>"
                for it in parsed["merged_items"]
            )
            merged_html = (
                '<details class="merged-forward">'
                f"<summary>{_esc(parsed['merged_title'])} ({len(parsed['merged_items'])})</summary>"
                f"{item_divs}"
                "</details>"
            )

        link_html = ""
        if parsed["url"]:
            link_html = (
                f'<div><a href="{_esc(parsed["url"])}" target="_blank" '
                f'rel="noopener noreferrer">{_esc(parsed["url"])}</a></div>'
            )

        audio_rel = _lookup_audio_for_message(msg, resolved_audio_map)
        audio_html = (
            f'<div><audio controls preload="none" src="{_esc(audio_rel)}"></audio></div>'
            if audio_rel
            else ""
        )

        search_blob = " ".join(
            [speaker, time_str, msg_id, parsed["text"]]
            + [it["content"] for it in parsed["merged_items"]]
        ).lower()

        rows_html.append(
            f'<div class="msg-row {side_cls} filterable-item" data-search="{_esc(search_blob)}">'
            '<div class="msg-meta">'
            f"<strong>{_esc(speaker)}</strong>"
            f"<span>{_esc(time_str)}</span>"
            f'<span class="badge">#{_esc(msg_id)}</span>'
            "</div>"
            '<div class="bubble">'
            f"{quote_html}"
            f"<div>{_esc(parsed['text'])}</div>"
            f"{link_html}{merged_html}{audio_html}"
            "</div>"
            "</div>"
        )

        safe_records.append(
            {
                "msg_id": msg_id,
                "speaker": speaker,
                "time": time_str,
                "is_self": is_self,
                "text": parsed["text"],
                "audio": audio_rel,
            }
        )

    body_html = (
        '<section class="panel">'
        '<div class="chat-stream">'
        + ("".join(rows_html) if rows_html else '<div class="empty-note">No messages to display.</div>')
        + "</div>"
        "</section>"
    )

    doc = _wrap_html_document(
        title=f"Transcript · {session_name}",
        subtitle=f"{len(sorted_msgs)} messages · Offline standalone viewer",
        body_html=body_html,
        embedded_json_id="transcript-data",
        embedded_data={"session": session_name, "messages": safe_records},
        extra_css=_TRANSCRIPT_CSS,
    )

    with private_output(out_path, "w") as out:
        out.write(doc)
    return out_path


def export_jsonl(messages: Sequence[Dict[str, Any]], output_path: Path | str) -> Path:
    """Export messages atomically as private (0600) UTF-8 JSON Lines."""
    out_path = Path(output_path)
    with private_output(out_path, "w") as out:
        for msg in messages:
            record = dict(msg) if isinstance(msg, dict) else {"value": msg}
            line = (
                json.dumps(record, ensure_ascii=False, default=str)
                .replace("\u0085", "\\u0085")
                .replace("\u2028", "\\u2028")
                .replace("\u2029", "\\u2029")
            )
            out.write(line + "\n")
    return out_path


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection payloads in a CSV cell."""
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        text = json.dumps(value, ensure_ascii=False, default=str)
    else:
        text = str(value)
    if not text:
        return ""
    if (
        text.lstrip(" \u00a0\v\f").startswith(_CSV_FORMULA_PREFIXES)
        or text.lstrip().startswith(_CSV_FORMULA_PREFIXES)
    ):
        return f"'{text}"
    return text


def export_safe_csv(messages: Sequence[Dict[str, Any]], output_path: Path | str) -> Path:
    """Export messages atomically as private (0600) CSV with formula injection neutralized."""
    out_path = Path(output_path)
    rows = [dict(m) for m in messages if isinstance(m, dict)]

    extra_cols: List[str] = []
    seen_cols = set(_STANDARD_CSV_COLUMNS)
    for row in rows:
        for key in row.keys():
            k = str(key)
            if k not in seen_cols:
                seen_cols.add(k)
                extra_cols.append(k)

    columns = list(_STANDARD_CSV_COLUMNS) + extra_cols

    with private_output(out_path, "w") as out:
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow([sanitize_csv_cell(col) for col in columns])
        for row in rows:
            writer.writerow([sanitize_csv_cell(row.get(col)) for col in columns])

    return out_path
