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

"""Opt-in, local-only reminders from unverified caller speech."""

import json
import logging
from pathlib import Path
import re
import secrets
from time import time

from chatvault_mcp.private_files import open_private_input, private_output, reject_path_symlinks

_ID = re.compile(r"[0-9a-f]{24}")
_LABELS = ("Follow up on call (unverified) — ", "跟进来电（未核实）— ")


def _reminder(utterances: list[str]) -> str:
    # Reserve space for the last request even after a long explanation.
    if not isinstance(utterances, list) or not all(isinstance(item, str) for item in utterances):
        raise ValueError("Expected caller messages")
    parts = []
    remaining = 200
    for utterance in reversed(utterances):
        clean = "".join(c if c.isprintable() else " " for c in utterance)
        detail = " ".join(clean.split())
        if not detail:
            continue
        if len(detail) > remaining:
            head = remaining // 3
            detail = detail[:head] + "…" + detail[-(remaining - head - 1):]
        parts.append(detail)
        remaining -= len(detail) + 3
        if len(parts) == 3 or remaining < 10:
            break
    if not parts:
        return ""
    details = " / ".join(reversed(parts))
    label = _LABELS[1] if re.search(r"[\u3400-\u9fff]", details) else _LABELS[0]
    return label + details


def _save(path: Path, task: dict, *, replace: bool) -> None:
    data = json.dumps(task, ensure_ascii=False).encode("utf-8")
    with private_output(path, replace=replace) as stream:
        if stream.write(data) != len(data):
            raise OSError("Incomplete follow-up write")


def _load(path: Path) -> dict:
    with open_private_input(path, mode="rb", require_owner=True) as stream:
        data = stream.read(4097)
    if len(data) > 4096:
        raise ValueError("Oversized follow-up")
    try:
        item = json.loads(data)
    except (ValueError, RecursionError):
        raise ValueError("Invalid follow-up") from None
    if not (
        isinstance(item, dict)
        and item.keys() == {"id", "text", "urgent", "created", "done"}
        and item["id"] == path.stem
        and isinstance(item["text"], str)
        and item["text"].startswith(_LABELS)
        and item["text"].isprintable()
        and len(item["text"]) <= 240
        and (item["urgent"] is None or isinstance(item["urgent"], bool))
        and type(item["created"]) in (int, float)
        and 0 <= item["created"] < 253_402_300_800  # Unix seconds through year 9999
        and isinstance(item["done"], bool)
    ):
        raise ValueError("Invalid follow-up")
    return item


def create_followup(directory: Path, caller_utterances: list[str], urgent: bool | None) -> dict | None:
    """Call once at hangup with caller-only utterances in chronological order."""
    text = _reminder(caller_utterances)
    if not text:
        return None
    if urgent is not None and not isinstance(urgent, bool):
        raise ValueError("Invalid urgency")
    task = {"id": secrets.token_hex(12), "text": text, "urgent": urgent, "created": time(), "done": False}
    _save(directory / (task["id"] + ".json"), task, replace=False)
    return task


def list_followups(directory: Path, limit: int) -> list[dict]:
    """Return newest pending reminders, skipping partial or malformed files."""
    directory = reject_path_symlinks(directory)
    if limit <= 0 or not directory.exists():
        return []
    pending = []
    skipped = 0
    for path in directory.iterdir():
        if path.suffix != ".json" or not _ID.fullmatch(path.stem) or path.is_symlink():
            continue
        try:
            task = _load(path)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            skipped += 1
            continue
        if not task["done"]:
            pending.append(task)
    if skipped:
        logging.getLogger(__name__).warning("Skipped %d unreadable call follow-up(s)", skipped)
    pending.sort(key=lambda item: (item["created"], item["id"]), reverse=True)
    return pending[:limit]


def complete_followup(directory: Path, task_id: str) -> dict:
    """Mark one local reminder done without acting on the caller's request."""
    if not isinstance(task_id, str) or not _ID.fullmatch(task_id):
        raise ValueError("Invalid follow-up ID")
    path = directory / (task_id + ".json")
    task = _load(path)
    if not task["done"]:
        task["done"] = True
        _save(path, task, replace=True)
    return task
