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

"""Opt-in local transcript journal and token-protected bubble viewer."""
from __future__ import annotations

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import locale
import os
from pathlib import Path
import re
import secrets
import threading
import time
import webbrowser

from chatvault_mcp.private_files import _make_private_directory, open_private_input

_ID = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{12}")
_LABELS = {
    "waiting": ("Waiting for a call", "等待来电"),
    "connecting": ("Connecting", "正在连接"),
    "in_call": ("In call", "通话中"),
    "ended": ("Call ended", "通话已结束"),
}


class Conversation:
    """One writer. Numbered text revisions keep simultaneous speakers in their own bubbles."""

    def __init__(self, engine: str, directory: Path | None = None):
        self.directory = directory
        self.engine = engine
        self.state = "waiting"
        self.started = None
        self.id = None
        self.save_error = None
        self._turns = {}
        self._file = None
        self.view = None

    def _close_file(self):
        stream, self._file = self._file, None
        if stream is not None:
            try:
                stream.close()
            except (OSError, ValueError):
                self.id = None
                self.save_error = "save_failed"

    def _write_record(self, record):
        line = json.dumps(record, ensure_ascii=False) + "\n"
        if self._file.write(line) != len(line):
            raise OSError("Incomplete transcript write")

    def _append(self, record):
        if not self.directory or self.save_error:
            return
        try:
            if record.get("state") == "connecting":
                _make_private_directory(self.directory, None)
                call_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(6)
                path = self.directory / (call_id + ".jsonl")
                self._file = open(
                    path, "x", encoding="utf-8", buffering=1,
                    opener=lambda name, flags: os.open(name, flags | os.O_APPEND, 0o600),
                )
                self._write_record({"id": call_id, "engine": self.engine, "started": self.started})
                self._write_record(record)
                self.id = call_id
            elif self._file is not None:
                self._write_record(record)
        except (OSError, ValueError):
            self.id = None
            self.save_error = "save_failed"
            self._close_file()

    def status(self, state: str):
        if state == self.state:
            return
        if state == "connecting":
            self.started = time.time()
        self._append({"state": state, "at": time.time()})
        if state == "ended":
            # The viewer stops refreshing as soon as it sees the final state.
            self._close_file()
        self.state = state

    def text(self, index: int, role: str, text: str):
        at = self._turns[index]["at"] if index in self._turns else time.time()
        item = {"index": index, "role": role, "text": text, "at": at}
        self._append(item)
        self._turns[index] = item

    @property
    def turns(self):
        return list(self._turns.values())

    def open_view(self):
        self.view = CallView(self)
        self.view.open()

    def close(self):
        try:
            self.status("ended")
        finally:
            if self.view:
                self.view.close()


def _path(directory: Path, call_id: str) -> Path:
    if not _ID.fullmatch(call_id):
        raise ValueError("Invalid call transcript ID")
    return directory / (call_id + ".jsonl")


def list_saved(directory: Path, limit: int) -> list[dict]:
    if directory.is_symlink():
        raise ValueError("Invalid call transcript directory")
    records = []
    for path in sorted(directory.glob("*.jsonl"), reverse=True):
        if not _ID.fullmatch(path.stem) or path.is_symlink():
            continue
        with open_private_input(path, require_owner=True, mode="rb") as stream:
            try:
                info = json.loads(stream.readline())
                records.append({"id": path.stem, "engine": info["engine"], "started": info["started"]})
            except (ValueError, TypeError, KeyError):
                continue
        if len(records) >= limit:
            break
    return records


def load_saved(directory: Path, call_id: str) -> Conversation:
    with open_private_input(_path(directory, call_id), require_owner=True, mode="rb") as stream:
        header = json.loads(stream.readline())
        call = Conversation(header["engine"])
        call.id, call.started = call_id, header["started"]
        complete = False
        for line in stream:
            if not line.endswith(b"\n"):
                complete = False
                break  # A crash can leave the final write incomplete.
            item = json.loads(line)
            complete = item.get("state") == "ended"
            if "index" in item:
                call._turns[item["index"]] = item
    if not complete:
        call.save_error = "incomplete"
    call.state = "ended"
    return call


def render_call(call: Conversation, chinese: bool, state: str) -> str:
    from chatvault_mcp.reports.exporters import render_html_transcript

    assistant = "AI 助理" if chinese else "AI assistant"
    caller = "来电人" if chinese else "Caller"
    title = _LABELS[state][chinese]
    if call.started:
        title += time.strftime(" · %Y-%m-%d %H:%M", time.localtime(call.started))
    messages = [
        dict(sender=assistant if t["role"] == "assistant" else caller,
             is_sender=t["role"] == "assistant", content=t["text"], msg_id=i,
             create_time=int(t["at"]), time=time.strftime("%H:%M:%S", time.localtime(t["at"])))
        for i, t in enumerate(call.turns, 1)
    ]
    count = len(messages)
    if call.save_error == "save_failed":
        storage = ("Save failed · A partial transcript may remain", "保存失败，可能留有部分记录")
    elif call.save_error == "incomplete":
        storage = ("Transcript may be incomplete", "记录可能不完整")
    elif call.id is not None:
        storage = ("Saved on this Mac", "保存在这台 Mac 上")
    else:
        storage = ("Not saved", "未保存")
    if chinese:
        subtitle = f"{count} 条消息 · " + storage[chinese]
        empty = "暂无对话" if state == "ended" else "对话会实时显示在这里"
    else:
        subtitle = f"{count} messages · " + storage[chinese]
        empty = "No messages to display." if state == "ended" else "The conversation will appear here."
    return render_html_transcript(
        title, messages, self_label=assistant, plain_text=True, title=title, subtitle=subtitle,
        chinese=chinese, empty=empty, refresh=state != "ended",
    )


class CallView:
    """Render on request threads. The audio loop never waits for a browser."""

    def __init__(self, call: Conversation):
        self.delivered = threading.Event()
        path = "/" + secrets.token_urlsafe(32)
        delivered = self.delivered

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                allowed = (self.headers.get_all("Host") == [host]
                           and hmac.compare_digest(self.path.encode(), path.encode()))
                state = call.state
                if allowed:
                    lang = self.headers.get("Accept-Language") or locale.getlocale()[0] or "en"
                    body = render_call(call, lang.lower().startswith("zh"), state).encode()
                else:
                    body = b"Forbidden"
                self.send_response(200 if allowed else 403)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Length", str(len(body)))
                if allowed and state == "ended":
                    self.send_header("X-Call-Ended", "1")
                self.end_headers()
                self.wfile.write(body)
                if allowed and state == "ended":
                    delivered.set()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host = f"127.0.0.1:{self.server.server_port}"
        self.url = f"http://{host}{path}"
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.1,), daemon=True)
        self.thread.start()

    def open(self):
        threading.Thread(target=webbrowser.open, args=(self.url,), daemon=True).start()

    def close(self):
        try:
            self.delivered.wait(5)
        finally:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join()
