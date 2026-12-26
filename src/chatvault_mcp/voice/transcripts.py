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

    def __init__(self, engine: str, directory: Path | None = None, *, steering=None, follow_up: bool = False):
        self.follow_up = "pending" if follow_up else None
        self.steering = steering if engine == "openai-live" else None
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


def _steering_status(call: Conversation, state: str) -> str | None:
    if call.steering is None:
        return None
    if state != "in_call":
        return "ended" if state == "ended" else "inactive"
    try:
        status = call.steering.status()
        if status in ("inactive", "ready", "queued", "sending", "sent", "accepted", "failed", "unknown", "paused", "ended"):
            return status
    except Exception:
        pass  # Keep the transcript available even if the controller is unavailable.
    return "paused"


def _direction(pairs):
    if len(pairs) != 1 or pairs[0][0] != "text":
        raise ValueError
    return dict(pairs)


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
    if call.follow_up:
        task_status = {
            "pending": ("A follow-up will keep a caller excerpt", "待办会保存留言摘录"),
            "saved": ("Follow-up excerpt saved", "待办已保存留言摘录"),
            "empty": ("No follow-up created", "未创建待办"),
            "failed": ("Follow-up save failed", "待办保存失败"),
        }[call.follow_up]
        if not call.save_error:
            storage = ("Transcript saved on this Mac" if call.id else "Transcript not saved", "逐字稿" + storage[1])
        storage = tuple(f"{label} · {task}" for label, task in zip(storage, task_status))
    if chinese:
        subtitle = f"{count} 条消息 · " + storage[chinese]
        empty = "暂无对话" if state == "ended" else "对话会实时显示在这里"
    else:
        subtitle = f"{count} messages · " + storage[chinese]
        empty = "No messages to display." if state == "ended" else "The conversation will appear here."
    return render_html_transcript(
        title, messages, self_label=assistant, plain_text=True, title=title, subtitle=subtitle,
        chinese=chinese, empty=empty, refresh=state != "ended",
        steering_status=_steering_status(call, state),
    )


class CallView:
    """Render on request threads. The audio loop never waits for a browser."""

    def __init__(self, call: Conversation):
        self.delivered = threading.Event()
        path = "/" + secrets.token_urlsafe(32)
        delivered = self.delivered

        class Handler(BaseHTTPRequestHandler):
            timeout = 2

            def log_message(self, *args):
                pass

            def _allowed(self):
                # BaseHTTPRequestHandler normalizes a leading double slash.
                return (self.headers.get_all("Host") == [host]
                        and not self.requestline.split()[1].startswith("//")
                        and hmac.compare_digest(self.path.encode(), path.encode()))

            def _reply(self, code, body=b'{}', *, html=False, ended=False):
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cross-Origin-Resource-Policy", "same-origin")
                self.send_header("Content-Length", str(len(body)))
                if ended:
                    self.send_header("X-Call-Ended", "1")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                if ended:
                    delivered.set()

            def send_error(self, code, *args, **kwargs):
                self._reply(code)

            def do_GET(self):
                if not self._allowed() or self.headers.get_all("Origin") not in (None, [origin]):
                    return self._reply(403)
                state = call.state
                lang = self.headers.get("Accept-Language") or locale.getlocale()[0] or "en"
                body = render_call(call, lang.lower().startswith("zh"), state).encode()
                self._reply(200, body, html=True, ended=state == "ended")

            def do_POST(self):
                if not self._allowed() or self.headers.get_all("Origin") != [origin] or call.steering is None:
                    return self._reply(403)
                if call.state != "in_call":
                    return self._reply(409)
                types = self.headers.get_all("Content-Type", [])
                if (len(types) != 1 or not re.fullmatch(r"application/json(?:; *charset=utf-8)?", types[0], re.I)
                        or "Content-Encoding" in self.headers or "Transfer-Encoding" in self.headers):
                    return self._reply(415)
                lengths = self.headers.get_all("Content-Length", [])
                if len(lengths) != 1 or not re.fullmatch("[0-9]{1,10}", lengths[0]):
                    return self._reply(400)
                size = int(lengths[0])
                if size > 2048:
                    return self._reply(413)
                body = bytearray()
                deadline = time.monotonic() + self.timeout
                try:
                    while len(body) < size:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return self._reply(408)
                        self.connection.settimeout(remaining)
                        chunk = self.rfile.read1(size - len(body))
                        if not chunk:
                            return self._reply(400)
                        body.extend(chunk)
                except TimeoutError:
                    return self._reply(408)
                try:
                    data = json.loads(body.decode("utf-8"), object_pairs_hook=_direction)
                    text = data.get("text") if isinstance(data, dict) else None
                    if not isinstance(text, str) or not text.strip() or len(text) > 120 or not text.isprintable():
                        return self._reply(400)
                except (ValueError, RecursionError):
                    return self._reply(400)
                if _steering_status(call, call.state) not in ("ready", "accepted", "failed", "unknown"):
                    return self._reply(409)
                try:
                    call.steering.submit(text)
                except ValueError:
                    return self._reply(400)
                except RuntimeError:
                    return self._reply(409)
                except Exception:
                    return self._reply(503)
                self._reply(202, b'{"status":"queued"}')

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host = f"127.0.0.1:{self.server.server_port}"
        origin = f"http://{host}"
        self.url = origin + path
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
