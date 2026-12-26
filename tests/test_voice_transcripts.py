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


"""Synthetic call transcripts and a loopback-only browser client."""
from http.client import HTTPConnection
import json
import os
import stat
from urllib.parse import urlsplit

from click.testing import CliRunner
import pytest

from chatvault_mcp.cli import main
from chatvault_mcp.voice import transcripts
from tests.test_voice_call_audio import isolate_audio as isolate_audio, route as route


def _get(url, *, path=None, host=None, lang="en-US"):
    parts = urlsplit(url)
    assert parts.hostname == "127.0.0.1"
    conn = HTTPConnection(parts.hostname, parts.port, timeout=3)
    try:
        conn.request("GET", path or parts.path, headers={"Host": host or parts.netloc, "Accept-Language": lang})
        response = conn.getresponse()
        return response.status, response.headers, response.read().decode()
    finally:
        conn.close()


def test_live_bubbles_access_language_and_escaping():
    call = transcripts.Conversation("local")
    view = transcripts.CallView(call)
    try:
        assert _get(view.url, host="example.invalid")[0] == 403
        assert _get(view.url, path="/wrong")[0] == 403
        status, headers, page = _get(view.url)
        assert status == 200 and headers["Cache-Control"] == "no-store"
        assert headers["Referrer-Policy"] == "no-referrer"
        assert "Access-Control-Allow-Origin" not in headers
        assert all(label in page for label in ("Waiting for a call", "Search messages", "Toggle Theme",
                                              "The conversation will appear here.", "Not saved", "fetch("))
        call.status("connecting")
        assert "Connecting" in _get(view.url)[2]
        call.status("in_call")
        call.text(0, "caller", '</script><img src="x">')
        call.text(1, "assistant", "收到")
        page = _get(view.url, lang="zh-CN,en;q=0.8")[2]
        assert all(label in page for label in ("通话中", "2 条消息", "搜索消息", "切换主题", "来电人", "AI 助理"))
        assert "<img" not in page and "&lt;/script&gt;&lt;img" in page
        assert page.index("msg-row other") < page.index("msg-row self") < page.index("收到")
        call.close()
        _, headers, page = _get(view.url)
        assert headers["X-Call-Ended"] == "1" and "Call ended" in page and "fetch(" not in page
    finally:
        view.delivered.set()
        view.close()


def test_private_live_append_revision_and_partial_last_line(tmp_path):
    directory = tmp_path / "records"
    call = transcripts.Conversation("openai-live", directory)
    assert not directory.exists()
    call.status("connecting")
    path = directory / (call.id + ".jsonl")
    try:
        if os.name == "posix":
            assert stat.S_IMODE(directory.stat().st_mode) == 0o700
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        call.text(0, "caller", "你")
        first = path.read_bytes()
        assert json.loads(first.splitlines()[-1])["text"] == "你"
        call.text(1, "assistant", "您好")
        call.text(0, "caller", "你好")
        assert path.read_bytes().startswith(first)
        assert transcripts.load_saved(directory, call.id).turns == call.turns
    finally:
        call.close()
    saved = transcripts.load_saved(directory, call.id)
    assert "Saved on this Mac" in transcripts.render_call(saved, False, saved.state)
    with path.open("ab") as stream:
        stream.write(b'{"index":2,"text":"\xe4')
    assert transcripts.list_saved(directory, 1)[0]["id"] == call.id
    partial = transcripts.load_saved(directory, call.id)
    assert [t["text"] for t in partial.turns] == ["你好", "您好"]
    assert "记录可能不完整" in transcripts.render_call(partial, True, partial.state)


def test_calls_transcripts_list_and_reopen(tmp_path, monkeypatch):
    monkeypatch.setenv("CHATVAULT_RUNTIME_DIR", str(tmp_path))
    directory = tmp_path / "call-transcripts"
    call = transcripts.Conversation("local", directory)
    call.status("connecting")
    call.text(0, "assistant", "Sample greeting")
    call.close()
    pages = []
    monkeypatch.setattr(transcripts.webbrowser, "open", lambda url: pages.append(_get(url)[2]))
    runner = CliRunner()
    args = ["calls", "--transcripts"]
    result = runner.invoke(main, args + ["--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["transcripts"][0]["id"] == call.id
    assert "Sample greeting" not in result.output
    assert call.id in runner.invoke(main, args).output
    for invalid in ("../" + call.id, call.id + ".jsonl", call.id + "\n", "", "１２３４５６７８-012345-123456abcdef"):
        assert runner.invoke(main, args + ["--open", invalid]).exit_code != 0
    if os.name == "posix":
        link_id = "20000101-000000-000000000000"
        (directory / (link_id + ".jsonl")).symlink_to(directory / (call.id + ".jsonl"))
        assert runner.invoke(main, args + ["--open", link_id]).exit_code != 0
    assert not pages
    result = runner.invoke(main, args + ["--open", call.id, "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["transcript"] == call.turns
    assert "Sample greeting" in pages[0] and "Saved on this Mac" in pages[0]


@pytest.mark.parametrize("failure", ["header", "connecting", "text", "short", "ended", "close"])
def test_transcript_io_failure_keeps_live_turns_without_claiming_saved(tmp_path, monkeypatch, failure):
    directory = tmp_path / "records"
    call = transcripts.Conversation("local", directory)

    class FailingStream:
        def __init__(self, *args, **kwargs):
            self.stream = open(*args, **kwargs)

        def write(self, line):
            item = json.loads(line)
            phase = item.get("state", "header" if "id" in item else "text")
            if phase in ("header", "connecting"):
                assert call.id is None
            if failure == "short" and phase == "text":
                return self.stream.write(line[:5])
            if phase == failure:
                raise OSError("synthetic write failure")
            return self.stream.write(line)

        def close(self):
            self.stream.close()
            assert call.state != "ended"
            if failure == "close":
                raise OSError("synthetic close failure")

    monkeypatch.setattr(transcripts, "open", FailingStream, raising=False)
    call.status("connecting")
    created_id = call.id
    assert bool(created_id) == (failure not in ("header", "connecting"))
    call.status("in_call")
    call.text(0, "caller", "急事")
    call.text(1, "assistant", "收到")
    if failure in ("text", "short"):
        assert "Save failed" in transcripts.render_call(call, False, call.state)
        partial = transcripts.load_saved(directory, created_id)
        assert not partial.turns
        assert "Transcript may be incomplete" in transcripts.render_call(partial, False, partial.state)
    call.close()
    assert call.id is None and call.state == "ended"
    assert [item["text"] for item in call.turns] == ["急事", "收到"]
    for chinese, warning, saved in ((False, "Save failed", "Saved on this Mac"), (True, "保存失败", "保存在这台 Mac 上")):
        page = transcripts.render_call(call, chinese, call.state)
        assert warning in page and saved not in page and "急事" in page


@pytest.mark.usefixtures("route")
@pytest.mark.parametrize("failure", ["create", "append"])
@pytest.mark.parametrize("as_json", [True, False])
def test_cli_transcript_failure_does_not_interrupt_call(tmp_path, monkeypatch, as_json, failure):
    from chatvault_mcp.db.multimodal_index import CommandTranscriber
    from tests.test_voice_call_audio import _invoke_call

    monkeypatch.setattr(CommandTranscriber, "transcribe", lambda self, path: "急事")
    if failure == "create":
        (tmp_path / "call-transcripts").write_text("blocked")
    else:
        write = transcripts.Conversation._write_record

        def fail_on_turn(call, record):
            if "index" in record:
                assert call.id
                raise OSError(str(tmp_path))
            write(call, record)

        monkeypatch.setattr(transcripts.Conversation, "_write_record", fail_on_turn)
    result = _invoke_call("--route", "speaker", "--save-transcript", *(["--json"] if as_json else []))
    assert result.exit_code == 0, result.output
    assert "Save failed" in result.stderr and "Saved transcript:" not in result.output
    assert str(tmp_path) not in result.stderr
    if as_json:
        payload = json.loads(result.stdout)
        assert payload["transcript_error"] == "save_failed" and "transcript_id" not in payload
        assert payload["caller_utterances"] == ["急事"]
