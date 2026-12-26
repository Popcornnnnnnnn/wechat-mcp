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


"""Synthetic browser requests to the opt-in live call viewer."""
from contextlib import contextmanager
from http.client import HTTPConnection
import json
from urllib.parse import urlsplit

import pytest

from chatvault_mcp.voice import transcripts


class Steering:
    state = "ready"
    error = None

    def __init__(self):
        self.received = []

    def status(self):
        return self.state

    def submit(self, text):
        if self.error:
            raise self.error(text)
        self.received.append(text)
        self.state = "queued"
        return "opaque-private-id"


@contextmanager
def viewer(call):
    view = transcripts.CallView(call)
    try:
        yield urlsplit(view.url)
    finally:
        call.close()
        view.delivered.set()
        view.close()


def request(url, method="POST", *, path=None, body=b'{"text":"hello"}', headers=None, duplicate=None):
    conn = HTTPConnection(url.hostname, url.port, timeout=4)
    try:
        defaults = {"Host": url.netloc, "Accept-Language": "en"}
        if method == "POST":
            defaults.update({"Origin": "http://" + url.netloc, "Content-Type": "application/json",
                             "Content-Length": str(len(body))})
        conn.putrequest(method, path or url.path, skip_host=True)
        for key, value in (defaults | (headers or {})).items():
            if value is not None:
                conn.putheader(key, value)
                if key == duplicate:
                    conn.putheader(key, value)
        conn.endheaders(body if method == "POST" else None)
        response = conn.getresponse()
        assert response.headers["Cache-Control"] == "no-store"
        assert "Access-Control-Allow-Origin" not in response.headers
        return response.status, response.read().decode()
    finally:
        conn.close()


def test_live_only_no_echo_or_transcript_persistence(tmp_path, capsys):
    steering = Steering()
    call = transcripts.Conversation("openai-live", tmp_path / "calls", steering=steering)
    text = "synthetic-private-示例"
    with viewer(call) as url:
        for state in ("waiting", "connecting"):
            call.status(state)
            assert request(url)[0] == 409
            assert 'data-status="inactive"' in request(url, "GET")[1]
        call.status("in_call")
        status, body = request(url, body=json.dumps({"text": text}).encode())
        assert status == 202 and json.loads(body) == {"status": "queued"}
        assert request(url)[0] == 409
        page = request(url, "GET")[1]
        assert 'data-status="queued"' in page
        assert text not in page and "opaque-private-id" not in page
        call.close()
        assert request(url)[0] == 409
        page = request(url, "GET")[1]
        assert 'data-status="ended"' in page and "fetch(" not in page
    assert steering.received == [text] and not call.turns
    assert text not in next(call.directory.glob("*.jsonl")).read_text()
    assert text not in str(capsys.readouterr())
    for other in (transcripts.load_saved(call.directory, call.id), transcripts.Conversation("openai-live"),
                  transcripts.Conversation("local", steering=Steering())):
        if other.state != "ended":
            other.status("in_call")
        with viewer(other) as url:
            assert "steering-" not in request(url, "GET")[1]
            assert request(url)[0] == 403


def test_live_origin_path_and_request_bounds():
    steering = Steering()
    call = transcripts.Conversation("openai-live", steering=steering)
    call.status("in_call")
    with viewer(call) as url:
        for key in ("Host", "Origin"):
            for value in (None, "https://example.invalid", "http://" + url.netloc + "/"):
                assert request(url, headers={key: value})[0] == 403
            assert request(url, duplicate=key)[0] == 403
        for path in ("/wrong", "/" + url.path, url.path + "?extra=1"):
            assert request(url, path=path)[0] == 403
        assert request(url, "OPTIONS")[0] >= 400
        assert request(url, "GET", headers={"Origin": "http://example.invalid"})[0] == 403
        for key in ("Content-Length", "Content-Type"):
            assert request(url, duplicate=key)[0] >= 400
        for headers in ({"Content-Type": "text/plain"}, {"Content-Type": None},
                        {"Transfer-Encoding": "chunked"}, {"Content-Length": None},
                        {"Content-Length": "-1"}, {"Content-Length": "999999999"}):
            assert request(url, headers=headers)[0] >= 400
        for body in (b"null", b"[]", b"{}", b'{"text":" "}', b'{"text":4}', b'{"text":"x","extra":1}',
                     b'{"text":"a","text":"b"}', b"\xff", b"[" * 1300, json.dumps({"text": "x" * 121}).encode()):
            assert request(url, body=body)[0] == 400
        assert request(url, headers={"Content-Length": "2048"})[0] == 408
        assert steering.received == []
        text = "🔔" * 120
        assert request(url, body=json.dumps({"text": text}).encode())[0] == 202
        assert steering.received == [text]


def test_localized_status_and_safe_failures(capsys):
    steering = Steering()
    call = transcripts.Conversation("openai-live", steering=steering)
    call.status("in_call")
    with viewer(call) as url:
        for state in ("ready", "queued", "sent", "accepted", "failed", "unknown", "paused", "inactive", "ended"):
            steering.state = state
            for lang, label, notice in (("en", "Guide the assistant", "may hear"),
                                        ("zh-CN", "指导 AI 助理", "可能听到")):
                page = request(url, "GET", headers={"Accept-Language": lang})[1]
                assert label in page and notice in page and f'data-status="{state}"' in page
                assert 'id="steering-input"' in page and 'id="steering-send"' in page
                assert 'id="steering-status"' in page and "120" in page
                field = page.split('id="steering-input"', 1)[1].split(">", 1)[0]
                assert (" disabled" in field) == (state in ("queued", "sent", "paused", "inactive", "ended"))
                if state == "accepted":
                    assert ("may not say it" if lang == "en" else "不一定会说出") in page
            if state in ("queued", "sent", "paused", "inactive", "ended"):
                assert request(url)[0] == 409
            else:
                assert request(url)[0] == 202
        steering.state = "ready"
        for steering.error, code in ((ValueError, 400), (RuntimeError, 409), (Exception, 503)):
            status, body = request(url, body=b'{"text":"private-error"}')
            assert status == code and "private-error" not in body
        steering.state = "private-error"
        page = request(url, "GET")[1]
        assert "private-error" not in page and 'data-status="paused"' in page
    assert "private-error" not in str(capsys.readouterr())
