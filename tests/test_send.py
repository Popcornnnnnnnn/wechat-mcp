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

"""Tests for the hardened optional outbound send adapter and SQLite WAL ledger."""
from __future__ import annotations

import json
import threading
import time
import urllib.request

import pytest

from wechat_mcp import send as send_mod
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.reply.models import DeliveryState, OutboundRequest
from wechat_mcp.reply.transport import HttpSendTransport


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


def test_send_text_requires_configured_adapter(tmp_path, monkeypatch):
    monkeypatch.delenv("WECHAT_SEND_API", raising=False)
    monkeypatch.delenv("ONEBOT_SEND_API", raising=False)
    ledger_path = tmp_path / "outbound.sqlite"
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(ledger_path))

    with pytest.raises(send_mod.SendAdapterNotConfiguredError):
        send_mod.send_text("filehelper", "hello", "k_unconfigured")
    assert not ledger_path.exists()


def test_send_text_posts_dedupes_and_uses_configured_token(tmp_path, monkeypatch):
    ledger_path = tmp_path / "outbound.sqlite"
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(ledger_path))
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:19999/send_private_msg")
    monkeypatch.setenv("WECHAT_SEND_TOKEN", "test-secret-token")
    calls = []

    def fake_urlopen(request, timeout):
        calls.append(request)
        return _FakeResponse(b'{"status":"ok","retcode":0}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    first = send_mod.send_text("filehelper", "hello", "k1")
    assert first["status"] == "ok"
    assert first["deduplicated"] is False
    assert len(calls) == 1
    payload = json.loads(calls[0].data.decode())
    assert payload["user_id"] == "filehelper"
    assert payload["message"][0]["data"]["text"] == "hello"
    assert calls[0].get_header("Authorization") == "Bearer test-secret-token"
    assert (ledger_path.stat().st_mode & 0o777) == 0o600

    # Same idempotency_key + same payload -> deduplicated, zero extra network calls
    second = send_mod.send_text("filehelper", "hello", "k1")
    assert second["status"] == "ok"
    assert second["deduplicated"] is True
    assert len(calls) == 1

    # Reusing the same idempotency_key with a different body or target must fail loudly
    with pytest.raises(send_mod.IdempotencyConflictError):
        send_mod.send_text("filehelper", "different", "k1")
    with pytest.raises(send_mod.IdempotencyConflictError):
        send_mod.send_text("wxid_other", "hello", "k1")
    # Fresh key to an unlisted target is blocked by default require_allowlist=True
    with pytest.raises(send_mod.SendTargetBlockedError):
        send_mod.send_text("wxid_other", "hello", "k_unlisted")
    assert len(calls) == 1


def test_send_text_without_token_omits_auth_header(tmp_path, monkeypatch):
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(tmp_path / "outbound.sqlite"))
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:19999/send_private_msg")
    monkeypatch.delenv("WECHAT_SEND_TOKEN", raising=False)
    monkeypatch.delenv("ONEBOT_TOKEN", raising=False)
    calls = []

    def fake_urlopen(request, timeout):
        calls.append(request)
        return _FakeResponse(b'{"status":"ok"}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    res = send_mod.send_text("filehelper", "hi", "k_notok")
    assert res["status"] == "ok"
    assert calls[0].get_header("Authorization") is None


def test_send_text_target_allowlist_and_blocklist(tmp_path, monkeypatch):
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(tmp_path / "outbound.sqlite"))
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:19999/send_private_msg")
    monkeypatch.setenv("WECHAT_SEND_ALLOWED_TARGETS", "filehelper,wxid_allowed")
    monkeypatch.setenv("WECHAT_SEND_BLOCKED_TARGETS", "wxid_blocked")
    calls = []
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout: calls.append(req) or _FakeResponse(b'{"status":"ok"}'),
    )

    with pytest.raises(send_mod.SendTargetBlockedError):
        send_mod.send_text("wxid_other", "nope", "k_disallowed")
    with pytest.raises(send_mod.SendTargetBlockedError):
        send_mod.send_text("wxid_blocked", "nope", "k_blocked")
    assert len(calls) == 0

    ok = send_mod.send_text("filehelper", "allowed", "k_ok")
    assert ok["status"] == "ok"
    assert len(calls) == 1


def test_send_text_paused_queue_refuses_delivery(tmp_path, monkeypatch):
    ledger_path = tmp_path / "outbound.sqlite"
    ledger = OutboundLedger(ledger_path)
    ledger.set_paused(True)
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:19999/send_private_msg")

    with pytest.raises(send_mod.QueuePausedError):
        send_mod.send_text("filehelper", "hi", "k_paused", ledger=ledger)


def test_send_text_strict_json_parsing_and_network_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:19999/send_private_msg")

    # Non-JSON string containing '"ok"' must NOT be treated as success
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(tmp_path / "badjson.sqlite"))
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout: _FakeResponse(b'not json "status" "ok"'),
    )
    bad_json = send_mod.send_text("filehelper", "hi", "k_badjson")
    assert bad_json["status"] == "failed"

    # Non-zero retcode in JSON must fail even if status == "ok"
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(tmp_path / "badrc.sqlite"))
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout: _FakeResponse(b'{"status":"ok","retcode":1400}'),
    )
    bad_rc = send_mod.send_text("filehelper", "hi", "k_badrc")
    assert bad_rc["status"] == "failed"

    # Connection error must report failed cleanly
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(tmp_path / "netfail.sqlite"))
    def boom(request, timeout):
        raise ConnectionRefusedError("no listener")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    failed = send_mod.send_text("filehelper", "hi", "k2")
    assert failed["status"] == "failed"
    assert "ConnectionRefusedError" in failed["result"]


def test_http_send_transport_validates_url_scheme():
    with pytest.raises(ValueError):
        HttpSendTransport("ftp://example.com/send")

    transport = HttpSendTransport("http://127.0.0.1:19999/send", allowed_targets=["filehelper"])
    denied = transport.send(OutboundRequest(idempotency_key="k", target="other", body="hi"))
    assert denied.state == DeliveryState.FAILED


def test_send_text_concurrent_retry_of_failed_key_claims_atomically(tmp_path, monkeypatch):
    ledger_path = tmp_path / "outbound.sqlite"
    ledger = OutboundLedger(ledger_path)
    req = OutboundRequest(idempotency_key="k_race", target="filehelper", body="retry_me")
    ledger.enqueue(req)
    ledger.mark_failed("k_race", "prior timeout")

    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(ledger_path))
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:19999/send_private_msg")
    calls = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)
    results = []

    def slow_urlopen(request, timeout):
        time.sleep(0.05)
        with lock:
            calls.append(request)
        return _FakeResponse(b'{"status":"ok","retcode":0}')

    monkeypatch.setattr(urllib.request, "urlopen", slow_urlopen)

    def worker():
        barrier.wait()
        res = send_mod.send_text("filehelper", "retry_me", "k_race")
        with lock:
            results.append(res)

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert len(calls) == 1
    statuses = sorted((r["status"], r["deduplicated"]) for r in results)
    assert statuses == [("ok", False), ("pending", True)]
