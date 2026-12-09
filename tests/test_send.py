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
import sys
import threading
import time
import urllib.request

import pytest

from wechat_mcp import send as send_mod
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.reply.models import DeliveryState, OutboundRequest
from wechat_mcp.reply.transport import HttpSendTransport


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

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
    if sys.platform != "win32":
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


def test_http_send_transport_bridge_schema_and_fail_closed_staging(monkeypatch):
    """Bridge /send payload & fail-closed draft_only verification in HttpSendTransport."""
    seen: list[dict] = []

    def fake_ok_only(request, timeout):
        seen.append(json.loads(request.data.decode("utf-8")))
        return _FakeResponse(b'{"status":"ok","retcode":0}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_ok_only)
    bridge = HttpSendTransport("http://127.0.0.1:19999/send", allowed_targets=["filehelper"])
    rejected = bridge.send(
        OutboundRequest(
            idempotency_key="k1",
            target="filehelper",
            body="check draft",
            metadata={"draft_only": True, "display_name": "File Transfer"},
        )
    )
    assert rejected.state == DeliveryState.FAILED
    assert "draft_only rejected" in rejected.detail

    # Explicit state="sent" with echoed draft_only=true must STILL fail closed
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_a, **_kw: _FakeResponse(
            b'{"status":"ok","state":"sent","draft_only":true}'
        ),
    )
    sent_despite_flag = bridge.send(
        OutboundRequest(
            idempotency_key="k1b",
            target="filehelper",
            body="check draft",
            metadata={"draft_only": True},
        )
    )
    assert sent_despite_flag.state == DeliveryState.FAILED
    assert "draft_only rejected" in sent_despite_flag.detail
    assert seen[-1] == {
        "target": "filehelper",
        "text": "check draft",
        "draft_only": True,
        "display_name": "File Transfer",
    }

    def fake_staged(request, timeout):
        seen.append(json.loads(request.data.decode("utf-8")))
        return _FakeResponse(b'{"status":"ok","state":"staged","draft_only":true}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_staged)
    staged_res = bridge.send(
        OutboundRequest(
            idempotency_key="k2",
            target="filehelper",
            body="check draft",
            metadata={"draft_only": True},
        )
    )
    assert staged_res.state == DeliveryState.STAGED

    # Bridge in global stage mode also reports STAGED even when draft_only was False
    global_stage = bridge.send(
        OutboundRequest(idempotency_key="k3", target="filehelper", body="hello")
    )
    assert global_stage.state == DeliveryState.STAGED

    # Non-/send OneBot endpoint preserves legacy OneBot payload schema
    onebot = HttpSendTransport("http://127.0.0.1:5700/send_private_msg", allowed_targets=["filehelper"])
    monkeypatch.setattr(urllib.request, "urlopen", fake_ok_only)
    sent = onebot.send(OutboundRequest(idempotency_key="k4", target="filehelper", body="hi"))
    assert sent.state == DeliveryState.SENT
    assert seen[-1] == {
        "user_id": "filehelper",
        "message": [{"type": "text", "data": {"text": "hi"}}],
    }


def test_stage_draft_ledger_dedupe_conflict_and_quota_exemption(tmp_path, monkeypatch):
    """Staging drafts persists STAGED state, dedupes drafts, blocks non-draft key reuse, and preserves quotas."""
    from wechat_mcp.send_policy import SendSafetyPolicy

    ledger_path = tmp_path / "stage_ledger.sqlite"
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(ledger_path))
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:19999/send")

    calls: list[dict] = []

    def fake_bridge(request, timeout):
        calls.append(json.loads(request.data.decode("utf-8")))
        return _FakeResponse(b'{"status":"ok","state":"staged","draft_only":true}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_bridge)

    policy = SendSafetyPolicy(max_per_minute=1, min_target_interval_seconds=10.0)
    r1 = send_mod.send_text(
        "filehelper",
        "draft text",
        "stage_k1",
        draft_only=True,
        display_name="File Transfer",
        policy=policy,
    )
    assert r1["status"] == "staged"
    assert r1["draft_only"] is True
    assert r1["deduplicated"] is False
    assert len(calls) == 1

    ledger = OutboundLedger(ledger_path)
    row = ledger.get("stage_k1")
    assert row is not None and row["state"] == "staged" and row["sent_at"] is None
    assert ledger.counts()["staged"] == 1
    assert ledger.counts()["sent"] == 0

    # Deduplicating a staged draft does not re-hit transport
    r1_dup = send_mod.send_text(
        "filehelper",
        "draft text",
        "stage_k1",
        draft_only=True,
        policy=policy,
    )
    assert r1_dup["status"] == "staged"
    assert r1_dup["deduplicated"] is True
    assert len(calls) == 1

    # Reusing a staged idempotency key with draft_only=False must fail cleanly with explicit guidance
    with pytest.raises(
        send_mod.IdempotencyConflictError,
        match="already staged as a draft.*new idempotency_key",
    ):
        send_mod.send_text("filehelper", "draft text", "stage_k1", draft_only=False, policy=policy)

    # Symmetric check: bridge global-stage on a non-draft send deduplicates on same mode
    # and rejects draft_only=True reuse on that same idempotency_key
    global_calls: list[dict] = []

    def fake_global_stage(request, timeout):
        global_calls.append(json.loads(request.data.decode("utf-8")))
        return _FakeResponse(b'{"status":"ok","state":"staged","draft_only":false}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_global_stage)
    gs1 = send_mod.send_text("filehelper", "global staged", "stage_global_1", draft_only=False, policy=policy)
    assert gs1["status"] == "staged"
    assert gs1["deduplicated"] is False
    assert json.loads(ledger.get("stage_global_1")["metadata"])["draft_only"] is False

    gs_dup = send_mod.send_text("filehelper", "global staged", "stage_global_1", draft_only=False, policy=policy)
    assert gs_dup["status"] == "staged"
    assert gs_dup["deduplicated"] is True
    assert len(global_calls) == 1

    with pytest.raises(send_mod.IdempotencyConflictError, match="different draft_only mode"):
        send_mod.send_text("filehelper", "global staged", "stage_global_1", draft_only=True, policy=policy)

    monkeypatch.setattr(urllib.request, "urlopen", fake_bridge)

    # Staged rows must not persist raw adapter payloads in last_error
    assert row["last_error"] is None

    # Multiple drafts + subsequent real send do NOT burn send rate/minute quotas
    r2 = send_mod.send_text("filehelper", "draft two", "stage_k2", draft_only=True, policy=policy)
    assert r2["status"] == "staged"

    def fake_send_ok(request, timeout):
        return _FakeResponse(b'{"status":"ok","state":"sent","draft_only":false}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_send_ok)
    real_sent = send_mod.send_text("filehelper", "real msg", "send_k1", policy=policy)
    assert real_sent["status"] == "ok"

    # In-flight draft (sending with draft_only=True) + real send on same key must conflict cleanly
    inflight_req = OutboundRequest(
        idempotency_key="stage_inflight",
        target="filehelper",
        body="in flight draft",
        metadata={"draft_only": True},
    )
    assert ledger.claim_for_send_guarded(inflight_req, policy, draft_only=True)[0] == "claimed"
    with pytest.raises(send_mod.IdempotencyConflictError, match="different draft_only mode"):
        send_mod.send_text(
            "filehelper",
            "in flight draft",
            "stage_inflight",
            draft_only=False,
            policy=policy,
        )
    ledger.mark_staged("stage_inflight")

    # Guardrails (allowlist / XML / group block) still enforce on draft_only=True
    with pytest.raises(send_mod.SendTargetBlockedError):
        send_mod.send_text("wxid_unknown", "hi", "stage_bad1", draft_only=True, policy=policy)
    with pytest.raises(send_mod.SendContentBlockedError):
        send_mod.send_text("filehelper", "<msg/>", "stage_bad2", draft_only=True, policy=policy)


def test_mcp_and_cli_stage_draft_workflow(tmp_path, monkeypatch):
    """Verify wechat_core_send_text(draft_only=True), wechat_core_health queue staged count, and CLI send --stage."""
    from click.testing import CliRunner

    from wechat_mcp.cli import main
    from wechat_mcp.config import Config
    from wechat_mcp.mcp.server import create_mcp_server

    ledger_path = tmp_path / "mcp_stage.sqlite"
    cfg = Config(
        db_dir=tmp_path / "db",
        wechat_base_dir=tmp_path / "base",
        keys_file=tmp_path / "keys.json",
        decrypted_dir=tmp_path / "dec",
        decoded_image_dir=tmp_path / "imgs",
        runtime_dir=tmp_path / "rt",
        wxid="wxid_self",
        send_api_url="http://127.0.0.1:19999/send",
    )
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(ledger_path))

    def fake_staged(request, timeout):
        return _FakeResponse(b'{"status":"ok","state":"staged","draft_only":true}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_staged)

    class _DummyReader:
        shards = None
        contact_db = None
        session_db = None
        db_dir = None

        def list_chats(self, limit=100, offset=0):
            return []

    server = create_mcp_server(config=cfg, reader=_DummyReader(), core_only=True)
    res = server.call_tool_sync(
        "wechat_core_send_text",
        {
            "target": "filehelper",
            "body": "mcp draft body",
            "idempotency_key": "mcp_s1",
            "draft_only": True,
            "display_name": "File Transfer",
        },
    )
    assert res["status"] == "staged"
    assert res["draft_only"] is True

    op = server.call_tool_sync("wechat_core_operation_get", {"idempotency_key": "mcp_s1"})
    assert op["status"] == "staged"
    health = server.call_tool_sync("wechat_core_health")
    assert health["queue"]["staged"] == 1

    # CLI send --stage
    monkeypatch.setattr("wechat_mcp.cli._load_cli_config_strict", lambda *_a, **_kw: (cfg, None))
    cli_res = CliRunner().invoke(
        main,
        [
            "send",
            "--target",
            "filehelper",
            "--body",
            "cli draft",
            "--key",
            "cli_s1",
            "--stage",
            "--display-name",
            "File Transfer",
            "--api-url",
            "http://127.0.0.1:19999/send",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["status"] == "staged"
    assert cli_json["draft_only"] is True

    # Failed row with sensitive detail is redacted in wechat_core_operation_get
    ledger = OutboundLedger(ledger_path)
    ledger.enqueue(OutboundRequest("op_err1", "filehelper", "err test"))
    ledger.mark_failed(
        "op_err1",
        "HTTP 500 at /Users/mock/secret/db Bearer top-secret-jwt",
    )
    err_op = server.call_tool_sync("wechat_core_operation_get", {"idempotency_key": "op_err1"})
    assert err_op["status"] == "failed"
    assert "top-secret-jwt" not in (err_op["last_error"] or "")
    assert "Bearer [REDACTED_TOKEN]" in (err_op["last_error"] or "")
    assert "/Users/mock" not in (err_op["last_error"] or "")


def test_bridge_202_approval_required_and_is_group_forwarding(tmp_path, monkeypatch):
    """Bridge HTTP 202 approval_required persists awaiting_approval without retry/double-send."""
    from wechat_mcp.send_policy import SendSafetyPolicy

    ledger_path = tmp_path / "bridge_202.sqlite"
    monkeypatch.setenv("WECHAT_SEND_LEDGER", str(ledger_path))
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:19999/send")

    seen_payloads: list[dict] = []

    def fake_202(request, timeout):
        seen_payloads.append(json.loads(request.data.decode("utf-8")))
        return _FakeResponse(
            b'{"status":"approval_required","code":"approval_required","approval_id":"apr_42"}',
            status=202,
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_202)
    policy = SendSafetyPolicy(
        allowed_targets=("filehelper", "12345@chatroom", "67890@im.chatroom"),
        allow_groups=True,
        min_target_interval_seconds=0.0,
        min_global_interval_seconds=0.0,
    )

    first = send_mod.send_text("filehelper", "needs approval", "b202_1", policy=policy)
    assert first["status"] == "awaiting_approval"
    assert first["deduplicated"] is False
    assert first["result"] == "bridge_approval_required:apr_42"
    assert seen_payloads[-1]["is_group"] is False

    ledger = OutboundLedger(ledger_path)
    assert ledger.get("b202_1")["state"] == "awaiting_approval"
    assert ledger.queue_state()["consecutive_failures"] == 0

    # Retrying same idempotency_key deduplicates cleanly without calling bridge again
    retry = send_mod.send_text("filehelper", "needs approval", "b202_1", policy=policy)
    assert retry["status"] == "awaiting_approval"
    assert retry["deduplicated"] is True
    assert len(seen_payloads) == 1

    # Local approve_and_send / ledger.approve refuse to resend a bridge-held approval
    with pytest.raises(send_mod.SendApprovalRequiredError, match="external send bridge"):
        send_mod.approve_and_send("b202_1", ledger=ledger, policy=policy)
    app_res = ledger.approve("b202_1")
    assert app_res["updated"] is False
    assert app_res["status"] == "bridge_approval_required"
    assert len(seen_payloads) == 1

    # Bridge approval on draft_only=True preserves draft_only and prevents cross-mode reuse
    draft_202 = send_mod.send_text(
        "12345@chatroom",
        "group draft",
        "b202_draft",
        draft_only=True,
        policy=policy,
    )
    assert draft_202["status"] == "awaiting_approval"
    assert draft_202["draft_only"] is True
    assert seen_payloads[-1]["is_group"] is True
    with pytest.raises(send_mod.IdempotencyConflictError, match="different draft_only mode"):
        send_mod.send_text("12345@chatroom", "group draft", "b202_draft", draft_only=False, policy=policy)

    # @im.chatroom also sets is_group=True
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout: (
            seen_payloads.append(json.loads(req.data.decode("utf-8")))
            or _FakeResponse(b'{"status":"ok","state":"sent","draft_only":false}')
        ),
    )
    im_res = send_mod.send_text("67890@im.chatroom", "im room hi", "im_k1", policy=policy)
    assert im_res["status"] == "ok"
    assert seen_payloads[-1]["is_group"] is True

