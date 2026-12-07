# Copyright (C) 2026 wechat-mcp contributors
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or later.

"""Tests for the auto-reply pipeline (ledger, rules, engine, transport, sources)."""
from __future__ import annotations

import sys
import threading
import time

import urllib.request

import pytest

from wechat_mcp.reply import (
    CommandTransport,
    DeliveryState,
    HttpSendTransport,
    IncomingMessage,
    ListSource,
    NoopTransport,
    OutboundLedger,
    OutboundRequest,
    ReaderPollSource,
    ReplyEngine,
    ReplyRule,
    RuleSet,
    SendResult,
    message_from_row,
)


def _msg(**kw) -> IncomingMessage:
    base = dict(
        session="wxid_alice",
        msg_id=1,
        sender_wxid="wxid_alice",
        sender_name="Alice",
        timestamp=1_700_000_000,
        text="hello",
        msg_type=1,
        is_group=False,
    )
    base.update(kw)
    return IncomingMessage(**base)


class RecordingTransport:
    def __init__(self, state: DeliveryState = DeliveryState.SENT, detail: str = ""):
        self.state = state
        self.detail = detail
        self.sent = []

    def send(self, req):
        self.sent.append(req)
        return SendResult(self.state, self.detail)


class StubReader:
    def __init__(self, rows, sessions=("wxid_alice",)):
        self.rows = rows
        self.sessions = list(sessions)

    def list_chats(self, limit: int = 100):
        return [{"username": s} for s in self.sessions[:limit]]

    def get_messages(self, session, limit=50, since_time=None):
        rows = [r for r in self.rows if r.get("session", session) == session]
        if since_time is not None:
            rows = [r for r in rows if r["create_time"] >= since_time]
        return {"messages": rows[:limit]}


def test_ledger_enqueue_idempotent(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    req = OutboundRequest("k1", "wxid_alice", "hi")
    assert led.enqueue(req) is True
    assert led.enqueue(req) is False
    rec = led.get("k1")
    assert rec["state"] == "pending" and rec["attempts"] == 0
    assert led.counts()["pending"] == 1


def test_ledger_states_and_reconcile(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    led.enqueue(OutboundRequest("k", "s", "b"))
    led.mark_sent("k")
    counts = led.counts()
    assert counts["sent"] == 1 and counts["processed"] == 1 and counts["pending"] == 0
    rec = led.reconcile("k", confirm=True)
    assert rec["status"] == "sent" and rec["state_confirmed_from_local_proof"] is True
    assert led.reconcile("missing")["status"] == "not_found"


def test_ledger_pause_roundtrip(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    assert led.is_paused() is False
    led.set_paused(True)
    assert led.is_paused() is True
    led.set_paused(False)
    assert led.is_paused() is False


def test_rules_match_render_session_group():
    rs = RuleSet(
        [
            ReplyRule(
                "hi",
                "Hi {sender}, you said: {body}",
                session="wxid_alice",
                match="contains",
                pattern="hi",
            )
        ]
    )
    m = rs.match(_msg(text="well hi there", sender_name="Alice"))
    assert m is not None and m.body == "Hi Alice, you said: well hi there"

    assert rs.match(_msg(session="wxid_bob", text="hi")) is None

    grp = _msg(session="123@chatroom", text="hi", is_group=True)
    assert rs.match(grp) is None

    rs2 = RuleSet(
        [ReplyRule("g", "ok", session="123@chatroom", match="contains", pattern="hi", allow_group=True)]
    )
    assert rs2.match(grp) is not None


def test_rules_priority_and_regex():
    rs = RuleSet(
        [
            ReplyRule("low", "LOW", match="contains", pattern="ping", priority=1),
            ReplyRule("high", "HIGH", match="exact", pattern="ping", priority=5),
        ]
    )
    assert rs.match(_msg(text="ping")).rule.name == "high"
    assert rs.match(_msg(text="ping now")).rule.name == "low"

    bad = RuleSet([ReplyRule("bad", "x", match="regex", pattern="(")])
    assert bad.match(_msg(text="anything")) is None


def test_engine_ingest_filters_and_dedupes(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("any", "echo {body}", match="any")])
    eng = ReplyEngine(led, rs, self_wxid="me", transport=NoopTransport())
    stats = eng.ingest(
        [
            _msg(msg_id=1, sender_wxid="me"),
            _msg(msg_id=2, msg_type=3),
            _msg(msg_id=0),
            _msg(msg_id=10, text="a"),
            _msg(msg_id=10, text="a"),
        ]
    )
    assert stats["skipped_self"] == 1
    assert stats["skipped_non_text"] == 1
    assert stats["skipped_invalid"] == 1
    assert stats["queued"] == 1
    assert stats["duplicates"] == 1
    assert led.counts()["pending"] == 1


def test_flush_noop_then_real_transport(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("any", "echo", match="any")])
    eng = ReplyEngine(led, rs, self_wxid="me", transport=NoopTransport())
    eng.ingest([_msg(msg_id=5)])
    out = eng.flush()
    assert out["unwired"] == 1 and out["sent"] == 0
    assert led.get("reply:wxid_alice:5")["state"] == "unwired"

    rec = RecordingTransport(DeliveryState.SENT)
    eng.transport = rec
    out2 = eng.flush()
    assert out2["sent"] == 1
    assert led.get("reply:wxid_alice:5")["state"] == "sent"
    assert len(rec.sent) == 1 and rec.sent[0].body == "echo"


def test_flush_respects_pause(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("any", "echo", match="any")])
    eng = ReplyEngine(led, rs, self_wxid="me", transport=RecordingTransport())
    eng.ingest([_msg(msg_id=6)])
    eng.pause()
    out = eng.flush()
    assert out["paused"] == 1 and out["attempted"] == 0
    assert led.get("reply:wxid_alice:6")["state"] == "pending"
    eng.resume()
    assert eng.flush()["sent"] == 1


def test_run_once_with_source(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("any", "echo {body}", match="any")])
    src = ListSource([_msg(msg_id=7, text="ping")])
    eng = ReplyEngine(led, rs, self_wxid="me", transport=RecordingTransport(), source=src)
    summary = eng.run_once()
    assert summary["in_queued"] == 1
    assert summary["out_sent"] == 1
    assert led.get("reply:wxid_alice:7")["state"] == "sent"
    assert eng.run_once()["in_seen"] == 0


def test_idempotency_key_format():
    assert ReplyEngine.idempotency_key(_msg(session="s", msg_id=9)) == "reply:s:9"


def test_command_transport_success_and_failure():
    ok = CommandTransport(
        [
            sys.executable,
            "-c",
            "import sys,json;d=json.load(sys.stdin);print(json.dumps({'state':'sent','detail':d['idempotency_key']}))",
        ]
    )
    res = ok.send(OutboundRequest("k", "t", "body", source_msg_id=1))
    assert res.state == DeliveryState.SENT and res.detail == "k"

    bad = CommandTransport([sys.executable, "-c", "import sys;sys.exit(3)"])
    assert bad.send(OutboundRequest("k2", "t", "b")).state == DeliveryState.FAILED


def test_reader_poll_source_maps_and_dedupes(tmp_path):
    now = int(time.time())
    rows = [
        {
            "local_id": 42,
            "server_id": 420,
            "sender_wxid": "wxid_bob",
            "sender": "Bob",
            "create_time": now,
            "content": "hey there",
            "type": 1,
        }
    ]
    src = ReaderPollSource(
        StubReader(rows), self_wxid="me", sessions=["wxid_alice"], lookback_seconds=3600
    )
    msgs = src.poll()
    assert len(msgs) == 1
    assert msgs[0].session == "wxid_alice" and msgs[0].msg_id == 42
    assert msgs[0].sender_wxid == "wxid_bob" and msgs[0].text == "hey there"

    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("any", "echo", match="any")])
    eng = ReplyEngine(led, rs, self_wxid="me", transport=NoopTransport(), source=src)
    eng.run_once()
    eng.run_once()
    counts = led.counts()
    assert counts["pending"] + counts["unwired"] + counts["sent"] + counts["failed"] == 1


def test_message_from_row_defaults():
    m = message_from_row("wxid_x@chatroom", {"server_id": 3, "content": "yo", "type": 1})
    assert m.msg_id == 3 and m.text == "yo" and m.is_group is True and m.msg_type == 1


def test_rule_target_name_overrides_resolver(tmp_path):
    import json as _json

    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("r", "hi", match="any", target_name="File Transfer")])
    eng = ReplyEngine(
        led, rs, self_wxid="me", transport=NoopTransport(),
        resolve_display_name=lambda s: "SHOULD_NOT_USE",
    )
    eng.ingest([_msg(msg_id=11)])
    meta = _json.loads(led.get("reply:wxid_alice:11")["metadata"])
    assert meta["display_name"] == "File Transfer"


def test_engine_resolves_display_name(tmp_path):
    import json as _json

    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("r", "hi", match="any")])
    eng = ReplyEngine(
        led, rs, self_wxid="me", transport=NoopTransport(),
        resolve_display_name=lambda s: "Resolved:" + s,
    )
    eng.ingest([_msg(msg_id=12)])
    meta = _json.loads(led.get("reply:wxid_alice:12")["metadata"])
    assert meta["display_name"] == "Resolved:wxid_alice"


def test_engine_resolver_error_falls_back_to_session(tmp_path):
    import json as _json

    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("r", "hi", match="any")])

    def boom(session: str) -> str:
        raise RuntimeError("nope")

    eng = ReplyEngine(
        led, rs, self_wxid="me", transport=NoopTransport(), resolve_display_name=boom
    )
    eng.ingest([_msg(msg_id=13)])
    meta = _json.loads(led.get("reply:wxid_alice:13")["metadata"])
    assert meta["display_name"] == "wxid_alice"


def test_engine_no_resolver_defaults_to_session(tmp_path):
    import json as _json

    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("r", "hi", match="any")])
    eng = ReplyEngine(led, rs, self_wxid="me", transport=NoopTransport())
    eng.ingest([_msg(msg_id=14)])
    meta = _json.loads(led.get("reply:wxid_alice:14")["metadata"])
    assert meta["display_name"] == "wxid_alice"


def test_concurrent_flush_delivers_at_most_once(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("r", "hi", match="any")])
    eng_ingest = ReplyEngine(led, rs, self_wxid="me", transport=NoopTransport())
    eng_ingest.ingest([_msg(msg_id=101)])

    sent = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)

    class _SlowTransport:
        def send(self, req):
            time.sleep(0.05)
            with lock:
                sent.append(req)
            return SendResult(DeliveryState.SENT, "ok")

    def worker():
        eng = ReplyEngine(led, rs, self_wxid="me", transport=_SlowTransport())
        barrier.wait()
        eng.flush()

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert len(sent) == 1
    assert led.get("reply:wxid_alice:101")["state"] == "sent"


def test_flush_preserves_metadata_across_unwired_retry(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("r", "hi", match="any")])
    eng = ReplyEngine(
        led,
        rs,
        self_wxid="me",
        transport=NoopTransport(),
        resolve_display_name=lambda s: f"Display:{s}",
    )
    eng.ingest([_msg(msg_id=102)])
    assert eng.flush()["unwired"] == 1

    rec = RecordingTransport(DeliveryState.SENT)
    eng.transport = rec
    assert eng.flush()["sent"] == 1
    assert len(rec.sent) == 1
    assert rec.sent[0].metadata["display_name"] == "Display:wxid_alice"
    assert rec.sent[0].metadata["rule"] == "r"


def test_engine_requires_non_empty_self_wxid_by_default(tmp_path):
    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("r", "hi", match="any")])
    eng = ReplyEngine(led, rs, self_wxid="", transport=NoopTransport())
    with pytest.raises(ValueError, match="self_wxid"):
        eng.ingest([_msg(msg_id=103)])

    eng_opt = ReplyEngine(
        led, rs, self_wxid="", transport=NoopTransport(), allow_empty_self_wxid=True
    )
    assert eng_opt.ingest([_msg(msg_id=103)])["queued"] == 1


def test_command_transport_rejects_empty_or_stateless_output():
    empty = CommandTransport([sys.executable, "-c", "pass"])
    assert empty.send(OutboundRequest("k_empty", "t", "b")).state == DeliveryState.FAILED

    stateless = CommandTransport([sys.executable, "-c", "print('{\"detail\":\"ok\"}')"])
    assert stateless.send(OutboundRequest("k_nostate", "t", "b")).state == DeliveryState.FAILED


def test_flush_handles_staged_and_bridge_awaiting_approval(tmp_path, monkeypatch):
    """ReplyEngine._deliver_one persists STAGED and scopes bridge_approval_required to HttpSendTransport."""
    led = OutboundLedger(tmp_path / "q.sqlite")
    rs = RuleSet([ReplyRule("r", "hi", match="any")])

    # 1. STAGED transport result marks staged cleanly
    eng_stage = ReplyEngine(
        led,
        rs,
        self_wxid="me",
        transport=RecordingTransport(DeliveryState.STAGED),
    )
    eng_stage.ingest([_msg(msg_id=201)])
    st_stats = eng_stage.flush()
    assert st_stats["staged"] == 1
    assert st_stats["failed"] == 0
    row_staged = led.get("reply:wxid_alice:201")
    assert row_staged is not None and row_staged["state"] == "staged"
    assert row_staged["last_error"] is None

    # 2. Non-HTTP transport returning AWAITING_APPROVAL stays locally approvable
    led2 = OutboundLedger(tmp_path / "q2.sqlite")
    eng_ap = ReplyEngine(
        led2,
        rs,
        self_wxid="me",
        transport=RecordingTransport(DeliveryState.AWAITING_APPROVAL),
    )
    eng_ap.ingest([_msg(msg_id=202)])
    ap_stats = eng_ap.flush()
    assert ap_stats["awaiting_approval"] == 1
    assert ap_stats["failed"] == 0
    assert led2.queue_state()["consecutive_failures"] == 0
    row_ap = led2.get("reply:wxid_alice:202")
    assert row_ap is not None and row_ap["state"] == "awaiting_approval"
    assert led2.approve("reply:wxid_alice:202")["updated"] is True

    # 3. HttpSendTransport HTTP 202 sets bridge_approval_required and blocks local re-approve
    class _Fake202:
        status = 202

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return None

        def read(self):
            return b'{"status":"approval_required","approval_id":"apr_eng"}'

    monkeypatch.setattr(urllib.request, "urlopen", lambda *_a, **_kw: _Fake202())
    led3 = OutboundLedger(tmp_path / "q3.sqlite")
    eng_bridge = ReplyEngine(
        led3,
        rs,
        self_wxid="me",
        transport=HttpSendTransport("http://127.0.0.1:19999/send", allowed_targets=["wxid_alice"]),
    )
    eng_bridge.ingest([_msg(msg_id=203)])
    br_stats = eng_bridge.flush()
    assert br_stats["awaiting_approval"] == 1
    assert br_stats["failed"] == 0
    assert led3.queue_state()["consecutive_failures"] == 0
    assert led3.approve("reply:wxid_alice:203")["status"] == "bridge_approval_required"
