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

"""Tests for SSRF-hardened bridge_client, doctor 4.2+/iLink checks, and CLI bridge/iLink queue UX."""
from __future__ import annotations

import http.server
import json
from pathlib import Path
import threading
from typing import Any, Dict, List
import urllib.parse

from click.testing import CliRunner
import pytest

from wechat_mcp.bridge_client import (
    BridgeClientError,
    derive_bridge_base_url,
    fetch_bridge_status,
    list_bridge_approvals,
    list_ilink_senders,
    resolve_bridge_approval,
    resolve_ilink_sender,
    validate_outbound_url,
)
from wechat_mcp.cli import main
from wechat_mcp.doctor import _check_outbound_send, run_doctor
from wechat_mcp.reply.ledger import OutboundLedger
from wechat_mcp.reply.models import DeliveryState, OutboundRequest


class _MockBridgeServer:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.transport = "ilink"
        self.send_mode = "send"
        self.paused = False
        self.paused_reason: str | None = None
        self.ilink_authenticated = True
        self.ilink_poller_running = True
        self.redirect_next = False
        self.force_approve_state: str | None = None
        self.oversize_next = False
        self.expected_token = "tok_" + "mock_secret_bridge"
        self.approvals: List[Dict[str, Any]] = [
            {
                "id": "apr-1",
                "target": "wxid_alice",
                "display_name": "Alice",
                "body": "hello from bridge queue",
                "reason": "non_allowlist",
                "status": "pending",
            }
        ]
        self.ilink_senders: List[Dict[str, Any]] = [
            {
                "sender_id": "u1@im.wechat",
                "display_name": "Visitor One",
                "message_count": 2,
                "last_preview": "can I ask something?",
                "status": "pending",
            }
        ]

        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _send_json(self, code: int, payload: Any) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                with parent.lock:
                    if parent.redirect_next:
                        parent.redirect_next = False
                        self.send_response(302)
                        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                        self.end_headers()
                        return
                    if parent.oversize_next:
                        parent.oversize_next = False
                        blob = b'{"x":"' + (b"a" * 1_050_000) + b'"}'
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(blob)))
                        self.end_headers()
                        self.wfile.write(blob)
                        return
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/status":
                    with parent.lock:
                        pending_ap = sum(1 for a in parent.approvals if a["status"] == "pending")
                        pending_il = sum(1 for s in parent.ilink_senders if s["status"] == "pending")
                        self._send_json(
                            200,
                            {
                                "transport": parent.transport,
                                "send_mode": parent.send_mode,
                                "paused": parent.paused,
                                "paused_reason": parent.paused_reason,
                                "consecutive_failures": 0,
                                "pending_approvals": pending_ap,
                                "ilink_pending": pending_il,
                                "ilink_authenticated": parent.ilink_authenticated,
                                "ilink_poller_running": parent.ilink_poller_running,
                                "supports_stage": parent.transport == "wxsend",
                            },
                        )
                    return
                if parsed.path == "/approvals":
                    qs = urllib.parse.parse_qs(parsed.query)
                    want = (qs.get("status") or ["pending"])[0]
                    with parent.lock:
                        rows = [
                            dict(a)
                            for a in parent.approvals
                            if want == "all" or a["status"] == want
                        ]
                    self._send_json(200, rows)
                    return
                if parsed.path == "/ilink/pending":
                    qs = urllib.parse.parse_qs(parsed.query)
                    want = (qs.get("status") or ["all"])[0]
                    with parent.lock:
                        rows = [
                            dict(s)
                            for s in parent.ilink_senders
                            if want == "all" or s["status"] == want
                        ]
                    self._send_json(200, rows)
                    return
                self._send_json(404, {"status": "not_found"})

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n > 0 else {}
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path in ("/approve", "/reject"):
                    appr_id = str(body.get("id") or "")
                    approve = parsed.path == "/approve"
                    with parent.lock:
                        for item in parent.approvals:
                            if item["id"] == appr_id:
                                item["status"] = "approved" if approve else "rejected"
                                forced = parent.force_approve_state
                                self._send_json(
                                    200,
                                    {
                                        "status": "ok",
                                        "state": (
                                            forced
                                            if (approve and forced is not None)
                                            else ("sent" if approve else "rejected")
                                        ),
                                        "approval": dict(item),
                                    },
                                )
                                return
                    self._send_json(404, {"status": "not_found", "reason": "approval not found"})
                    return
                if parsed.path in ("/ilink/approve", "/ilink/reject"):
                    sender_id = str(body.get("sender_id") or "")
                    approve = parsed.path == "/ilink/approve"
                    with parent.lock:
                        for item in parent.ilink_senders:
                            if item["sender_id"] == sender_id:
                                item["status"] = "approved" if approve else "blocked"
                                if approve and body.get("display_name"):
                                    item["display_name"] = body["display_name"]
                                self._send_json(200, {"status": "ok", "sender": dict(item)})
                                return
                    self._send_json(404, {"status": "not_found", "reason": "sender not found"})
                    return
                self._send_json(404, {"status": "not_found"})

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.srv.daemon_threads = True
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.srv.server_address[:2]
        self.base_url = f"http://{host}:{port}"
        self.send_api_url = f"{self.base_url}/send"

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def test_bridge_url_validation_and_redirect_blocking() -> None:
    assert validate_outbound_url("http://127.0.0.1:36060/send") == "http://127.0.0.1:36060/send"
    assert validate_outbound_url("https://bridge.example.com/send") == "https://bridge.example.com/send"
    assert derive_bridge_base_url("http://127.0.0.1:36060/send") == "http://127.0.0.1:36060"
    assert derive_bridge_base_url("http://localhost:58080/send_private_msg/") == "http://localhost:58080"
    assert derive_bridge_base_url("http://[::1]:36060/send") == "http://[::1]:36060"

    for bad in (
        "",
        "ftp://127.0.0.1/send",
        "http://example.com/send",
        "https://user:pass@127.0.0.1/send",
        "http://127.0.0.1/send?foo=1",
        "http://127.0.0.1/send#frag",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/send",
        "https://[::ffff:127.0.0.1]/send",
    ):
        with pytest.raises(ValueError):
            validate_outbound_url(bad)

    for non_loopback in (
        "https://example.com/send",
        "https://169.254.169.254/latest",
        "http://10.0.0.1/send",
    ):
        with pytest.raises(ValueError):
            derive_bridge_base_url(non_loopback, require_loopback=True)

    mock_srv = _MockBridgeServer()
    try:
        mock_srv.redirect_next = True
        with pytest.raises(BridgeClientError, match="redirect blocked"):
            list_bridge_approvals(mock_srv.send_api_url, token=mock_srv.expected_token)

        st_unreachable = fetch_bridge_status("http://127.0.0.1:1/send", timeout=0.3)
        assert st_unreachable["reachable"] is False
    finally:
        mock_srv.close()


def test_bridge_client_status_approvals_ilink_and_ledger_reconciliation(tmp_path: Path) -> None:
    mock_srv = _MockBridgeServer()
    try:
        st = fetch_bridge_status(mock_srv.send_api_url)
        assert st["reachable"] is True
        assert st["transport"] == "ilink"
        assert st["ilink_authenticated"] is True
        assert st["pending_approvals"] == 1
        assert st["ilink_pending"] == 1

        # Seed matching OutboundLedger row with bridge_approval_required:apr-1
        ledger_path = tmp_path / "outbound.sqlite"
        ledger = OutboundLedger(ledger_path)
        req = OutboundRequest(
            idempotency_key="k-bridge-1",
            target="wxid_alice",
            body="hello from bridge queue",
        )
        ledger.enqueue(req)
        ledger.mark_awaiting_approval(
            "k-bridge-1",
            "bridge_approval_required:apr-1",
            metadata_update={"bridge_approval_required": True},
        )

        # CLI bridge-status / bridge-approvals / bridge-approve + reconciliation
        runner = CliRunner()
        res_st = runner.invoke(
            main,
            ["send-queue", "bridge-status", "--api-url", mock_srv.send_api_url, "--json"],
        )
        assert res_st.exit_code == 0, res_st.output
        assert json.loads(res_st.output)["transport"] == "ilink"

        res_list = runner.invoke(
            main,
            ["send-queue", "bridge-approvals", "--api-url", mock_srv.send_api_url, "--json"],
        )
        assert res_list.exit_code == 0
        assert json.loads(res_list.output)["total"] == 1

        res_approve = runner.invoke(
            main,
            [
                "send-queue",
                "bridge-approve",
                "apr-1",
                "--ledger",
                str(ledger_path),
                "--api-url",
                mock_srv.send_api_url,
                "--json",
            ],
        )
        assert res_approve.exit_code == 0, res_approve.output
        ap_payload = json.loads(res_approve.output)
        assert ap_payload["ledger_reconciled"]["matched_count"] == 1
        assert ledger.get("k-bridge-1")["state"] == DeliveryState.SENT.value

        # CLI iLink sender approve
        res_il = runner.invoke(
            main,
            [
                "send-queue",
                "ilink-approve",
                "u1@im.wechat",
                "--name",
                "VIP",
                "--api-url",
                mock_srv.send_api_url,
                "--json",
            ],
        )
        assert res_il.exit_code == 0, res_il.output
        approved_list = list_ilink_senders(mock_srv.send_api_url, status="approved")
        assert len(approved_list) == 1
        assert approved_list[0]["display_name"] == "VIP"

        # Add a second pending approval & reject via interactive review loop
        mock_srv.approvals.append(
            {
                "id": "apr-2",
                "target": "wxid_bob",
                "display_name": "Bob",
                "body": "reject me",
                "reason": "manual",
                "status": "pending",
            }
        )
        ledger.enqueue(
            OutboundRequest(
                idempotency_key="k-bridge-2",
                target="wxid_bob",
                body="reject me",
            )
        )
        ledger.mark_awaiting_approval(
            "k-bridge-2",
            "bridge_approval_required:apr-2",
            metadata_update={"bridge_approval_required": True},
        )
        res_rev = runner.invoke(
            main,
            [
                "send-queue",
                "review",
                "--ledger",
                str(ledger_path),
                "--api-url",
                mock_srv.send_api_url,
            ],
            input="r\nnot needed\n",
        )
        assert res_rev.exit_code == 0, res_rev.output
        assert ledger.get("k-bridge-2")["state"] == DeliveryState.REJECTED.value
        assert [a["status"] for a in list_bridge_approvals(mock_srv.send_api_url, status="all") if a["id"] == "apr-2"] == ["rejected"]

        # Reject iLink helper via API works cleanly too
        resolve_ilink_sender(mock_srv.send_api_url, "u1@im.wechat", approve=False)
        assert [s["status"] for s in list_ilink_senders(mock_srv.send_api_url, status="all")] == ["blocked"]
    finally:
        mock_srv.close()


def test_doctor_outbound_warns_on_wechat_42_wxsend_and_unauthenticated_ilink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "doctor_home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    # Cold-start unconfigured outbound makes zero writes and stays info
    rep_cold = run_doctor()
    ob_cold = next(c for c in rep_cold["checks"] if c["id"] == "outbound_send")
    assert ob_cold["status"] == "info"
    assert list(fake_home.iterdir()) == []

    mock_srv = _MockBridgeServer()
    try:
        monkeypatch.setenv("WECHAT_SEND_API", mock_srv.send_api_url)
        monkeypatch.setenv("WECHAT_SEND_ALLOWED_TARGETS", "filehelper")

        # WeChat 4.2+ + wxsend bridge -> warn
        mock_srv.transport = "wxsend"
        chk_wx = _check_outbound_send(None, wechat_version="4.2.1.12")
        assert chk_wx["status"] == "warn"
        assert "NSWindowSharingNone" in chk_wx["summary"]
        assert "BRIDGE_TRANSPORT=ilink" in chk_wx["hint"]

        # WeChat 4.2+ + unauthenticated ilink -> warn with qr-login hint
        mock_srv.transport = "ilink"
        mock_srv.ilink_authenticated = False
        chk_unauth = _check_outbound_send(None, wechat_version="4.2.1.12")
        assert chk_unauth["status"] == "warn"
        assert "qr-login --open" in chk_unauth["hint"]

        # 4.2+ + authenticated ilink -> ok
        mock_srv.ilink_authenticated = True
        chk_ok = _check_outbound_send(None, wechat_version="4.2.1.12")
        assert chk_ok["status"] == "ok"
        assert chk_ok["details"]["bridge"]["transport"] == "ilink"
    finally:
        mock_srv.close()


def test_bridge_hardening_proxy_bypass_redaction_and_reconcile_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3

    proxy_hits: List[str] = []

    class _ProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            proxy_hits.append(self.path)
            self.send_response(502)
            self.end_headers()

    proxy_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
    proxy_thread = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
    proxy_thread.start()
    mock_srv = _MockBridgeServer()
    try:
        # 1. ProxyHandler({}) ignores ambient HTTP_PROXY env var
        proxy_url = f"http://127.0.0.1:{proxy_srv.server_address[1]}"
        monkeypatch.setenv("HTTP_PROXY", proxy_url)
        st = fetch_bridge_status(mock_srv.send_api_url)
        assert st["reachable"] is True
        assert proxy_hits == []

        # 2. _MAX_RESPONSE_BYTES bound enforcement & secret scrubbing (both short & long tokens)
        mock_srv.oversize_next = True
        with pytest.raises(BridgeClientError, match="exceeded"):
            list_bridge_approvals(mock_srv.send_api_url)

        for secret_tok in ("ab", "tok_long_secret_xyz"):
            with pytest.raises(BridgeClientError) as exc_info:
                list_bridge_approvals("http://127.0.0.1:1/send", token=secret_tok)
            assert secret_tok not in str(exc_info.value)

        # 3. --json redaction scrubs wxid/phone/email without leaking raw bridge data
        mock_srv.approvals[0]["body"] = "Call 13800138000 or mail alice@example.com for wxid_test_leak"
        runner = CliRunner()
        res_ap = runner.invoke(
            main,
            ["send-queue", "bridge-approvals", "--api-url", mock_srv.send_api_url, "--json"],
        )
        assert res_ap.exit_code == 0
        assert "13800138000" not in res_ap.output
        assert "wxid_test_leak" not in res_ap.output
        assert "[REDACTED_WXID]" in res_ap.output

        # 4. Absent ledger creates no empty SQLite file
        missing_ledger = tmp_path / "absent.sqlite"
        res_noleg = runner.invoke(
            main,
            [
                "send-queue",
                "bridge-approve",
                "apr-1",
                "--ledger",
                str(missing_ledger),
                "--api-url",
                mock_srv.send_api_url,
                "--json",
            ],
        )
        assert res_noleg.exit_code == 0, res_noleg.output
        assert json.loads(res_noleg.output)["ledger_reconciled"]["ledger_exists"] is False
        assert not missing_ledger.exists()

        # 5. Missing/unrecognized bridge state does NOT mark ledger sent & exits 1
        ledger_path = tmp_path / "outbound.sqlite"
        ledger = OutboundLedger(ledger_path)
        ledger.enqueue(OutboundRequest(idempotency_key="k-unk", target="wxid_alice", body="hi"))
        ledger.mark_awaiting_approval(
            "k-unk",
            "bridge_approval_required:apr-unk",
            metadata_update={"bridge_approval_required": True},
        )
        mock_srv.approvals.append(
            {"id": "apr-unk", "target": "wxid_alice", "body": "hi", "status": "pending"}
        )
        mock_srv.force_approve_state = ""
        res_unk = runner.invoke(
            main,
            [
                "send-queue",
                "bridge-approve",
                "apr-unk",
                "--ledger",
                str(ledger_path),
                "--api-url",
                mock_srv.send_api_url,
                "--json",
            ],
        )
        assert res_unk.exit_code == 1
        assert ledger.get("k-unk")["state"] == DeliveryState.AWAITING_APPROVAL.value
        mock_srv.force_approve_state = None

        # 6. Staged reconciliation preserves consecutive_failures & is idempotent on 2nd call
        ledger.enqueue(OutboundRequest(idempotency_key="k-stg", target="wxid_alice", body="draft"))
        ledger.mark_awaiting_approval(
            "k-stg",
            "bridge_approval_required:apr-stg",
            metadata_update={"bridge_approval_required": True},
        )
        with sqlite3.connect(ledger_path) as conn:
            conn.execute("UPDATE queue_state SET consecutive_failures = 2 WHERE id = 1;")
            conn.commit()
        r1 = ledger.reconcile_bridge_approval("apr-stg", delivery_state=DeliveryState.STAGED.value)
        assert r1["matched_count"] == 1
        assert ledger.get("k-stg")["state"] == DeliveryState.STAGED.value
        assert ledger.queue_state()["consecutive_failures"] == 2
        r2 = ledger.reconcile_bridge_approval("apr-stg", delivery_state=DeliveryState.STAGED.value)
        assert r2["matched_count"] == 0

        # 7. Locked sqlite3 during bridge-approve returns structured partial JSON & exits 1 cleanly
        mock_srv.approvals.append(
            {"id": "apr-lock", "target": "wxid_alice", "body": "locked", "status": "pending"}
        )
        monkeypatch.setattr(
            OutboundLedger,
            "reconcile_bridge_approval",
            lambda self, *a, **kw: (_ for _ in ()).throw(sqlite3.OperationalError("database is locked")),
        )
        res_lock = runner.invoke(
            main,
            [
                "send-queue",
                "bridge-approve",
                "apr-lock",
                "--ledger",
                str(ledger_path),
                "--api-url",
                mock_srv.send_api_url,
                "--json",
            ],
        )
        assert res_lock.exit_code == 1
        lock_payload = json.loads(res_lock.output)
        assert lock_payload["status"] == "partial"
        assert lock_payload["ledger_reconciled"]["reconciled"] is False
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        mock_srv.close()
