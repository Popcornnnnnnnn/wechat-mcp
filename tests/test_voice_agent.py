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

"""Synthetic owner settings, simulated call and local viewer."""
from http.client import HTTPConnection
import json
import os
import re
import signal
import threading
import time
from urllib.parse import urlsplit

from click.testing import CliRunner
import pytest

from chatvault_mcp.cli import main
from chatvault_mcp.voice import agent, live, macos_audio, tasks, transcripts
from tests.test_voice_call_audio import (
    _invoke_call,
    _live_cli,
    isolate_audio as isolate_audio,
    live_call as live_call,
    route as route,
)


@pytest.mark.parametrize("raw", [
    '[]', '{"steering": "off"}', '{"follow_up": 1}', '{"public_facts": "sample"}',
    '{"steering":false,"steering":true}', '{"unknown":true}', '{"public_facts":[1]}',
    '{"public_facts":[""]}', '{"public_facts":["private\\nline"]}', "x" * 16385,
    json.dumps({"public_facts": ["sample"] * 13}),
])
def test_agent_config_fails_closed(tmp_path, raw):
    f = tmp_path / "agent.json"
    f.write_text(raw)
    with pytest.raises(ValueError):
        agent.AgentOptions.read(f)


def test_agent_permissions_are_explicit(route, tmp_path):
    path = tmp_path / "agent.json"
    path.write_text('{"steering":true}')
    assert _invoke_call("--agent", str(path)).exit_code == 2
    result = _live_cli("--agent", str(path))
    assert result.exit_code == 2 and "--view" in result.output and not route.events
    assert not live.LiveBackend(None, "voice", None, False).steering
    assert agent.AgentOptions() == agent.AgentOptions((), False, False)


def test_one_direction_only_during_active_media_and_no_replay(monkeypatch):
    current = 10
    monkeypatch.setattr(agent, "time", type("Clock", (), {"monotonic": lambda: current}))
    s = agent.Steering()
    with pytest.raises(RuntimeError):
        s.submit("not yet")
    assert s.take(True) is None
    for invalid in ["", " ", "a" * 121, "two\nlines"]:
        with pytest.raises(ValueError):
            s.submit(invalid)
    first = s.submit("问几点到")
    with pytest.raises(RuntimeError):
        s.submit("duplicate")
    msg = s.take(True)
    assert msg["type"] == "session.instructions.append" and msg["event_id"] == first
    assert msg["delegation_id"] is None and "几点到" in msg["content"]
    assert s.status() == "sending"
    s.sent(first)
    s.acknowledge("other", accepted=True)
    assert s.status() == "sent"
    current += 9
    assert s.take(True) is None and s.status() == "unknown"
    s.acknowledge(first, accepted=False)
    assert s.status() == "failed"
    s.submit("discard on route loss")
    assert s.take(False) is None and s.status() == "paused"
    assert s.take(True) is None and s.status() == "failed"
    s.submit("late")
    current += 3
    assert s.take(True) is None and s.status() == "failed"
    s.end()
    assert not s.take(True) and s.status() == "ended"
    with pytest.raises(RuntimeError):
        s.submit("ended")


def test_call_followup_and_public_facts_are_separate_from_transcripts(live_call, tmp_path):
    profile = tmp_path / "demo.json"
    profile.write_text(json.dumps({"public_facts": ["Use the parcel locker."], "follow_up": True}))
    result, payload = live_call.invoke("--agent", str(profile))
    assert result.exit_code == 0 and "transcript_id" not in payload
    assert "Use the parcel locker." in live_call.messages[0]["session"]["instructions"]
    assert "Use the parcel locker." not in result.output
    assert not (tmp_path / "call-transcripts").exists()
    assert live_call.notifications[0]["title"] == "Call follow-up saved"
    runner = CliRunner()
    args = ["calls", "--tasks", "--json"]
    listing = json.loads(runner.invoke(main, args).stdout)
    assert listing["count"] == 1
    task = listing["tasks"][0]
    assert "快递到了" in task["text"] and "我记下了" not in task["text"]
    assert task["id"] == payload["follow_up_id"] and not task["done"]
    assert json.loads(runner.invoke(main, args + ["--done", task["id"]]).stdout)["done"]
    assert json.loads(runner.invoke(main, args).stdout)["count"] == 0
    assert runner.invoke(main, ["calls", "--done", task["id"]]).exit_code == 2
    assert runner.invoke(main, args + ["--transcripts"]).exit_code == 2


def test_live_owner_direction_round_trip(live_call, monkeypatch, tmp_path):
    import asyncio
    from websockets.asyncio.client import ClientConnection

    original = ClientConnection.send
    frames_during_send = []
    statuses = []

    async def delayed(ws, message, *args, **kwargs):
        if json.loads(message)["type"] == "session.instructions.append":
            before = len(live_call.played)
            await asyncio.sleep(0.25)
            frames_during_send.append(len(live_call.played) - before)
        return await original(ws, message, *args, **kwargs)

    monkeypatch.setattr(ClientConnection, "send", delayed)
    live_call.scenario = "steering"
    profile = tmp_path / "agent.json"
    profile.write_text('{"steering":true}')
    workers = []

    def drive(url):
        parts = urlsplit(url)
        conn = HTTPConnection(parts.hostname, parts.port, timeout=2)
        sent = False
        try:
            for _ in range(120):
                conn.request("GET", parts.path)
                page = conn.getresponse().read().decode()
                state = re.search(r'id="steering-status" data-status="([a-z]+)"', page).group(1)
                if not sent and state == "ready":
                    conn.request("POST", parts.path, json.dumps({"text": "问一下对方的到达时间"}),
                                 {"Origin": "http://" + parts.netloc, "Content-Type": "application/json"})
                    res = conn.getresponse()
                    statuses.append(res.status)
                    res.read()
                    sent = True
                if state == "sending" and "sending" not in statuses:
                    statuses.append("sending")
                if state == "accepted" and "请问几点到" in page and "accepted" not in statuses:
                    statuses.append("accepted")
                if state == "ended":
                    return
                time.sleep(0.025)
        finally:
            conn.close()

    def open_view(view):
        thread = threading.Thread(target=drive, args=(view.url,))
        workers.append(thread)
        thread.start()

    monkeypatch.setattr(transcripts.CallView, "open", open_view)
    result, payload = live_call.invoke("--agent", str(profile), "--view", "--max-seconds", "2")
    for worker in workers:
        worker.join(timeout=2)
    assert statuses == [202, "sending", "accepted"], result.stderr
    assert len(frames_during_send) == 1 and frames_during_send[0] >= 2
    commands = [e for e in live_call.messages if e["type"] == "session.instructions.append"]
    assert len(commands) == 1 and "问一下对方的到达时间" in commands[0]["content"]
    assert "问一下对方的到达时间" not in result.output
    assert "follow_up_id" not in payload and not (tmp_path / "call-tasks").exists()
    assert "请问几点到" in payload["assistant_replies"][-1]


def test_followup_storage_failure_does_not_claim_success(live_call, tmp_path):
    profile = tmp_path / "test.json"
    profile.write_text('{"follow_up": true}')
    (tmp_path / "call-tasks").write_text("synthetic obstacle")
    result, payload = live_call.invoke("--agent", str(profile))
    assert result.exit_code == 0 and payload["follow_up_error"] == "save_failed"
    assert "follow_up_id" not in payload and "Cannot save" in result.stderr
    assert live_call.notifications[0]["title"] == "Call assistant"
    assert str(tmp_path) not in result.stderr


@pytest.mark.parametrize("save", [False, True])
def test_viewer_discloses_followup_retention_separately(tmp_path, save):
    call = transcripts.Conversation("openai-live", tmp_path / "records" if save else None, follow_up=True)
    call.status("connecting")
    call.status("in_call")
    for zh, pending, saved, failed in (
        (False, "A follow-up will keep a caller excerpt", "Follow-up excerpt saved", "Follow-up save failed"),
        (True, "待办会保存留言摘录", "待办已保存留言摘录", "待办保存失败"),
    ):
        call.follow_up = "pending"
        page = transcripts.render_call(call, zh, "in_call")
        assert pending in page
        assert (("逐字稿未保存" if zh else "Transcript not saved") in page) is not save
        call.follow_up = "saved"
        assert saved in transcripts.render_call(call, zh, "ended")
        call.follow_up = "failed"
        assert failed in transcripts.render_call(call, zh, "ended")
    call.close()


@pytest.mark.parametrize("terminal", [False, True])
def test_unsuccessful_desktop_notification_is_reported(monkeypatch, terminal):
    from types import SimpleNamespace
    from chatvault_mcp.platform import notifier
    monkeypatch.setattr(notifier.sys, "platform", "darwin")
    monkeypatch.setattr(notifier.shutil, "which", lambda _: "mock" if terminal else None)
    monkeypatch.setattr(notifier.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=1))
    assert notifier.MacOSNotifier().notify(title="test", message="test") == "notify_error"


@pytest.mark.skipif(os.name != "posix", reason="POSIX interrupt handlers")
@pytest.mark.parametrize("phase, sig", [("hangup", signal.SIGINT), ("saved", signal.SIGTERM)])
def test_interrupt_during_cleanup_preserves_answer_and_one_task(live_call, route, tmp_path, monkeypatch, phase, sig):
    profile = tmp_path / "agent.json"
    profile.write_text('{"follow_up":true}')
    previous = signal.getsignal(sig)
    if phase == "hangup":
        live_call.scenario = "time_limit"
        route.process = macos_audio.WeChatAudio(12, (78,), (42,))

        def probe():
            if "close" in route.events and route.process.mic_pid:
                route.process = macos_audio.WeChatAudio()
                signal.raise_signal(sig)
            return route.process

        monkeypatch.setattr(macos_audio, "wechat_audio", probe)
    else:
        save = tasks._save

        def interrupt_after_save(*args, **kwargs):
            save(*args, **kwargs)
            signal.raise_signal(sig)

        monkeypatch.setattr(tasks, "_save", interrupt_after_save)
    result, payload = live_call.invoke("--route", "silent" if phase == "hangup" else "speaker",
                                       "--agent", str(profile), "--save-transcript")
    assert signal.getsignal(sig) == previous
    assert result.exit_code == 1 and payload["outcome"]["action"] == "interrupted"
    assert payload["outcome"]["answered"] and "快递到了" in payload["summary"]
    task, = tasks.list_followups(tmp_path / "call-tasks", 10)
    assert task["id"] == payload["follow_up_id"] and "快递到了" in task["text"]
    saved = transcripts.load_saved(tmp_path / "call-transcripts", payload["transcript_id"])
    assert not saved.save_error and "快递到了" in saved.turns[0]["text"]
    assert len(live_call.notifications) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX interrupt handlers")
def test_interrupt_after_failed_connect_keeps_answer_and_error(live_call, route, monkeypatch):
    from chatvault_mcp.voice import audio

    live_call.scenario = "offline"
    route.process = macos_audio.WeChatAudio(12, (78,), (42,))
    idle = audio._silent_idle

    def hangup(**kwargs):
        if kwargs.get("wait_for_end") and route.process.mic_pid:
            route.process = macos_audio.WeChatAudio()
            signal.raise_signal(signal.SIGINT)
            signal.raise_signal(signal.SIGTERM)
        return idle(**kwargs)

    monkeypatch.setattr(audio, "_silent_idle", hangup)
    result, payload = live_call.invoke("--route", "silent", "--max-seconds", "3")
    assert result.exit_code == 1 and not live_call.connections
    outcome = payload["outcome"]
    assert outcome["answered"] and outcome["action"] == "interrupted"
    assert outcome["reason"] == "live_error" and "Cannot reach OpenAI" in outcome["error"]
