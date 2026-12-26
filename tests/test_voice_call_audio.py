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

"""Offline tests for virtual-audio plumbing, VAD, brains, and call assistant wiring."""

from array import array
import json
import os
from pathlib import Path
import stat
import sys

import pytest

from chatvault_mcp.voice import audio, live, macos_audio
from chatvault_mcp.voice.assistant import (
    DEFAULT_CALL_WHISPER_PROMPT,
    BrainReply,
    CommandBrain,
    ScriptedScreeningBrain,
    VirtualAudioCallBackend,
    classify_urgency,
    urgency_status,
)
from chatvault_mcp.voice.audio import (
    AudioDevice,
    AudioDeviceError,
    EnergyVad,
    VirtualAudioSession,
    choose_playback_device,
    normalize_pcm16,
    parse_capture_devices,
    parse_playback_devices,
    pcm16_rms,
    resolve_device,
    restore_pending_audio_state,
)
from chatvault_mcp.voice.screening import ScreeningPolicy, VoiceCallScreener, decide_incoming_call


@pytest.fixture(autouse=True)
def isolate_audio(monkeypatch, tmp_path):
    monkeypatch.delenv("CHATVAULT_SAVE_TRANSCRIPT", raising=False)
    monkeypatch.setenv("CHATVAULT_RUNTIME_DIR", str(tmp_path))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(live, "_keychain_key", lambda: pytest.fail("Unexpected Keychain access"))
    monkeypatch.setattr(live, "_ENDPOINT", "ws://127.0.0.1:1")
    monkeypatch.setattr(macos_audio, "_load", lambda: pytest.fail("Unexpected CoreAudio access"))
    monkeypatch.setattr(audio, "CALL_TEMP_ROOT", tmp_path / "call-tmp")
    monkeypatch.setattr(audio, "DEFAULT_AUDIO_STATE_PATH", tmp_path / "state.json")


def _pcm(samples):
    arr = array("h", samples)
    if sys.byteorder != "little":
        arr.byteswap()
    return arr.tobytes()


def _silence(frames=960):
    return _pcm([0] * frames)


def _tone(frames=960, amplitude=1500):
    return _pcm([amplitude if i % 2 == 0 else -amplitude for i in range(frames)])


def test_parse_capture_and_playback_device_fixtures():
    cap_text = """
[AVFoundation indev @ 0x1] AVFoundation video devices:
[AVFoundation indev @ 0x1] [0] FaceTime HD Camera  [uid:ABC]
[AVFoundation indev @ 0x1] AVFoundation audio devices:
[AVFoundation indev @ 0x1] [0] BlackHole 2ch  [uid:BlackHole2ch_UID]
[AVFoundation indev @ 0x1] [1] USB Microphone  [uid:AppleUSBAudioEngine:Vendor:Name:Serial] [serial:Serial]
[AVFoundation indev @ 0x1] [2] MacBook Pro Microphone  [uid:BuiltInMicrophoneDevice]
"""
    assert parse_capture_devices(cap_text)[0].uid == "BlackHole2ch_UID"
    assert parse_capture_devices(cap_text) == [
        AudioDevice(index=0, name="BlackHole 2ch"),
        AudioDevice(index=1, name="USB Microphone"),
        AudioDevice(index=2, name="MacBook Pro Microphone"),
    ]
    play_text = """
[AudioToolbox @ 0x2] CoreAudio devices:
[AudioToolbox @ 0x2] [0]                   DELL U2725QE, UUID1
[AudioToolbox @ 0x2] [3]                  BlackHole 2ch, BlackHole2ch_UID
[AudioToolbox @ 0x2] [6]         OrayVirtualAudioDevice, OrayVirtualAudioDevice_UID
"""
    assert parse_playback_devices(play_text) == [
        AudioDevice(index=0, name="DELL U2725QE"),
        AudioDevice(index=3, name="BlackHole 2ch"),
        AudioDevice(index=6, name="OrayVirtualAudioDevice"),
    ]


def test_resolve_device_by_index_name_and_substring():
    devices = [
        AudioDevice(0, "BlackHole 2ch"),
        AudioDevice(1, "USB Microphone"),
        AudioDevice(2, "OrayVirtualAudioDevice"),
    ]
    assert resolve_device("0", devices, kind="capture") == devices[0]
    assert resolve_device("blackhole 2ch", devices, kind="capture") == devices[0]
    assert resolve_device("Oray", devices, kind="playback") == devices[2]
    try:
        resolve_device("BlackHole 16ch", devices, kind="playback")
    except AudioDeviceError as exc:
        assert "BlackHole 16ch" in str(exc) and "available" in str(exc)
    else:
        raise AssertionError("expected AudioDeviceError")


def test_choose_playback_device_prefers_distinct_blackhole_and_rejects_same_only():
    capture = AudioDevice(0, "BlackHole 2ch")
    with_second = [
        AudioDevice(3, "BlackHole 2ch"),
        AudioDevice(4, "BlackHole 16ch"),
        AudioDevice(5, "OrayVirtualAudioDevice"),
    ]
    assert choose_playback_device(capture, with_second) == AudioDevice(4, "BlackHole 16ch")
    devices = [
        AudioDevice(3, "BlackHole 2ch"),
        AudioDevice(4, "OrayVirtualAudioDevice"),
    ]
    try:
        choose_playback_device(capture, devices)
    except AudioDeviceError as exc:
        assert "second loopback" in str(exc)
    else:
        raise AssertionError("expected AudioDeviceError")
    try:
        choose_playback_device(capture, [AudioDevice(3, "BlackHole 2ch"), AudioDevice(4, "DELL U2725QE")])
    except AudioDeviceError as exc:
        assert "second loopback" in str(exc)
    else:
        raise AssertionError("expected AudioDeviceError")


def test_pcm_rms_and_normalization():
    assert pcm16_rms(b"") == 0.0
    assert pcm16_rms(_silence()) == 0.0
    quiet = _pcm([10, -10] * 480)
    assert 9 < pcm16_rms(quiet) < 11
    loud = normalize_pcm16(quiet, target_peak=1000, max_gain=64)
    samples = array("h")
    samples.frombytes(loud)
    assert max(abs(x) for x in samples) <= 1000
    assert max(abs(x) for x in samples) >= 600
    assert normalize_pcm16(_silence(), target_peak=1000) == _silence()


def test_energy_vad_emits_one_utterance_after_silence():
    vad = EnergyVad(rms_threshold=200.0, min_speech_ms=180, silence_ms=240, pre_roll_ms=60)
    assert vad.frame_bytes == 1920
    out = None
    for _ in range(3):
        out, voiced = vad.feed(_silence())
        assert out is None and not voiced
    for _ in range(4):
        out, voiced = vad.feed(_tone())
        assert out is None and voiced
    for _ in range(4):
        out, voiced = vad.feed(_silence())
    assert out is not None
    assert len(out) > 4 * 1920  # includes pre-roll and trailing silence
    assert pcm16_rms(out) > 0
    out_again, _ = vad.feed(_silence())
    assert out_again is None


def test_energy_vad_drops_short_click_below_min_speech():
    vad = EnergyVad(rms_threshold=200.0, min_speech_ms=180, silence_ms=240, pre_roll_ms=60)
    out, _ = vad.feed(_tone())
    assert out is None
    for _ in range(5):
        out, _ = vad.feed(_silence())
    assert out is None
    assert not vad._in_speech


def test_allow_any_policy_is_explicit_and_still_honors_block_and_human_lists():
    policy = ScreeningPolicy(enabled=True, auto_answer=True, allow_any=True, disclosure="hello")
    decision = decide_incoming_call(policy=policy, caller_keys=["wxid_unknown"])
    assert decision.action == "auto_answer" and decision.disclosure == "hello"
    blocked = ScreeningPolicy(enabled=True, auto_answer=True, allow_any=True, blocklist=["wxid_bad"], disclosure="hello")
    assert decide_incoming_call(policy=blocked, caller_keys=["wxid_bad"]).action == "ignore"
    human = ScreeningPolicy(enabled=True, auto_answer=True, allow_any=True, human_only=["Boss"], disclosure="hello")
    assert decide_incoming_call(policy=human, caller_keys=["Boss"]).reason == "human_only"
    parsed = ScreeningPolicy.from_mapping({"enabled": True, "auto_answer": True, "allow_any": True})
    assert parsed.allow_any is True


def test_scripted_brain_is_one_turn_with_urgency_and_summary():
    brain = ScriptedScreeningBrain()
    normal = brain.respond(disclosure="d", caller_utterances=["不急，明天下午开会，麻烦确认一下"], transcript=[])
    assert normal.done and normal.urgent is False
    assert "转告" in normal.text
    assert normal.summary == "非紧急：不急，明天下午开会，麻烦确认一下（原始转写，可能有误）"
    uncertain = brain.respond(disclosure="d", caller_utterances=["明天下午开会，麻烦确认一下"], transcript=[])
    assert uncertain.done and uncertain.urgent is True
    assert uncertain.text == "好的，我记下了，马上转告机主。"
    delivery = brain.respond(disclosure="d", caller_utterances=["我把快递放门口了"], transcript=[])
    assert delivery.urgent and "急事" not in delivery.text
    assert uncertain.summary == "紧急（未明确，按紧急处理）：明天下午开会，麻烦确认一下（原始转写，可能有误）"
    urgent = brain.respond(disclosure="d", caller_utterances=["很急，马上回电话"], transcript=[])
    assert urgent.done and urgent.urgent is True and "马上" in urgent.text
    assert urgent.summary == "紧急：很急，马上回电话（原始转写，可能有误）"
    not_urgent = brain.respond(disclosure="d", caller_utterances=["不着急，晚点回我"], transcript=[])
    assert not_urgent.urgent is False
    assert urgency_status("不急") == "non_urgent"
    assert urgency_status("有急事") == "urgent"
    assert urgency_status("明天开会") == "uncertain"
    assert classify_urgency("不急") is False
    assert classify_urgency("有急事") is True
    assert classify_urgency("明天开会") is True


def test_command_brain_json_plain_and_failure():
    ok_cmd = (
        f"{sys.executable} -c \"import json,sys; d=json.load(sys.stdin); "
        "print(json.dumps({'reply': d['last_utterance'] + ' noted', 'done': True}))\""
    )
    brain = CommandBrain(ok_cmd, timeout_seconds=10)
    reply = brain.respond(disclosure="d", caller_utterances=["hello"], transcript=[])
    assert reply == BrainReply("hello noted", True)

    plain_cmd = f"{sys.executable} -c \"print('plain reply')\""
    assert CommandBrain(plain_cmd, timeout_seconds=10).respond(
        disclosure="d", caller_utterances=["x"], transcript=[]
    ) == BrainReply("plain reply", False)

    fail_cmd = f"{sys.executable} -c \"import sys; sys.stderr.write('bad'); sys.exit(3)\""
    try:
        CommandBrain(fail_cmd, timeout_seconds=10).respond(disclosure="d", caller_utterances=["x"], transcript=[])
    except RuntimeError as exc:
        assert "exited 3" in str(exc)
    else:
        raise AssertionError("expected RuntimeError")


class _FakeCapture:
    def __init__(self):
        self.closed = False

    def drain(self):
        return b""

    def close(self):
        self.closed = True


class _FakeSession:
    def __init__(self, frames=None, *, wait_result=True, fail_start=False):
        self.frames = list(frames or [])
        self.wait_result = wait_result
        self.fail_start = fail_start
        self.started = False
        self.closed = False
        self.spoken = []
        self.warnings = []
        self.time = 0.0

    def check_call(self):
        pass

    def start(self, *, wait_timeout=None, **kwargs):
        if wait_timeout and not self.wait_result:
            self.close()
            raise AudioDeviceError("timeout")
        if self.fail_start:
            raise RuntimeError("start failed")
        self.started = True

    def read_frame(self, nbytes, *, timeout=0.5):
        self.time += 0.06
        if self.frames:
            return self.frames.pop(0)
        self.time += max(timeout, 0.2)
        return b""

    def flush(self):
        pass

    def speak(self, text):
        self.spoken.append(text)

    def close(self):
        self.closed = True


class _FakeTranscriber:
    def __init__(self, texts):
        self.texts = list(texts)

    def transcribe(self, wav_path):
        assert Path(wav_path).is_file()
        return self.texts.pop(0) if self.texts else ""


def _call_frames():
    frames = [_silence(), _silence()]
    frames += [_tone() for _ in range(4)]
    frames += [_silence() for _ in range(18)]
    return frames


def test_backend_plan_a_one_turn_with_summary_metrics_and_transcript():
    session = _FakeSession(_call_frames())
    transcriber = _FakeTranscriber(["很急，明天下午三点开会"])
    logs = []
    backend = VirtualAudioCallBackend(
        session=session,
        transcriber=transcriber,
        brain=ScriptedScreeningBrain(),
        vad=EnergyVad(rms_threshold=200.0, min_speech_ms=180, silence_ms=240),
        idle_timeout_seconds=0.5,
        logger=logs.append,
        clock=lambda: session.time,
    )
    policy = ScreeningPolicy(
        enabled=True,
        auto_answer=True,
        allow_any=True,
        disclosure="你好，我是本地助理，请问有什么事？",
        max_call_seconds=60,
    )
    screener = VoiceCallScreener(policy)
    outcome = screener.screen_incoming_call(backend, caller_keys=["wxid_alice"])
    assert outcome.action == "auto_answer" and outcome.answered
    assert session.started and session.closed
    assert session.spoken[0] == "你好，我是本地助理，请问有什么事？"
    assert any("马上通知机主" in s for s in session.spoken)
    assert backend.caller_utterances == ["很急，明天下午三点开会"]
    assert [m["role"] for m in backend.transcript] == ["assistant", "caller", "assistant"]
    assert backend.urgent is True
    assert backend.summary_text == "紧急：很急，明天下午三点开会（原始转写，可能有误）"
    assert "Caller: 很急，明天下午三点开会" in outcome.transcript
    assert any("[caller] transcript captured" in line for line in logs)
    assert not any("很急，明天下午三点开会" in line for line in logs)
    for key in (
        "startup_seconds",
        "disclosure_playback_seconds",
        "stt_seconds",
        "brain_seconds",
        "reply_playback_seconds",
        "total_seconds",
        "call_start_to_reply_seconds",
        "caller_speech_to_reply_seconds",
    ):
        assert key in backend.metrics, key


def test_backend_wait_timeout_and_start_failure_clean_up():
    session = _FakeSession(wait_result=False)
    backend = VirtualAudioCallBackend(
        session=session,
        transcriber=_FakeTranscriber([]),
        brain=ScriptedScreeningBrain(),
        wait_for_audio=True,
        wait_timeout_seconds=1.0,
        clock=lambda: session.time,
    )
    notes = []
    policy = ScreeningPolicy(enabled=True, auto_answer=True, allow_any=True, disclosure="d")
    outcome = VoiceCallScreener(policy, notifier=notes.append).screen_incoming_call(
        backend, caller_keys=["x"]
    )
    assert outcome.action == "notify" and outcome.reason == "accept_failed"
    assert session.closed and notes == ["accept_failed"]

    failing = _FakeSession(fail_start=True)
    backend2 = VirtualAudioCallBackend(
        session=failing,
        transcriber=_FakeTranscriber([]),
        brain=ScriptedScreeningBrain(),
        clock=lambda: failing.time,
    )
    assert backend2.accept_call() is False
    assert backend2.caller_utterances == []


def test_backend_brain_failure_speaks_safe_fallback():
    session = _FakeSession(_call_frames())

    class BoomBrain:
        def respond(self, **kwargs):
            raise RuntimeError("brain down")

    backend = VirtualAudioCallBackend(
        session=session,
        transcriber=_FakeTranscriber(["你好"]),
        brain=BoomBrain(),
        vad=EnergyVad(rms_threshold=200.0, min_speech_ms=180, silence_ms=240),
        idle_timeout_seconds=0.5,
        clock=lambda: session.time,
    )
    policy = ScreeningPolicy(enabled=True, auto_answer=True, allow_any=True, disclosure="d")
    outcome = VoiceCallScreener(policy).screen_incoming_call(backend, caller_keys=["x"])
    assert outcome.answered and session.closed
    assert any("暂时有点问题" in s for s in session.spoken)
    assert backend.summary_text


@pytest.fixture
def route(monkeypatch, tmp_path):
    """Synthetic device state. No access to a host audio client or device."""
    from types import SimpleNamespace

    cap = AudioDevice(0, "BlackHole 2ch")
    play = AudioDevice(3, "MacBook Pro Speakers")
    state = SimpleNamespace(
        muted=True,
        volumes={78: {0: 0.75}, 100: {1: 0.7, 2: 0.8}},
        defaults={"input": 139, "output": 117},
        events=[], journal=tmp_path / "route.json",
        clock=0.0, process=macos_audio.WeChatAudio(12, (78,), (139,)),
        frames=_call_frames(), drains=0, spoken=[],
    )

    def set_default(kind, device):
        assert state.journal.is_file()
        state.events.append((kind, device))
        state.defaults[kind] = device
        return True

    def set_volume(device, value):
        assert state.journal.is_file()
        state.events.append(("volume", device, value))
        state.volumes[device] = dict.fromkeys(state.volumes[device], value)
        return True

    def restore_volume(device, values):
        state.events.append(("restore", device, values))
        state.volumes[device].update(values)
        return True

    class Capture(_FakeCapture):
        def __init__(self, *args, **kwargs):
            super().__init__()
            state.gain = kwargs.get("gain_db")
            state.rate = kwargs.get("sample_rate")

        def start(self):
            state.events.append("start")
            return self

        def read(self, nbytes, timeout):
            state.clock += 0.06
            return state.frames.pop(0) if state.frames else _silence()

        def drain(self):
            state.drains += 1

        def close(self):
            state.events.append("close")

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(audio, "DEFAULT_AUDIO_STATE_PATH", state.journal)
    monkeypatch.setattr(audio, "_process_identity", lambda pid: ("", ""))
    monkeypatch.setattr(audio, "list_capture_devices", lambda: [cap])
    feed = AudioDevice(5, "ChatVault Mic Feed")
    monkeypatch.setattr(audio, "list_playback_devices", lambda: [play, AudioDevice(4, "BlackHole 16ch"), feed])
    monkeypatch.setattr(audio, "CaptureStream", Capture)
    monkeypatch.setattr(audio, "speak_with_say", lambda text, **kwargs: state.spoken.append(text))
    monkeypatch.setattr(audio, "time", SimpleNamespace(
        monotonic=lambda: state.clock, sleep=lambda t: setattr(state, "clock", state.clock + t),
    ))
    monkeypatch.setattr(macos_audio, "wechat_audio", lambda: state.process)
    monkeypatch.setattr(macos_audio, "get_output_mute", lambda dev: state.muted)
    monkeypatch.setattr(macos_audio, "set_output_mute", lambda dev, val: setattr(state, "muted", val) or True)
    monkeypatch.setattr(macos_audio, "is_silent_pair", lambda mic, feed: (mic, feed) == (42, 100))
    monkeypatch.setattr(macos_audio, "get_default_device", state.defaults.get)
    monkeypatch.setattr(macos_audio, "set_default_device", set_default)
    monkeypatch.setattr(macos_audio, "find_device", lambda name: macos_audio.CoreAudioDevice(
        78 if name == cap.name else 42 if name == "ChatVault Mic" else 100, name,
    ))
    monkeypatch.setattr(macos_audio, "get_output_volume_state", lambda dev: state.volumes[dev].copy())
    monkeypatch.setattr(macos_audio, "set_output_volume", set_volume)
    monkeypatch.setattr(macos_audio, "restore_output_volume_state", restore_volume)
    state.session = lambda **kw: VirtualAudioSession(
        capture_device=cap, playback_device=feed if kw.get("route") == "silent" else play,
        state_path=state.journal, route=kw.pop("route", "speaker"), **kw,
    )
    return state


def _assert_restored(route):
    assert route.muted
    assert route.defaults == {"input": 139, "output": 117}
    assert route.volumes == {78: {0: 0.75}, 100: {1: 0.7, 2: 0.8}}
    assert not route.journal.exists()


@pytest.mark.parametrize("crash", [False, True])
def test_speaker_route_restores_volume_keys_and_never_sets_input(route, crash):
    session = route.session()
    session.start()
    assert route.defaults == {"input": 139, "output": 78}
    assert route.volumes == {78: {0: 1.0}, 100: {1: 0.4, 2: 0.4}}
    assert route.gain == 32
    route.volumes[78][0] = 0.25  # volume keys affect the temporary default
    if crash:
        saved = json.loads(route.journal.read_text())
        assert saved["capture_volume"] == {"0": 0.75}
        assert "default_input" not in saved
        route.process = macos_audio.WeChatAudio()
        with pytest.raises(AudioDeviceError, match="microphone"):
            route.session().start(wait_timeout=0.5)
    else:
        session.close()
        assert "close" in route.events
    _assert_restored(route)
    assert not any(e[0] == "input" for e in route.events)


@pytest.mark.parametrize("crash", [False, True])
def test_speaker_route_preserves_user_changes(route, crash):
    session = route.session()
    session.start()
    route.defaults.update(input=80, output=81)
    route.volumes[100][1] = 0.55
    route.volumes[78][0] = 0.6
    if crash:
        assert restore_pending_audio_state(route.journal)
    else:
        session.close()
    assert route.defaults == {"input": 80, "output": 81}
    assert route.volumes == {78: {0: 0.6}, 100: {1: 0.55, 2: 0.8}}
    assert not route.journal.exists()


def test_wait_requires_mic_then_confirmed_wechat_output(route, monkeypatch):
    def probe():
        if route.clock < 0.4:
            assert not route.events and not route.journal.exists()
            return macos_audio.WeChatAudio()
        if route.clock < 1.0:
            assert not route.spoken and "start" not in route.events
            return macos_audio.WeChatAudio(12, (117,))
        return route.process

    monkeypatch.setattr(macos_audio, "wechat_audio", probe)
    session = route.session()
    session.start(wait_timeout=2)
    session.speak("test")
    assert route.clock >= 1 and route.spoken == ["test"]
    session.close()
    _assert_restored(route)


def test_wait_timeout_does_not_touch_devices(route):
    route.process = macos_audio.WeChatAudio()
    with pytest.raises(AudioDeviceError, match="microphone"):
        route.session().start(wait_timeout=1)
    assert not route.events
    _assert_restored(route)


def test_wechat_not_following_aborts_before_disclosure(route):
    route.process = macos_audio.WeChatAudio(12, (117,))
    with pytest.raises(AudioDeviceError, match="WeChat did not switch"):
        route.session().start(wait_timeout=1)
    assert 12 <= route.clock < 13 and not route.spoken
    _assert_restored(route)


def test_older_macos_waits_for_audio_before_switch(route):
    route.process = None
    session = route.session()
    session.start(wait_timeout=2)
    assert route.events[:2] == ["start", ("output", 78)]
    assert route.clock >= 0.36 and session.warnings
    session.close()
    _assert_restored(route)


def test_explicit_dual_loopback_and_capture_failure_restore(route):
    def fail(dev):
        assert route.defaults == {"input": 100, "output": 78}
        assert route.volumes[100] == {1: 1.0, 2: 1.0}
        raise RuntimeError("ffmpeg missing")

    session = route.session(route="loopback", capture_factory=fail)
    with pytest.raises(RuntimeError, match="ffmpeg missing"):
        session.start()
    _assert_restored(route)


def test_journal_write_failure_prevents_route_change(route, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(audio, "_write_private_json", fail)
    with pytest.raises(AudioDeviceError, match="disk full"):
        route.session().start()
    assert not route.events
    _assert_restored(route)


def test_close_retries_failed_restore_and_clears_journal_on_success(route, monkeypatch):
    session = route.session()
    session.start()
    route.volumes[78][0] = 0.3
    with monkeypatch.context() as patch:
        patch.setattr(macos_audio, "restore_output_volume_state", lambda *args: False)
        session.close()
        assert route.journal.exists()
        with pytest.raises(AudioDeviceError, match="recovery failed"):
            route.session().start()
    session.close()
    _assert_restored(route)


def test_pending_state_restores_volume_and_defaults_without_ffmpeg(monkeypatch, tmp_path):
    import chatvault_mcp.voice.audio as audio_mod

    monkeypatch.setattr(audio_mod.sys, "platform", "darwin")
    events = []
    state_path = tmp_path / "audio-state.json"
    state_path.write_text(
        json.dumps(
            {
                "schema": "chatvault.call_audio_route.v1",
                "pid": 123,
                "playback_device_id": 100,
                "playback_volume": {"0": 0.4375},
                "playback_volume_applied": {"0": 1.0},
                "defaults_switched": True,
                "default_input": 139,
                "default_output": 117,
                "default_input_applied": 100,
                "default_output_applied": 78,
                "capture_device_id": 78,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(macos_audio, "get_output_volume_state", lambda dev_id: {0: 1.0})
    monkeypatch.setattr(
        macos_audio,
        "restore_output_volume_state",
        lambda dev_id, state: events.append(("restore_vol", dev_id, state)) or True,
    )
    monkeypatch.setattr(
        macos_audio,
        "get_default_device",
        lambda kind: 100 if kind == "input" else 78,
    )
    monkeypatch.setattr(
        macos_audio,
        "set_default_device",
        lambda kind, dev_id: events.append(("default", kind, dev_id)) or True,
    )
    import chatvault_mcp.voice.audio as audio_mod

    monkeypatch.setattr(
        audio_mod,
        "ffmpeg_executable",
        lambda: (_ for _ in ()).throw(AssertionError("ffmpeg must not be required to restore state")),
    )
    assert restore_pending_audio_state(state_path) is True
    assert ("restore_vol", 100, {0: 0.4375}) in events
    assert ("default", "input", 139) in events
    assert ("default", "output", 117) in events
    assert not state_path.exists()


def test_pending_state_preserves_user_changed_volume_and_defaults(monkeypatch, tmp_path):
    import chatvault_mcp.voice.audio as audio_mod

    monkeypatch.setattr(audio_mod.sys, "platform", "darwin")
    events = []
    state_path = tmp_path / "audio-state.json"
    state_path.write_text(
        json.dumps(
            {
                "schema": "chatvault.call_audio_route.v1",
                "pid": 123,
                "playback_device_id": 100,
                "playback_volume": {"0": 0.4375},
                "playback_volume_applied": {"0": 1.0},
                "defaults_switched": True,
                "default_input": 139,
                "default_output": 117,
                "default_input_applied": 100,
                "default_output_applied": 78,
                "capture_device_id": 78,
            }
        ),
        encoding="utf-8",
    )
    # User changed volume to 0.6 and default devices after the crash.
    monkeypatch.setattr(macos_audio, "get_output_volume_state", lambda dev_id: {0: 0.6})
    monkeypatch.setattr(
        macos_audio,
        "restore_output_volume_state",
        lambda dev_id, state: events.append(("restore_vol", dev_id, state)) or True,
    )
    monkeypatch.setattr(
        macos_audio,
        "get_default_device",
        lambda kind: 55 if kind == "input" else 56,
    )
    monkeypatch.setattr(
        macos_audio,
        "set_default_device",
        lambda kind, dev_id: events.append(("default", kind, dev_id)) or True,
    )
    assert restore_pending_audio_state(state_path) is True
    assert not events


def test_stale_capture_kill_requires_matching_ffmpeg_identity(monkeypatch, tmp_path):
    import chatvault_mcp.voice.audio as audio_mod

    monkeypatch.setattr(audio_mod.sys, "platform", "darwin")

    state_path = tmp_path / "audio-state.json"
    payload = {
        "schema": "chatvault.call_audio_route.v1",
        "pid": 123,
        "playback_device_id": 100,
        "playback_volume": {"0": 0.4375},
        "playback_volume_applied": {"0": 1.0},
        "defaults_switched": False,
        "capture_pid": 4242,
        "capture_lstart": "Sat Dec 26 10:00:00 2026",
        "capture_device_index": 0,
    }
    state_path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(macos_audio, "get_output_volume_state", lambda dev_id: {0: 1.0})
    monkeypatch.setattr(macos_audio, "restore_output_volume_state", lambda dev_id, state: True)
    killed = []
    monkeypatch.setattr(audio_mod.os, "kill", lambda pid, sig: killed.append(pid))
    monkeypatch.setattr(
        audio_mod,
        "_process_identity",
        lambda pid: ("/opt/homebrew/bin/ffmpeg -f avfoundation -i :0 ...", "Sat Dec 26 10:00:00 2026"),
    )
    assert restore_pending_audio_state(state_path) is True
    assert killed == [4242]

    # Reused pid with a different process/start time is not killed.
    state_path.write_text(json.dumps(payload), encoding="utf-8")
    killed.clear()
    monkeypatch.setattr(
        audio_mod,
        "_process_identity",
        lambda pid: ("/opt/homebrew/bin/ffmpeg -f avfoundation -i :0 ...", "Sat Dec 26 10:05:00 2026"),
    )
    assert restore_pending_audio_state(state_path) is True
    assert killed == []
    state_path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(
        audio_mod,
        "_process_identity",
        lambda pid: ("/usr/bin/python3 some-other-job", "Sat Dec 26 10:00:00 2026"),
    )
    assert restore_pending_audio_state(state_path) is True
    assert killed == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX 0600/0700 private permissions")
def test_call_temp_workspace_is_private_and_stale_dirs_cleaned(monkeypatch, tmp_path):
    import chatvault_mcp.voice.audio as audio_mod

    monkeypatch.setattr(audio_mod, "CALL_TEMP_ROOT", tmp_path / "call-tmp")
    stale = audio_mod.call_temp_root() / "999999-stt-old"
    stale.mkdir(mode=0o700)
    live = audio_mod.call_temp_root() / f"{audio_mod.os.getpid()}-stt-live"
    live.mkdir(mode=0o700)
    assert audio_mod.cleanup_stale_call_temp_dirs() == 1
    assert not stale.exists() and live.exists()

    seen = {}

    class RecordingTranscriber:
        def transcribe(self, wav_path):
            seen["path"] = Path(wav_path)
            seen["file_mode"] = stat.S_IMODE(wav_path.stat().st_mode)
            seen["dir_mode"] = stat.S_IMODE(wav_path.parent.stat().st_mode)
            return "原话"

    backend = VirtualAudioCallBackend(
        session=_FakeSession([]),
        transcriber=RecordingTranscriber(),
        brain=ScriptedScreeningBrain(),
    )
    assert backend._transcribe_pcm(_tone()) == "原话"
    assert seen["file_mode"] == 0o600
    assert seen["dir_mode"] == 0o700
    assert not seen["path"].exists()
    assert not seen["path"].parent.exists()


def test_summary_preserves_raw_transcript_with_external_summary():
    backend = VirtualAudioCallBackend(
        session=_FakeSession([]),
        transcriber=_FakeTranscriber([]),
        brain=ScriptedScreeningBrain(),
    )
    backend.caller_utterances = ["原话可能有同音字"]
    backend.urgent = False
    backend._finalize_summary(BrainReply("ok", True, summary="自定义摘要"))
    assert backend.summary_text == "自定义摘要：原话可能有同音字（原始转写，可能有误）"


def test_backend_log_transcript_opt_in():
    logs = []
    backend = VirtualAudioCallBackend(
        session=_FakeSession([]),
        transcriber=_FakeTranscriber([]),
        brain=ScriptedScreeningBrain(),
        logger=logs.append,
        log_transcript=True,
    )
    backend.speak("测试回复")
    assert any("[assistant] 测试回复" in line for line in logs)



def test_process_identity_parses_lstart_and_full_command(monkeypatch):
    from types import SimpleNamespace

    import chatvault_mcp.voice.audio as audio_mod

    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(
            returncode=0,
            stdout=(
                "Sat Dec 26 10:15:32 2026     /opt/homebrew/bin/ffmpeg "
                "-hide_banner -loglevel error -f avfoundation -i :0 -t 2 -f null -\n"
            ),
            stderr="",
        )

    monkeypatch.setattr(audio_mod.subprocess, "run", fake_run)
    command, lstart = audio_mod._process_identity(4242)
    assert calls and calls[0][0][:4] == ["ps", "-ww", "-p", "4242"]
    assert calls[0][1]["env"]["LC_ALL"] == "C"
    assert lstart == "Sat Dec 26 10:15:32 2026"
    assert command.startswith("/opt/homebrew/bin/ffmpeg")
    assert ":0" in command.split()


def test_pending_state_refuses_restore_while_owner_alive(monkeypatch, tmp_path):
    import chatvault_mcp.voice.audio as audio_mod

    monkeypatch.setattr(audio_mod.sys, "platform", "darwin")

    state_path = tmp_path / "audio-state.json"
    payload = {
        "schema": "chatvault.call_audio_route.v1",
        "pid": 4242,
        "pid_lstart": "Sat Dec 26 10:00:00 2026",
        "playback_device_id": 100,
        "playback_volume": {"0": 0.4375},
        "playback_volume_applied": {"0": 1.0},
        "defaults_switched": False,
    }
    state_path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(
        audio_mod,
        "_process_identity",
        lambda pid: ("python call-assistant", "Sat Dec 26 10:00:00 2026") if int(pid) == 4242 else ("", ""),
    )
    events = []
    monkeypatch.setattr(
        macos_audio,
        "restore_output_volume_state",
        lambda dev_id, state: events.append(("restore_vol", dev_id, state)) or True,
    )
    assert restore_pending_audio_state(state_path) is False
    assert events == []
    assert state_path.exists()

    session = VirtualAudioSession(
        capture_device=AudioDevice(0, "BlackHole 2ch"),
        playback_device=AudioDevice(3, "BlackHole 16ch"),
        ffmpeg=str(tmp_path / "fake-ffmpeg"),
        use_coreaudio=True,
        state_path=state_path,
    )
    try:
        session.start()
    except AudioDeviceError as exc:
        assert "Another call-assistant" in str(exc)
    else:
        raise AssertionError("expected AudioDeviceError for live owner")
    session.close()
    assert state_path.exists()


def test_close_without_start_preserves_pending_journal(tmp_path):
    state_path = tmp_path / "audio-state.json"
    state_path.write_text("{}", encoding="utf-8")
    session = VirtualAudioSession(
        capture_device=AudioDevice(0, "BlackHole 2ch"),
        playback_device=AudioDevice(3, "BlackHole 16ch"),
        ffmpeg=str(tmp_path / "fake-ffmpeg"),
        use_coreaudio=False,
        state_path=state_path,
    )
    session.close()
    assert state_path.exists()


def test_call_assistant_cli_reports_macos_only_on_non_darwin(monkeypatch):
    from click.testing import CliRunner

    from chatvault_mcp.cli import main as cli_main

    monkeypatch.setattr(sys, "platform", "win32")
    result = CliRunner().invoke(cli_main, ["call-assistant"])
    assert result.exit_code == 1
    assert "supports macOS virtual audio devices only" in result.output


def test_package_cli_help_works_on_windows(monkeypatch):
    from click.testing import CliRunner

    from chatvault_mcp.cli import main as cli_main

    monkeypatch.setattr(sys, "platform", "win32")
    result = CliRunner().invoke(cli_main, ["--help"])
    assert result.exit_code == 0
    assert "call-assistant" in result.output


def test_allow_any_default_is_closed():
    assert ScreeningPolicy().allow_any is False
    assert ScreeningPolicy.from_mapping({"enabled": True, "auto_answer": True}).allow_any is False


def test_call_assistant_cli_requires_caller_when_allow_any_is_default_off(monkeypatch):
    from click.testing import CliRunner

    import chatvault_mcp.voice.audio as audio_mod
    from chatvault_mcp.cli import main as cli_main

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(audio_mod, "list_capture_devices", lambda: [AudioDevice(0, "BlackHole 2ch")])
    monkeypatch.setattr(
        audio_mod,
        "list_playback_devices",
        lambda: [AudioDevice(3, "BlackHole 2ch")],
    )
    result = CliRunner().invoke(
        cli_main,
        [
            "call-assistant",
            "--capture-device",
            "BlackHole 2ch",
            "--playback-device",
            "BlackHole 2ch",
            "--transcribe-cmd",
            "true",
        ],
    )
    assert result.exit_code == 1
    assert "Pass --caller" in result.output


def test_whisper_cli_prompt_is_passed_without_shell(monkeypatch, tmp_path):
    from types import SimpleNamespace

    import chatvault_mcp.db.multimodal_index as multimodal

    model = tmp_path / "ggml-test.bin"
    model.write_bytes(b"x")
    wav = tmp_path / "utterance.wav"
    wav.write_bytes(b"x")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return SimpleNamespace(returncode=0, stdout="测试转写\n", stderr="")

    monkeypatch.setattr(multimodal.subprocess, "run", fake_run)
    transcriber = multimodal.WhisperCliTranscriber(
        model_path=model,
        binary=sys.executable,
        language="zh",
        prompt="请用简体中文转写。",
    )
    assert transcriber.available()
    assert transcriber.transcribe(wav) == "测试转写"
    assert calls and calls[0][0][-2:] == ["--prompt", "请用简体中文转写。"]
    assert "-l" in calls[0][0] and calls[0][0][calls[0][0].index("-l") + 1] == "zh"
    assert calls[0][1].get("shell") is not True


def test_wechat_process_properties_require_exact_name_active_output_and_output_scope(monkeypatch):
    from types import SimpleNamespace

    ca = SimpleNamespace(AudioObjectHasProperty=lambda *args: True)
    monkeypatch.setattr(macos_audio, "_load", lambda: (ca, None))
    names = {22: b"WeChat Helper", 33: b"WeChat"}

    def name(pid, dest, size):
        dest.value = names[pid]
        return len(dest.value)

    monkeypatch.setattr(macos_audio, "_proc_name", lambda: name)
    props = {
        (1, "prs#"): (2, 3),
        (2, "ppid"): (22,),
        (3, "ppid"): (33,),
        (3, "piri"): (1,),
        (3, "piro"): (1,),
        (3, "pdv#", macos_audio._fourcc("outp")): (78,),
        (3, "pdv#", macos_audio._fourcc("inpt")): (42,),
    }
    monkeypatch.setattr(macos_audio, "_uints", lambda ca, *args: props[args])
    assert macos_audio.wechat_audio() == macos_audio.WeChatAudio(33, (78,), (42,))
    props[3, "piro"] = (0,)
    assert macos_audio.wechat_audio() == macos_audio.WeChatAudio(33, (), (42,))
    props[3, "piri"] = (0,)
    assert macos_audio.wechat_audio() == macos_audio.WeChatAudio()
    props[3, "piro"] = (1,)
    assert macos_audio.wechat_audio().ringing
    ca.AudioObjectHasProperty = lambda *args: False
    assert macos_audio.wechat_audio() is None


def test_capture_boost_precedes_s16_and_is_configurable(monkeypatch):
    calls = []
    monkeypatch.setattr(audio.subprocess, "Popen", lambda cmd, **kw: calls.append(cmd))
    for opts in ({}, {"gain_db": 12.5}):
        audio.CaptureStream(AudioDevice(0, "Loop"), ffmpeg="ffmpeg", **opts).start()
    for cmd, gain in zip(calls, ("32", "12.5")):
        idx = cmd.index("-af")
        assert cmd[idx + 1] == f"volume={gain}dB,alimiter=limit=0.8:level=false"
        assert idx < cmd.index("s16le")
    assert EnergyVad(rms_threshold=350).feed(_silence()) == (None, False)


def test_builtin_speaker_selection_prefers_uid_and_fails_closed():
    builtin = AudioDevice(10, "内建扬声器", uid="BuiltInSpeakerDevice")
    assert audio.choose_speakers([AudioDevice(0, "MacBook Speakers"), builtin]) == builtin
    with pytest.raises(AudioDeviceError, match="playback-device"):
        audio.choose_speakers([AudioDevice(0, "Monitor"), AudioDevice(1, "BlackHole 16ch")])


def _screen(session, transcriber, **options):
    backend = VirtualAudioCallBackend(
        session=session, transcriber=transcriber, brain=ScriptedScreeningBrain(), **options,
    )
    outcome = VoiceCallScreener(
        ScreeningPolicy(enabled=True, auto_answer=True, allow_any=True, disclosure="test")
    ).screen_incoming_call(backend, caller_keys=["test"])
    return backend, outcome


@pytest.mark.parametrize("phase", ["routing", "tail", "stt", "brain"])
def test_mic_close_never_transcribes_tail_or_speaks_after_end(route, monkeypatch, phase):
    session = route.session()
    transcriber = _FakeTranscriber(["很急"])

    def end():
        route.process = macos_audio.WeChatAudio()

    if phase == "routing":
        ready = session.route_ready
        monkeypatch.setattr(session, "route_ready", lambda: (end(), ready())[1])
    elif phase == "tail":
        read = session.read_frame

        def read_tail(*args, **kwargs):
            frame = read(*args, **kwargs)
            if len(route.frames) == 3:  # VAD would emit on this frame.
                end()
            return frame

        monkeypatch.setattr(session, "read_frame", read_tail)
    elif phase == "stt":
        monkeypatch.setattr(transcriber, "transcribe", lambda wav: (end(), "很急")[1])
    else:
        monkeypatch.setattr(ScriptedScreeningBrain, "respond", lambda *a, **kw: (end(), BrainReply("x"))[1])
    backend, outcome = _screen(session, transcriber, clock=lambda: route.clock)
    assert outcome.reason == "ended_by_caller" and outcome.error is None
    assert route.spoken == ([] if phase == "routing" else ["test"])
    if phase in ("tail", "routing"):
        assert transcriber.texts == ["很急"]
    if phase != "brain":
        assert not backend.caller_utterances
    _assert_restored(route)


@pytest.mark.skipif(os.name != "posix", reason="macOS subprocess group cancellation")
def test_playback_drains_during_command_and_cancels_on_disconnect(route, monkeypatch):
    from chatvault_mcp.voice.screening import CallerEnded

    session = route.session()
    session.start()
    command = [sys.executable, "-c", "import time; time.sleep(0.35)"]
    monkeypatch.setattr(session, "_speaker", lambda text: session.run_command(command, timeout=2))
    session.speak("test")
    assert route.drains >= 3
    route.drains = 0

    def probe():
        return route.process if not route.drains else macos_audio.WeChatAudio()

    monkeypatch.setattr(macos_audio, "wechat_audio", probe)
    with pytest.raises(CallerEnded):
        session.speak("test")
    assert route.drains >= 1
    session.close()
    _assert_restored(route)


@pytest.mark.parametrize("tone_count", [4, 20])
def test_prompt_only_echo_ignored_without_reply_but_short_answer_kept(tone_count):
    import math

    tone = _pcm(int(1000 * math.sin(2 * math.pi * 440 * n / 16000)) for n in range(960 * tone_count))
    frames = [tone[i:i + 1920] for i in range(0, len(tone), 1920)]
    session = _FakeSession(frames + [_silence()] * 16 + _call_frames())
    transcriber = _FakeTranscriber(["电话号码。", "不急"])
    transcriber.prompt = DEFAULT_CALL_WHISPER_PROMPT
    backend, outcome = _screen(session, transcriber, clock=lambda: session.time)
    assert outcome.answered and outcome.error is None
    assert backend.caller_utterances == ["不急"] and backend.urgent is False
    assert len(session.spoken) == 2 and "转告" in session.spoken[-1]


def test_prompt_word_alone_does_not_reject_variable_speech():
    from chatvault_mcp.voice.assistant import DEFAULT_CALL_WHISPER_PROMPT, _prompt_echo

    speech = b"".join(_pcm(1200 if (n // period) % 2 else -1200 for n in range(480))
                      for period in range(3, 24))
    assert not _prompt_echo("快递。", DEFAULT_CALL_WHISPER_PROMPT, speech, 350)
    for duration in (150, 180, 240, 300, 360):
        for word in ("快递。", "急事", "回电"):
            assert not _prompt_echo(word, DEFAULT_CALL_WHISPER_PROMPT, speech[:duration * 32], 350)
    assert not _prompt_echo("不急。", "急事、不急。", speech[:4800], 350)


def test_custom_transcriber_short_urgent_message_is_retained():
    session = _FakeSession(_call_frames())
    backend, _ = _screen(session, _FakeTranscriber(["急事"]), clock=lambda: session.time)
    assert backend.caller_utterances == ["急事"]


def _invoke_call(*extra):
    from click.testing import CliRunner

    from chatvault_mcp.cli import main

    return CliRunner().invoke(main, [
        "call-assistant", "--caller", "test", "--transcribe-cmd", f'"{sys.executable}"', "--no-notify", *extra,
    ])


def test_cli_explicit_speaker_and_private_output(route, monkeypatch):
    from chatvault_mcp.db.multimodal_index import CommandTranscriber

    monkeypatch.setattr(CommandTranscriber, "transcribe", lambda self, path: "我把快递放门口了")
    result = _invoke_call("--route", "speaker", "--wait")
    assert result.exit_code == 0, result.output
    assert "route=speaker" in result.output and "MacBook Pro Speakers" in result.output
    assert "快递" not in result.output and "转告" not in result.output
    assert route.spoken[-1] == "好的，我记下了，马上转告机主。"
    assert route.gain == 32 and ("volume", 100, 0.4) in route.events
    _assert_restored(route)


@pytest.mark.parametrize("option,value", [
    ("--speaker-volume", "1.1"), ("--speaker-volume", "0"), ("--speaker-volume", "nan"),
    ("--capture-gain-db", "-1"),
])
def test_cli_rejects_out_of_bounds_audio(route, option, value):
    assert _invoke_call(option, value).exit_code != 0
    assert not route.events


@pytest.mark.skipif(os.name != "posix", reason="POSIX interrupt handlers")
@pytest.mark.parametrize("signum", [2, 15])
def test_cli_signal_during_playback_restores_route(route, monkeypatch, signum):
    import signal

    previous = signal.getsignal(signum)

    def interrupt(*args, **kwargs):
        assert route.defaults["output"] == 78 and route.volumes[100][1] == 0.35
        signal.raise_signal(signum)

    monkeypatch.setattr(audio, "speak_with_say", interrupt)
    result = _invoke_call("--route", "speaker", "--playback-device", "Speakers", "--speaker-volume", "0.35",
                          "--capture-gain-db", "18")
    assert result.exit_code == 1 and "interrupted" in result.output
    assert signal.getsignal(signum) == previous and route.gain == 18
    _assert_restored(route)


def test_concurrent_waiter_cannot_replace_another_journal(route, monkeypatch):
    def wake():
        route.journal.write_text("another owner", encoding="utf-8")
        return route.process

    monkeypatch.setattr(macos_audio, "wechat_audio", wake)
    with pytest.raises(AudioDeviceError, match="Another call-assistant"):
        route.session().start(wait_timeout=2)
    assert not route.events and route.journal.read_text() == "another owner"


def test_rounded_speaker_volume_restored_and_unconfirmed_volume_aborts(route, monkeypatch):
    setter = macos_audio.set_output_volume

    def rounded(device, value):
        return setter(device, 0.398 if device == 100 else value)

    monkeypatch.setattr(macos_audio, "set_output_volume", rounded)
    session = route.session()
    session.start()
    session.close()
    _assert_restored(route)
    monkeypatch.setattr(macos_audio, "set_output_volume", lambda dev, val: dev == 100 or setter(dev, val))
    with pytest.raises(AudioDeviceError, match="confirm playback volume"):
        route.session().start()
    _assert_restored(route)


def test_cli_dual_route_other_apps_only(route, monkeypatch):
    from chatvault_mcp.db.multimodal_index import CommandTranscriber

    monkeypatch.setattr(macos_audio, "wechat_audio", lambda: pytest.fail("unexpected WeChat probe"))
    monkeypatch.setattr(CommandTranscriber, "transcribe", lambda self, path: "不急")
    result = _invoke_call("--route", "loopback")
    assert result.exit_code == 0 and "BlackHole 16ch" in result.output
    assert ("input", 100) in route.events
    _assert_restored(route)


def test_mic_dropout_pauses_speech_and_pid_replacement_ends_call(route, monkeypatch):
    from chatvault_mcp.voice.screening import CallerEnded

    session = route.session()
    session.start()
    original = route.process

    def probe():
        if route.clock < 0.3:
            assert not route.spoken
            return macos_audio.WeChatAudio()
        return route.process

    monkeypatch.setattr(macos_audio, "wechat_audio", probe)
    session.speak("still here")
    assert route.clock >= 0.3 and route.spoken == ["still here"]
    route.process = macos_audio.WeChatAudio(original.mic_pid + 1, (78,))
    with pytest.raises(CallerEnded):
        session.speak("wrong process")
    route.process = macos_audio.WeChatAudio()
    start = route.clock
    with pytest.raises(CallerEnded):
        session.speak("disconnected")
    assert route.clock - start >= 8 and route.spoken == ["still here"]
    session.close()
    _assert_restored(route)


def _live_cli(*args):
    from click.testing import CliRunner
    from chatvault_mcp.cli import main

    return CliRunner().invoke(main, [
        "call-assistant", "--engine", "openai-live", "--caller", "test", "--json", *args,
    ])


def test_live_requires_policy_dependency_and_key_before_routing(route, monkeypatch, tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"enabled": True, "auto_answer": True, "allowlist": ["other"]}))
    result = _live_cli("--policy", str(policy))
    assert result.exit_code == 1 and "not_allowlisted" in result.output
    with monkeypatch.context() as patch:
        patch.setitem(sys.modules, "websockets.asyncio.client", None)
        result = _live_cli()
        assert result.exit_code == 1 and "popcornnn-chatvault-mcp[live]" in result.output
    monkeypatch.setattr(live, "_keychain_key", lambda: "")
    result = _live_cli()
    assert result.exit_code == 1 and "Missing OPENAI_API_KEY" in result.output
    assert not route.events
    _assert_restored(route)


@pytest.mark.parametrize("option", [
    "--tts-voice", "--whisper-model", "--whisper-prompt", "--language", "--brain-cmd", "--transcribe-cmd",
])
def test_live_rejects_local_options(route, option):
    result = _live_cli(option, "test")
    assert result.exit_code == 2 and "--engine local" in result.output
    assert not route.events


@pytest.fixture
def live_call(route, monkeypatch):
    """Loopback-only socket, fake PCM sources and no notification or credential access."""
    import asyncio
    import base64
    import signal
    import threading
    import time
    from types import SimpleNamespace
    from websockets.asyncio.client import connect
    from websockets.sync.server import serve
    from chatvault_mcp.platform import notifier

    secret = "fixture-credential"
    monkeypatch.setenv("OPENAI_API_KEY", secret)
    monkeypatch.setattr(live, "_CLOSE_TIMEOUT", 0.4)
    state = SimpleNamespace(
        scenario="normal", attempts=0, messages=[], played=[], notifications=[], players=0,
        killed=False, secret=secret, failures=[], closed=False, connections=0,
    )
    monkeypatch.setattr(notifier, "send_notification", lambda **kw: state.notifications.append(kw))
    monkeypatch.setattr(audio.time, "monotonic", lambda: time.monotonic() * 20)

    def capture(self, nbytes, timeout):
        time.sleep(0.01)
        if state.scenario == "capture_error":
            raise audio.AudioCaptureError("fake capture failure")
        return bytes(nbytes)

    monkeypatch.setattr(audio.CaptureStream, "read", capture)

    class Player:
        returncode = None

        def __init__(self):
            self.stdin = self

        def write(self, data):
            state.played.append(data)
            if state.scenario == "play_error":
                raise BrokenPipeError(secret)
            if any(data):
                if state.scenario == "hangup":
                    route.process = macos_audio.WeChatAudio()
                elif state.scenario in ("SIGTERM", "SIGINT"):
                    signal.raise_signal(getattr(signal, state.scenario))
                    state.scenario = "signalled"

        async def drain(self):
            pass

        def kill(self):
            state.killed = True

        async def wait(self):
            return 0

    async def player(index):
        state.players += 1
        return Player()

    monkeypatch.setattr(live, "_player", player)

    async def client(url, **kwargs):
        state.attempts += 1
        assert kwargs["open_timeout"] == 4
        if state.scenario == "connect_hangup":
            route.process = macos_audio.WeChatAudio()
            await asyncio.sleep(10)
        if state.scenario == "offline" or (state.scenario == "normal" and state.attempts == 1):
            raise OSError(secret)
        return await connect(url, proxy=None, **kwargs)

    monkeypatch.setattr(live, "_client", lambda: client)

    def handler(ws):
        def send(kind, **values):
            ws.send(json.dumps(dict(type=kind, **values)))

        try:
            state.connections += 1
            assert ws.request.headers["Authorization"] == "Bearer " + secret
            assert secret not in route.journal.read_text()
            if state.scenario.startswith("ring"):
                if state.connections == 1:
                    assert not route.process.mic_pid
                    if state.scenario == "ring_dead":
                        ws.close()
                    if state.scenario == "ring_missed":
                        route.process = macos_audio.WeChatAudio()
                        assert list(ws) == []
                        return
                    route.process = macos_audio.WeChatAudio(12, (78,), (42,))
                    if state.scenario == "ring_dead":
                        return
            state.messages.append(json.loads(ws.recv(timeout=2)))
            if state.scenario == "startup_error":
                send("error", error={"message": secret})
                return
            if state.scenario == "startup_hangup":
                route.process = macos_audio.WeChatAudio()
                time.sleep(0.65)
            send("session.started")
            if state.scenario == "normal":
                assert "start" not in route.events
                assert route.process.outputs == (78,)
            send("session.usage.updated", usage={"seconds": 3})
            send("session.input_transcript.delta", delta="不急，")
            send("session.input_transcript.delta", delta="快递到了")
            send("session.output_transcript.delta", delta="我记下了")
            send("session.output_audio.delta", delta=base64.b64encode(b"\1" * 4800).decode())
            if state.scenario == "disconnect":
                ws.close(reason=secret)
                return
            if state.scenario == "server_error":
                send("error", error={"message": "快递到了 " + secret, "code": "content_filtered"})
                send("error", error={"message": secret, "code": secret})
            while True:
                event = json.loads(ws.recv(timeout=3))
                state.messages.append(event)
                if event["type"] == "session.instructions.append" and state.scenario == "steering":
                    send("session.instructions.appended", client_event_id=event["event_id"])
                    send("session.output_transcript.delta", delta="请问几点到？")
                    continue
                if event["type"] == "session.close":
                    state.closed = True
                    if state.scenario == "no_ack":
                        ws.recv(timeout=2)
                        return
                    send("session.closed", usage={"seconds": 12}, reason="close_requested")
                    return
                assert event["type"] == "session.input_audio.append"
                assert base64.b64decode(event["audio"]) == bytes(2400)
                if state.scenario in ("normal", "ring", "ring_dead") and sum(any(f) for f in state.played) >= 2:
                    if state.scenario.startswith("ring"):
                        route.process = macos_audio.WeChatAudio()
                    send("session.closed", usage={"seconds": 12, "debug": secret}, reason="expired")
                    return
        except Exception as exc:
            if state.scenario != "no_ack":
                state.failures.append(exc)

    def invoke(*args):
        if "--route" not in args:
            args = ("--route", "speaker", *args)
        with serve(handler, "127.0.0.1", 0, close_timeout=1) as server:
            port = server.socket.getsockname()[1]
            monkeypatch.setattr(live, "_ENDPOINT", f"ws://127.0.0.1:{port}")
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                result = _live_cli("--max-seconds", "1", *args)
            finally:
                server.shutdown()
                thread.join(timeout=2)
        assert not state.failures, state.failures
        assert not result.exception or isinstance(result.exception, SystemExit), result.exception
        assert secret not in result.output
        assert "billed" in result.stderr
        assert not state.players or state.killed
        _assert_restored(route)
        return result, json.loads(result.stdout)

    state.invoke = invoke
    return state


def test_live_duplex_retry_route_gate_policy_disclosure_summary_and_cost(live_call, route, tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"enabled": True, "auto_answer": True, "allowlist": ["test"],
                                  "disclosure": "我是 AI，请留言"}))
    result, payload = live_call.invoke("--policy", str(policy))
    assert result.exit_code == 0, result.output
    assert live_call.attempts == 2 and live_call.connections == 1
    start = live_call.messages[0]
    assert start["type"] == "session.start"
    config = start["session"]
    assert config["store"] is False and config["model"] == "gpt-live-1.2"
    assert config["audio"]["output"]["voice"] == "bailin"
    assert "我是 AI，请留言" in config["input"][0]["content"][0]["text"]
    assert route.rate == 24000 and route.gain == 32
    assert live_call.players == 1 and all(len(f) == 2400 for f in live_call.played)
    assert payload["engine"] == "openai-live" and payload["voice"] == "bailin"
    assert payload["outcome"]["reason"] == "server_closed" and payload["server_reason"] == "expired"
    assert payload["usage_finalized"] and payload["usage"]["seconds"] == 12
    assert payload["estimated_cost_usd"] == 0.01 and payload["duration_seconds"] > 0
    assert payload["caller_utterances"] == ["不急，快递到了"] and not payload["urgent"]
    assert payload["assistant_replies"] == ["我记下了"] and "快递到了" not in result.stderr
    assert "非紧急：不急，快递到了" in live_call.notifications[0]["message"]


@pytest.mark.parametrize("scenario", [
    "offline", "startup_error", "disconnect", "capture_error", "play_error",
])
def test_live_failure_redacts_restores_and_closes(live_call, scenario):
    live_call.scenario = scenario
    result, payload = live_call.invoke()
    assert result.exit_code == 1 and payload["outcome"]["error"]
    assert "快递到了" not in result.stderr
    if scenario == "offline":
        assert live_call.attempts == 5 and "Cannot reach OpenAI" in result.stderr
    elif scenario in ("capture_error", "play_error"):
        assert live_call.closed and payload["usage_finalized"]
    else:
        assert not payload["usage_finalized"]


def test_live_transcript_groups_overlapping_speech_by_speaker():
    backend = live.LiveBackend(None, "bailin", print, False)
    for role, text, start, end in (
        ("caller", "你是真", 1000, 1400), ("assistant", "我不是", 1300, 1600),
        ("caller", "人吗", 1400, 1800), ("assistant", "真人", 1700, 2000),
        ("caller", " ", 5000, 5100), ("caller", "好的", 5100, 5400),
    ):
        backend._add_text(role, {"delta": text, "start_ms": start, "end_ms": end}, "key")
    assert backend.transcript == [
        {"role": "caller", "text": "你是真人吗"},
        {"role": "assistant", "text": "我不是真人"},
        {"role": "caller", "text": "好的"},
    ]


def test_live_error_event_does_not_end_the_call(live_call):
    live_call.scenario = "server_error"
    result, payload = live_call.invoke()
    assert result.exit_code == 0 and payload["outcome"]["reason"] == "time_limit"
    assert live_call.closed and payload["usage_finalized"]
    assert payload["session_warnings"] == [
        "OpenAI reported a GPT-Live error (content_filtered).",
        "OpenAI reported a GPT-Live error (unknown).",
    ]
    assert "快递到了" not in result.stderr


@pytest.mark.parametrize("scenario", ["connect_hangup", "startup_hangup", "hangup"])
def test_live_caller_ends_during_connect_startup_and_playback(live_call, scenario):
    live_call.scenario = scenario
    result, payload = live_call.invoke()
    assert result.exit_code == 0 and payload["outcome"]["reason"] == "ended_by_caller"
    if scenario == "connect_hangup":
        assert not live_call.connections
    else:
        assert live_call.closed and payload["usage_finalized"]
    if scenario == "hangup":
        assert sum(any(f) for f in live_call.played) == 1
    else:
        assert not live_call.players


@pytest.mark.parametrize("scenario", ["time_limit", "no_ack", "SIGTERM", "SIGINT"])
def test_live_limits_and_interrupts(live_call, scenario, monkeypatch):
    if scenario.startswith("SIG") and os.name != "posix":
        pytest.skip("POSIX interrupt handling")
    monkeypatch.delenv("OPENAI_API_KEY")
    monkeypatch.setattr(live, "_keychain_key", lambda: live_call.secret)
    live_call.scenario = scenario
    result, payload = live_call.invoke("--log-transcript", "--live-voice", "marin")
    assert live_call.closed and payload["voice"] == "marin"
    assert "快递到了" in result.stderr
    assert payload["outcome"]["reason"] == ("interrupted" if scenario.startswith("SIG") else "time_limit")
    assert payload["usage_finalized"] is (scenario != "no_ack")
    assert payload["duration_seconds"] <= 1.15


def test_short_playback_name_resolved_by_uid_or_left_intact(monkeypatch):
    from types import SimpleNamespace

    listing = """[AudioToolbox @ 0x0] CoreAudio devices:
[AudioToolbox @ 0x0] [8] (null), ExampleDevice_UID
[AudioToolbox @ 0x0] [9] (null), Unknown_UID
[AudioToolbox @ 0x0] [10] Desk, Speakers, Desk_UID"""
    monkeypatch.setattr(audio.subprocess, "run", lambda *a, **kw: SimpleNamespace(stderr=listing))
    monkeypatch.setattr(macos_audio, "list_devices", lambda: [
        macos_audio.CoreAudioDevice(99, "CV Test A", "ExampleDevice_UID"),
        macos_audio.CoreAudioDevice(8, "Wrong", "Desk_UID"),
    ])
    devices = audio.list_playback_devices(ffmpeg="fake")
    assert resolve_device("CV Test A", devices, kind="playback").index == 8
    assert devices[0].uid == "ExampleDevice_UID"
    assert devices[1].name == "(null)" and devices[2].name == "Desk, Speakers"

    def unavailable():
        raise RuntimeError("CoreAudio unavailable")

    monkeypatch.setattr(macos_audio, "list_devices", unavailable)
    assert audio.list_playback_devices(ffmpeg="fake")[0].name == "(null)"


@pytest.mark.parametrize("scenario", ["ring", "ring_dead", "ring_missed"])
def test_silent_preconnect_before_answer_no_audio_or_session_if_missed(route, live_call, scenario):
    live_call.scenario = scenario
    route.process = macos_audio.WeChatAudio(ringing=True)
    result, payload = live_call.invoke("--route", "silent", "--wait", "--wait-timeout", "18")
    assert live_call.connections == (2 if scenario == "ring_dead" else 1)
    if scenario == "ring_missed":
        assert result.exit_code == 1 and not live_call.messages and not live_call.players
        assert not payload["outcome"]["answered"]
    else:
        assert result.exit_code == 0 and live_call.messages[0]["type"] == "session.start"
        assert payload["playback_device"]["name"] == "ChatVault Mic Feed"


@pytest.mark.parametrize("ring_seconds", [0.15, 1.0])
def test_silent_unanswered_restores_then_waits_for_next_call(route, monkeypatch, ring_seconds):
    def probe():
        if route.clock < ring_seconds:
            return macos_audio.WeChatAudio(ringing=True)
        if route.clock < 11:
            return macos_audio.WeChatAudio()
        if route.clock < 11.6:
            if route.clock < 11.2:
                _assert_restored(route)
                assert (("input", 42) in route.events) == (ring_seconds > 0.15)
            return macos_audio.WeChatAudio(ringing=True)
        assert route.defaults == {"input": 42, "output": 78}
        return macos_audio.WeChatAudio(12, (78,), (42,))

    monkeypatch.setattr(macos_audio, "wechat_audio", probe)
    session = route.session(route="silent")
    session.start(wait_timeout=15)
    assert not route.muted
    session.speak("hello")
    assert route.spoken == ["hello"]
    monkeypatch.setattr(macos_audio, "wechat_audio", lambda: macos_audio.WeChatAudio())
    session.close()
    _assert_restored(route)


def test_silent_requires_correct_mic_and_restarts_during_first_30_seconds(route, monkeypatch):
    def probe():
        if route.clock < 2:
            return macos_audio.WeChatAudio(12, (78,), (139,))
        if route.clock < 9:
            return macos_audio.WeChatAudio()
        return macos_audio.WeChatAudio(12, (78,), (42,))

    session = route.session(route="silent")
    monkeypatch.setattr(macos_audio, "wechat_audio", probe)
    session.start()
    assert 9.6 <= route.clock < 10 and not route.muted
    route.clock = 35
    monkeypatch.setattr(macos_audio, "wechat_audio", lambda: macos_audio.WeChatAudio())
    with pytest.raises(live.CallerEnded):
        session.speak("late")
    assert 36.5 <= route.clock < 36.7 and not route.spoken
    session.close()
    _assert_restored(route)


@pytest.mark.parametrize("route_name", ["speaker", "silent", "loopback"])
def test_keep_capture_open_and_restore_mute_on_crash(route, route_name):
    route.process = macos_audio.WeChatAudio(12, (78,), (42,))
    session = route.session(route=route_name)
    session.start()
    assert not route.muted
    route.muted = True
    route.volumes[78][0] = 0.2
    route.clock += 0.55
    session.check_call()
    assert not route.muted and route.volumes[78][0] == 1
    if route_name == "silent":
        with pytest.raises(AudioDeviceError, match="End the call"):
            restore_pending_audio_state(route.journal)
        assert route.journal.exists() and route.defaults["input"] == 42
        route.process = macos_audio.WeChatAudio()
    assert restore_pending_audio_state(route.journal)
    _assert_restored(route)


def test_silent_missing_mic_or_feed_never_falls_back(route, monkeypatch):
    monkeypatch.setattr(macos_audio, "is_silent_pair", lambda *a: False)
    result = _invoke_call()
    assert result.exit_code == 1 and "--route speaker" in result.output
    monkeypatch.setattr(audio, "list_playback_devices", lambda: [AudioDevice(3, "MacBook Pro Speakers")])
    result = _invoke_call("--route", "silent")
    assert result.exit_code == 1 and "--route speaker" in result.output
    assert not route.spoken and not route.events


def test_live_save_only_text_and_metadata(live_call, tmp_path):
    from chatvault_mcp.voice.transcripts import load_saved

    result, payload = live_call.invoke("--save-transcript")
    assert result.exit_code == 0, result.output
    directory = tmp_path / "call-transcripts"
    call_id = payload["transcript_id"]
    body = (directory / (call_id + ".jsonl")).read_text()
    assert live_call.secret not in body and "audio" not in body
    assert [m["text"] for m in load_saved(directory, call_id).turns] == ["不急，快递到了", "我记下了"]
    assert "快递到了" not in result.stderr


@pytest.mark.parametrize("enabled,options,save", [
    (False, [], False), (True, [], True), (True, ["--no-save-transcript", "--view"], False),
])
def test_local_transcript_opt_in_and_view_independence(route, monkeypatch, tmp_path, enabled, options, save):
    from chatvault_mcp.db.multimodal_index import CommandTranscriber
    from chatvault_mcp.voice.transcripts import CallView, load_saved

    opened = []

    def fake_open(view):
        opened.append(view.url)
        view.delivered.set()

    monkeypatch.setattr(CallView, "open", fake_open)
    monkeypatch.setattr(CommandTranscriber, "transcribe", lambda self, path: "快递放门口了")
    if enabled:
        monkeypatch.setenv("CHATVAULT_SAVE_TRANSCRIPT", "1")
    result = _invoke_call("--route", "speaker", "--json", *options)
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert bool(opened) == ("--view" in options)
    directory = tmp_path / "call-transcripts"
    assert directory.exists() == save == ("transcript_id" in payload)
    if save:
        turns = load_saved(directory, payload["transcript_id"]).turns
        assert [m["role"] for m in turns] == ["assistant", "caller", "assistant"]
        assert turns[1]["text"] == "快递放门口了"
    _assert_restored(route)

@pytest.mark.parametrize("state", [None, macos_audio.WeChatAudio(12, (), (139,))])
def test_live_needs_monitored_duplex_before_connecting(route, live_call, state):
    route.process = state
    result = _live_cli("--route", "speaker")
    assert result.exit_code != 0 and not live_call.attempts and not route.events
    assert not json.loads(result.stdout)["outcome"]["answered"]
    result = _live_cli("--route", "loopback")
    assert result.exit_code == 2 and not live_call.attempts and not route.events


def test_live_wrong_output_never_starts_session(route, live_call):
    route.process = macos_audio.WeChatAudio(12, (117,), (139,))
    result = _live_cli("--route", "speaker", "--max-seconds", "1")
    assert result.exit_code != 0 and not live_call.attempts and not live_call.messages
    assert not json.loads(result.stdout)["outcome"]["answered"]
    _assert_restored(route)


def test_capture_refuses_reordered_input(route, monkeypatch):
    session = route.session()
    monkeypatch.setattr(audio, "list_capture_devices", lambda: [
        AudioDevice(0, "Physical Mic"), AudioDevice(1, "BlackHole 2ch"),
    ])
    with pytest.raises(AudioDeviceError, match="Capture device changed"):
        session.start()
    assert "start" not in route.events
    _assert_restored(route)


def test_local_playback_rechecks_each_launch(route, monkeypatch):
    session = route.session()
    session.start()
    monkeypatch.setattr(audio, "list_playback_devices", lambda: [AudioDevice(3, "Other device")])
    with pytest.raises(AudioDeviceError, match="Playback device changed"):
        session.run_command(["ffmpeg", "-audio_device_index", "3"], timeout=1)
    session.close()
    _assert_restored(route)


def test_silent_close_stops_capture_then_holds_defaults_until_hangup(route, monkeypatch):
    route.process = macos_audio.WeChatAudio(12, (78,), (42,))
    session = route.session(route="silent")
    session.start()
    began = route.clock

    def during_shutdown():
        assert route.events[-1] == "close"
        assert route.defaults == {"input": 42, "output": 78}
        elapsed = route.clock - began
        if elapsed < 1 or 4 < elapsed < 5:
            return route.process
        return macos_audio.WeChatAudio()

    monkeypatch.setattr(macos_audio, "wechat_audio", during_shutdown)
    session.close()
    assert route.clock - began >= 13
    _assert_restored(route)

def test_silent_monitor_loss_preserves_route_for_later_recovery(route):
    route.process = macos_audio.WeChatAudio(12, (78,), (42,))
    session = route.session(route="silent")
    session.start()
    route.process = None
    session.close()
    session.close()
    assert route.defaults == {"input": 42, "output": 78} and route.journal.exists()
    assert any("confirm hang-up" in warning for warning in session.warnings)
    route.process = macos_audio.WeChatAudio()
    assert restore_pending_audio_state(route.journal)
    _assert_restored(route)


def test_playback_rejects_reused_device_index_and_name(route, monkeypatch):
    session = route.session()
    monkeypatch.setattr(audio, "list_playback_devices", lambda: [
        AudioDevice(3, "MacBook Pro Speakers", "different-uid"),
    ])
    with pytest.raises(AudioDeviceError, match="Playback device changed"):
        session.verify_playback()


def test_crash_recovery_refuses_one_idle_sample_before_audio_resumes(route, monkeypatch):
    route.process = macos_audio.WeChatAudio(12, (78,), (42,))
    session = route.session(route="silent")
    session.start()
    probes = iter([macos_audio.WeChatAudio(), route.process])
    monkeypatch.setattr(macos_audio, "wechat_audio", lambda: next(probes))
    with pytest.raises(AudioDeviceError, match="End the call"):
        restore_pending_audio_state(route.journal)
    assert route.journal.exists() and route.defaults == {"input": 42, "output": 78}


@pytest.mark.parametrize("answered", [True, False])
def test_output_only_resets_quiet_period_even_before_mic_detection(route, monkeypatch, answered):
    session = route.session(route="silent")
    session._apply_route()
    route.clock = 40
    if answered:
        session._mic_pid = 12
        session._mic_off_since = 30

    def output_activity():
        assert route.defaults == {"input": 42, "output": 78}
        if route.clock < 41:
            return macos_audio.WeChatAudio(ringing=True)
        if 42 < route.clock < 43:
            return macos_audio.WeChatAudio(outputs=(78,))
        return macos_audio.WeChatAudio()

    monkeypatch.setattr(macos_audio, "wechat_audio", output_activity)
    session.close()
    assert route.clock >= 44.5
    _assert_restored(route)

def test_new_call_at_unanswered_restore_boundary_can_still_be_answered(route, monkeypatch):
    session = route.session(route="silent")
    probes = 0

    def probe():
        nonlocal probes
        if route.clock < 0.3:
            return macos_audio.WeChatAudio(ringing=True)
        if route.clock >= 9.3:
            probes += 1
            if probes >= 2:
                assert route.clock < 12
                return macos_audio.WeChatAudio(12, (78,), (42,))
        return macos_audio.WeChatAudio()

    monkeypatch.setattr(macos_audio, "wechat_audio", probe)
    session.start(wait_timeout=12)
    assert route.events.count(("input", 42)) == 1 and "start" in route.events
    monkeypatch.setattr(macos_audio, "wechat_audio", lambda: macos_audio.WeChatAudio())
    session.close()
    _assert_restored(route)


def test_slow_monitoring_fails_clearly_before_live_session(route, live_call, monkeypatch):
    import time

    def slow_check(self):
        time.sleep(0.11)
        return True

    monkeypatch.setattr(VirtualAudioSession, "route_ready", slow_check)
    result = _live_cli("--route", "speaker", "--max-seconds", "2")
    assert result.exit_code != 0 and "monitoring is too slow" in result.stderr
    assert not live_call.attempts and not live_call.messages
    _assert_restored(route)


def test_slow_disconnected_probes_do_not_override_hangup(live_call, monkeypatch):
    import time

    checks = 0

    def disconnecting(self):
        nonlocal checks
        if not self._journal_payload:
            return True
        checks += 1
        if checks <= 3:
            time.sleep(0.11)
            return False
        raise live.CallerEnded

    monkeypatch.setattr(VirtualAudioSession, "route_ready", disconnecting)
    result = _live_cli("--route", "speaker", "--max-seconds", "2")
    assert json.loads(result.stdout)["outcome"]["reason"] == "ended_by_caller"
    assert not live_call.attempts and not live_call.messages
