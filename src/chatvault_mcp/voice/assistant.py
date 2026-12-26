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

"""Human-answered one-turn voice-call assistant over virtual loopback devices."""
from __future__ import annotations

from array import array
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence

from chatvault_mcp.voice.audio import (
    CAPTURE_SAMPLE_RATE,
    pcm16_rms,
    DEFAULT_FRAME_MS,
    EnergyVad,
    VirtualAudioSession,
    call_temp_dir,
    cleanup_stale_call_temp_dirs,
    normalize_pcm16,
    write_wav,
)
from chatvault_mcp.voice.screening import CallerEnded

_URGENT_CUES = ("紧急", "很急", "急事", "马上", "立刻", "尽快", "需要尽快", "urgent", "asap", "emergency")
_NOT_URGENT_CUES = ("不急", "不着急", "不用急", "没事", "不赶", "not urgent", "no hurry", "no rush")
_SUMMARY_NOTE = "（原始转写，可能有误）"
DEFAULT_CALL_LANGUAGE = "zh"
DEFAULT_CALL_WHISPER_PROMPT = "请用简体中文转写。可能出现的词：机主、回电、快递、急事、电话号码。"
_FALLBACK_ERROR_REPLY = "抱歉，我这边暂时有点问题，请稍等，机主稍后会联系您。"
_REPEAT_REPLY = "抱歉，我没听清，请再说一遍。"


def urgency_status(text: str) -> str:
    """Classify urgency as 'urgent', 'non_urgent', or 'uncertain'."""
    low = str(text or "").casefold()
    if any(cue in low for cue in _NOT_URGENT_CUES):
        return "non_urgent"
    if any(cue in low for cue in _URGENT_CUES) or "急" in low:
        return "urgent"
    return "uncertain"


def classify_urgency(text: str) -> bool:
    """Treat explicit non-urgent as false; everything uncertain defaults to urgent."""
    return urgency_status(text) != "non_urgent"


@dataclass(frozen=True)
class BrainReply:
    text: str
    done: bool = False
    urgent: Optional[bool] = None
    summary: Optional[str] = None


class CallBrain(Protocol):
    def respond(
        self,
        *,
        disclosure: str,
        caller_utterances: Sequence[str],
        transcript: Sequence[Mapping[str, str]],
    ) -> BrainReply: ...


class ScriptedScreeningBrain:
    """One-question/one-answer deterministic brain: judge urgency and close politely."""

    def respond(
        self,
        *,
        disclosure: str,
        caller_utterances: Sequence[str],
        transcript: Sequence[Mapping[str, str]],
    ) -> BrainReply:
        if not caller_utterances:
            return BrainReply("请说。", False)
        last = caller_utterances[-1]
        status = urgency_status(last)
        if status == "non_urgent":
            label = "非紧急"
        elif status == "uncertain":
            label = "紧急（未明确，按紧急处理）"
        else:
            label = "紧急"
        summary = f"{label}：{last}{_SUMMARY_NOTE}"
        if status == "uncertain":
            return BrainReply("好的，我记下了，马上转告机主。", True, urgent=True, summary=summary)
        if status == "urgent":
            return BrainReply("明白，是急事，我马上通知机主。", True, urgent=True, summary=summary)
        return BrainReply("好的，我记下了，会尽快转告机主。", True, urgent=False, summary=summary)


class CommandBrain:
    """External brain hook: JSON on stdin, JSON {'reply','done',...} or plain text on stdout."""

    def __init__(self, command: str, *, timeout_seconds: float = 45.0, runner: Optional[Callable] = None) -> None:
        self.runner = runner or subprocess.run
        self.command = str(command or "").strip()
        if not self.command:
            raise ValueError("brain command cannot be empty")
        self.timeout_seconds = max(5.0, float(timeout_seconds))

    def respond(
        self,
        *,
        disclosure: str,
        caller_utterances: Sequence[str],
        transcript: Sequence[Mapping[str, str]],
    ) -> BrainReply:
        payload = {
            "disclosure": disclosure,
            "caller_utterances": list(caller_utterances),
            "last_utterance": caller_utterances[-1] if caller_utterances else "",
            "transcript": [dict(item) for item in transcript],
        }
        try:
            proc = self.runner(
                self.command,
                shell=True,
                input=json.dumps(payload, ensure_ascii=False),
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"brain command failed: {exc}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:200]
            raise RuntimeError(f"brain command exited {proc.returncode}: {detail}")
        raw = (proc.stdout or "").strip()
        if not raw:
            raise RuntimeError("brain command returned empty output")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return BrainReply(raw[:600], False)
        if isinstance(data, dict):
            reply = str(data.get("reply") or data.get("text") or "").strip()
            if not reply:
                raise RuntimeError("brain command JSON missing 'reply'")
            urgent = data.get("urgent")
            summary = data.get("summary")
            return BrainReply(
                reply[:600],
                bool(data.get("done", False)),
                urgent=bool(urgent) if urgent is not None else None,
                summary=str(summary).strip()[:400] if summary else None,
            )
        if isinstance(data, str):
            return BrainReply(data.strip()[:600], False)
        raise RuntimeError("brain command returned unsupported JSON")


def _prompt_echo(text: str, prompt: str, pcm: bytes, threshold: float) -> bool:
    """Only suppress prompt vocabulary over silence or a steady tone."""
    if not prompt:
        return False
    words = re.findall(r"\w+", text.casefold())
    hints = set(re.findall(r"\w+", prompt.casefold()))
    if not words or words == ["不急"] or not set(words) <= hints:
        return False
    # Ignore VAD pre-roll and trailing silence. A sustained phone tone has
    # nearly constant level and zero-crossing rate across 30 ms windows.
    width = CAPTURE_SAMPLE_RATE * 30 // 1000 * 2
    crossings = []
    levels = []
    for offset in range(0, len(pcm) - width + 1, width):
        frame = pcm[offset:offset + width]
        level = pcm16_rms(frame)
        if level < threshold:
            continue
        levels.append(level)
        samples = array("h", frame)
        if sys.byteorder != "little":
            samples.byteswap()
        crossings.append(sum((a < 0) != (b < 0) for a, b in zip(samples, samples[1:])))
    return not crossings or (max(crossings) - min(crossings) <= 3 and max(levels) <= 1.1 * min(levels))


class VirtualAudioCallBackend:
    """The human answers. CoreAudio gates the disclosure and subsequent turns."""

    def __init__(
        self,
        *,
        session: VirtualAudioSession,
        transcriber: Any,
        brain: CallBrain,
        vad: Optional[EnergyVad] = None,
        wait_for_audio: bool = False,
        wait_timeout_seconds: float = 120.0,
        vad_rms: float = 350.0,
        idle_timeout_seconds: float = 12.0,
        logger: Optional[Callable[[str], None]] = None,
        clock: Callable[[], float] = time.monotonic,
        log_transcript: bool = False,
    ) -> None:
        self.session = session
        self.transcriber = transcriber
        self.brain = brain
        self.vad = vad or EnergyVad(rms_threshold=vad_rms, frame_ms=DEFAULT_FRAME_MS)
        self.wait_for_audio = bool(wait_for_audio)
        self.wait_timeout_seconds = max(0.1, float(wait_timeout_seconds))
        self.vad_rms = max(1.0, float(vad_rms))
        self.idle_timeout_seconds = max(1.0, float(idle_timeout_seconds))
        self.logger = logger or (lambda _msg: None)
        self.clock = clock
        self.log_transcript = bool(log_transcript)
        self.observer = None
        self.transcript: List[dict[str, str]] = []
        self.caller_utterances: List[str] = []
        self.assistant_replies: List[str] = []
        self.metrics: Dict[str, float] = {}
        self.urgent: Optional[bool] = None
        self.summary_text: str = ""
        self._call_started_at: Optional[float] = None
        self._first_speak = True
        self._first_reply_at: Optional[float] = None
        self._first_speech_end_at: Optional[float] = None

    def _log(self, message: str) -> None:
        try:
            self.logger(message)
        except Exception:
            pass

    def _record_metric(self, name: str, value: float) -> None:
        self.metrics[name] = round(float(value), 3)

    def accept_call(self) -> bool:
        started = self.clock()
        cleanup_stale_call_temp_dirs()
        if self.wait_for_audio:
            self._log("[audio] waiting for WeChat microphone or call audio...")
        try:
            self.session.start(
                wait_timeout=self.wait_timeout_seconds if self.wait_for_audio else None,
                rms_threshold=self.vad_rms, frame_bytes=self.vad.frame_bytes,
            )
        except CallerEnded:
            raise
        except Exception as exc:
            self._log(f"[audio] failed to start: {exc}")
            return False
        if self.observer:
            self.observer.status("connecting")
        self._call_started_at = self.clock()
        self._record_metric("startup_seconds", self._call_started_at - started)
        return True

    def speak(self, text: str) -> None:
        clean = " ".join(str(text or "").split()).strip()
        if not clean:
            return
        started = self.clock()
        self.session.speak(clean)
        elapsed = self.clock() - started
        first = self._first_speak
        if first:
            self._first_speak = False
            self._record_metric("disclosure_playback_seconds", elapsed)
        if self.observer:
            self.observer.status("in_call")
            self.observer.text(len(self.transcript), "assistant", clean)
        self.transcript.append({"role": "assistant", "text": clean})
        self.assistant_replies.append(clean)
        if self.log_transcript:
            self._log(f"[assistant] {clean}")
        else:
            self._log("[assistant] disclosure spoken" if first else "[assistant] reply spoken")

    def _transcribe_pcm(self, pcm: bytes) -> str:
        loud = normalize_pcm16(pcm, target_peak=18000, max_gain=64.0)
        with call_temp_dir("stt") as tmp:
            wav_path = Path(tmp) / "utterance.wav"
            write_wav(wav_path, loud)
            text = self.transcriber.transcribe(wav_path)
        return " ".join(str(text or "").split()).strip()[:1000]

    def _reply(self, disclosure: str) -> BrainReply:
        try:
            reply = self.brain.respond(
                disclosure=disclosure,
                caller_utterances=list(self.caller_utterances),
                transcript=list(self.transcript),
            )
            if not isinstance(reply, BrainReply):
                reply = BrainReply(
                    str(getattr(reply, "text", reply) or ""),
                    bool(getattr(reply, "done", False)),
                )
            return BrainReply(
                " ".join(reply.text.split()).strip()[:600],
                bool(reply.done),
                urgent=reply.urgent,
                summary=" ".join(str(reply.summary).split()).strip()[:400] if reply.summary else None,
            )
        except CallerEnded:
            raise
        except Exception as exc:
            self._log(f"[brain] fallback after error: {type(exc).__name__}")
            return BrainReply(_FALLBACK_ERROR_REPLY, True, urgent=None, summary=None)

    def _finalize_summary(self, reply: Optional[BrainReply]) -> None:
        raw = "；".join(item.strip() for item in self.caller_utterances if item.strip())
        if not raw:
            self.summary_text = (reply.summary if reply is not None and reply.summary else "未听到有效内容")
            return
        if self.urgent is None:
            self.urgent = classify_urgency(raw)
        base = reply.summary.strip() if reply is not None and reply.summary else ""
        if base:
            summary = base
            if raw not in summary:
                summary = f"{summary}：{raw}"
        else:
            summary = f"{'紧急' if self.urgent else '非紧急'}：{raw}"
        if _SUMMARY_NOTE not in summary:
            summary = f"{summary}{_SUMMARY_NOTE}"
        self.summary_text = summary[:600]

    def converse(self, disclosure: str, *, max_seconds: int) -> str:
        start = self.clock()
        deadline = start + max(1.0, float(max_seconds))
        self.vad.reset()
        last_voice = start
        empty_rounds = 0
        final_reply: Optional[BrainReply] = None
        self.session.flush()
        while self.clock() < deadline:
            now = self.clock()
            timeout = min(0.25, max(0.02, deadline - now))
            frame = self.session.read_frame(self.vad.frame_bytes, timeout=timeout)
            self.session.check_call()
            if not frame:
                if self.clock() - last_voice >= self.idle_timeout_seconds:
                    self._log("[audio] silence timeout; ending screening")
                    break
                continue
            utterance, voiced = self.vad.feed(frame)
            if voiced:
                last_voice = self.clock()
            if utterance is not None:
                speech_end = self.clock()
                t0 = speech_end
                self.session.check_call()
                text = self._transcribe_pcm(utterance)
                self.session.check_call()
                stt_elapsed = self.clock() - t0
                self._record_metric("stt_seconds", stt_elapsed)
                if _prompt_echo(
                    text, getattr(self.transcriber, "prompt", ""),
                    utterance, self.vad.rms_threshold,
                ):
                    self._log("[stt] ignored probable prompt echo")
                    continue
                if not text:
                    empty_rounds += 1
                    if empty_rounds >= 3:
                        self._log("[stt] empty transcript; ending screening")
                        break
                    self.speak(_REPEAT_REPLY)
                    self.session.flush()
                    self.vad.reset()
                    last_voice = self.clock()
                    continue
                empty_rounds = 0
                self.caller_utterances.append(text)
                if self.observer:
                    self.observer.text(len(self.transcript), "caller", text)
                self.transcript.append({"role": "caller", "text": text})
                if self.log_transcript:
                    self._log(f"[caller] {text}")
                else:
                    self._log("[caller] transcript captured")
                if self._first_speech_end_at is None:
                    self._first_speech_end_at = speech_end
                t1 = self.clock()
                reply = self._reply(disclosure)
                self.session.check_call()
                brain_elapsed = self.clock() - t1
                self._record_metric("brain_seconds", brain_elapsed)
                if reply.urgent is not None:
                    self.urgent = bool(reply.urgent)
                if reply.text:
                    t2 = self.clock()
                    self.speak(reply.text)
                    reply_playback = self.clock() - t2
                    self._record_metric("reply_playback_seconds", reply_playback)
                    if self._first_reply_at is None:
                        self._first_reply_at = self.clock()
                final_reply = reply
                if reply.done:
                    break
                self.session.flush()
                self.vad.reset()
                last_voice = self.clock()
            if self.clock() - last_voice >= self.idle_timeout_seconds:
                self._log("[audio] silence timeout; ending screening")
                break

        self._finalize_summary(final_reply)
        if self._call_started_at is not None:
            end = self.clock()
            self._record_metric("total_seconds", end - self._call_started_at)
            if self._first_reply_at is not None:
                self._record_metric("call_start_to_reply_seconds", self._first_reply_at - self._call_started_at)
            if self._first_speech_end_at is not None and self._first_reply_at is not None:
                self._record_metric(
                    "caller_speech_to_reply_seconds", self._first_reply_at - self._first_speech_end_at
                )
        return "\n".join(f"{item['role'].title()}: {item['text']}" for item in self.transcript)

    def hang_up(self) -> None:
        self.session.close()
        if self.caller_utterances and not self.summary_text:
            self._finalize_summary(None)


__all__ = [
    "BrainReply",
    "CallBrain",
    "CommandBrain",
    "ScriptedScreeningBrain",
    "DEFAULT_CALL_LANGUAGE",
    "DEFAULT_CALL_WHISPER_PROMPT",
    "VirtualAudioCallBackend",
    "classify_urgency",
    "urgency_status",
]
