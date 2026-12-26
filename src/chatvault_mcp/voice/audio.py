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

"""Local audio plumbing for the virtual-sound-card call assistant (macOS)."""
from __future__ import annotations

from array import array
from collections import deque
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Callable, Dict, List, Optional, Tuple
import wave

from chatvault_mcp.voice import macos_audio
from chatvault_mcp.voice.screening import CallerEnded

CAPTURE_SAMPLE_RATE = 16000
PLAYBACK_SAMPLE_RATE = 48000
DEFAULT_FRAME_MS = 60
_AUDIO_STATE_SCHEMA = "chatvault.call_audio_route.v1"
DEFAULT_AUDIO_STATE_PATH = Path.home() / ".cache" / "chatvault-mcp" / "call-assistant-audio-state.json"
CALL_TEMP_ROOT = Path.home() / ".cache" / "chatvault-mcp" / "call-tmp"
_RE_CAPTURE_DEVICE = re.compile(r"\]\s*\[(\d+)\]\s+(.*)$")
_RE_PLAYBACK_DEVICE = re.compile(r"\[AudioToolbox[^\]]*\]\s*\[(\d+)\]\s+(.*)$")


class AudioDeviceError(RuntimeError):
    pass


class AudioCaptureError(RuntimeError):
    pass


class AudioPlaybackError(RuntimeError):
    pass


@dataclass(frozen=True)
class AudioDevice:
    index: int
    name: str
    uid: str = field(default="", compare=False)


def ffmpeg_executable() -> str:
    path = shutil.which("ffmpeg")
    if not path:
        raise AudioDeviceError("ffmpeg not found on PATH; install it (brew install ffmpeg) to route call audio")
    return path


def parse_capture_devices(text: str) -> List[AudioDevice]:
    devices: List[AudioDevice] = []
    in_audio = False
    for line in text.splitlines():
        if "AVFoundation audio devices:" in line:
            in_audio = True
            continue
        if not in_audio:
            continue
        m = _RE_CAPTURE_DEVICE.search(line)
        if not m:
            continue
        raw = m.group(2).strip()
        parts = re.split(r"\s+\[(?:uid|serial):", raw, maxsplit=1)
        uid = parts[1].split("]", 1)[0].strip() if len(parts) > 1 else ""
        devices.append(AudioDevice(index=int(m.group(1)), name=parts[0].strip(), uid=uid))
    return devices


def parse_playback_devices(text: str) -> List[AudioDevice]:
    devices: List[AudioDevice] = []
    in_list = False
    for line in text.splitlines():
        if "CoreAudio devices:" in line:
            in_list = True
            continue
        if not in_list:
            continue
        m = _RE_PLAYBACK_DEVICE.search(line)
        if not m:
            continue
        raw = m.group(2).strip()
        name, _, uid = raw.rpartition(", ") if ", " in raw else (raw, "", "")
        devices.append(AudioDevice(index=int(m.group(1)), name=name.strip(), uid=uid.strip()))
    return devices


def list_capture_devices(ffmpeg: Optional[str] = None) -> List[AudioDevice]:
    exe = ffmpeg or ffmpeg_executable()
    proc = subprocess.run(
        [exe, "-hide_banner", "-f", "avfoundation", "-list_devices", "true", "-i", ""],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    return parse_capture_devices(proc.stderr or "")


def list_playback_devices(ffmpeg: Optional[str] = None) -> List[AudioDevice]:
    exe = ffmpeg or ffmpeg_executable()
    proc = subprocess.run(
        [
            exe,
            "-hide_banner",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=48000:cl=mono",
            "-t",
            "0.05",
            "-f",
            "audiotoolbox",
            "-list_devices",
            "true",
            "-",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    devices = parse_playback_devices(proc.stderr or "")
    if not any(dev.name == "(null)" and dev.uid for dev in devices):
        return devices
    # AudioToolbox can omit short names while still printing the correct UID.
    try:
        names = {d.uid: d.name for d in macos_audio.list_devices() if d.uid and d.name}
    except (OSError, RuntimeError, AttributeError):
        return devices
    return [
        AudioDevice(d.index, names[d.uid], d.uid) if d.name == "(null)" and d.uid in names else d
        for d in devices
    ]


def resolve_device(spec: str, devices: List[AudioDevice], *, kind: str) -> AudioDevice:
    raw = str(spec or "").strip()
    if not raw:
        raise AudioDeviceError(f"No {kind} device specified")
    if raw.isdigit():
        idx = int(raw)
        for dev in devices:
            if dev.index == idx:
                return dev
        raise AudioDeviceError(f"No {kind} device with index {idx}; available: {_device_names(devices)}")
    needle = raw.casefold()
    exact = [d for d in devices if d.name.strip().casefold() == needle]
    if exact:
        return exact[0]
    partial = [d for d in devices if needle in d.name.strip().casefold()]
    if len(partial) == 1:
        return partial[0]
    available = _device_names(devices)
    if len(partial) > 1:
        raise AudioDeviceError(f"Ambiguous {kind} device {raw!r}; available: {available}")
    raise AudioDeviceError(f"{kind.title()} device {raw!r} not found; available: {available}")


def _verify_device(expected: AudioDevice, devices: List[AudioDevice], kind: str) -> None:
    # ffmpeg enumerates devices afresh on every launch. Indices can be reused.
    matches = [d for d in devices if d.name == expected.name and d.uid == expected.uid]
    if matches != [expected]:
        raise AudioDeviceError(f"{kind} device changed or ambiguous. Check --list-devices and restart.")


def _device_names(devices: List[AudioDevice]) -> str:
    return ", ".join(f"[{d.index}] {d.name}" for d in devices) or "(none)"


def choose_speakers(devices: List[AudioDevice]) -> AudioDevice:
    """Prefer the built-in UID, independent of the display language."""
    for dev in devices:
        if dev.uid == "BuiltInSpeakerDevice":
            return dev
    for dev in devices:
        if re.search(r"^(?:i?Mac.*|Built[- ]in) Speakers?$", dev.name, re.I):
            return dev
    raise AudioDeviceError("Built-in speakers not found. Select speakers with --playback-device. "
                           "Available: " + _device_names(devices))


def choose_playback_device(capture: AudioDevice, devices: List[AudioDevice]) -> AudioDevice:
    """Pick a distinct loopback output for TTS injection, preferring BlackHole variants."""
    preferred = ["BlackHole 16ch", "BlackHole 64ch"]
    for name in preferred:
        for dev in devices:
            if dev.name.strip().casefold() == name.casefold() and dev.name != capture.name:
                return dev
    candidates = [
        d
        for d in devices
        if d.name != capture.name
        and any(tag in d.name.casefold() for tag in ("blackhole", "loopback"))
    ]
    if candidates:
        return candidates[0]
    raise AudioDeviceError(
        "Need a second loopback output device for the assistant voice (distinct from "
        f"{capture.name!r}). Install one with 'brew install --cask blackhole-16ch' "
        "or pass --playback-device explicitly. Available: " + _device_names(devices)
    )


def pcm16_rms(frame: bytes) -> float:
    """Root-mean-square amplitude of signed little-endian 16-bit PCM."""
    usable = len(frame) - (len(frame) % 2)
    if usable <= 0:
        return 0.0
    samples = array("h")
    samples.frombytes(frame[:usable])
    if sys.byteorder != "little":
        samples.byteswap()
    if not samples:
        return 0.0
    total = sum(s * s for s in samples)
    return math.sqrt(total / len(samples))


def normalize_pcm16(pcm: bytes, *, target_peak: int = 18000, max_gain: float = 64.0) -> bytes:
    """Lift quiet virtual-device captures without amplifying pure silence."""
    usable = len(pcm) - (len(pcm) % 2)
    if usable <= 0:
        return b""
    samples = array("h")
    samples.frombytes(pcm[:usable])
    if sys.byteorder != "little":
        samples.byteswap()
    peak = max((abs(s) for s in samples), default=0)
    if peak == 0:
        return pcm[:usable]
    gain = min(max_gain, max(1.0, target_peak / float(peak)))
    out = array("h", (max(-32768, min(32767, int(round(s * gain)))) for s in samples))
    if sys.byteorder != "little":
        out.byteswap()
    return out.tobytes()


def call_temp_root() -> Path:
    root = CALL_TEMP_ROOT
    root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root


def cleanup_stale_call_temp_dirs(root: Optional[Path] = None) -> int:
    """Remove per-pid call temp dirs whose owning process is gone."""
    base = Path(root) if root is not None else CALL_TEMP_ROOT
    if not base.is_dir():
        return 0
    removed = 0
    for child in base.iterdir():
        if not child.is_dir():
            continue
        match = re.match(r"^(\d+)-", child.name)
        if not match:
            continue
        pid = int(match.group(1))
        if pid == os.getpid():
            continue
        alive = True
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            alive = False
        except PermissionError:
            alive = True
        except OSError:
            alive = False
        if not alive:
            shutil.rmtree(child, ignore_errors=True)
            removed += 1
    return removed


def call_temp_dir(prefix: str = "call") -> tempfile.TemporaryDirectory[str]:
    base = call_temp_root()
    cleanup_stale_call_temp_dirs(base)
    return tempfile.TemporaryDirectory(prefix=f"{os.getpid()}-{prefix}-", dir=base)


def write_wav(path: Path, pcm: bytes, *, sample_rate: int = CAPTURE_SAMPLE_RATE) -> None:
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm)
    try:
        Path(path).chmod(0o600)
    except OSError:
        pass


class EnergyVad:
    """Small dependency-free frame-energy VAD with pre-roll and max utterance length."""

    def __init__(
        self,
        *,
        sample_rate: int = CAPTURE_SAMPLE_RATE,
        frame_ms: int = DEFAULT_FRAME_MS,
        rms_threshold: float = 350.0,
        min_speech_ms: int = 180,
        silence_ms: int = 900,
        max_utterance_ms: int = 15000,
        pre_roll_ms: int = 180,
    ) -> None:
        self.sample_rate = sample_rate
        self.frame_ms = max(10, int(frame_ms))
        self.frame_bytes = int(sample_rate * self.frame_ms / 1000) * 2
        self.rms_threshold = max(1.0, float(rms_threshold))
        self.min_speech_ms = max(self.frame_ms, int(min_speech_ms))
        self.silence_ms = max(self.frame_ms, int(silence_ms))
        self.max_utterance_ms = max(self.min_speech_ms, int(max_utterance_ms))
        self._pre_roll: deque[bytes] = deque(maxlen=max(1, math.ceil(pre_roll_ms / self.frame_ms)))
        self._current = bytearray()
        self._in_speech = False
        self._voiced_ms = 0
        self._silence_ms = 0
        self._total_ms = 0
        self.last_voiced = False

    def reset(self) -> None:
        self._pre_roll.clear()
        self._current.clear()
        self._in_speech = False
        self._voiced_ms = 0
        self._silence_ms = 0
        self._total_ms = 0
        self.last_voiced = False

    def feed(self, frame: bytes) -> Tuple[Optional[bytes], bool]:
        if not frame:
            return None, False
        voiced = pcm16_rms(frame) >= self.rms_threshold
        self.last_voiced = voiced
        if not self._in_speech:
            if voiced:
                self._in_speech = True
                self._current = bytearray()
                for pre in self._pre_roll:
                    self._current.extend(pre)
                    self._total_ms += self.frame_ms
                self._current.extend(frame)
                self._total_ms += self.frame_ms
                self._voiced_ms = self.frame_ms
                self._silence_ms = 0
            else:
                self._pre_roll.append(bytes(frame))
            return None, voiced

        self._current.extend(frame)
        self._total_ms += self.frame_ms
        if voiced:
            self._voiced_ms += self.frame_ms
            self._silence_ms = 0
        else:
            self._silence_ms += self.frame_ms

        if self._voiced_ms < self.min_speech_ms:
            if self._silence_ms >= self.silence_ms:
                self._finish_without_emit()
            return None, voiced
        if self._silence_ms >= self.silence_ms or self._total_ms >= self.max_utterance_ms:
            utterance = self._finish()
            return utterance, voiced
        return None, voiced

    def _finish_without_emit(self) -> None:
        self._in_speech = False
        self._current.clear()
        self._voiced_ms = 0
        self._silence_ms = 0
        self._total_ms = 0
        self._pre_roll.clear()

    def _finish(self) -> bytes:
        pcm = bytes(self._current)
        self._in_speech = False
        self._current.clear()
        self._voiced_ms = 0
        self._silence_ms = 0
        self._total_ms = 0
        self._pre_roll.clear()
        return pcm


class CaptureStream:
    """ffmpeg avfoundation raw 16 kHz mono capture subprocess."""

    def __init__(
        self,
        device: AudioDevice,
        *,
        ffmpeg: Optional[str] = None,
        sample_rate: int = CAPTURE_SAMPLE_RATE,
        gain_db: float = 32.0,
    ) -> None:
        self.device = device
        self.gain_db = gain_db
        self.ffmpeg = ffmpeg or ffmpeg_executable()
        self.sample_rate = sample_rate
        self._proc: Optional[subprocess.Popen] = None
        self._buffer = bytearray()

    def start(self) -> "CaptureStream":
        cmd = [
            self.ffmpeg,
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "avfoundation",
            "-i",
            f":{self.device.index}",
            "-vn",
            "-af",
            f"volume={self.gain_db:g}dB,alimiter=limit=0.8:level=false",
            "-ac",
            "1",
            "-ar",
            str(self.sample_rate),
            "-f",
            "s16le",
            "-",
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={k: v for k, v in os.environ.items() if k != "OPENAI_API_KEY"},
            bufsize=0,
        )
        return self

    def read(self, nbytes: int, *, timeout: float = 0.5) -> bytes:
        assert self._proc is not None and self._proc.stdout is not None
        fd = self._proc.stdout.fileno()
        deadline = time.monotonic() + max(0.0, timeout)
        while len(self._buffer) < nbytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            chunk = os.read(fd, max(4096, nbytes - len(self._buffer)))
            if not chunk:
                raise AudioCaptureError("ffmpeg stopped. Check capture device and microphone permissions.")
            self._buffer.extend(chunk)
        if len(self._buffer) < nbytes:
            data = bytes(self._buffer)
            self._buffer.clear()
            return data
        data = bytes(self._buffer[:nbytes])
        del self._buffer[:nbytes]
        return data

    def drain(self) -> bytes:
        assert self._proc is not None and self._proc.stdout is not None
        fd = self._proc.stdout.fileno()
        discarded = bytearray()
        while True:
            ready, _, _ = select.select([fd], [], [], 0.0)
            if not ready:
                break
            chunk = os.read(fd, 65536)
            if not chunk:
                raise AudioCaptureError("ffmpeg stopped. Check capture device and microphone permissions.")
            discarded.extend(chunk)
        self._buffer.clear()
        return bytes(discarded)

    @property
    def pid(self) -> Optional[int]:
        return self._proc.pid if self._proc is not None else None

    def close(self) -> None:
        if self._proc is None:
            return
        proc, self._proc = self._proc, None
        try:
            if proc.stdout is not None:
                proc.stdout.close()
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)
        except Exception:
            pass
        finally:
            if proc.stderr is not None:
                proc.stderr.close()

    def __enter__(self) -> "CaptureStream":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.close()


def speak_with_say(
    text: str,
    *,
    playback_device: AudioDevice,
    voice: str = "",
    ffmpeg: Optional[str] = None,
    say_bin: Optional[str] = None,
    runner: Callable = subprocess.run,
) -> None:
    """Render text with the macOS `say` voice, then play it into the chosen output device."""
    content = str(text or "").strip()
    if not content:
        return
    say_exe = say_bin or shutil.which("say") or "/usr/bin/say"
    exe = ffmpeg or ffmpeg_executable()
    timeout = max(15.0, len(content) * 0.6 + 8.0)
    with call_temp_dir("tts") as tmp:
        aiff = Path(tmp) / "speech.aiff"
        cmd = [say_exe]
        if voice:
            cmd += ["-v", voice]
        cmd += ["-o", str(aiff), "-f", "-"]
        try:
            proc = runner(
                cmd,
                input=content,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise AudioPlaybackError(f"say failed: {exc}") from exc
        if proc.returncode != 0 or not aiff.is_file() or aiff.stat().st_size == 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:200]
            raise AudioPlaybackError(f"say failed ({proc.returncode}): {detail}")
        try:
            aiff.chmod(0o600)
        except OSError:
            pass
        play_cmd = [
            exe,
            "-hide_banner",
            "-loglevel",
            "error",
            "-i",
            str(aiff),
            "-ar",
            str(PLAYBACK_SAMPLE_RATE),
            "-ac",
            "1",
            "-f",
            "audiotoolbox",
            "-audio_device_index",
            str(playback_device.index),
            "-",
        ]
        try:
            proc = runner(
                play_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise AudioPlaybackError(f"audio playback failed: {exc}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or "").strip()[:200]
            raise AudioPlaybackError(f"audio playback failed ({proc.returncode}): {detail}")


def _write_private_json(path: Path, payload: Dict[str, object], *, create: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        if create:
            # Two instances can finish waiting for the same call simultaneously.
            os.link(tmp, path)
            tmp.unlink()
        else:
            os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _process_identity(pid: int) -> Tuple[str, str]:
    """Return (command, lstart) for a pid, or empty strings when unavailable."""
    env = {**os.environ, "LC_ALL": "C"}
    try:
        proc = subprocess.run(
            ["ps", "-ww", "-p", str(pid), "-o", "lstart=", "-o", "command="],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return "", ""
    if proc.returncode != 0:
        return "", ""
    line = proc.stdout.strip()
    if not line:
        return "", ""
    # With LC_ALL=C on macOS, lstart is columns 1-5 (Day Mon DD HH:MM:SS YYYY),
    # followed by the full command line because -ww prevents truncation.
    match = re.match(
        r"^([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.*)$",
        line,
    )
    if not match:
        return line, ""
    return match.group(2).strip(), " ".join(match.group(1).split())


def _kill_stale_capture(data: Dict[str, object]) -> None:
    stale_pid = data.get("capture_pid")
    expected_lstart = str(data.get("capture_lstart") or "")
    if not stale_pid or not expected_lstart:
        return
    try:
        pid = int(stale_pid)
    except (ValueError, TypeError):
        return
    command, lstart = _process_identity(pid)
    if not lstart or lstart != expected_lstart:
        return
    low = command.casefold()
    if "ffmpeg" not in low or "avfoundation" not in low:
        return
    device_index = data.get("capture_device_index")
    if device_index is not None and f":{device_index}" not in command.split():
        return
    try:
        os.kill(pid, 15)
    except OSError:
        pass


def _restore_state_payload(data: Dict[str, object]) -> bool:
    """Recover v1 journals, including those written before capture volume was saved."""
    ok = True
    owns_output = False
    if data.get("defaults_switched"):
        for kind in ("input", "output"):
            key = f"default_{kind}"
            previous, applied = data.get(key), data.get(key + "_applied")
            if not previous:
                continue
            current = macos_audio.get_default_device(kind)
            if current is None:
                ok = False
                continue
            if applied and current != applied:
                continue  # A user-selected device takes precedence.
            if kind == "output":
                owns_output = True
            if not macos_audio.set_default_device(kind, int(previous)):
                ok = False
    for role in ("capture", "playback"):
        device_id = data.get(role + "_device_id")
        previous = data.get(role + "_volume")
        if not device_id or not isinstance(previous, dict) or not previous:
            continue
        target = {int(k): float(v) for k, v in previous.items()}
        applied = data.get(role + "_volume_applied")
        # Volume keys adjust the *temporary* default output during a call.
        # Once the user switches away, respect independent device edits.
        if isinstance(applied, dict) and applied and not (role == "capture" and owns_output):
            current = macos_audio.get_output_volume_state(int(device_id))
            for element, value in applied.items():
                key = int(element)
                if key not in current:
                    ok = False
                    target.pop(key, None)
                elif abs(current[key] - value) > 0.001:
                    target.pop(key, None)
        if target and not macos_audio.restore_output_volume_state(int(device_id), target):
            if role == "capture" and owns_output:
                # Retain the last volume-key level for a retry after restoring
                # the default output, when we no longer own that default.
                current = macos_audio.get_output_volume_state(int(device_id))
                if current:
                    data["capture_volume_applied"] = {str(k): v for k, v in current.items()}
            ok = False
    mute = data.get("capture_mute")
    if isinstance(mute, bool):
        ok = macos_audio.set_output_mute(int(data["capture_device_id"]), mute) and ok
    return ok


def _state_owner_is_alive(data: Dict[str, object]) -> bool:
    pid = data.get("pid")
    expected_lstart = str(data.get("pid_lstart") or "")
    if not pid or not expected_lstart:
        return False
    try:
        pid_int = int(pid)
    except (ValueError, TypeError):
        return False
    command, lstart = _process_identity(pid_int)
    return bool(command and lstart and lstart == expected_lstart)


def _silent_idle(*, changed_at: float, quiet_since: Optional[float] = None, wait_for_end: bool = False) -> bool:
    """Restore only after continuous silence on both sides, including after a crash."""
    announced = False
    while True:
        try:
            state = macos_audio.wechat_audio()
        except (OSError, RuntimeError):
            return False
        if state is None:
            return False
        now = time.monotonic()
        if state.mic_pid or state.ringing or state.outputs:
            if not wait_for_end:
                return False
            quiet_since = None
            if not announced:
                print("[audio] AI stopped. End the call to restore the Mac microphone and speakers.",
                      file=sys.stderr)
                announced = True
        else:
            if quiet_since is None:
                quiet_since = now
            if now - quiet_since >= (8 if quiet_since - changed_at < 30 else 1.5):
                return True
        time.sleep(0.2)


def restore_pending_audio_state(state_path: Optional[Path] = None) -> bool:
    """Restore routes saved by a previous run that was killed before cleanup."""
    path = Path(state_path) if state_path else DEFAULT_AUDIO_STATE_PATH
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict) or data.get("schema") != _AUDIO_STATE_SCHEMA:
        return False
    if sys.platform != "darwin":
        return False
    if _state_owner_is_alive(data):
        return False
    _kill_stale_capture(data)
    if data.get("mic_device_id") and data.get("defaults_switched"):
        if not _silent_idle(changed_at=time.monotonic()):
            raise AudioDeviceError("End the call and stop client audio before recovering the silent route.")
    ok = _restore_state_payload(data)
    if ok:
        try:
            path.unlink()
        except OSError:
            pass
    else:
        _write_private_json(path, data)
    return ok


def recover_audio_route(path: Path) -> None:
    if path.is_file() and not restore_pending_audio_state(path) and path.exists():
        raise AudioDeviceError(
            "Another call-assistant owns the audio route or recovery failed. Saved state preserved."
        )


class VirtualAudioSession:
    """Route caller audio through one loopback and TTS to speakers or a second loopback."""

    def __init__(
        self,
        *,
        capture_device: AudioDevice,
        playback_device: AudioDevice,
        ffmpeg: Optional[str] = None,
        tts_voice: str = "",
        route: str = "silent",
        mic_device: str = "ChatVault Mic",
        speaker_volume: float = 0.4,
        capture_gain_db: float = 32.0,
        sample_rate: int = CAPTURE_SAMPLE_RATE,
        switch_defaults: bool = True,
        capture_factory=None,
        speaker=None,
        use_coreaudio: Optional[bool] = None,
        state_path: Optional[Path] = None,
    ) -> None:
        if route not in ("speaker", "loopback", "silent"):
            raise AudioDeviceError("Unknown audio route")
        if not 0 < speaker_volume <= 1 or not 0 <= capture_gain_db <= 60:
            raise AudioDeviceError("Expected speaker volume in (0, 1] and capture gain in [0, 60] dB")
        if capture_device.name == playback_device.name:
            raise AudioDeviceError("Capture and playback must use distinct devices")
        self.capture_device = capture_device
        self.playback_device = playback_device
        self.route = route
        self.mic_device = mic_device
        self._changed_at = float("-inf")
        self._next_check = 0.0
        self.speaker_volume = speaker_volume
        self.switch_defaults = switch_defaults
        self.state_path = Path(state_path) if state_path is not None else None
        self._capture_factory = capture_factory or (
            lambda dev: CaptureStream(dev, ffmpeg=ffmpeg, gain_db=capture_gain_db, sample_rate=sample_rate)
        )
        self._speaker = speaker or (
            lambda text: speak_with_say(
                text, playback_device=playback_device, voice=tts_voice, ffmpeg=ffmpeg,
                runner=self.run_command,
            )
        )
        self._use_coreaudio = sys.platform == "darwin" if use_coreaudio is None else use_coreaudio
        self._capture: Optional[CaptureStream] = None
        self._mic_pid = 0
        self._live = False
        self._mic_off_since: Optional[float] = None
        self._journal_payload: Optional[Dict[str, object]] = None
        self.warnings: List[str] = []

    def _save_state(self, data: Dict[str, object]) -> None:
        if self.state_path is not None:
            try:
                _write_private_json(self.state_path, data, create=self._journal_payload is None)
            except FileExistsError as exc:
                raise AudioDeviceError("Another call-assistant already owns the audio route") from exc
            except OSError as exc:
                raise AudioDeviceError(f"Cannot save audio recovery state: {exc}") from exc
        self._journal_payload = data

    def _silent_devices(self):
        mic = macos_audio.find_device(self.mic_device)
        feed = macos_audio.find_device(self.playback_device.name)
        if (not mic or mic.name.casefold() != self.mic_device.casefold() or not feed
                or feed.name != self.playback_device.name
                or (self.playback_device.uid and feed.uid != self.playback_device.uid)
                or not macos_audio.is_silent_pair(mic.device_id, feed.device_id)):
            raise AudioDeviceError(
                f"Silent route needs {self.mic_device!r} and its separate output-only feed "
                f"{self.playback_device.name!r}. Install the driver or use --route speaker."
            )
        return mic.device_id

    def _keep_capture_open(self):
        data = self._journal_payload
        now = time.monotonic()
        if not data or now < self._next_check:
            return
        self._next_check = now + 0.5
        device = data["capture_device_id"]
        if data["capture_mute"] is not None and macos_audio.get_output_mute(device):
            if not macos_audio.set_output_mute(device, False):
                raise AudioDeviceError("Cannot unmute the capture loopback")
        if data["capture_volume"]:
            levels = macos_audio.get_output_volume_state(device)
            if any(v < 0.99 for v in levels.values()) and not macos_audio.set_output_volume(device, 1.0):
                raise AudioDeviceError("Cannot restore capture loopback volume")

    def _wait_for_mic(self, timeout: float):
        deadline = time.monotonic() + timeout
        ring_polls = 0
        quiet_since = None
        while True:
            state = macos_audio.wechat_audio()
            if state is None:
                if self._live or self.route == "silent":
                    raise AudioDeviceError("Live and silent routes require CoreAudio process monitoring.")
                self.warnings.append("CoreAudio process monitoring unavailable. Cannot detect hang-up.")
                return
            if state.mic_pid and (not self._live or (state.inputs and state.outputs)):
                self._mic_pid = state.mic_pid
                return
            now = time.monotonic()
            if now >= deadline:
                if self._live:
                    raise AudioDeviceError("Waiting for active WeChat input and output. Answer manually or use --wait.")
                raise AudioDeviceError("WeChat microphone is inactive. Answer the call or use --wait.")
            if self.route == "silent" and self.switch_defaults:
                if state.mic_pid:
                    quiet_since = None
                elif state.ringing or state.outputs:
                    ring_polls += 1
                    quiet_since = None
                    if ring_polls >= 2 and not self._journal_payload:
                        self._apply_route()
                else:
                    ring_polls = 0
                    if quiet_since is None:
                        quiet_since = now
                    # Switching itself can silence ringing for several seconds.
                    if self._journal_payload and now - quiet_since >= 9:
                        # A second call can arrive exactly as the first one times out.
                        if _silent_idle(changed_at=self._changed_at, quiet_since=quiet_since):
                            self._restore_route()
                            if self._journal_payload:
                                raise AudioDeviceError("Cannot restore the unanswered call route")
                        quiet_since = None
                self._keep_capture_open()
            yield self._journal_payload is not None

    def _poll_call(self) -> Optional[macos_audio.WeChatAudio]:
        self._keep_capture_open()
        if not self._mic_pid:
            return macos_audio.WeChatAudio()
        state = macos_audio.wechat_audio()
        if state is None:
            raise AudioDeviceError("Lost CoreAudio process monitoring during the call")
        if not state.mic_pid:
            now = time.monotonic()
            if self._mic_off_since is None:
                self._mic_off_since = now
            grace = 8 if self._mic_off_since - self._changed_at < 30 else 1.5
            if now - self._mic_off_since >= grace:
                raise CallerEnded
            self._stable_since = None
            return None
        if state.mic_pid != self._mic_pid:
            raise CallerEnded
        self._mic_off_since = None
        return state

    def check_call(self) -> None:
        while not self.route_ready():
            self.flush()
            time.sleep(0.1)

    def route_ready(self) -> bool:
        state = self._poll_call()
        if state is None:
            return False
        data = self._journal_payload
        if not self._mic_pid or not data:
            return True
        now = time.monotonic()
        if (not self._live or state.inputs) and data["capture_device_id"] in state.outputs and (
            self.route != "silent" or data["mic_device_id"] in state.inputs
        ):
            if self._stable_since is None or self._stable_inputs != state.inputs:
                self._stable_since = now
                self._stable_inputs = state.inputs
            self._follow_deadline = None
            return (not self._live and self.route != "silent") or now - self._stable_since >= 0.6
        self._stable_since = None
        if self._follow_deadline is None:
            self._follow_deadline = now + (8 if now - self._changed_at < 30 else 1.5)
        if now >= self._follow_deadline:
            raise AudioDeviceError(
                f"WeChat did not switch to {self.capture_device.name} and the requested microphone. "
                "Check the in-call devices and system defaults."
            )
        return False

    def _apply_route(self) -> None:
        cap = macos_audio.find_device(self.capture_device.name)
        play = macos_audio.find_device(self.playback_device.name)
        if (not cap or not play or cap.device_id == play.device_id
                or cap.name != self.capture_device.name or play.name != self.playback_device.name
                or (self.capture_device.uid and cap.uid != self.capture_device.uid)
                or (self.playback_device.uid and play.uid != self.playback_device.uid)):
            raise AudioDeviceError("Need distinct capture and playback devices in CoreAudio")
        _, main_lstart = _process_identity(os.getpid())
        data: Dict[str, object] = {
            "schema": _AUDIO_STATE_SCHEMA,
            "pid": os.getpid(),
            "pid_lstart": main_lstart,
            "defaults_switched": self.switch_defaults,
            "capture_mute": macos_audio.get_output_mute(cap.device_id),
        }
        defaults = {}
        if self.route == "silent":
            data["mic_device_id"] = self._silent_devices()
            if self.switch_defaults:
                defaults["input"] = data["mic_device_id"]
        if self.switch_defaults:
            defaults["output"] = cap.device_id
            if self.route == "loopback":
                defaults["input"] = play.device_id
        for kind, device in defaults.items():
            previous = macos_audio.get_default_device(kind)
            if not previous:
                raise AudioDeviceError(f"Cannot save default {kind} for restoration")
            data[f"default_{kind}"] = previous
            data[f"default_{kind}_applied"] = device

        volumes = {
            "capture": (cap.device_id, 1.0),
            "playback": (play.device_id, self.speaker_volume if self.route == "speaker" else 1.0),
        }
        for role, (device, level) in volumes.items():
            previous = macos_audio.get_output_volume_state(device)
            if not previous and self.route == "speaker" and role == "playback":
                raise AudioDeviceError("Cannot control speaker volume. Select another --playback-device.")
            data[role + "_device_id"] = device
            data[role + "_volume"] = {str(k): v for k, v in previous.items()}
            data[role + "_volume_applied"] = {str(k): level for k in previous}
        if self._mic_pid:
            self.check_call()
        self._save_state(data)
        for kind, device in defaults.items():
            if not macos_audio.set_default_device(kind, device):
                raise AudioDeviceError(f"Failed to set system default {kind}")
            if device != data[f"default_{kind}"]:
                self._changed_at = time.monotonic()
        for role, (device, level) in volumes.items():
            if not data[role + "_volume"]:
                self.warnings.append(f"{role} has no adjustable output volume")
                continue
            if not macos_audio.set_output_volume(device, level):
                raise AudioDeviceError(f"Cannot set {role} volume")
            # Some devices round scalar levels. Compare against the actual
            # readback on exit, so rounding is not mistaken for a user edit.
            deadline = time.monotonic() + 0.5
            while True:
                current = macos_audio.get_output_volume_state(device)
                controls = [current[0]] if 0 in current else list(current.values())
                if controls and all(abs(value - level) <= 0.01 for value in controls):
                    break
                if time.monotonic() >= deadline:
                    raise AudioDeviceError(f"Cannot confirm {role} volume")
                time.sleep(0.05)
            data[role + "_volume_applied"] = {str(k): v for k, v in current.items()}
        self._save_state(data)
        self._next_check = 0
        self._keep_capture_open()

    def start(self, **kwargs) -> None:
        for _ in self.start_steps(**kwargs):
            time.sleep(0.15)

    def start_steps(
        self, *, wait_timeout: Optional[float] = None, rms_threshold: float = 350,
        frame_bytes: int = CAPTURE_SAMPLE_RATE * DEFAULT_FRAME_MS // 1000 * 2,
        live: bool = False,
    ):
        """Yield whether ringing has triggered a route change during each wait poll."""
        if self._capture is not None:
            return
        self._live = live
        if self._live and (not self._use_coreaudio or self.route == "loopback"):
            raise AudioDeviceError("GPT-Live requires a monitored silent or speaker route.")
        if self._use_coreaudio and self.state_path is not None:
            recover_audio_route(self.state_path)
        self._mic_pid = 0
        self._mic_off_since = None
        try:
            if self.route == "silent":
                self._silent_devices()
            if self._use_coreaudio and self.route != "loopback":
                yield from self._wait_for_mic(wait_timeout or 0)
            # On older systems wait on the existing route, without switching it
            # until the user has routed call audio to the capture device.
            if wait_timeout is not None and not self._mic_pid:
                self._open_capture()
                if not self.wait_for_audio(
                    timeout=wait_timeout, rms_threshold=rms_threshold, frame_bytes=frame_bytes,
                ):
                    raise AudioDeviceError("No call audio. Route call output to the capture device.")
            if self._use_coreaudio and not self._journal_payload:
                self._apply_route()
            self._follow_deadline = time.monotonic() + (50 if self.route == "silent" else 12)
            self._stable_since = None
            if not live:
                while not self.route_ready():
                    time.sleep(0.1)
                self.start_capture()
        except BaseException:
            self.close()
            raise

    def _open_capture(self) -> None:
        _verify_device(self.capture_device, list_capture_devices(), "Capture")
        self._capture = self._capture_factory(self.capture_device).start()

    def verify_playback(self) -> int:
        _verify_device(self.playback_device, list_playback_devices(), "Playback")
        return self.playback_device.index

    def start_capture(self) -> None:
        if self._capture is None:
            self._open_capture()
        if self._journal_payload is not None:
            capture_pid = getattr(self._capture, "pid", None)
            if capture_pid:
                self._journal_payload["capture_pid"] = capture_pid
                self._journal_payload["capture_device_index"] = self.capture_device.index
                _, lstart = _process_identity(int(capture_pid))
                self._journal_payload["capture_lstart"] = lstart
                self._save_state(self._journal_payload)

    def run_command(self, args, *, timeout, input=None, capture_output=False, check=False, **kwargs):
        """Keep ffmpeg flowing and interrupt STT, brain or playback on disconnect."""
        if capture_output:
            kwargs.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if input is not None:
            kwargs["stdin"] = subprocess.PIPE
        deadline = time.monotonic() + timeout
        self.check_call()
        if "-audio_device_index" in args:
            self.verify_playback()
        with subprocess.Popen(args, start_new_session=True, **kwargs) as proc:
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(args, timeout)
                    try:
                        stdout, stderr = proc.communicate(input, timeout=min(0.1, remaining))
                        break
                    except subprocess.TimeoutExpired:
                        input = None
                        self.check_call()
                        self.flush()
            except BaseException:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise
        self.check_call()
        result = subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)
        if check:
            result.check_returncode()
        return result

    def flush(self) -> None:
        if self._capture is not None:
            self._capture.drain()

    def read_frame(self, nbytes: int, *, timeout: float = 0.5) -> bytes:
        if self._capture is None:
            raise AudioCaptureError("Audio capture is not started")
        data = self._capture.read(nbytes, timeout=timeout)
        if not data:
            time.sleep(min(0.05, max(0.0, timeout)))
        return data

    def wait_for_audio(
        self,
        *,
        timeout: float,
        rms_threshold: float,
        frame_bytes: int,
        min_active_ms: int = 200,
        frame_ms: int = DEFAULT_FRAME_MS,
    ) -> bool:
        if self._capture is None:
            raise AudioCaptureError("Audio capture is not started")
        deadline = time.monotonic() + max(0.1, float(timeout))
        active_ms = 0
        while time.monotonic() < deadline:
            data = self.read_frame(frame_bytes, timeout=min(0.25, max(0.05, deadline - time.monotonic())))
            if not data:
                continue
            if pcm16_rms(data) >= rms_threshold:
                active_ms += frame_ms
                if active_ms >= min_active_ms:
                    return True
            else:
                active_ms = 0
        return False

    def speak(self, text: str) -> None:
        self.check_call()
        self._speaker(text)
        self.flush()
        self.check_call()

    def close(self) -> None:
        try:
            if self._capture is not None:
                capture, self._capture = self._capture, None
                capture.close()
        finally:
            if self._journal_payload is not None:
                if (self.route == "silent" and self.switch_defaults
                        and not _silent_idle(changed_at=self._changed_at, wait_for_end=True)):
                    self.warnings.append("Cannot confirm hang-up. End the call and restart to restore audio.")
                else:
                    self._restore_route()

    def _restore_route(self) -> None:
        if _restore_state_payload(self._journal_payload):
            self._journal_payload = None
            if self.state_path is not None:
                self.state_path.unlink(missing_ok=True)
        else:
            self.warnings.append("Audio restoration incomplete. Recovery will retry on next launch.")
            self._save_state(self._journal_payload)


__all__ = [
    "AudioCaptureError",
    "AudioDevice",
    "AudioDeviceError",
    "AudioPlaybackError",
    "CAPTURE_SAMPLE_RATE",
    "CALL_TEMP_ROOT",
    "CaptureStream",
    "DEFAULT_AUDIO_STATE_PATH",
    "DEFAULT_FRAME_MS",
    "EnergyVad",
    "PLAYBACK_SAMPLE_RATE",
    "VirtualAudioSession",
    "call_temp_dir",
    "call_temp_root",
    "choose_playback_device",
    "choose_speakers",
    "recover_audio_route",
    "cleanup_stale_call_temp_dirs",
    "ffmpeg_executable",
    "list_capture_devices",
    "list_playback_devices",
    "normalize_pcm16",
    "parse_capture_devices",
    "parse_playback_devices",
    "pcm16_rms",
    "resolve_device",
    "restore_pending_audio_state",
    "speak_with_say",
    "write_wav",
]
