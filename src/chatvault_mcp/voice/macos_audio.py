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

"""Minimal CoreAudio helpers for virtual-device volume and default routing."""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
from functools import lru_cache
import sys
from typing import Dict, List, Optional

_CORE_AUDIO = "/System/Library/Frameworks/CoreAudio.framework/CoreAudio"
_CORE_FOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
_KCF_STRING_ENCODING_UTF8 = 0x08000100


def _fourcc(text: str) -> int:
    return int.from_bytes(text.encode("ascii"), "big")


class _PropertyAddress(ctypes.Structure):
    _fields_ = [
        ("mSelector", ctypes.c_uint32),
        ("mScope", ctypes.c_uint32),
        ("mElement", ctypes.c_uint32),
    ]


_SCOPE_GLOBAL = _fourcc("glob")
_SCOPE_INPUT = _fourcc("inpt")
_SCOPE_OUTPUT = _fourcc("outp")
_ELEMENT_MAIN = 0

_DEVICES = _fourcc("dev#")
_DEFAULT_INPUT = _fourcc("dIn ")
_DEFAULT_OUTPUT = _fourcc("dOut")
_DEVICE_NAME = _fourcc("lnam")
_DEVICE_UID = _fourcc("uid ")
_VOLUME_SCALAR = _fourcc("volm")


@dataclass(frozen=True)
class CoreAudioDevice:
    device_id: int
    name: str
    uid: str = ""


@lru_cache(maxsize=1)
def _load():
    if sys.platform != "darwin":
        raise RuntimeError("CoreAudio is only available on macOS")
    ca = ctypes.CDLL(_CORE_AUDIO)
    cf = ctypes.CDLL(_CORE_FOUNDATION)

    ca.AudioObjectGetPropertyDataSize.argtypes = [
        ctypes.c_uint32,
        ctypes.POINTER(_PropertyAddress),
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    ca.AudioObjectGetPropertyDataSize.restype = ctypes.c_int32
    ca.AudioObjectGetPropertyData.argtypes = [
        ctypes.c_uint32,
        ctypes.POINTER(_PropertyAddress),
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    ca.AudioObjectGetPropertyData.restype = ctypes.c_int32
    ca.AudioObjectSetPropertyData.argtypes = [
        ctypes.c_uint32,
        ctypes.POINTER(_PropertyAddress),
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    ca.AudioObjectSetPropertyData.restype = ctypes.c_int32
    ca.AudioObjectHasProperty.argtypes = [
        ctypes.c_uint32,
        ctypes.POINTER(_PropertyAddress),
    ]
    ca.AudioObjectHasProperty.restype = ctypes.c_bool

    cf.CFStringGetCString.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_long,
        ctypes.c_uint32,
    ]
    cf.CFStringGetCString.restype = ctypes.c_bool
    cf.CFRelease.argtypes = [ctypes.c_void_p]
    cf.CFRelease.restype = None
    return ca, cf


def _cfstring_to_str(cf, ref) -> str:
    if not ref:
        return ""
    buf = ctypes.create_string_buffer(512)
    ok = cf.CFStringGetCString(ref, buf, len(buf), _KCF_STRING_ENCODING_UTF8)
    return buf.value.decode("utf-8", errors="replace") if ok else ""


def _get_cfstring_property(ca, cf, device_id: int, selector: int) -> str:
    addr = _PropertyAddress(selector, _SCOPE_GLOBAL, _ELEMENT_MAIN)
    size = ctypes.c_uint32(0)
    status = ca.AudioObjectGetPropertyDataSize(device_id, ctypes.byref(addr), 0, None, ctypes.byref(size))
    if status != 0 or size.value == 0:
        return ""
    ref = ctypes.c_void_p()
    status = ca.AudioObjectGetPropertyData(
        device_id,
        ctypes.byref(addr),
        0,
        None,
        ctypes.byref(size),
        ctypes.byref(ref),
    )
    if status != 0 or not ref.value:
        return ""
    try:
        return _cfstring_to_str(cf, ref)
    finally:
        cf.CFRelease(ref)


@dataclass(frozen=True)
class WeChatAudio:
    mic_pid: int = 0
    outputs: tuple[int, ...] = ()
    inputs: tuple[int, ...] = ()
    ringing: bool = False


def _uints(ca, obj: int, selector: str, scope: int = _SCOPE_GLOBAL) -> tuple[int, ...]:
    addr = _PropertyAddress(_fourcc(selector), scope, _ELEMENT_MAIN)
    size = ctypes.c_uint32()
    if ca.AudioObjectGetPropertyDataSize(obj, ctypes.byref(addr), 0, None, ctypes.byref(size)):
        raise RuntimeError(f"Cannot read CoreAudio {selector} size")
    if not size.value:
        return ()
    values = (ctypes.c_uint32 * (size.value // 4))()
    if ca.AudioObjectGetPropertyData(obj, ctypes.byref(addr), 0, None, ctypes.byref(size), values):
        raise RuntimeError(f"Cannot read CoreAudio {selector}")
    return tuple(values[:size.value // 4])


@lru_cache(maxsize=1)
def _proc_name():
    proc_name = ctypes.CDLL("/usr/lib/libproc.dylib").proc_name
    proc_name.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    proc_name.restype = ctypes.c_int
    return proc_name


def _is_wechat(pid: int) -> bool:
    name = ctypes.create_string_buffer(256)
    return bool(_proc_name()(pid, name, len(name))) and name.value == b"WeChat"


def wechat_audio() -> Optional[WeChatAudio]:
    """None means process objects are unavailable. An idle process has no mic PID."""
    ca, _ = _load()
    addr = _PropertyAddress(_fourcc("prs#"), _SCOPE_GLOBAL, _ELEMENT_MAIN)
    if not ca.AudioObjectHasProperty(1, ctypes.byref(addr)):
        return None
    ringing = False
    for obj in _uints(ca, 1, "prs#"):
        try:
            pid, = _uints(ca, obj, "ppid")
        except (RuntimeError, ValueError):
            # Other audio clients may disappear between enumeration and lookup.
            continue
        if not pid or not _is_wechat(pid):
            continue
        output = any(_uints(ca, obj, "piro"))
        if any(_uints(ca, obj, "piri")):
            outputs = _uints(ca, obj, "pdv#", _SCOPE_OUTPUT) if output else ()
            return WeChatAudio(pid, outputs, _uints(ca, obj, "pdv#", _SCOPE_INPUT))
        ringing |= output
    return WeChatAudio(ringing=ringing)


def is_silent_pair(mic: int, feed: int) -> bool:
    """Require two one-way devices belonging to the same audio plug-in."""
    ca, _ = _load()
    owner = _uints(ca, mic, "stdv")
    return bool(
        owner and owner == _uints(ca, feed, "stdv")
        and _uints(ca, mic, "tran") == (0,)
        and _uints(ca, mic, "stm#", _SCOPE_INPUT)
        and not _uints(ca, mic, "stm#", _SCOPE_OUTPUT)
        and _uints(ca, feed, "stm#", _SCOPE_OUTPUT)
        and not _uints(ca, feed, "stm#", _SCOPE_INPUT)
    )


def get_output_mute(device: int) -> Optional[bool]:
    ca, _ = _load()
    addr = _PropertyAddress(_fourcc("mute"), _SCOPE_OUTPUT, 0)
    if not ca.AudioObjectHasProperty(device, ctypes.byref(addr)):
        return None
    value, = _uints(ca, device, "mute", _SCOPE_OUTPUT)
    return bool(value)


def set_output_mute(device: int, muted: bool) -> bool:
    ca, _ = _load()
    addr = _PropertyAddress(_fourcc("mute"), _SCOPE_OUTPUT, 0)
    value = ctypes.c_uint32(muted)
    return ca.AudioObjectSetPropertyData(
        device, ctypes.byref(addr), 0, None, ctypes.sizeof(value), ctypes.byref(value)
    ) == 0


def list_devices() -> List[CoreAudioDevice]:
    """Return CoreAudio devices with ids, display names and UIDs (read-only)."""
    ca, cf = _load()
    system = 1  # kAudioObjectSystemObject
    addr = _PropertyAddress(_DEVICES, _SCOPE_GLOBAL, _ELEMENT_MAIN)
    size = ctypes.c_uint32(0)
    if ca.AudioObjectGetPropertyDataSize(system, ctypes.byref(addr), 0, None, ctypes.byref(size)) != 0:
        return []
    count = size.value // ctypes.sizeof(ctypes.c_uint32)
    ids = (ctypes.c_uint32 * count)()
    if ca.AudioObjectGetPropertyData(system, ctypes.byref(addr), 0, None, ctypes.byref(size), ids) != 0:
        return []
    out: List[CoreAudioDevice] = []
    for dev_id in ids[:count]:
        name = _get_cfstring_property(ca, cf, int(dev_id), _DEVICE_NAME).strip()
        uid = _get_cfstring_property(ca, cf, int(dev_id), _DEVICE_UID).strip()
        out.append(CoreAudioDevice(device_id=int(dev_id), name=name, uid=uid))
    return out


def find_device(name: str) -> Optional[CoreAudioDevice]:
    needle = (name or "").strip().casefold()
    if not needle:
        return None
    devices = list_devices()
    for dev in devices:
        if dev.name.strip().casefold() == needle:
            return dev
    matches = [d for d in devices if needle in d.name.strip().casefold()]
    return matches[0] if len(matches) == 1 else None


def get_default_device(kind: str) -> Optional[int]:
    selector = _DEFAULT_OUTPUT if kind == "output" else _DEFAULT_INPUT if kind == "input" else None
    if selector is None:
        raise ValueError("kind must be 'input' or 'output'")
    ca, _ = _load()
    addr = _PropertyAddress(selector, _SCOPE_GLOBAL, _ELEMENT_MAIN)
    size = ctypes.c_uint32(ctypes.sizeof(ctypes.c_uint32))
    dev_id = ctypes.c_uint32(0)
    status = ca.AudioObjectGetPropertyData(
        1, ctypes.byref(addr), 0, None, ctypes.byref(size), ctypes.byref(dev_id)
    )
    return int(dev_id.value) if status == 0 and dev_id.value else None


def set_default_device(kind: str, device_id: Optional[int]) -> bool:
    selector = _DEFAULT_OUTPUT if kind == "output" else _DEFAULT_INPUT if kind == "input" else None
    if selector is None:
        raise ValueError("kind must be 'input' or 'output'")
    if device_id is None:
        return False
    ca, _ = _load()
    addr = _PropertyAddress(selector, _SCOPE_GLOBAL, _ELEMENT_MAIN)
    dev = ctypes.c_uint32(int(device_id))
    status = ca.AudioObjectSetPropertyData(
        1, ctypes.byref(addr), 0, None, ctypes.sizeof(dev), ctypes.byref(dev)
    )
    return status == 0


def _volume_address(element: int) -> _PropertyAddress:
    return _PropertyAddress(_VOLUME_SCALAR, _SCOPE_OUTPUT, element)


def _get_volume(ca, device_id: int, element: int) -> Optional[float]:
    addr = _volume_address(element)
    if not ca.AudioObjectHasProperty(device_id, ctypes.byref(addr)):
        return None
    size = ctypes.c_uint32(ctypes.sizeof(ctypes.c_float))
    value = ctypes.c_float(0.0)
    status = ca.AudioObjectGetPropertyData(
        device_id, ctypes.byref(addr), 0, None, ctypes.byref(size), ctypes.byref(value)
    )
    return float(value.value) if status == 0 else None


def _set_volume(ca, device_id: int, element: int, value: float) -> bool:
    addr = _volume_address(element)
    if not ca.AudioObjectHasProperty(device_id, ctypes.byref(addr)):
        return False
    val = ctypes.c_float(float(value))
    status = ca.AudioObjectSetPropertyData(
        device_id, ctypes.byref(addr), 0, None, ctypes.sizeof(val), ctypes.byref(val)
    )
    return status == 0


def get_output_volume_state(device_id: int) -> Dict[int, float]:
    """Capture the settable output volume elements so they can be restored later."""
    ca, _ = _load()
    state: Dict[int, float] = {}
    for element in (0, 1, 2):
        value = _get_volume(ca, device_id, element)
        if value is not None:
            state[element] = value
    return state


def set_output_volume(device_id: int, value: float) -> bool:
    """Set master output volume, falling back to both stereo channels."""
    ca, _ = _load()
    if _set_volume(ca, device_id, 0, value):
        return True
    results = [_set_volume(ca, device_id, element, value) for element in (1, 2)]
    return any(results)


def restore_output_volume_state(device_id: int, state: Dict[int, float]) -> bool:
    if not state:
        return False
    ca, _ = _load()
    ok = True
    for element, value in state.items():
        ok = _set_volume(ca, device_id, element, value) and ok
    return ok


__all__ = [
    "CoreAudioDevice",
    "WeChatAudio",
    "wechat_audio",
    "find_device",
    "get_default_device",
    "get_output_volume_state",
    "list_devices",
    "restore_output_volume_state",
    "set_default_device",
    "set_output_volume",
]
