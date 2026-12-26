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

"""Dumb untrusted relay transports for the end-to-end sync spike.

The relay only stores and indexes opaque JSON payloads.  It has no decryption
keys and never interprets envelope, grant or changeset fields.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
from typing import Any, Protocol

from chatvault_mcp.private_files import cross_process_file_lock, make_private_directory


ALLOWED_STREAMS = frozenset({"envelopes", "grants"})


class RelayError(Exception):
    """A relay operation or stored record is invalid."""


@dataclass(frozen=True)
class RelayRecord:
    seq: int
    payload: dict[str, Any]


class Relay(Protocol):
    def append(self, stream: str, payload: dict[str, Any]) -> RelayRecord: ...

    def fetch(self, stream: str, after_seq: int = 0) -> list[RelayRecord]: ...


def _validate_stream(stream: Any) -> str:
    if not isinstance(stream, str) or stream not in ALLOWED_STREAMS:
        raise ValueError(f"Unsupported relay stream: {stream!r}")
    return stream


def _validate_seq(seq: Any) -> int:
    if type(seq) is not int or seq < 0:
        raise ValueError("Relay sequence must be a non-negative integer")
    return seq


def _serialize_payload(payload: Any) -> str:
    if not isinstance(payload, dict):
        raise TypeError("Relay payload must be a JSON object")
    try:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise RelayError("Relay payload must be JSON serializable") from exc


def _clone_payload(text: str) -> dict[str, Any]:
    decoded = json.loads(text)
    if not isinstance(decoded, dict):
        raise RelayError("Stored relay payload must be a JSON object")
    return decoded


class MemoryRelay:
    """In-memory relay used by tests and local prototyping."""

    def __init__(self) -> None:
        self._streams: dict[str, list[tuple[int, str]]] = {stream: [] for stream in ALLOWED_STREAMS}

    def append(self, stream: str, payload: dict[str, Any]) -> RelayRecord:
        stream = _validate_stream(stream)
        text = _serialize_payload(payload)
        records = self._streams[stream]
        seq = records[-1][0] + 1 if records else 1
        records.append((seq, text))
        return RelayRecord(seq, _clone_payload(text))

    def fetch(self, stream: str, after_seq: int = 0) -> list[RelayRecord]:
        stream = _validate_stream(stream)
        after = _validate_seq(after_seq)
        return [
            RelayRecord(seq, _clone_payload(text))
            for seq, text in self._streams[stream]
            if seq > after
        ]

    def storage_bytes(self, stream: str | None = None) -> bytes:
        """Serialized bytes the relay would persist, for privacy checks."""
        streams = [stream] if stream is not None else sorted(ALLOWED_STREAMS)
        lines: list[str] = []
        for name in streams:
            _validate_stream(name)
            for seq, text in self._streams[name]:
                lines.append(
                    json.dumps(
                        {"seq": seq, "payload": json.loads(text)},
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                )
        return "\n".join(lines).encode("utf-8")


class FileRelay:
    """Append-only, owner-only JSONL relay directory that survives restarts."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)

    def _stream_path(self, stream: str) -> Path:
        stream = _validate_stream(stream)
        return self.root / f"{stream}.jsonl"

    def _read_records(self, path: Path) -> list[RelayRecord]:
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        except UnicodeDecodeError as exc:
            raise RelayError("Relay file is not valid UTF-8") from exc
        records: list[RelayRecord] = []
        last_seq = 0
        for lineno, line in enumerate(raw.splitlines(), 1):
            if not line.strip():
                continue
            try:
                decoded = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RelayError(f"Corrupted relay line {lineno}") from exc
            if not isinstance(decoded, dict):
                raise RelayError(f"Corrupted relay line {lineno}")
            seq = decoded.get("seq")
            payload = decoded.get("payload")
            if type(seq) is not int or seq <= last_seq or not isinstance(payload, dict):
                raise RelayError(f"Corrupted relay line {lineno}")
            last_seq = seq
            records.append(RelayRecord(seq, payload))
        return records

    def append(self, stream: str, payload: dict[str, Any]) -> RelayRecord:
        path = self._stream_path(stream)
        make_private_directory(path.parent, None)
        payload_text = _serialize_payload(payload)
        with cross_process_file_lock(path, timeout_seconds=5.0):
            records = self._read_records(path)
            seq = records[-1].seq + 1 if records else 1
            stored = json.dumps(
                {"seq": seq, "payload": json.loads(payload_text)},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ) + "\n"
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags, 0o600)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise RelayError("Relay stream is not a regular file")
                fchmod = getattr(os, "fchmod", None)
                if fchmod is not None:
                    try:
                        fchmod(fd, 0o600)
                    except OSError:
                        pass
                data = stored.encode("utf-8")
                while data:
                    written = os.write(fd, data)
                    if written <= 0:
                        raise RelayError("Short write to relay stream")
                    data = data[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        return RelayRecord(seq, _clone_payload(payload_text))

    def fetch(self, stream: str, after_seq: int = 0) -> list[RelayRecord]:
        path = self._stream_path(stream)
        after = _validate_seq(after_seq)
        if not path.exists():
            return []
        with cross_process_file_lock(path, timeout_seconds=5.0):
            records = self._read_records(path)
        return [record for record in records if record.seq > after]

    def storage_bytes(self, stream: str | None = None) -> bytes:
        streams = [stream] if stream is not None else sorted(ALLOWED_STREAMS)
        chunks: list[bytes] = []
        for name in streams:
            path = self._stream_path(name)
            if path.is_file():
                chunks.append(path.read_bytes())
        return b"".join(chunks)


__all__ = [
    "ALLOWED_STREAMS",
    "FileRelay",
    "MemoryRelay",
    "Relay",
    "RelayError",
    "RelayRecord",
]
