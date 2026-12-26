# Copyright (C) 2026 chatvault-mcp contributors
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License, version 3 or later.

"""Compare the source, wheel and native inputs with one committed, clean tree."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

PROJECT = "popcornnn-chatvault-mcp"
STEM = PROJECT.replace("-", "_")
REPORT = "offline.json"
SCHEMA = "wechat.offline-build.v1"
NATIVE = ("wechat-companion", "wechat-desk")
ROOT_FILES = frozenset(
    {
        ".gitignore",
        "CHANGELOG.md",
        "LICENSE",
        "README.md",
        "README_CN.md",
        "README_EN.md",
        "config.example.json",
        "pyproject.toml",
        "server.json",
        "uv.lock",
        "desktop/Package.swift",
        "companion/Package.swift",
    }
)
ROOT_DIRS = (
    "src/chatvault_mcp/",
    "src/wechat_mcp/",
    "companion/Sources/",
    "desktop/Sources/",
    "desktop/Tests/",
    "desktop/Fixtures/",
    "tests/",
    "skills/",
    "tools/",
    "docs/",
)
GATES = {"native_client": "unverified", "system_install": "not_authorized", "distribution": "not_authorized"}
MAX_FILE = 128 * 1024 * 1024


class InvalidBuild(Exception):
    """A local check failed. Do not proceed to publication or install."""


def check(ok: object, message: str) -> None:
    if not ok:
        raise InvalidBuild(message)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def artifacts(version: str) -> tuple[str, ...]:
    check(isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version, re.ASCII), "Unexpected project version")
    stem = f"{STEM}-{version}"
    return f"{stem}.tar.gz", f"{stem}-py3-none-any.whl", *NATIVE


def path_of(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    check(
        name
        and path.as_posix() == name
        and name != "."
        and not path.is_absolute()
        and ".." not in path.parts
        and "\\" not in name
        and "\0" not in name,
        "Invalid archive path",
    )
    return path


def extract(archive: Path, dest: Path, members: set[str], *, prefix: str = "", reference: Path | None = None) -> None:
    """Create regular files only in a new private directory. Never use extractall."""
    dest.mkdir(mode=0o700)
    remaining = members.copy()
    with tarfile.open(archive, "r:*") as src:
        for item in src:
            path_of(item.name)
            if item.isdir() and not prefix:
                continue
            name = item.name.removeprefix(prefix)
            check(
                item.name.startswith(prefix) and name in remaining and item.isfile() and 0 <= item.size <= MAX_FILE,
                "Unexpected, duplicate or non-regular source member",
            )
            target = dest / path_of(name)
            remaining.remove(name)
            with src.extractfile(item) as stream:
                data = stream.read(item.size + 1)
            check(len(data) == item.size, "Truncated source member")
            if reference is not None and name != "PKG-INFO":
                check(data == (reference / name).read_bytes(), "Source package differs from the commit")
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with target.open("xb") as handle:
                handle.write(data)
    check(not remaining, "Incomplete source package")


def version_of(source: Path) -> str:
    registration = json.loads((source / "server.json").read_bytes())
    version = registration["version"]
    artifacts(version)
    check(
        registration["packages"]
        and all(pkg["identifier"] == PROJECT and pkg["version"] == version for pkg in registration["packages"]),
        "Server package metadata mismatch",
    )
    return version


def _metadata(raw: bytes, version: str) -> None:
    pkg = BytesParser().parsebytes(raw, headersonly=True)
    for field, want in (("Name", PROJECT), ("Version", version), ("Requires-Python", ">=3.10")):
        check(pkg.get_all(field) == [want], "Inconsistent distribution metadata")


def verify_wheel(path: Path, source: Path, members: set[str], version: str) -> None:
    expected = {
        name.removeprefix("src/")
        for name in members
        if name.startswith(("src/chatvault_mcp/", "src/wechat_mcp/"))
    }
    meta = f"{STEM}-{version}.dist-info/"
    record = meta + "RECORD"
    expected.update(meta + name for name in ("METADATA", "WHEEL", "licenses/LICENSE", "entry_points.txt", "RECORD"))
    with zipfile.ZipFile(path) as z:
        check(len(z.namelist()) == len(expected) and set(z.namelist()) == expected, "Unexpected wheel contents")
        hashes = {}
        for entry in z.infolist():
            name = entry.filename
            path_of(name)
            mode = entry.external_attr >> 16
            check(
                stat.S_IFMT(mode) in (0, stat.S_IFREG)
                and not mode & 0o6022
                and not entry.is_dir()
                and entry.file_size <= MAX_FILE,
                "Unsafe wheel member",
            )
            data = z.read(name)
            if name == record:
                continue
            sha = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            hashes[name] = ["sha256=" + sha, str(len(data))]
            if not name.startswith(meta):
                check((source / "src" / name).read_bytes() == data, "Wheel differs from the commit")
            elif name.endswith("/METADATA"):
                _metadata(data, version)
            elif name.endswith("/LICENSE"):
                check(data == (source / "LICENSE").read_bytes(), "License mismatch")
        hashes[record] = ["", ""]
        for name, *fields in csv.reader(io.StringIO(z.read(record).decode())):
            check(hashes.pop(name, None) == fields, "Incorrect wheel RECORD")
        check(not hashes, "Incomplete wheel RECORD")
    _metadata((source / "PKG-INFO").read_bytes(), version)


def _read(path: Path, maximum: int = MAX_FILE) -> bytes:
    first = path.lstat()
    check(
        stat.S_ISREG(first.st_mode)
        and 0 < first.st_size <= maximum
        and first.st_nlink == 1
        and first.st_uid == os.geteuid()
        and not first.st_mode & 0o6022,
        "Unsupported artifact",
    )
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        check(os.path.samestat(first, os.fstat(handle.fileno())), "Changed artifact")
        data = handle.read(first.st_size + 1)
        after = path.lstat()
        check(
            os.path.samestat(first, after) and first.st_ctime_ns == after.st_ctime_ns and len(data) == first.st_size,
            "Changed artifact",
        )
        check(bool(after.st_mode & 0o111) == (path.name in NATIVE), "Unexpected artifact permissions")
        return data


def inventory(folder: Path, version: str) -> dict:
    files = {}
    for name in artifacts(version):
        data = _read(folder / name)
        files[name] = {"sha256": digest(data), "bytes": len(data)}
    return files


def check_scope(record: dict) -> None:
    """A local attestation can never stand in for a client, install or publication gate."""
    check(
        record["schema"] == SCHEMA
        and record["state"] == "offline_passed"
        and record["gates"] == GATES
        and record["distribution"] == "local_development_kit"
        and record["configuration"] == "release"
        and record["client_build"] is None
        and record["external_dispatch"] is False
        and re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", record["swift"])
        and re.fullmatch(r"[a-f0-9]{40}", record["commit"]),
        "Unexpected verification scope",
    )
    evidence = record["checks"]
    runtime = evidence["runtime"]
    window = evidence["window"]
    check(
        runtime["version"] == runtime["installed_version"] == record["version"]
        and runtime["system"] == "Darwin"
        and all(runtime[k] for k in ("system_version", "architecture", "python", "sqlite"))
        and runtime["companion_protocol"] == runtime["desktop_protocol"] == 1
        and evidence["profiles"] == 2
        and evidence["fixture_build"] == "demo-v1"
        and evidence["stdio_tools"] == {"base": 9, "desktop": 17, "sandboxes": 44, "combined": 52}
        and evidence["maintenance"]
        == {
            "blank_home": "unchanged",
            "comparison": "offline",
            "cleanup": "release_only",
            "receipt_after_restart": "unknown_held",
        }
        and window["views"] == 32
        and window["maintenance_views"] == 6
        and window["lock_accessibility_presses"] == 2
        and window["players"] == ["moments"]
        and window["native_actions"] > 0
        and window["native_text_inputs"] > 0
        and window["menu_checks"] == 20,
        "Incomplete local evidence",
    )
    observed = {(r["actor"], r["capability"]): r["result"] for r in evidence["observations"]}
    expected = {}
    for role in ("synthetic_a", "synthetic_b"):
        for name, result in {
            "startup": "ready",
            "restart": "ready",
            "cross_profile": "denied",
            "wrong_generation": "denied",
            "desktop_status": "ok",
            "after_a_revoked": "denied" if role == "synthetic_a" else "ready",
        }.items():
            expected[role, name] = result
    check(len(evidence["observations"]) == len(expected) and observed == expected, "Missing scoped observation")


def check_output(folder: Path, expected_sha: str) -> dict:
    """Recheck against a separately kept digest. Do not execute anything in a supplied kit."""
    check(os.name == "posix" and not folder.is_symlink() and folder.is_dir(), "Expected a local directory")
    raw = _read(folder / REPORT, 65536)
    check(digest(raw) == expected_sha, "Report digest mismatch")
    record = json.loads(raw)
    check_scope(record)
    files = inventory(folder, record["version"])
    check(
        {p.name for p in folder.iterdir()} == set(files) | {REPORT} and record["files"] == files,
        "Artifacts do not match the report",
    )
    return record
