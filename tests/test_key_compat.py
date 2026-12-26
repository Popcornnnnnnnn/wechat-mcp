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

"""Unit tests for tools/key_compat.py using synthetic apps and databases."""
from __future__ import annotations

import json
import plistlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional

import pytest

from tests.fixtures.crypto_generator import generate_synthetic_encrypted_db
from tools import key_compat

KEY_HEX = "11" * 32
OTHER_KEY_HEX = "22" * 32
_REAL_CURRENT_PLATFORM = key_compat.current_platform


def make_app(tmp_path: Path, version: str = "4.2.2", build: str = "270861", name: str = "WeChat.app") -> Path:
    app = tmp_path / name
    contents = app / "Contents"
    contents.mkdir(parents=True, exist_ok=True)
    with (contents / "Info.plist").open("wb") as handle:
        plistlib.dump(
            {"CFBundleShortVersionString": version, "CFBundleVersion": build},
            handle,
        )
    return app


def make_db_dir(
    tmp_path: Path,
    *,
    encrypted: Iterable[str] = ("contact/contact.db", "message/message_0.db", "archive/archive.db"),
    key_hex: str = KEY_HEX,
    plaintext: bool = True,
    name: str = "db_storage",
) -> Path:
    db_dir = tmp_path / name
    db_dir.mkdir(parents=True)
    for rel in encrypted:
        target = db_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        generate_synthetic_encrypted_db(
            key_hex,
            "CREATE TABLE sample (id INTEGER);",
            output_path=target,
        )
    if plaintext:
        plain = db_dir / "plain" / "plain.db"
        plain.parent.mkdir(parents=True, exist_ok=True)
        plain.write_bytes(b"SQLite format 3\x00" + b"\x00" * (4096 - 16))
    return db_dir


def method_record(status: str = "pass", *, notes: str = "existing", verified: int = 1, total: int = 1) -> Dict[str, Any]:
    return {
        "status": status,
        "checked_at": "2026-12-27" if status == "pass" else None,
        "chatvault_version": "0.9.2" if status == "pass" else None,
        "verified_dbs": verified if status == "pass" else None,
        "total_dbs": total if status == "pass" else None,
        "duration_seconds": None,
        "error_code": None,
        "notes": notes,
    }


def make_matrix(tmp_path: Path, *, lldb_status: str = "pass") -> Path:
    path = tmp_path / "key-compatibility.json"
    data = {
        "schema": key_compat.SCHEMA_MATRIX,
        "entries": [
            {
                "platform": "macos",
                "platform_version": "27.3.1",
                "wechat_version": "4.2.2",
                "wechat_build": "270861",
                "methods": {
                    "lldb": method_record(lldb_status, notes="matrix lldb", verified=22, total=25),
                    "vm": method_record("unverified", notes="matrix vm"),
                    "shadow": method_record("unverified", notes="matrix shadow"),
                },
            },
            {
                "platform": "macos",
                "platform_version": None,
                "wechat_version": "4.2.1",
                "wechat_build": "270604",
                "methods": {
                    "lldb": method_record("pass", notes="historical lldb", verified=19, total=19),
                    "vm": method_record("unverified", notes="historical vm"),
                    "shadow": method_record("unverified", notes="historical shadow"),
                },
            },
        ],
    }
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


@pytest.fixture
def fake_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(key_compat, "current_platform", lambda: ("macos", "27.3.1"))
    monkeypatch.setattr(key_compat, "get_chatvault_version", lambda: "0.9.2")


def install_fake_lldb(monkeypatch: pytest.MonkeyPatch, returned: Any) -> Dict[str, Any]:
    import chatvault_mcp.crypto.lldb_keys as lldb_keys

    calls: Dict[str, Any] = {}

    def fake_run(db_dir: Path, output_keys_file: Path, timeout_seconds: int = 180, **kwargs: Any) -> Any:
        calls["db_dir"] = db_dir
        calls["output_keys_file"] = output_keys_file
        calls["timeout_seconds"] = timeout_seconds
        calls["kwargs"] = kwargs
        if isinstance(returned, Exception):
            raise returned
        if isinstance(returned, dict):
            output_keys_file.write_text(
                json.dumps({rel: {"enc_key": key} for rel, key in returned.items()}),
                encoding="utf-8",
            )
        return returned

    monkeypatch.setattr(lldb_keys, "run_lldb_extraction", fake_run)
    return calls


def install_fake_shadow(monkeypatch: pytest.MonkeyPatch, result: Dict[str, Any], *, write_keys: bool = True) -> Dict[str, Any]:
    import chatvault_mcp.platform.macos.shadow_bootstrap as shadow_mod

    calls: Dict[str, Any] = {}

    class FakeBootstrap:
        def __init__(self) -> None:
            calls["init"] = True

        def run_shadow_passphrase_capture(
            self,
            account_dir: Path,
            output_keys_file: Optional[Path] = None,
            *,
            source_app: Optional[Path] = None,
            shadow_app: Optional[Path] = None,
            shadow_home: Optional[Path] = None,
            db_dir: Optional[Path] = None,
            timeout_seconds: int = 180,
            force_rebuild_app: bool = False,
            pid: Optional[int] = None,
            on_passphrase: Any = None,
        ) -> Dict[str, Any]:
            calls.update(
                account_dir=account_dir,
                output_keys_file=output_keys_file,
                source_app=source_app,
                shadow_app=shadow_app,
                shadow_home=shadow_home,
                db_dir=db_dir,
                timeout_seconds=timeout_seconds,
                pid=pid,
            )
            if write_keys and output_keys_file is not None:
                output_keys_file.write_text(
                    json.dumps({"contact/contact.db": {"enc_key": KEY_HEX}}),
                    encoding="utf-8",
                )
            return result

    monkeypatch.setattr(shadow_mod, "ShadowWeChatBootstrap", FakeBootstrap)
    return calls


def test_status_verified_and_json_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None, capsys: pytest.CaptureFixture[str]
) -> None:
    matrix = make_matrix(tmp_path)
    monkeypatch.setattr(key_compat, "MATRIX_PATH", matrix)
    app = make_app(tmp_path)

    payload = key_compat.build_status(wechat_app=app)
    assert payload["schema"] == key_compat.SCHEMA_STATUS
    assert payload["platform"] == "macos"
    assert payload["platform_version"] == "27.3.1"
    assert payload["wechat_version"] == "4.2.2"
    assert payload["wechat_build"] == "270861"
    assert payload["chatvault_version"] == "0.9.2"
    assert payload["status"] == "verified"
    assert payload["verified_methods"] == ["lldb"]
    assert payload["reverify_required"] is False
    assert payload["methods"]["lldb"]["status"] == "pass"
    assert payload["methods"]["vm"]["status"] == "unverified"
    assert payload["matched"] is True

    rc = key_compat.main(["status", "--wechat-app", str(app), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["schema"] == key_compat.SCHEMA_STATUS
    assert out["status"] == "verified"


@pytest.mark.parametrize(
    ("version", "build"),
    [("4.2.3", "270861"), ("4.2.2", "999999")],
)
def test_status_unverified_on_version_or_build_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_platform: None,
    capsys: pytest.CaptureFixture[str],
    version: str,
    build: str,
) -> None:
    matrix = make_matrix(tmp_path)
    monkeypatch.setattr(key_compat, "MATRIX_PATH", matrix)
    app = make_app(tmp_path, version=version, build=build)

    payload = key_compat.build_status(wechat_app=app)
    assert payload["status"] == "unverified"
    assert payload["verified_methods"] == []
    assert payload["reverify_required"] is True
    assert "取钥待重新验证" in payload["message"]
    assert payload["matched"] is False
    assert "build_not_in_matrix" in payload["warnings"]

    rc = key_compat.main(["status", "--wechat-app", str(app), "--json"])
    assert rc == 2
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "unverified"
    assert out["reverify_required"] is True


def test_status_missing_app_and_non_macos_do_not_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None
) -> None:
    matrix = make_matrix(tmp_path)
    monkeypatch.setattr(key_compat, "MATRIX_PATH", matrix)
    missing = tmp_path / "Missing.app"

    payload = key_compat.build_status(wechat_app=missing)
    assert payload["status"] == "unverified"
    assert payload["wechat_app_found"] is False
    assert payload["wechat_version"] is None
    assert payload["wechat_build"] is None
    assert "wechat_app_not_found" in payload["warnings"]
    assert key_compat.main(["status", "--wechat-app", str(missing), "--json"]) == 2

    monkeypatch.setattr(key_compat, "current_platform", _REAL_CURRENT_PLATFORM)
    monkeypatch.setattr(key_compat.sys, "platform", "linux")
    monkeypatch.setattr(key_compat.platform, "release", lambda: "6.1.0")
    monkeypatch.setattr(
        key_compat.platform,
        "mac_ver",
        lambda: (_ for _ in ()).throw(AssertionError("mac_ver must not be called on linux")),
    )
    linux_payload = key_compat.build_status(wechat_app=missing)
    assert linux_payload["platform"] == "linux"
    assert linux_payload["platform_version"] == "6.1.0"
    assert linux_payload["status"] == "unverified"


def test_resolve_db_dir_precedence_and_discovery(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    explicit = tmp_path / "explicit"
    explicit.mkdir()
    configured = tmp_path / "configured"
    configured.mkdir()
    discovered = tmp_path / "discovered"
    discovered.mkdir()

    monkeypatch.setattr(key_compat, "_load_config", lambda: SimpleNamespace(db_dir=configured))
    monkeypatch.setattr(key_compat, "_discover_db_dir", lambda: discovered)
    assert key_compat.resolve_db_dir(explicit) == explicit
    assert key_compat.resolve_db_dir(None) == configured

    monkeypatch.setattr(key_compat, "_load_config", lambda: SimpleNamespace(db_dir=tmp_path / "missing"))
    assert key_compat.resolve_db_dir(None) == discovered

    monkeypatch.setattr(key_compat, "_load_config", lambda: (_ for _ in ()).throw(RuntimeError("no config")))
    assert key_compat.resolve_db_dir(None) == discovered

    monkeypatch.setattr(key_compat, "_discover_db_dir", lambda: None)
    assert key_compat.resolve_db_dir(None) is None


def test_check_lldb_uses_load_config_when_db_dir_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None
) -> None:
    import chatvault_mcp.config as config_mod

    app = make_app(tmp_path)
    db_dir = make_db_dir(tmp_path, encrypted=("contact/contact.db",), plaintext=False)
    monkeypatch.setattr(config_mod, "load_config", lambda: SimpleNamespace(db_dir=db_dir))
    monkeypatch.setattr(
        config_mod,
        "discover_wechat_db_dir",
        lambda: (_ for _ in ()).throw(AssertionError("discovery should not run")),
    )
    install_fake_lldb(monkeypatch, {"contact/contact.db": KEY_HEX})

    payload = key_compat.run_check(method="lldb", wechat_app=app)
    assert payload["status"] == "pass"
    assert payload["verified_dbs"] == 1
    assert payload["total_dbs"] == 1


def test_check_lldb_passes_and_does_not_touch_user_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_platform: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    app = make_app(tmp_path)
    db_dir = make_db_dir(tmp_path)
    calls = install_fake_lldb(
        monkeypatch,
        {"contact/contact.db": KEY_HEX, "archive/archive.db": KEY_HEX},
    )
    home = tmp_path / "home"
    user_keys = home / ".config" / "chatvault-mcp" / "keys.json"
    user_keys.parent.mkdir(parents=True)
    user_keys.write_text("SENTINEL", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))

    payload = key_compat.run_check(method="lldb", timeout=9, wechat_app=app, db_dir=db_dir)
    assert payload["schema"] == key_compat.SCHEMA_CHECK
    assert payload["status"] == "pass"
    assert payload["method"] == "lldb"
    assert payload["platform"] == "macos"
    assert payload["platform_version"] == "27.3.1"
    assert payload["wechat_version"] == "4.2.2"
    assert payload["wechat_build"] == "270861"
    assert payload["chatvault_version"] == "0.9.2"
    assert payload["verified_dbs"] == 2
    assert payload["total_dbs"] == 3
    assert payload["error_code"] is None
    assert payload["duration_seconds"] >= 0
    assert payload["matrix_updated"] is False
    assert calls["db_dir"] == db_dir
    assert calls["timeout_seconds"] == 9
    assert calls["output_keys_file"].name == "keys.json"
    assert calls["output_keys_file"].parent != user_keys.parent
    assert user_keys.read_text(encoding="utf-8") == "SENTINEL"
    assert not (home / ".local" / "share" / "chatvault-mcp" / "decrypted").exists()

    install_fake_lldb(monkeypatch, {"contact/contact.db": KEY_HEX})
    rc = key_compat.main(
        [
            "check",
            "--method",
            "lldb",
            "--timeout",
            "9",
            "--wechat-app",
            str(app),
            "--db-dir",
            str(db_dir),
            "--json",
        ]
    )
    assert rc == 0
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["schema"] == key_compat.SCHEMA_CHECK
    assert result["status"] == "pass"
    assert KEY_HEX not in output
    assert KEY_HEX[:16] not in output


def test_check_lldb_failure_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None, capsys: pytest.CaptureFixture[str]
) -> None:
    app = make_app(tmp_path)
    db_dir = make_db_dir(tmp_path)

    install_fake_lldb(monkeypatch, {})
    empty = key_compat.run_check(method="lldb", wechat_app=app, db_dir=db_dir)
    assert empty["status"] == "fail"
    assert empty["error_code"] == "no_verified_db_keys"
    assert empty["verified_dbs"] == 0
    assert empty["total_dbs"] == 3

    install_fake_lldb(monkeypatch, {"contact/contact.db": OTHER_KEY_HEX})
    mismatch = key_compat.run_check(method="lldb", wechat_app=app, db_dir=db_dir)
    assert mismatch["status"] == "fail"
    assert mismatch["error_code"] == "hmac_mismatch"

    install_fake_lldb(
        monkeypatch,
        {"contact/contact.db": KEY_HEX, "archive/archive.db": OTHER_KEY_HEX},
    )
    partial = key_compat.run_check(method="lldb", wechat_app=app, db_dir=db_dir)
    assert partial["status"] == "fail"
    assert partial["error_code"] == "hmac_mismatch"
    assert partial["verified_dbs"] == 1

    no_core_dir = make_db_dir(tmp_path, encrypted=("archive/only.db",), plaintext=False, name="no_core")
    install_fake_lldb(monkeypatch, {"archive/only.db": KEY_HEX})
    no_core = key_compat.run_check(method="lldb", wechat_app=app, db_dir=no_core_dir)
    assert no_core["status"] == "fail"
    assert no_core["error_code"] == "no_core_db_key"

    install_fake_lldb(monkeypatch, RuntimeError(f"boom /private/secret {KEY_HEX}"))
    rc = key_compat.main(
        [
            "check",
            "--method",
            "lldb",
            "--wechat-app",
            str(app),
            "--db-dir",
            str(db_dir),
            "--json",
        ]
    )
    assert rc == 1
    output = capsys.readouterr().out
    exc_payload = json.loads(output)
    assert exc_payload["status"] == "fail"
    assert exc_payload["error_code"] == "RuntimeError"
    assert "boom" not in output
    assert "/private/secret" not in output
    assert KEY_HEX not in output


def test_check_missing_db_dir_fails_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None
) -> None:
    app = make_app(tmp_path)
    monkeypatch.setattr(key_compat, "_load_config", lambda: (_ for _ in ()).throw(RuntimeError("none")))
    monkeypatch.setattr(key_compat, "_discover_db_dir", lambda: None)
    payload = key_compat.run_check(method="lldb", wechat_app=app, db_dir=tmp_path / "missing")
    assert payload["status"] == "fail"
    assert payload["error_code"] == "db_dir_not_found"
    assert payload["total_dbs"] == 0


def test_check_vm_routes_and_writes_temp_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None
) -> None:
    import chatvault_mcp.crypto.vm_scan as vm_mod
    import chatvault_mcp.crypto.lldb_keys as lldb_keys

    app = make_app(tmp_path)
    db_dir = make_db_dir(tmp_path, encrypted=("contact/contact.db",), plaintext=False)
    calls: Dict[str, Any] = {}

    def fake_scan(pid: Optional[int] = None, db_dir: Optional[Path] = None) -> Dict[str, str]:
        calls["pid"] = pid
        calls["db_dir"] = db_dir
        return {"contact/contact.db": KEY_HEX}

    monkeypatch.setattr(vm_mod, "scan_process_keys", fake_scan)
    monkeypatch.setattr(
        lldb_keys,
        "run_lldb_extraction",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("lldb should not run for vm")),
    )
    original_write = key_compat._write_keys_file

    def spy_write(path: Path, mapping: Dict[str, bytes]) -> None:
        original_write(path, mapping)
        calls["keys_path"] = path
        calls["keys_file"] = path.read_text(encoding="utf-8")

    monkeypatch.setattr(key_compat, "_write_keys_file", spy_write)

    payload = key_compat.run_check(method="vm", wechat_app=app, db_dir=db_dir)
    assert payload["status"] == "pass"
    assert payload["method"] == "vm"
    assert payload["verified_dbs"] == 1
    assert calls["db_dir"] == db_dir
    assert calls["keys_path"].name == "keys.json"
    saved = json.loads(calls["keys_file"])
    assert saved["contact/contact.db"]["enc_key"] == KEY_HEX
    assert KEY_HEX not in json.dumps(payload)


def test_check_shadow_routes_to_bootstrap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None
) -> None:
    app = make_app(tmp_path)
    account_dir = tmp_path / "account"
    db_dir = make_db_dir(account_dir, encrypted=("contact/contact.db",), plaintext=False)
    calls = install_fake_shadow(
        monkeypatch,
        {
            "verified_dbs": ["contact/contact.db"],
            "captured_count": 1,
            "derived_count": 0,
            "skipped_count": 0,
        },
    )

    payload = key_compat.run_check(method="shadow", timeout=30, wechat_app=app, db_dir=db_dir)
    assert payload["status"] == "pass"
    assert payload["method"] == "shadow"
    assert payload["verified_dbs"] == 1
    assert payload["total_dbs"] == 1
    assert calls["init"] is True
    assert calls["account_dir"] == account_dir
    assert calls["db_dir"] == db_dir
    assert calls["source_app"] == app
    assert calls["timeout_seconds"] == 30

    # Shadow capture may report already-verified DBs without a keys file.
    install_fake_shadow(
        monkeypatch,
        {"verified_dbs": ["contact/contact.db"], "captured_count": 1},
        write_keys=False,
    )
    fallback = key_compat.run_check(method="shadow", wechat_app=app, db_dir=db_dir)
    assert fallback["status"] == "pass"
    assert fallback["verified_dbs"] == 1

    install_fake_shadow(
        monkeypatch,
        {"verified_dbs": [], "diagnostic_code": "timeout"},
        write_keys=False,
    )
    failed = key_compat.run_check(method="shadow", wechat_app=app, db_dir=db_dir)
    assert failed["status"] == "fail"
    assert failed["error_code"] == "timeout"


def test_write_merges_matrix_and_keeps_other_methods(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None
) -> None:
    app = make_app(tmp_path)
    db_dir = make_db_dir(tmp_path, encrypted=("contact/contact.db",), plaintext=False)
    matrix_path = make_matrix(tmp_path)
    monkeypatch.setattr(key_compat, "MATRIX_PATH", matrix_path)
    original = json.loads(matrix_path.read_text(encoding="utf-8"))
    install_fake_lldb(monkeypatch, {"contact/contact.db": KEY_HEX})

    payload = key_compat.run_check(
        method="lldb",
        timeout=12,
        wechat_app=app,
        db_dir=db_dir,
        notes="fresh lldb note",
        write=True,
    )
    assert payload["status"] == "pass"
    assert payload["matrix_updated"] is True
    assert payload["write_error"] is None

    updated = json.loads(matrix_path.read_text(encoding="utf-8"))
    assert updated["schema"] == key_compat.SCHEMA_MATRIX
    assert len(updated["entries"]) == 2
    entry = key_compat.find_entry(updated, "macos", "4.2.2", "270861", "27.3.1")
    assert entry is not None
    lldb_record = entry["methods"]["lldb"]
    assert lldb_record["status"] == "pass"
    assert lldb_record["notes"] == "fresh lldb note"
    assert lldb_record["chatvault_version"] == "0.9.2"
    assert lldb_record["verified_dbs"] == 1
    assert lldb_record["total_dbs"] == 1
    assert lldb_record["duration_seconds"] >= 0
    assert lldb_record["checked_at"]
    assert entry["methods"]["vm"] == original["entries"][0]["methods"]["vm"]
    assert entry["methods"]["shadow"] == original["entries"][0]["methods"]["shadow"]
    assert updated["entries"][1] == original["entries"][1]
    assert not list(tmp_path.glob(".key-compat-*.tmp"))

    install_fake_shadow(
        monkeypatch,
        {"verified_dbs": ["contact/contact.db"], "captured_count": 1},
        write_keys=True,
    )
    shadow_payload = key_compat.run_check(
        method="shadow",
        wechat_app=app,
        db_dir=db_dir,
        notes="shadow note",
        write=True,
    )
    assert shadow_payload["status"] == "pass"
    after_shadow = json.loads(matrix_path.read_text(encoding="utf-8"))
    shadow_entry = key_compat.find_entry(after_shadow, "macos", "4.2.2", "270861", "27.3.1")
    assert shadow_entry is not None
    assert shadow_entry["methods"]["lldb"]["notes"] == "fresh lldb note"
    assert shadow_entry["methods"]["shadow"]["status"] == "pass"
    assert shadow_entry["methods"]["shadow"]["notes"] == "shadow note"
    assert shadow_entry["methods"]["vm"] == original["entries"][0]["methods"]["vm"]

    before_failure = matrix_path.read_text(encoding="utf-8")
    install_fake_lldb(monkeypatch, {})
    failed_payload = key_compat.run_check(
        method="lldb",
        wechat_app=app,
        db_dir=db_dir,
        write=True,
    )
    assert failed_payload["status"] == "fail"
    assert failed_payload["matrix_updated"] is False
    assert matrix_path.read_text(encoding="utf-8") == before_failure


def test_write_new_entry_and_atomic_temp_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_platform: None
) -> None:
    app = make_app(tmp_path, version="4.3.0", build="280001")
    db_dir = make_db_dir(tmp_path, encrypted=("contact/contact.db",), plaintext=False)
    matrix_path = tmp_path / "new-matrix.json"
    monkeypatch.setattr(key_compat, "MATRIX_PATH", matrix_path)
    install_fake_lldb(monkeypatch, {"contact/contact.db": KEY_HEX})

    payload = key_compat.run_check(
        method="lldb",
        wechat_app=app,
        db_dir=db_dir,
        write=True,
    )
    assert payload["status"] == "pass"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    entry = key_compat.find_entry(matrix, "macos", "4.3.0", "280001", "27.3.1")
    assert entry is not None
    assert entry["methods"]["lldb"]["status"] == "pass"
    assert entry["methods"]["lldb"]["notes"]
    assert not list(tmp_path.glob(".key-compat-*.tmp"))
