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

"""Tests for WeChat 4.2 libwxld shadow-copy compatibility and preflight."""
from __future__ import annotations

import os
import plistlib
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from chatvault_mcp.platform.macos import shadow_bootstrap, shadow_compat
from chatvault_mcp.platform.macos.shadow_bootstrap import (
    ShadowWeChatBootstrap,
    inspect_shadow_bootstrap_risks,
)


def _make_4_2_app(
    app_dir: Path,
    *,
    short_version: str = "4.2.2",
    build_version: str = "270861",
    include_wxld: bool = True,
    include_bundled_dylib: bool = True,
) -> Path:
    contents = app_dir / "Contents"
    macos = contents / "MacOS"
    macos.mkdir(parents=True, exist_ok=True)
    binary = macos / "WeChat"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)
    if include_wxld:
        ld_dir = contents / "Frameworks" / "ld"
        ld_dir.mkdir(parents=True, exist_ok=True)
        (ld_dir / "libwxld.dylib").write_bytes(b"wxld")
    if include_bundled_dylib:
        resources = contents / "Resources"
        resources.mkdir(parents=True, exist_ok=True)
        (resources / "wechat.dylib").write_bytes(b"wechat")
    info = {
        "CFBundleIdentifier": "com.tencent.xinWeChat",
        "CFBundleShortVersionString": short_version,
        "CFBundleVersion": build_version,
        "CFBundleExecutable": "WeChat",
        "TeamIdentifier": "5A4RE8SF68.",
    }
    with (contents / "Info.plist").open("wb") as fh:
        plistlib.dump(info, fh)
    return app_dir


def _entitlements_xml(data: dict) -> str:
    return plistlib.dumps(data).decode("utf-8")


_ORIGINAL_ENTITLEMENTS = {
    "com.apple.application-identifier": "5A4RE8SF68.com.tencent.xinWeChat",
    "com.apple.developer.team-identifier": "5A4RE8SF68",
    "com.apple.security.app-sandbox": True,
    "com.apple.security.application-groups": ["5A4RE8SF68.com.tencent.xinWeChat"],
    "com.apple.security.network.client": True,
}
_SECURITY_ONLY_ENTITLEMENTS = {
    "com.apple.security.app-sandbox": True,
    "com.apple.security.application-groups": ["5A4RE8SF68.com.tencent.xinWeChat"],
    "com.apple.security.network.client": True,
}


def test_shadow_entitlements_filter_drops_team_and_provisioning_claims():
    filtered = shadow_compat.shadow_entitlements_for_adhoc(_ORIGINAL_ENTITLEMENTS)
    assert filtered == _SECURITY_ONLY_ENTITLEMENTS
    assert shadow_compat.shadow_entitlements_for_adhoc(None) == {}
    assert shadow_compat.shadow_entitlements_for_adhoc({}) == {}


def test_read_bundle_entitlements_parses_codesign_output():
    with patch(
        "chatvault_mcp.platform.macos.shadow_compat.subprocess.run",
        return_value=SimpleNamespace(
            returncode=0,
            stdout="warning: ignored\n" + _entitlements_xml(_ORIGINAL_ENTITLEMENTS),
            stderr="",
        ),
    ):
        parsed = shadow_compat.read_bundle_entitlements(Path("/tmp/WeChat.app"))
    assert parsed == _ORIGINAL_ENTITLEMENTS

    with patch(
        "chatvault_mcp.platform.macos.shadow_compat.subprocess.run",
        return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
    ):
        assert shadow_compat.read_bundle_entitlements(Path("/tmp/WeChat.app")) == {}

    with patch(
        "chatvault_mcp.platform.macos.shadow_compat.subprocess.run",
        return_value=SimpleNamespace(returncode=1, stdout="", stderr="error"),
    ):
        assert shadow_compat.read_bundle_entitlements(Path("/tmp/WeChat.app")) is None


def test_read_codesign_identity_parses_adhoc_and_team_id():
    with patch(
        "chatvault_mcp.platform.macos.shadow_compat.subprocess.run",
        return_value=SimpleNamespace(
            returncode=0,
            stdout="",
            stderr="Signature=adhoc\nTeamIdentifier=not set\nflags=0x2(adhoc)\n",
        ),
    ):
        adhoc = shadow_compat.read_codesign_identity(Path("/tmp/WeChat.app"))
    assert adhoc == {"ad_hoc": True, "team_identifier": None, "hardened_runtime": False}

    with patch(
        "chatvault_mcp.platform.macos.shadow_compat.subprocess.run",
        return_value=SimpleNamespace(
            returncode=0,
            stdout="",
            stderr=(
                "CodeDirectory v=20500 size=1 flags=0x10000(runtime)\n"
                "TeamIdentifier=5A4RE8SF68\n"
            ),
        ),
    ):
        official = shadow_compat.read_codesign_identity(Path("/Applications/WeChat.app"))
    assert official == {
        "ad_hoc": False,
        "team_identifier": "5A4RE8SF68",
        "hardened_runtime": True,
    }


def test_inspect_compatibility_4_2_layout_and_blocking_issues(tmp_path: Path):
    app = _make_4_2_app(tmp_path / "WeChat.app")
    with (
        patch.object(
            shadow_compat,
            "read_bundle_entitlements",
            return_value=_ORIGINAL_ENTITLEMENTS,
        ),
        patch.object(
            shadow_compat,
            "read_codesign_identity",
            return_value={
                "ad_hoc": False,
                "team_identifier": "5A4RE8SF68",
                "hardened_runtime": True,
            },
        ),
    ):
        report = shadow_compat.inspect_shadow_bootstrap_compatibility(app)
    assert report["supported"] is True
    assert report["diagnostic_code"] is None
    assert report["layout"] == "wxld"
    assert report["wxld_layout"] is True
    assert report["short_version"] == "4.2.2"
    assert report["build_version"] == "270861"
    assert report["team_identifier_entitlement_present"] is True
    assert report["stripped_entitlements"] == [
        "com.apple.application-identifier",
        "com.apple.developer.team-identifier",
    ]
    assert any("team-identifier" in warning for warning in report["warnings"])

    (app / "Contents" / "Resources" / "wechat.dylib").unlink()
    with (
        patch.object(shadow_compat, "read_bundle_entitlements", return_value={}),
        patch.object(shadow_compat, "read_codesign_identity", return_value=None),
    ):
        report = shadow_compat.inspect_shadow_bootstrap_compatibility(app)
    assert report["supported"] is False
    assert report["diagnostic_code"] == "missing_bundled_wechat_dylib"
    assert any("symlink" in w.lower() for w in report["warnings"]) is False

    # A symlinked libwxld is treated as an unsupported layout and never followed.
    app2 = _make_4_2_app(tmp_path / "WeChatSymlink.app", include_wxld=False)
    target = tmp_path / "outside_wxld.dylib"
    target.write_bytes(b"wxld")
    (app2 / "Contents" / "Frameworks" / "ld").mkdir(parents=True, exist_ok=True)
    (app2 / "Contents" / "Frameworks" / "ld" / "libwxld.dylib").symlink_to(target)
    with (
        patch.object(shadow_compat, "read_bundle_entitlements", return_value={}),
        patch.object(shadow_compat, "read_codesign_identity", return_value=None),
    ):
        report = shadow_compat.inspect_shadow_bootstrap_compatibility(app2)
    assert report["supported"] is False
    assert report["diagnostic_code"] == "unsupported_wxld_layout"

    report = shadow_compat.inspect_shadow_bootstrap_compatibility(tmp_path / "Missing.app")
    assert report["supported"] is False
    assert report["diagnostic_code"] == "invalid_wechat_bundle"


def test_inspect_compatibility_warns_for_adhoc_source_and_missing_entitlements(tmp_path: Path):
    app = _make_4_2_app(tmp_path / "WeChat.app")
    with (
        patch.object(shadow_compat, "read_bundle_entitlements", return_value=None),
        patch.object(
            shadow_compat,
            "read_codesign_identity",
            return_value={
                "ad_hoc": True,
                "team_identifier": None,
                "hardened_runtime": False,
            },
        ),
    ):
        report = shadow_compat.inspect_shadow_bootstrap_compatibility(app)
    assert report["supported"] is True
    assert any("entitlements" in w for w in report["warnings"])
    assert any("ad-hoc" in w for w in report["warnings"])


def test_inspect_shadow_bootstrap_risks_includes_4_2_layout_issue(tmp_path: Path):
    app = _make_4_2_app(tmp_path / "WeChat.app")
    (app / "Contents" / "Resources" / "wechat.dylib").unlink()
    with (
        patch.object(shadow_compat, "read_bundle_entitlements", return_value={}),
        patch.object(shadow_compat, "read_codesign_identity", return_value=None),
    ):
        warnings = inspect_shadow_bootstrap_risks(app, _find_wechat_pid_fn=lambda: None)
    assert any("missing_bundled_wechat_dylib" in warning for warning in warnings)


def _assert_entitlements_file_permissions(ent_path: Path) -> None:
    assert ent_path.is_file()
    if os.name == "posix" and ent_path.stat().st_mode & 0o777 != 0o600:
        raise AssertionError("entitlements file must be 0600")


def _fake_4_2_run(
    *,
    source: Path,
    dest: Path,
    calls: list[list[str]],
    signed_entitlements: dict[str, dict],
    source_entitlements: dict,
    dest_entitlements: dict,
    nested_adhoc: bool = False,
):
    state = {
        "dest_entitlements": dict(dest_entitlements),
        "nested_adhoc": nested_adhoc,
    }

    def fake_run(cmd, **_kwargs):
        command = [str(part) for part in cmd]
        calls.append(command)
        if command[:2] == ["codesign", "-d"] and "--entitlements" in command:
            if command[-1] == str(source):
                return SimpleNamespace(
                    returncode=0,
                    stdout=_entitlements_xml(source_entitlements),
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout=_entitlements_xml(state["dest_entitlements"]),
                stderr="",
            )
        if command[0] == "ditto":
            src, dst = Path(command[-2]), Path(command[-1])
            shutil.copytree(src, dst, symlinks=True)
            state["nested_adhoc"] = False
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command[0] == "xattr":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command[0] == "codesign" and "--sign" in command:
            ent_index = command.index("--entitlements") + 1
            ent_path = Path(command[ent_index])
            _assert_entitlements_file_permissions(ent_path)
            signed_entitlements["value"] = plistlib.loads(ent_path.read_bytes())
            state["dest_entitlements"] = dict(signed_entitlements["value"])
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command[:2] == ["codesign", "-v"]:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command[:2] == ["codesign", "-dv"]:
            if command[-1] == str(dest):
                return SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="Signature=adhoc\nFormat=app bundle\n",
                )
            if command[-1].endswith("libwxld.dylib"):
                if state["nested_adhoc"]:
                    return SimpleNamespace(
                        returncode=0,
                        stdout="",
                        stderr="Signature=adhoc\nTeamIdentifier=not set\n",
                    )
                return SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="Identifier=libwxld\nTeamIdentifier=5A4RE8SF68\n",
                )
        raise AssertionError(f"unexpected command: {command}")

    return fake_run


def test_entitlements_permission_guard_is_posix_only(tmp_path: Path):
    ent_path = tmp_path / "entitlements.plist"
    ent_path.write_bytes(b"plist")
    ent_path.chmod(0o644)
    with patch.object(os, "name", "nt"):
        _assert_entitlements_file_permissions(ent_path)
    if os.name == "posix":
        with patch.object(os, "name", "posix"), pytest.raises(
            AssertionError, match="entitlements file must be 0600"
        ):
            _assert_entitlements_file_permissions(ent_path)


def test_sign_shadow_app_copy_chmods_entitlements_and_tempdir(tmp_path: Path):
    source = _make_4_2_app(tmp_path / "SourceWeChat.app")
    dest = tmp_path / "DestWeChat.app"
    dest.mkdir()
    chmod_calls: list[tuple[Path, int]] = []
    real_chmod = os.chmod

    def spy_chmod(path, mode):
        chmod_calls.append((Path(path), mode))
        real_chmod(path, mode)

    def fake_run(cmd, **_kwargs):
        command = [str(part) for part in cmd]
        if command[:3] == ["codesign", "-d", "--entitlements"]:
            return SimpleNamespace(
                returncode=0,
                stdout=_entitlements_xml(_ORIGINAL_ENTITLEMENTS),
                stderr="",
            )
        if command[0] == "codesign" and "--sign" in command:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"unexpected command: {command}")

    with (
        patch.object(shadow_compat.os, "chmod", side_effect=spy_chmod),
        patch("subprocess.run", side_effect=fake_run),
    ):
        shadow_compat.sign_shadow_app_copy(dest, source)

    assert any(
        path.name != "entitlements.plist" and mode == 0o700 for path, mode in chmod_calls
    )
    ent_calls = [(path, mode) for path, mode in chmod_calls if path.name == "entitlements.plist"]
    assert len(ent_calls) == 1
    assert ent_calls[0][1] == 0o600


def test_prepare_shadow_app_4_2_signs_outer_with_filtered_entitlements(tmp_path: Path):
    source = _make_4_2_app(tmp_path / "SourceWeChat.app")
    dest = tmp_path / "work" / "shadow-app" / "WeChat.app"
    calls: list[list[str]] = []
    signed: dict[str, dict] = {}
    bootstrap = ShadowWeChatBootstrap(work_root=tmp_path / "work")
    fake_run = _fake_4_2_run(
        source=source,
        dest=dest,
        calls=calls,
        signed_entitlements=signed,
        source_entitlements=_ORIGINAL_ENTITLEMENTS,
        dest_entitlements=_SECURITY_ONLY_ENTITLEMENTS,
    )

    with patch("subprocess.run", side_effect=fake_run):
        out = bootstrap.prepare_shadow_app(source_app=source, dest_app=dest)

    assert out == dest
    sign_calls = [c for c in calls if "--sign" in c]
    assert len(sign_calls) == 1
    assert sign_calls[0][:4] == ["codesign", "--force", "--sign", "-"]
    assert "--deep" not in sign_calls[0]
    assert signed["value"] == _SECURITY_ONLY_ENTITLEMENTS
    assert "com.apple.developer.team-identifier" not in signed["value"]
    assert source.is_dir()
    assert (source / "Contents" / "Resources" / "wechat.dylib").is_file()
    assert dest.is_dir()


def test_prepare_shadow_app_4_2_cache_invalidates_old_deep_signed_copy(tmp_path: Path):
    bootstrap = ShadowWeChatBootstrap(work_root=tmp_path / "work")
    source = _make_4_2_app(tmp_path / "SourceWeChat.app")
    dest = tmp_path / "work" / "shadow-app" / "WeChat.app"
    _make_4_2_app(dest)

    # Old --deep --sign - copies have ad-hoc nested libwxld -> rebuild required.
    calls: list[list[str]] = []
    signed: dict[str, dict] = {}
    fake_run = _fake_4_2_run(
        source=source,
        dest=dest,
        calls=calls,
        signed_entitlements=signed,
        source_entitlements=_ORIGINAL_ENTITLEMENTS,
        dest_entitlements={},
        nested_adhoc=True,
    )
    with patch("subprocess.run", side_effect=fake_run):
        out = bootstrap.prepare_shadow_app(source_app=source, dest_app=dest)
    assert out == dest
    assert signed["value"] == _SECURITY_ONLY_ENTITLEMENTS
    assert any(c[0] == "ditto" for c in calls)

    # New outer-only copy with preserved nested libwxld signature is reused.
    calls.clear()
    signed.clear()
    fake_reuse = _fake_4_2_run(
        source=source,
        dest=dest,
        calls=calls,
        signed_entitlements=signed,
        source_entitlements=_ORIGINAL_ENTITLEMENTS,
        dest_entitlements=_SECURITY_ONLY_ENTITLEMENTS,
        nested_adhoc=False,
    )
    with patch("subprocess.run", side_effect=fake_reuse):
        out = bootstrap.prepare_shadow_app(source_app=source, dest_app=dest)
    assert out == dest
    assert signed == {}
    assert not any(c[0] in ("ditto", "xattr") or "--sign" in c for c in calls)
    assert ["codesign", "-v", str(dest)] in calls
    assert ["codesign", "-dv", str(dest)] in calls
    assert any(c[-1].endswith("libwxld.dylib") for c in calls)


def test_prepare_shadow_app_4_2_failure_cleans_dest_and_keeps_source(tmp_path: Path):
    source = _make_4_2_app(tmp_path / "SourceWeChat.app")
    dest = tmp_path / "work" / "shadow-app" / "WeChat.app"
    calls: list[list[str]] = []
    bootstrap = ShadowWeChatBootstrap(work_root=tmp_path / "work")

    def fake_run(cmd, **_kwargs):
        command = [str(part) for part in cmd]
        calls.append(command)
        if command[:2] == ["codesign", "-d"] and "--entitlements" in command:
            return SimpleNamespace(
                returncode=0,
                stdout=_entitlements_xml(_ORIGINAL_ENTITLEMENTS),
                stderr="",
            )
        if command[0] == "ditto":
            shutil.copytree(source, Path(command[-1]), symlinks=True)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command[0] == "xattr":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command[0] == "codesign" and "--sign" in command:
            raise subprocess.CalledProcessError(1, command, stderr="signing failed")
        raise AssertionError(f"unexpected command: {command}")

    with patch("subprocess.run", side_effect=fake_run):
        with pytest.raises(RuntimeError, match="signing failed"):
            bootstrap.prepare_shadow_app(source_app=source, dest_app=dest)
    assert not dest.exists()
    assert source.is_dir()


def test_run_shadow_capture_returns_preflight_code_before_prepare(tmp_path: Path):
    source = _make_4_2_app(tmp_path / "WeChat.app")
    (source / "Contents" / "Resources" / "wechat.dylib").unlink()
    account_dir = tmp_path / "xwechat_files" / "wxid_mock_shadow"
    db_dir = account_dir / "db_storage"
    (db_dir / "message").mkdir(parents=True)
    (db_dir / "message" / "message_0.db").write_bytes(b"\x01" * 4096)
    bootstrap = ShadowWeChatBootstrap(work_root=tmp_path / "work")

    with (
        patch.object(
            bootstrap,
            "prepare_shadow_app",
            side_effect=AssertionError("must not prepare incompatible bundle"),
        ),
        patch.object(shadow_compat, "read_bundle_entitlements", return_value={}),
        patch.object(shadow_compat, "read_codesign_identity", return_value=None),
    ):
        result = bootstrap.run_shadow_passphrase_capture(
            account_dir,
            source_app=source,
            db_dir=db_dir,
            shadow_home=tmp_path / "work" / "shadow-home",
        )
    assert result["diagnostic_code"] == "missing_bundled_wechat_dylib"
    assert result["passphrase_captured"] is False
    assert result["skipped_count"] == 1


@pytest.mark.skipif(
    sys.platform != "darwin"
    or not Path("/Applications/WeChat.app/Contents/Frameworks/ld/libwxld.dylib").is_file(),
    reason="Host WeChat 4.2 libwxld bundle unavailable",
)
def test_host_wechat_4_2_read_only_preflight_without_launch():
    report = shadow_compat.inspect_shadow_bootstrap_compatibility(Path("/Applications/WeChat.app"))
    assert report["layout"] == "wxld"
    assert report["wxld_layout"] is True
    assert report["supported"] is True
    assert all(
        key.startswith("com.apple.security.")
        for key in shadow_compat.shadow_entitlements_for_adhoc(_ORIGINAL_ENTITLEMENTS)
    )
