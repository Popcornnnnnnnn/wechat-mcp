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

"""Read-only compatibility checks and signing helpers for WeChat 4.2+ shadow copies."""
from __future__ import annotations

import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

_WECHAT_BUNDLE_ID = "com.tencent.xinWeChat"
_WXLD_REL_PATH = Path("Contents/Frameworks/ld/libwxld.dylib")
_BUNDLED_DYLIB_REL_PATH = Path("Contents/Resources/wechat.dylib")
_SECURITY_ENTITLEMENT_PREFIX = "com.apple.security."
_TEAM_ID_ENTITLEMENT = "com.apple.developer.team-identifier"
_WXLD_EXPECTED_TEAM_ID = "5A4RE8SF68"


def read_bundle_entitlements(app_path: Path) -> Optional[Dict[str, Any]]:
    """Read an app bundle's XML entitlements read-only; return None if unreadable."""
    try:
        res = subprocess.run(
            ["codesign", "-d", "--entitlements", ":-", str(app_path)],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if res.returncode != 0:
        return None
    raw = res.stdout or ""
    start = raw.find("<?xml")
    if start < 0:
        start = raw.find("<plist")
    if start < 0:
        return {}
    try:
        data = plistlib.loads(raw[start:].encode("utf-8"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def read_codesign_identity(target: Path) -> Optional[Dict[str, Any]]:
    """Read ad-hoc/TeamIdentifier/hardened-runtime state from `codesign -dv`."""
    try:
        res = subprocess.run(
            ["codesign", "-dv", str(target)],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if res.returncode != 0:
        return None
    output = (res.stdout or "") + "\n" + (res.stderr or "")
    lower = output.lower()
    team_identifier: Optional[str] = None
    for line in output.splitlines():
        if line.strip().lower().startswith("teamidentifier="):
            value = line.split("=", 1)[1].strip()
            team_identifier = None if value.lower() in ("", "not set") else value
    return {
        "ad_hoc": "signature=adhoc" in lower or "(adhoc)" in lower,
        "team_identifier": team_identifier,
        "hardened_runtime": "(runtime)" in lower or "flags=0x10000(runtime)" in lower,
    }


def shadow_entitlements_for_adhoc(original: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Keep only sandbox/security entitlements for an ad-hoc shadow signature.

    macOS 27 AMFI kills ad-hoc code carrying `com.apple.developer.team-identifier`;
    App Store provisioning identity claims are likewise not valid for ad-hoc code.
    WeChat 4.2 needs its sandbox/app-group/security entitlements preserved.
    """
    if not original:
        return {}
    return {
        str(key): value
        for key, value in original.items()
        if isinstance(key, str) and key.startswith(_SECURITY_ENTITLEMENT_PREFIX)
    }


def bundle_has_wxld_layout(app_path: Path) -> bool:
    """Return True when the bundle has WeChat's 4.2 libwxld loader layout."""
    try:
        lib = app_path / _WXLD_REL_PATH
        return not lib.is_symlink() and lib.is_file()
    except OSError:
        return False


def nested_wxld_preserves_team_signature(app_path: Path) -> bool:
    """Check the nested libwxld kept its non-ad-hoc TeamIdentifier signature."""
    lib = app_path / _WXLD_REL_PATH
    if lib.is_symlink() or not lib.is_file():
        return False
    identity = read_codesign_identity(lib)
    if identity is None:
        return False
    return bool(identity["team_identifier"] and not identity["ad_hoc"])


def is_compatible_shadow_app_copy(app_path: Path) -> bool:
    """Return True when a 4.2 shadow copy was outer-only signed with security entitlements."""
    entitlements = read_bundle_entitlements(app_path)
    if entitlements is None:
        return False
    if any(
        not isinstance(key, str) or not key.startswith(_SECURITY_ENTITLEMENT_PREFIX)
        for key in entitlements
    ):
        return False
    return nested_wxld_preserves_team_signature(app_path)


def sign_shadow_app_copy(dest_app: Path, source_app: Path) -> None:
    """Ad-hoc sign only the outer bundle, keeping nested Tencent signatures intact."""
    entitlements = shadow_entitlements_for_adhoc(read_bundle_entitlements(source_app))
    if not entitlements:
        subprocess.run(
            ["codesign", "--force", "--sign", "-", str(dest_app)],
            check=True,
            capture_output=True,
            text=True,
        )
        return

    with tempfile.TemporaryDirectory(prefix="chatvault-shadow-ent-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        try:
            os.chmod(tmp_path, 0o700)
        except OSError:
            pass
        ent_path = tmp_path / "entitlements.plist"
        ent_path.write_bytes(plistlib.dumps(entitlements))
        try:
            os.chmod(ent_path, 0o600)
        except OSError:
            pass
        subprocess.run(
            [
                "codesign",
                "--force",
                "--sign",
                "-",
                "--entitlements",
                str(ent_path),
                str(dest_app),
            ],
            check=True,
            capture_output=True,
            text=True,
        )


def inspect_shadow_bootstrap_compatibility(
    source_app: Path,
) -> Dict[str, Any]:
    """Return a read-only compatibility report with structured issue codes."""
    source = Path(source_app).expanduser()
    issues: List[Dict[str, str]] = []
    warnings: List[str] = []
    short_ver = ""
    build_ver = ""
    layout = "legacy"
    stripped_keys: List[str] = []
    team_entitlement_present = False

    info_path = source / "Contents" / "Info.plist"
    try:
        if source.is_symlink() or not source.is_dir():
            raise ValueError("source is not a directory bundle")
        with info_path.open("rb") as fh:
            info = plistlib.load(fh)
        if not isinstance(info, dict) or info.get("CFBundleIdentifier") != _WECHAT_BUNDLE_ID:
            raise ValueError("unexpected CFBundleIdentifier")
        short_ver = str(info.get("CFBundleShortVersionString") or "")
        build_ver = str(info.get("CFBundleVersion") or "")
    except Exception:
        issues.append(
            {
                "code": "invalid_wechat_bundle",
                "message": "Source is not a readable com.tencent.xinWeChat app bundle.",
            }
        )
        return {
            "supported": False,
            "diagnostic_code": "invalid_wechat_bundle",
            "layout": "unknown",
            "wxld_layout": False,
            "short_version": short_ver,
            "build_version": build_ver,
            "team_identifier_entitlement_present": False,
            "stripped_entitlements": [],
            "issues": issues,
            "warnings": warnings,
        }

    wxld_path = source / _WXLD_REL_PATH
    wxld_layout = bundle_has_wxld_layout(source)
    if wxld_layout:
        layout = "wxld"
        if wxld_path.is_symlink() or (wxld_path.exists() and not wxld_path.is_file()):
            issues.append(
                {
                    "code": "unsupported_wxld_layout",
                    "message": "libwxld.dylib must be a regular non-symlink file.",
                }
            )
        bundled_dylib = source / _BUNDLED_DYLIB_REL_PATH
        if bundled_dylib.is_symlink() or not bundled_dylib.is_file():
            issues.append(
                {
                    "code": "missing_bundled_wechat_dylib",
                    "message": "Contents/Resources/wechat.dylib is missing or symlinked; 4.2 hot-update fallback is unavailable.",
                }
            )
    elif wxld_path.is_symlink():
        layout = "wxld"
        issues.append(
            {
                "code": "unsupported_wxld_layout",
                "message": "libwxld.dylib must be a regular non-symlink file.",
            }
        )

    entitlements = read_bundle_entitlements(source)
    if entitlements is None:
        warnings.append(
            "Could not read WeChat.app entitlements; the shadow copy will be signed without sandbox entitlements."
        )
    else:
        team_entitlement_present = _TEAM_ID_ENTITLEMENT in entitlements
        stripped_keys = sorted(
            str(key)
            for key in entitlements
            if not isinstance(key, str) or not key.startswith(_SECURITY_ENTITLEMENT_PREFIX)
        )
        if wxld_layout and team_entitlement_present:
            warnings.append(
                "WeChat.app carries com.apple.developer.team-identifier; the shadow copy strips it "
                "because macOS 27 kills ad-hoc code with that entitlement."
            )
        if wxld_layout and stripped_keys:
            warnings.append(
                "The shadow copy strips provisioning identity claims and keeps com.apple.security.* "
                f"entitlements (dropped: {', '.join(stripped_keys)})."
            )

    identity = read_codesign_identity(source)
    if wxld_layout:
        info_team = str(info.get("TeamIdentifier") or "").rstrip(". ").strip()
        if identity is not None:
            team_id = identity.get("team_identifier")
            if identity.get("ad_hoc"):
                warnings.append(
                    "Source WeChat.app is already ad-hoc signed; nested libwxld will not keep a Tencent TeamIdentifier."
                )
            elif not team_id:
                warnings.append(
                    "Source WeChat.app has no TeamIdentifier; libwxld team validation may fail in the shadow copy."
                )
            elif team_id != _WXLD_EXPECTED_TEAM_ID:
                warnings.append(
                    "Source WeChat.app TeamIdentifier differs from the tested libwxld build; "
                    "verify the shadow copy with a non-primary account."
                )
            elif info_team and info_team != team_id:
                warnings.append(
                    "Source Info.plist TeamIdentifier differs from its code signature; libwxld validation is untested."
                )
        else:
            warnings.append(
                "Could not verify the official WeChat.app signature; nested libwxld signature preservation is untested."
            )

    diagnostic_code = issues[0]["code"] if issues else None
    return {
        "supported": not issues,
        "diagnostic_code": diagnostic_code,
        "layout": layout,
        "wxld_layout": wxld_layout,
        "short_version": short_ver,
        "build_version": build_ver,
        "team_identifier_entitlement_present": team_entitlement_present,
        "stripped_entitlements": stripped_keys if wxld_layout else [],
        "issues": issues,
        "warnings": warnings,
    }


__all__ = [
    "bundle_has_wxld_layout",
    "inspect_shadow_bootstrap_compatibility",
    "is_compatible_shadow_app_copy",
    "nested_wxld_preserves_team_signature",
    "read_bundle_entitlements",
    "read_codesign_identity",
    "shadow_entitlements_for_adhoc",
    "sign_shadow_app_copy",
]
