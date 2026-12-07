# Copyright (C) 2026 wechat-mcp contributors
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

"""Client config snippet generator and safe merger (`wechat-mcp setup`)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
from typing import Any, Dict, List, Optional

from wechat_mcp.config import get_user_home
from wechat_mcp.private_files import private_output

SUPPORTED_CLIENTS = ("claude-desktop", "cursor", "claude-code", "codex", "antigravity")
_WRITABLE_JSON_CLIENTS = frozenset({"claude-desktop", "cursor", "antigravity"})


def resolve_cli_command() -> str:
    """Resolve the installed `wechat-mcp` executable for client configs."""
    brew_bin = Path("/opt/homebrew/bin/wechat-mcp")
    if brew_bin.is_file() and os.access(brew_bin, os.X_OK):
        return str(brew_bin)
    found = shutil.which("wechat-mcp")
    return found if found else "wechat-mcp"


def default_client_config_path(client: str, home: Optional[Path] = None) -> Optional[Path]:
    """Return the canonical host config file path for *client*, or None for CLI-only clients."""
    if client not in SUPPORTED_CLIENTS:
        raise ValueError(f"Unsupported MCP client: {client}")
    user_home = home or get_user_home()
    if client == "claude-desktop":
        return user_home / "Library/Application Support/Claude/claude_desktop_config.json"
    if client == "cursor":
        return user_home / ".cursor/mcp.json"
    if client == "antigravity":
        return user_home / ".gemini/config/mcp_config.json"
    if client == "codex":
        return user_home / ".codex/config.toml"
    return None


def detect_installed_clients(home: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Inspect host client locations read-only and report presence."""
    user_home = home or get_user_home()
    out: List[Dict[str, Any]] = []
    for client in SUPPORTED_CLIENTS:
        cfg_path = default_client_config_path(client, home=user_home)
        if client == "claude-code":
            installed = shutil.which("claude") is not None
        else:
            assert cfg_path is not None
            installed = cfg_path.is_file() or cfg_path.parent.is_dir()
        out.append(
            {
                "client": client,
                "installed": installed,
                "config_path": str(cfg_path) if cfg_path is not None else None,
                "writable": client in _WRITABLE_JSON_CLIENTS,
            }
        )
    return out


def build_client_snippet(
    client: str,
    *,
    command: Optional[str] = None,
    demo: bool = False,
    core_only: bool = False,
    demo_dir: Optional[str] = None,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Generate a ready-to-use MCP configuration snippet for *client*."""
    if client not in SUPPORTED_CLIENTS:
        raise ValueError(f"Unsupported MCP client: {client}")

    exe = command or resolve_cli_command()
    server_name = "wechat-demo" if demo else "wechat"
    args: List[str] = ["mcp", "--transport", "stdio"]
    if core_only:
        args.append("--core-only")
    if demo:
        args.append("--demo")
        if demo_dir:
            args.extend(["--demo-dir", str(demo_dir)])

    cfg_path = default_client_config_path(client, home=home)
    entry = {"command": exe, "args": args}

    if client in _WRITABLE_JSON_CLIENTS:
        snippet = json.dumps({"mcpServers": {server_name: entry}}, indent=2)
        fmt = "json"
    elif client == "codex":
        toml_args = json.dumps(args)
        snippet = f"[mcp_servers.{server_name}]\ncommand = {json.dumps(exe)}\nargs = {toml_args}\n"
        fmt = "toml"
    else:
        cmd_parts = [exe, *args]
        joined = " ".join(shlex.quote(part) for part in cmd_parts)
        snippet = f"claude mcp add {shlex.quote(server_name)} -- {joined}"
        fmt = "cli"

    return {
        "client": client,
        "server_name": server_name,
        "format": fmt,
        "config_path": str(cfg_path) if cfg_path is not None else None,
        "writable": client in _WRITABLE_JSON_CLIENTS,
        "entry": entry,
        "snippet": snippet,
    }


def write_client_config(
    client: str,
    *,
    config_path: Optional[Path] = None,
    command: Optional[str] = None,
    demo: bool = False,
    core_only: bool = False,
    demo_dir: Optional[str] = None,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    """Safely merge the `wechat` / `wechat-demo` server entry into a JSON client config."""
    if client not in _WRITABLE_JSON_CLIENTS:
        raise ValueError(
            f"`--write` is only supported for JSON clients ({', '.join(sorted(_WRITABLE_JSON_CLIENTS))}); "
            f"use `--print` for {client}."
        )

    info = build_client_snippet(
        client,
        command=command,
        demo=demo,
        core_only=core_only,
        demo_dir=demo_dir,
        home=home,
    )
    target = (
        Path(config_path).expanduser().resolve()
        if config_path is not None
        else default_client_config_path(client, home=home)
    )
    assert target is not None

    data: Dict[str, Any] = {}
    backup_path: Optional[Path] = None
    raw_text: Optional[str] = None
    if target.exists():
        if not target.is_file():
            raise ValueError(f"Refusing to overwrite non-file path: {target}")
        raw_text = target.read_text(encoding="utf-8")
        try:
            loaded = json.loads(raw_text)
        except ValueError as exc:
            raise ValueError(f"Refusing to overwrite corrupt JSON config: {target}") from exc
        if not isinstance(loaded, dict):
            raise ValueError(f"Refusing to overwrite non-object JSON config: {target}")
        data = loaded

    servers = data.get("mcpServers")
    if servers is None:
        servers = {}
        data["mcpServers"] = servers
    elif not isinstance(servers, dict):
        raise ValueError(f"Refusing to overwrite config where `mcpServers` is not a JSON object: {target}")

    if raw_text is not None:
        backup_path = target.with_name(target.name + ".bak")
        with private_output(backup_path, "w") as bak:
            bak.write(raw_text)

    servers[info["server_name"]] = info["entry"]
    with private_output(target, "w") as out:
        json.dump(data, out, indent=2)
        out.write("\n")

    return {
        "client": client,
        "server_name": info["server_name"],
        "config_path": str(target),
        "backup_path": str(backup_path) if backup_path else None,
        "entry": info["entry"],
    }


def build_onboarding_steps(doctor_report: Dict[str, Any]) -> List[str]:
    """Build an ordered, plain-English onboarding checklist from a `run_doctor()` report."""
    by_id = {c.get("id"): c for c in doctor_report.get("checks", [])}
    raw_steps: List[str] = []

    fda = by_id.get("full_disk_access", {})
    if fda.get("status") in ("fail", "warn"):
        raw_steps.append(
            "Grant Full Disk Access to your terminal/IDE in System Settings -> Privacy & Security -> Full Disk Access (and sign into WeChat 4.x once)."
        )

    keys = by_id.get("keys_file", {})
    if keys.get("status") in ("fail", "warn"):
        sip = by_id.get("sip_and_lldb", {})
        if sip.get("status") == "ok":
            raw_steps.append(
                "Extract database & V2 image keys while WeChat is open: `wechat-mcp keys`."
            )
        else:
            raw_steps.append(
                "Extract database keys with WeChat open (`wechat-mcp keys` after enabling `sudo DevToolsSecurity -enable` + SIP debug relax, or `--image-keys-only` for offline V2 image keys)."
            )

    snaps = by_id.get("decrypted_snapshots", {})
    if snaps.get("status") in ("fail", "warn"):
        raw_steps.append("Decrypt and snapshot local WeChat history: `wechat-mcp sync`.")

    if raw_steps:
        numbered = [f"{idx}. {text}" for idx, text in enumerate(raw_steps, start=1)]
        numbered.append(
            "Shortcut (30s zero-risk trial): run `wechat-mcp mcp --demo` or `wechat-mcp setup --client claude-desktop --demo --write` to test every tool on synthetic data first."
        )
        return numbered
    return [
        "All prerequisites look ready. Connect your AI client with `wechat-mcp setup --client <client> --write` (or `--print`)."
    ]
