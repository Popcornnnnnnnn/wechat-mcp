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

"""Unit tests for read-only wechat-mcp doctor diagnostics and secret redaction."""
from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner
import pytest

from wechat_mcp.cli import main
from wechat_mcp.db.multimodal_index import INDEX_FILENAME
from wechat_mcp.doctor import format_doctor_report, run_doctor


def test_doctor_cold_start_read_only_and_redacts_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """doctor never creates missing files and never echoes secrets, keys, or raw wxids."""
    home = tmp_path / "home"
    cfg_dir = home / ".config" / "wechat-mcp"
    dec_dir = home / ".local" / "share" / "wechat-mcp" / "decrypted"
    cfg_dir.mkdir(parents=True)
    (dec_dir / "message").mkdir(parents=True)
    (dec_dir / "message" / "message_0.db").write_bytes(b"SQLite format 3\x00")

    secret_db_key = "deadbeef" * 8
    secret_img_key = "cafebabe" * 2
    secret_send_tok = "super-secret-send-token-123"
    secret_wxid = "wxid_test_account99"

    keys_file = cfg_dir / "keys.json"
    keys_file.write_text(
        json.dumps({"message/message_0.db": {"enc_key": secret_db_key}, "_image_aes_key": secret_img_key}),
        encoding="utf-8",
    )
    keys_file.chmod(0o644)  # Deliberately wide permissions to verify warn check

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.setenv("WECHAT_DECRYPTED_DIR", str(dec_dir))
    monkeypatch.setenv("WECHAT_KEYS_FILE", str(keys_file))
    monkeypatch.setenv("WECHAT_WXID", secret_wxid)
    monkeypatch.setenv("WECHAT_SEND_API", "http://127.0.0.1:58080/send_private_msg")
    monkeypatch.setenv("WECHAT_SEND_TOKEN", secret_send_tok)
    monkeypatch.setattr("wechat_mcp.doctor.discover_accounts", lambda: [])

    report = run_doctor(wechat_app_path=tmp_path / "MissingWeChat.app")
    text = format_doctor_report(report)
    serialized = json.dumps(report, ensure_ascii=False) + "\n" + text

    assert report["schema"] == "wechat.core.doctor.v1"
    for forbidden in (secret_db_key, secret_img_key, secret_send_tok, secret_wxid):
        assert forbidden not in serialized

    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["keys_file"]["status"] == "warn"
    assert "0o644" in by_id["keys_file"]["summary"]
    assert by_id["keys_file"]["details"]["image_keys_available"] is True
    assert by_id["decrypted_snapshots"]["status"] == "ok"
    assert by_id["outbound_send"]["details"]["configured"] is True

    # Must never create recall or multimodal SQLite files during doctor
    assert not (dec_dir / "recall-archive.sqlite").exists()
    assert not (dec_dir / INDEX_FILENAME).exists()


def test_doctor_cli_json_and_strict_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """CLI `wechat-mcp doctor --json` and `--strict` honor fail status."""
    monkeypatch.setattr(
        "wechat_mcp.doctor.run_doctor",
        lambda config_file=None, db_dir=None: {
            "schema": "wechat.core.doctor.v1",
            "version": "0.2.0",
            "overall": "fail",
            "counts": {"ok": 5, "warn": 2, "fail": 1, "info": 0},
            "checks": [
                {"id": "full_disk_access", "title": "Full Disk Access", "status": "fail", "summary": "Denied"}
            ],
        },
    )
    runner = CliRunner()
    res_json = runner.invoke(main, ["doctor", "--json"])
    assert res_json.exit_code == 0
    assert json.loads(res_json.output)["overall"] == "fail"

    res_strict = runner.invoke(main, ["doctor", "--strict"])
    assert res_strict.exit_code == 1
    assert "[FAIL]" in res_strict.output
