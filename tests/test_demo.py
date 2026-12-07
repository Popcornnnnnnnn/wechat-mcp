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

"""Unit tests for isolated synthetic demo sandbox (`wechat-mcp demo` & `--demo`)."""
from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner
import pytest

from wechat_mcp.cli import main
from wechat_mcp.db import media_crypto
from wechat_mcp.db.dossier import DossierBuilder
from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.media import MediaManager
from wechat_mcp.db.moments import MomentsReader
from wechat_mcp.db.multimodal_index import MultimodalIndex
from wechat_mcp.db.reader import HistoryReader
from wechat_mcp.demo import clean_demo_workspace, create_demo_workspace
from wechat_mcp.watcher.recall import RecallArchive


def test_demo_workspace_populates_full_end_to_end_synthetic_data(tmp_path: Path):
    """Demo workspace seeds chats, V2 image, SILK voice, Favorites, Moments, Recalls, and Dossier."""
    demo_root = tmp_path / "sandbox"
    ws = create_demo_workspace(demo_root)

    assert ws.root_dir == demo_root.resolve()
    assert (demo_root / ".demo-ready.json").is_file()
    assert set(ws.sessions) == {"wxid_alice", "demo_team@chatroom", "wxid_bob"}

    reader = HistoryReader(ws.decrypted_dir)
    stats = reader.get_stats()
    assert stats["chats"] >= 3
    assert stats["messages"] >= 8

    # Offline V2 DAT image decodes automatically via kvcomm + wxid derivation
    mgr = MediaManager(
        reader=reader,
        wechat_base_dir=ws.account_dir,
        decoded_image_dir=ws.decoded_image_dir,
        audio_export_dir=ws.audio_export_dir,
        media_export_dir=ws.media_export_dir,
        keys_file=ws.config.keys_file,
    )
    img_res = mgr.derive_image("default", "wxid_alice", "5001")
    assert img_res["format"] == "JPEG"
    assert img_res["source_container"] == "dat_v2"
    assert Path(img_res["image_path"]).is_file()

    if media_crypto.pilk is not None:
        aud_res = mgr.derive_audio("default", "wxid_alice", "5002")
        assert aud_res["sample_rate"] == 16000
        assert Path(aud_res["wav_path"]).is_file()

    favs = FavoritesReader(ws.decrypted_dir)
    assert favs.list_favorites()["total"] == 2

    moments = MomentsReader(ws.decrypted_dir)
    assert len(moments.posts()["posts"]) == 1

    recalls = RecallArchive(ws.decrypted_dir, archive_path=ws.decrypted_dir / "recall-archive.sqlite")
    assert len(recalls.list_recalls()) == 1

    idx = MultimodalIndex(ws.decrypted_dir)
    assert idx.stats()["total"] >= 2

    dossier = DossierBuilder(
        reader,
        moments_reader=moments,
        recall_archive=recalls,
        favorites_reader=favs,
        self_wxid=ws.wxid,
    ).build("Alice")
    assert dossier["contact"]["username"] == "wxid_alice"
    assert len(dossier["shared_groups"]) >= 1

    # Idempotent reuse without overwriting marker
    marker_mtime = (demo_root / ".demo-ready.json").stat().st_mtime
    ws_reused = create_demo_workspace(demo_root)
    assert ws_reused.summary["v2_image_md5"] == ws.summary["v2_image_md5"]
    assert (demo_root / ".demo-ready.json").stat().st_mtime == marker_mtime


def test_demo_clean_refuses_non_demo_dir_and_cli_lifecycle(tmp_path: Path):
    """clean_demo_workspace refuses unrelated dirs; CLI demo --json/--reset/--clean work safely."""
    unrelated = tmp_path / "important_data"
    unrelated.mkdir()
    (unrelated / "keep.txt").write_text("do not delete", encoding="utf-8")

    with pytest.raises(ValueError):
        clean_demo_workspace(unrelated)
    assert (unrelated / "keep.txt").is_file()

    runner = CliRunner()
    target = tmp_path / "cli_demo"
    res_create = runner.invoke(main, ["demo", "--dir", str(target), "--json"])
    assert res_create.exit_code == 0
    payload = json.loads(res_create.output)
    assert payload["schema"] == "wechat.core.demo.v1"
    assert Path(payload["decrypted_dir"]).is_dir()

    res_clean = runner.invoke(main, ["demo", "--dir", str(target), "--clean", "--json"])
    assert res_clean.exit_code == 0
    assert json.loads(res_clean.output)["removed"] is True
    assert not target.exists()
