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

"""Unit tests for FavoritesReader against synthetic favorite/favorite.db."""
from __future__ import annotations

from pathlib import Path
import sqlite3

from wechat_mcp.db.favorites import FavoritesReader
from wechat_mcp.db.sender import SenderResolver


def _create_favorite_db(base_dir: Path) -> Path:
    fav_dir = base_dir / "favorite"
    fav_dir.mkdir(parents=True, exist_ok=True)
    db_path = fav_dir / "favorite.db"
    contact_dir = base_dir / "contact"
    contact_dir.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(contact_dir / "contact.db") as cdb:
        cdb.execute("CREATE TABLE contact(id INT, username TEXT, alias TEXT, remark TEXT, nick_name TEXT);")
        cdb.execute("INSERT INTO contact VALUES(1, 'wxid_alice', '', 'Alice Boss', 'Alice');")
        cdb.commit()

    link_xml = (
        "<favitem type='5'>"
        "<title>Q4 Architecture Design Doc</title>"
        "<desc>System overview and rollout milestones</desc>"
        "<link>https://example.com/design?id=42&amp;token=secret_tok&amp;key=secret_k</link>"
        "<fromusr>wxid_alice</fromusr>"
        "<cdn_datakey>SUPER_SECRET_CDN_KEY</cdn_datakey>"
        "<cdn_thumbkey>SUPER_SECRET_THUMB_KEY</cdn_thumbkey>"
        "<taglist><tag>architecture</tag></taglist>"
        "</favitem>"
    )
    file_xml = (
        "<favitem type='8'>"
        "<datalist><dataitem>"
        "<datatitle>invoice_q4_2026.pdf</datatitle>"
        "<datadesc>Travel reimbursement PDF</datadesc>"
        "<datafmt>pdf</datafmt>"
        "<fullsize>128000</fullsize>"
        "<fullmd5>deadbeef1234</fullmd5>"
        "<cdn_datakey>FILE_SECRET_KEY</cdn_datakey>"
        "</dataitem></datalist>"
        "<fromusr>wxid_alice</fromusr>"
        "</favitem>"
    )
    loc_xml = (
        "<favitem type='6'>"
        "<locitem>"
        "<poiname>Coffee Lab</poiname>"
        "<label>100 Market Street</label>"
        "<lat>31.23</lat>"
        "<lng>121.47</lng>"
        "</locitem>"
        "</favitem>"
    )
    broken_xml = "<favitem><broken"

    with sqlite3.connect(db_path) as db:
        db.execute(
            """
            CREATE TABLE fav_db_item(
                local_id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER,
                type INTEGER,
                update_time INTEGER,
                content TEXT,
                source_id TEXT,
                fromusr TEXT,
                realchatname TEXT,
                star INTEGER
            );
            """
        )
        db.execute("CREATE TABLE fav_tag_db_item(local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER, name TEXT, seq INTEGER);")
        db.execute("CREATE TABLE fav_bind_tag_db_item(tag_local_id INTEGER, tag_server_id INTEGER, fav_local_id INTEGER, fav_server_id INTEGER, op_code INTEGER);")

        db.execute(
            "INSERT INTO fav_db_item(local_id, server_id, type, update_time, content, source_id, fromusr, realchatname, star) "
            "VALUES(1, 1001, 5, 1710000100, ?, 'src1', 'wxid_alice', '', 1);",
            (link_xml,),
        )
        db.execute(
            "INSERT INTO fav_db_item(local_id, server_id, type, update_time, content, source_id, fromusr, realchatname, star) "
            "VALUES(2, 1002, 8, 1710000200, ?, 'src2', 'wxid_alice', 'group1@chatroom', 0);",
            (file_xml,),
        )
        db.execute(
            "INSERT INTO fav_db_item(local_id, server_id, type, update_time, content, source_id, fromusr, realchatname, star) "
            "VALUES(3, 1003, 6, 1710000300, ?, 'src3', '', '', 0);",
            (loc_xml,),
        )
        db.execute(
            "INSERT INTO fav_db_item(local_id, server_id, type, update_time, content, source_id, fromusr, realchatname, star) "
            "VALUES(4, 1004, 18, 1710000400, ?, 'src4', '', '', 0);",
            (broken_xml,),
        )
        db.execute("INSERT INTO fav_tag_db_item(local_id, server_id, name, seq) VALUES(10, 501, 'work', 1);")
        db.execute("INSERT INTO fav_bind_tag_db_item VALUES(10, 501, 1, 1001, 1);")
        db.commit()
    return db_path


def test_favorites_missing_db_returns_unavailable(tmp_path: Path):
    reader = FavoritesReader(tmp_path)
    assert reader.available() is False
    res = reader.list_favorites()
    assert res["available"] is False
    assert res["favorites"] == []
    assert res["total"] == 0


def test_favorites_parse_tags_and_strip_secrets(tmp_path: Path):
    _create_favorite_db(tmp_path)
    sender = SenderResolver(tmp_path)
    fav_reader = FavoritesReader(tmp_path, sender=sender)
    assert fav_reader.available() is True

    listed = fav_reader.list_favorites(limit=10)
    assert listed["available"] is True
    assert listed["total"] == 4
    items_by_id = {i["local_id"]: i for i in listed["favorites"]}

    link_item = items_by_id[1]
    assert link_item["type_name"] == "link"
    assert link_item["title"] == "Q4 Architecture Design Doc"
    assert link_item["from_name"] == "Alice Boss"
    assert link_item["starred"] is True
    assert "work" in link_item["tags"]
    assert "architecture" in link_item["tags"]
    # Secrets and signed URL query params must be stripped
    assert "secret_tok" not in link_item["url"]
    assert "secret_k" not in link_item["url"]
    assert "id=42" in link_item["url"]
    assert "SUPER_SECRET_CDN_KEY" not in str(link_item)

    file_item = items_by_id[2]
    assert file_item["type_name"] == "file"
    assert file_item["title"] == "invoice_q4_2026.pdf"
    assert file_item["data_format"] == "pdf"
    assert file_item["file_size"] == 128000
    assert "FILE_SECRET_KEY" not in str(file_item)

    loc_item = items_by_id[3]
    assert loc_item["type_name"] == "location"
    assert loc_item["location"]["name"] == "Coffee Lab"

    broken_item = items_by_id[4]
    assert broken_item["parse_error"] is True


def test_favorites_filtering_and_search(tmp_path: Path):
    _create_favorite_db(tmp_path)
    fav_reader = FavoritesReader(tmp_path)

    by_type = fav_reader.list_favorites(type_filter="file")
    assert by_type["total"] == 1
    assert by_type["favorites"][0]["local_id"] == 2

    by_tag = fav_reader.list_favorites(tag="work")
    assert by_tag["total"] == 1
    assert by_tag["favorites"][0]["local_id"] == 1

    searched = fav_reader.search_favorites("reimbursement")
    assert searched["total"] == 1
    assert searched["favorites"][0]["local_id"] == 2

    # Must not match stripped XML tag names or secret values
    secret_miss = fav_reader.search_favorites("SUPER_SECRET_CDN_KEY")
    assert secret_miss["total"] == 0

    iterated = list(fav_reader.iter_all(batch_size=2))
    assert len(iterated) == 4


def test_favorites_strip_wechat_cdn_keys_fragments_and_keep_out_of_index(tmp_path: Path):
    """Stream/CDN URLs, fragments, and query keys must never leak into output or FTS index."""
    from wechat_mcp.db.multimodal_index import MultimodalIndex

    fav_dir = tmp_path / "favorite"
    fav_dir.mkdir(parents=True, exist_ok=True)
    stream_xml = (
        "<favitem type='5'>"
        "<title>Video Clip</title>"
        "<stream_weburl>https://finder.video.qq.com/251/20302/clip?encfilekey=CDNKEY123&amp;pass_ticket=PT456&amp;wxfilekey=WK789&amp;filekey=FK012&amp;chksm=CS345</stream_weburl>"
        "<link>https://example.com/post?id=9&amp;chksm=CHK999#access_token=FRAGSECRET</link>"
        "</favitem>"
    )
    with sqlite3.connect(fav_dir / "favorite.db") as db:
        db.execute(
            "CREATE TABLE fav_db_item(local_id INT PRIMARY KEY, server_id INT, type INT, update_time INT, content TEXT, source_id TEXT, fromusr TEXT, realchatname TEXT, star INT);"
        )
        db.execute(
            "INSERT INTO fav_db_item VALUES(1, 700, 5, 1710000100, ?, 's1', '', '', 0);",
            (stream_xml,),
        )
        db.commit()

    fav_reader = FavoritesReader(tmp_path)
    items = fav_reader.list_favorites(limit=10)["favorites"]
    assert len(items) == 1
    item = items[0]
    serialized = str(item)
    for leaked in ("CDNKEY123", "PT456", "WK789", "FK012", "CS345", "CHK999", "FRAGSECRET"):
        assert leaked not in serialized

    assert item["url"] == "https://example.com/post?id=9"

    idx = MultimodalIndex(tmp_path)
    idx.index_favorites(fav_reader)
    for leaked in ("CDNKEY123", "PT456", "WK789", "FK012", "CS345", "FRAGSECRET"):
        assert idx.search(leaked)["total"] == 0
