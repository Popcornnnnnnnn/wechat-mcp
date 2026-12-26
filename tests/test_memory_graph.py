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

"""Tests for the bi-temporal memory graph spike (extraction, store, queries, privacy)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from chatvault_mcp.memory import (
    DeterministicExtractor,
    MemoryGraphError,
    MemoryGraphStore,
)
from chatvault_mcp.privacy import PrivacyPolicy


def _msg(
    session: str,
    server_id: Any,
    ts: Any,
    content: Any,
    *,
    sender_wxid: str = "",
    sender: str = "",
    local_id: int = 1,
) -> Dict[str, Any]:
    return {
        "session": session,
        "server_id": server_id,
        "create_time": ts,
        "content": content,
        "sender_wxid": sender_wxid or session,
        "sender": sender or sender_wxid or session,
        "local_id": local_id,
    }


def _core_messages() -> List[Dict[str, Any]]:
    return [
        _msg("wxid_alice", 3001, 1700000000, "I will deliver 500 units of SKU-42 by Friday.", sender="Alice"),
        _msg("wxid_bob", 3010, 1700001000, "We decided to launch Project Atlas on June 1.", sender="Bob"),
        _msg("wxid_carol", 3020, 1700002000, "I prefer email over Slack.", sender="Carol"),
        _msg("wxid_alice", 3002, 1700006000, "Actually, change qty from 500 to 300.", sender="Alice"),
        _msg(
            "wxid_bob",
            3011,
            1700007000,
            "Update: launch date changed from June 1 to June 15.",
            sender="Bob",
        ),
    ]


def _by_kind(facts: List[Dict[str, Any]], kind: str) -> List[Dict[str, Any]]:
    return [fact for fact in facts if fact["kind"] == kind]


def test_deterministic_extraction_supersede_and_evidence(tmp_path: Path) -> None:
    store = MemoryGraphStore(tmp_path / "memory.sqlite")
    result = store.ingest(_core_messages())

    assert result["schema"] == "wechat.memory.ingest.v1"
    assert result["received"] == 5
    assert result["processed"] == 5
    assert result["skipped_existing"] == 0
    assert result["skipped_invalid"] == 0
    assert result["facts_created"] == 5
    assert result["facts_superseded"] == 2
    assert result["facts_rejected"] == 0
    assert result["watermark"] == {"last_create_time": 1700007000, "last_server_id": "3011"}

    current = store.query_facts()
    assert len(current) == 3
    assert {fact["kind"] for fact in current} == {"commitment", "decision", "preference"}

    commitment = _by_kind(current, "commitment")[0]
    assert commitment["actor"]["name"] == "Alice"
    assert commitment["attributes"]["quantity"] == 300
    assert "300" in commitment["summary"]
    assert commitment["evidence"][0]["server_id"] == "3002"
    assert commitment["evidence"][0]["snippet"].startswith("Actually, change qty")
    assert [topic["name"] for topic in commitment["topics"]] == ["SKU-42"]

    decision = _by_kind(current, "decision")[0]
    assert decision["actor"]["name"] == "Bob"
    assert decision["attributes"]["date"] == "June 15"
    assert "June 15" in decision["summary"]
    assert decision["evidence"][0]["server_id"] == "3011"
    assert [topic["name"] for topic in decision["topics"]] == ["Project Atlas"]

    preference = _by_kind(current, "preference")[0]
    assert preference["actor"]["name"] == "Carol"
    assert preference["attributes"] == {"preferred": "email", "over": "Slack"}
    assert preference["evidence"][0]["server_id"] == "3020"

    alice_history = store.history(contact="wxid_alice", kind="commitment")
    assert len(alice_history) == 2
    old_commitment, new_commitment = alice_history
    assert old_commitment["attributes"]["quantity"] == 500
    assert "500" in old_commitment["summary"]
    assert old_commitment["valid_from"] == 1700000000
    assert old_commitment["valid_to"] == 1700006000
    assert old_commitment["current"] is False
    assert old_commitment["superseded_by"] == new_commitment["edge_id"]
    assert old_commitment["supersedes"] is None
    assert old_commitment["evidence"][0]["server_id"] == "3001"
    assert "500 units" in old_commitment["evidence"][0]["snippet"]
    assert old_commitment["topics"][0]["name"] == "SKU-42"
    assert old_commitment["topics"][0]["valid_to"] == 1700006000

    assert new_commitment["attributes"]["quantity"] == 300
    assert new_commitment["valid_from"] == 1700006000
    assert new_commitment["valid_to"] is None
    assert new_commitment["current"] is True
    assert new_commitment["superseded_by"] is None
    assert new_commitment["supersedes"] == old_commitment["edge_id"]
    assert new_commitment["evidence"][0]["server_id"] == "3002"
    assert new_commitment["topics"][0]["valid_to"] is None

    bob_history = store.history(contact="Bob", kind="decision")
    assert len(bob_history) == 2
    old_decision, new_decision = bob_history
    assert old_decision["attributes"]["date"] == "June 1"
    assert old_decision["valid_to"] == 1700007000
    assert old_decision["superseded_by"] == new_decision["edge_id"]
    assert old_decision["evidence"][0]["server_id"] == "3010"
    assert new_decision["attributes"]["date"] == "June 15"
    assert new_decision["supersedes"] == old_decision["edge_id"]
    assert new_decision["evidence"][0]["server_id"] == "3011"

    stats = store.stats()
    assert stats["edges_active"] == 3
    assert stats["edges_superseded"] >= 2
    assert stats["evidence"] >= 5
    assert stats["batches"] == 1
    assert stats["processed_messages"] == 5


def test_incremental_ingest_is_idempotent_and_tracks_watermarks(tmp_path: Path) -> None:
    store = MemoryGraphStore(tmp_path / "memory.sqlite")
    base = _core_messages()[:2]

    first = store.ingest(base, batch_key="batch-1")
    assert first["batch_id"] == "batch-1"
    assert first["processed"] == 2
    assert first["facts_created"] == 2
    stats_after_first = store.stats()

    second = store.ingest(base)
    assert second["processed"] == 0
    assert second["skipped_existing"] == 2
    assert second["facts_created"] == 0
    assert second["facts_superseded"] == 0
    stats_after_second = store.stats()
    for key in (
        "nodes",
        "nodes_by_kind",
        "edges_total",
        "edges_active",
        "edges_superseded",
        "evidence",
        "processed_messages",
    ):
        assert stats_after_second[key] == stats_after_first[key]
    assert stats_after_second["batches"] == 2

    watermarks = {item["session_id"]: item for item in store.watermarks()}
    assert watermarks["wxid_alice"]["last_create_time"] == 1700000000
    assert watermarks["wxid_alice"]["last_server_id"] == "3001"
    assert watermarks["wxid_bob"]["last_create_time"] == 1700001000

    correction = _core_messages()[3]
    third = store.ingest([correction])
    assert third["processed"] == 1
    assert third["facts_created"] == 1
    assert third["facts_superseded"] == 1
    assert len(store.query_facts(kind="commitment")) == 1

    watermarks = {item["session_id"]: item for item in store.watermarks()}
    assert watermarks["wxid_alice"]["last_create_time"] == 1700006000
    assert watermarks["wxid_alice"]["last_server_id"] == "3002"

    # Replaying every message, including the correction, must not duplicate or re-supersede.
    fourth = store.ingest([correction, *_core_messages()[:2]])
    assert fourth["processed"] == 0
    assert fourth["skipped_existing"] == 3
    assert fourth["facts_created"] == 0
    assert fourth["facts_superseded"] == 0
    assert len(store.query_facts()) == 2

    # Out-of-order input still merges chronologically.
    other = MemoryGraphStore(tmp_path / "ordered.sqlite")
    other.ingest([_core_messages()[3], _core_messages()[0]])
    ordered_current = other.query_facts(kind="commitment")
    assert len(ordered_current) == 1
    assert ordered_current[0]["attributes"]["quantity"] == 300
    ordered_history = other.history(kind="commitment")
    assert [fact["attributes"]["quantity"] for fact in ordered_history] == [500, 300]

    batches = store.batches()
    assert len(batches) == 4
    assert batches[0]["id"] == "batch-1"
    assert batches[2]["facts_superseded"] == 1


def test_time_point_contact_topic_and_cross_search(tmp_path: Path) -> None:
    store = MemoryGraphStore(tmp_path / "memory.sqlite")
    store.ingest(_core_messages())

    assert store.query_facts(at=1699999999) == []
    at_before_corrections = store.query_facts(at=1700003000)
    assert len(at_before_corrections) == 3
    assert _by_kind(at_before_corrections, "commitment")[0]["attributes"]["quantity"] == 500
    assert _by_kind(at_before_corrections, "decision")[0]["attributes"]["date"] == "June 1"

    at_after_corrections = store.query_facts(at=1700010000)
    assert len(at_after_corrections) == 3
    assert _by_kind(at_after_corrections, "commitment")[0]["attributes"]["quantity"] == 300
    assert _by_kind(at_after_corrections, "decision")[0]["attributes"]["date"] == "June 15"

    alice_sku = store.query_facts(contact="wxid_alice", topic="SKU-42")
    assert len(alice_sku) == 1
    assert alice_sku[0]["attributes"]["quantity"] == 300

    bob_project = store.query_facts(contact="Bob", topic="Project Atlas")
    assert len(bob_project) == 1
    assert bob_project[0]["kind"] == "decision"

    assert store.query_facts(contact="wxid_hidden") == []
    assert len(store.query_facts(kind="preference")) == 1

    search_alice = store.search("SKU")
    assert [fact["kind"] for fact in search_alice] == ["commitment"]
    assert search_alice[0]["actor"]["name"] == "Alice"

    search_bob = store.search("June 15")
    assert [fact["actor"]["name"] for fact in search_bob] == ["Bob"]

    search_carol = store.search("email")
    assert [fact["actor"]["name"] for fact in search_carol] == ["Carol"]

    # Old superseded wording is absent from current search, but present in history search.
    assert store.search("deliver") == []
    historical = store.search("deliver", include_history=True)
    assert len(historical) == 1
    assert historical[0]["attributes"]["quantity"] == 500

    assert len(store.search("wxid_", limit=1)) == 1
    assert store.search("   ") == []


def test_privacy_policy_hides_excluded_contacts_and_evidence(tmp_path: Path) -> None:
    store = MemoryGraphStore(tmp_path / "memory.sqlite")
    messages = [
        _msg("wxid_alice", 5001, 1700000000, "I will deliver 500 units of SKU-42 by Friday.", sender="Alice"),
        _msg(
            "wxid_hidden",
            5002,
            1700000100,
            "I will deliver 900 units of SKU-99 by Monday.",
            sender="Hidden",
        ),
        _msg(
            "room_eng@chatroom",
            5003,
            1700000200,
            "We decided to launch Secret Project X on July 1.",
            sender_wxid="wxid_hidden",
            sender="Hidden",
        ),
        _msg("wxid_bob", 5004, 1700000300, "I prefer tea over coffee.", sender="Bob"),
    ]
    store.ingest(messages)

    raw = store.query_facts()
    assert len(raw) == 4
    hidden_delivery = next(fact for fact in raw if "900" in fact["summary"])
    hidden_group_decision = next(fact for fact in raw if "Secret Project X" in fact["summary"])
    assert store.evidence(hidden_delivery["edge_id"])
    assert store.evidence(hidden_group_decision["edge_id"])

    policy = PrivacyPolicy(excluded_contacts=("wxid_hidden",))
    visible = store.query_facts(policy=policy)
    assert len(visible) == 2
    visible_serialized = json.dumps(
        {
            "visible": visible,
            "history": store.history(policy=policy),
            "search": store.search("SKU-99", policy=policy)
            + store.search("Secret", policy=policy)
            + store.search("Hidden", policy=policy),
        },
        ensure_ascii=False,
    )
    for leaked in ("900", "SKU-99", "Secret Project X", "wxid_hidden"):
        assert leaked not in visible_serialized

    assert store.history(contact="wxid_hidden", policy=policy) == []
    assert store.query_facts(contact="wxid_hidden", policy=policy) == []
    assert store.query_facts(topic="SKU-99", policy=policy) == []
    assert store.search("Secret", policy=policy) == []
    deliver_hits = store.search("deliver", policy=policy)
    assert len(deliver_hits) == 1
    assert deliver_hits[0]["actor"]["name"] == "Alice"
    assert store.evidence(hidden_delivery["edge_id"], policy=policy) == []
    assert store.evidence(hidden_group_decision["edge_id"], policy=policy) == []

    # Excluded by display name also hides both the excluded DM and the group sender.
    name_policy = PrivacyPolicy(excluded_contacts=("Hidden",))
    assert len(store.query_facts(policy=name_policy)) == 2
    assert store.search("Secret", policy=name_policy) == []

    # Optional canonical metadata (tags) is honored when supplied.
    tag_policy = PrivacyPolicy(excluded_tags=("secret",))
    meta = {
        "wxid_hidden": {
            "username": "wxid_hidden",
            "display_name": "Hidden",
            "tags": ["secret"],
            "is_group": False,
        }
    }
    assert len(store.query_facts(policy=tag_policy, meta=meta)) == 2


def test_empty_malformed_corrupt_inputs_and_pluggable_extractor_hook(tmp_path: Path) -> None:
    store = MemoryGraphStore(tmp_path / "memory.sqlite")
    empty = store.ingest([])
    assert empty["received"] == 0
    assert empty["processed"] == 0
    assert store.stats()["edges_total"] == 0
    assert store.query_facts() == []
    assert store.search("anything") == []
    assert store.ingest(None)["received"] == 0

    malformed = [
        None,
        "not-a-message",
        {},
        _msg("wxid_alice", 0, 1700000000, "I will deliver 1 unit."),
        _msg("wxid_alice", "abc", 1700000000, "I will deliver 1 unit."),
        _msg("", 1, 1700000000, "I will deliver 1 unit."),
        _msg("wxid_alice", 2, 1700000000, ""),
        _msg("wxid_alice", True, 1700000000, "I will deliver 1 unit."),
        _msg("wxid_alice", 3, None, "I will deliver 1 unit."),
    ]
    bad = store.ingest(malformed)
    assert bad["received"] == len(malformed)
    assert bad["processed"] == 0
    assert bad["skipped_invalid"] == len(malformed)
    assert store.query_facts() == []

    bytes_message = _msg("wxid_alice", 4, 1700000100, b"I prefer tea over coffee.", sender="Alice")
    ok = store.ingest([bytes_message])
    assert ok["processed"] == 1
    assert ok["facts_created"] == 1
    assert store.query_facts()[0]["attributes"]["preferred"] == "tea"

    class HookExtractor:
        name = "hook"
        version = "9"

        def extract(self, message: Dict[str, Any]) -> List[Any]:
            server_id = message["server_id"]
            if server_id == "10":
                raise RuntimeError("broken model output")
            if server_id == "11":
                return [
                    {
                        "kind": "decision",
                        "attributes": {"choice": "blue"},
                        "summary": "Pick blue for Project Hook",
                        "topics": [["project", "Project Hook"]],
                        "confidence": 0.7,
                    }
                ]
            if server_id == "12":
                return [{"kind": "not-a-kind"}]
            return []

    hook_messages = [
        _msg("wxid_hook", 10, 1700000200, "hook error message", sender="Hook"),
        _msg("wxid_hook", 11, 1700000300, "hook decision", sender="Hook"),
        _msg("wxid_hook", 12, 1700000400, "invalid candidate", sender="Hook"),
    ]
    hooked = store.ingest(hook_messages, extractor=HookExtractor())
    assert hooked["extractor"] == "hook@9"
    assert hooked["processed"] == 2
    assert hooked["extractor_errors"] == 1
    assert hooked["facts_created"] == 1
    assert hooked["facts_rejected"] == 1
    hook_facts = store.query_facts(contact="wxid_hook")
    assert len(hook_facts) == 1
    assert hook_facts[0]["kind"] == "decision"
    assert hook_facts[0]["attributes"] == {"choice": "blue"}
    assert hook_facts[0]["confidence"] == pytest.approx(0.7)
    assert [topic["name"] for topic in hook_facts[0]["topics"]] == ["Project Hook"]
    assert hook_facts[0]["evidence"][0]["server_id"] == "11"

    corrupt_path = tmp_path / "corrupt.sqlite"
    corrupt_path.write_bytes(b"this is not a sqlite database")
    with pytest.raises(MemoryGraphError):
        MemoryGraphStore(corrupt_path)

    directory_store_error = tmp_path / "dir-as-db"
    directory_store_error.mkdir()
    with pytest.raises(MemoryGraphError):
        MemoryGraphStore(directory_store_error)


def test_chinese_commitment_correction_decision_and_preference(tmp_path: Path) -> None:
    store = MemoryGraphStore(tmp_path / "memory.sqlite")
    messages = [
        _msg("wxid_wang", 6001, 1700000100, "我明天发你报价单，数量 100 件 SKU-7", sender="小王"),
        _msg("wxid_wang", 6002, 1700000700, "更正：数量从 100 改为 80", sender="小王"),
        _msg("wxid_li", 6003, 1700000800, "我们决定采用方案 B", sender="小李"),
        _msg("wxid_zhou", 6004, 1700000900, "偏好：用中文回复", sender="小周"),
    ]
    result = store.ingest(messages)
    assert result["facts_created"] == 4
    assert result["facts_superseded"] == 1

    current = store.query_facts()
    assert len(current) == 3
    commitment = _by_kind(current, "commitment")[0]
    assert commitment["attributes"]["quantity"] == 80
    assert commitment["attributes"]["unit"] == "件"
    assert commitment["attributes"]["item"] == "SKU-7"
    assert commitment["evidence"][0]["server_id"] == "6002"
    assert [topic["name"] for topic in commitment["topics"]] == ["SKU-7"]

    history = store.history(kind="commitment")
    assert [fact["attributes"]["quantity"] for fact in history] == [100, 80]
    assert history[0]["evidence"][0]["snippet"].startswith("我明天发你报价单")
    assert "100" in history[0]["summary"]
    assert "80" in history[1]["summary"]

    decision = _by_kind(current, "decision")[0]
    assert decision["attributes"]["action"] == "采用"
    assert decision["attributes"]["topic"] == "方案 B"
    assert [topic["name"] for topic in decision["topics"]] == ["方案 B"]

    preference = _by_kind(current, "preference")[0]
    assert preference["attributes"] == {"preferred": "用中文回复"}
    assert preference["evidence"][0]["server_id"] == "6004"
