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

"""Unit tests for deterministic evidence verification, HTML reports, style distillation, and exporters."""
from __future__ import annotations

import csv
import sys
import json
from pathlib import Path
import re
import stat

from wechat_mcp.reports import (
    EvidenceValidator,
    compute_portrait_metrics,
    export_jsonl,
    export_obsidian_markdown,
    export_offline_html_transcript,
    export_safe_csv,
    extract_style_profile,
    render_daily_digest_html,
    render_favorites_html,
    render_portrait_html,
)
from wechat_mcp.reports.exporters import sanitize_csv_cell
from wechat_mcp.reports.html_reports import _safe_url


def _sample_messages() -> list[dict]:
    return [
        {
            "session": "wxid_alice",
            "local_id": 1,
            "server_id": 1001,
            "create_time": 1710000000,
            "sender": "Alice",
            "sender_wxid": "wxid_alice",
            "is_sender": False,
            "type": 1,
            "content": "Let's freeze the release\n  at 5pm UTC on Friday.",
        },
        {
            "session": "wxid_alice",
            "local_id": 2,
            "server_id": 1002,
            "create_time": 1710000120,
            "sender": "Me",
            "sender_wxid": "wxid_self",
            "is_sender": True,
            "type": 1,
            "content": "Confirmed, I will tag v0.3.0 after QA passes.",
        },
        {
            "session": "wxid_bob",
            "local_id": 1,
            "server_id": 2001,
            "create_time": 1710000300,
            "sender": "Bob",
            "sender_wxid": "wxid_bob",
            "is_sender": False,
            "type": 1,
            "content": "Database migration benchmark finished in 42ms.",
        },
    ]


def test_evidence_validator_passes_valid_citations_and_indexes_all_id_forms():
    msgs = _sample_messages()
    validator = EvidenceValidator(msgs)

    claims = [
        {
            "claim": "Alice proposed a Friday 5pm UTC release freeze.",
            "citations": [
                {
                    "msg_id": "1001",  # server_id
                    "speaker": "Alice",
                    "quote": "freeze the release at 5pm UTC on Friday.",  # whitespace normalized
                }
            ],
        },
        {
            "claim": "Owner will tag v0.3.0 after QA.",
            "citations": [
                {
                    "msg_id": "wxid_alice:2",  # composite session:local_id
                    "speaker": "self",  # matches is_sender=True
                    "quote": "tag v0.3.0 after QA passes",
                }
            ],
        },
        {
            "claim": "Bob reported 42ms migration benchmark.",
            "citations": [
                {
                    "msg_id": "wxid_bob:1",
                    "speaker": "wxid_bob",
                    "quote": "finished in 42ms.",
                }
            ],
        },
    ]

    res = validator.validate_claims(claims)
    assert res["valid"] is True
    assert res["pass_rate"] == 1.0
    assert len(res["verified_claims"]) == 3
    assert res["rejected_claims"] == []
    assert res["rejected_citations"] == []

    # Local ID lookup also works when disambiguated
    res_local = validator.validate_claims(
        [
            {
                "claim": "Owner confirmed QA gating.",
                "citations": [{"msg_id": 2, "speaker": "Me", "quote": "Confirmed"}],
            }
        ]
    )
    assert res_local["valid"] is True


def test_evidence_validator_catches_fabricated_altered_and_misattributed_claims():
    validator = EvidenceValidator(_sample_messages())

    claims = [
        {
            "claim": "Fabricated message ID",
            "citations": [{"msg_id": "999999", "speaker": "Alice", "quote": "freeze"}],
        },
        {
            "claim": "Altered verbatim quote",
            "citations": [
                {
                    "msg_id": "1001",
                    "speaker": "Alice",
                    "quote": "freeze the release at 6pm UTC on Friday",
                }
            ],
        },
        {
            "claim": "Wrong speaker attribution (Alice's words attributed to Me)",
            "citations": [
                {
                    "msg_id": "1001",
                    "speaker": "Me",
                    "quote": "freeze the release",
                }
            ],
        },
        {
            "claim": "Wrong speaker attribution (Me's words attributed to Alice)",
            "citations": [
                {
                    "msg_id": "1002",
                    "speaker": "Alice",
                    "quote": "tag v0.3.0",
                }
            ],
        },
        {
            "claim": "Empty quote attack",
            "citations": [{"msg_id": "1001", "speaker": "Alice", "quote": "   "}],
        },
        {
            "claim": "Partially valid claim keeps only valid citation",
            "citations": [
                {"msg_id": "1001", "speaker": "Alice", "quote": "freeze the release"},
                {"msg_id": "999999", "speaker": "Alice", "quote": "fake"},
            ],
        },
        {
            "claim": "Uncited claim rejected",
            "citations": [],
        },
    ]

    res = validator.validate_claims(claims)
    assert res["valid"] is False
    assert len(res["verified_claims"]) == 1
    assert len(res["rejected_claims"]) == 6
    assert len(res["rejected_citations"]) == 6

    reasons = {rc["reason"] for rc in res["rejected_citations"]}
    assert "msg_id_not_found" in reasons
    assert "quote_mismatch" in reasons
    assert "speaker_mismatch" in reasons
    assert "empty_quote" in reasons

    filtered = validator.filter_verified_claims(claims)
    assert len(filtered) == 1
    assert filtered[0]["claim"] == "Partially valid claim keeps only valid citation"
    assert len(filtered[0]["citations"]) == 1
    assert filtered[0]["citations"][0]["msg_id"] == "1001"


def test_safe_url_and_xss_escaping_across_all_html_generators(tmp_path: Path):
    assert _safe_url("https://example.com/path?a=1") == "https://example.com/path?a=1"
    assert _safe_url("http://example.com") == "http://example.com"
    assert _safe_url("javascript:alert(1)") == ""
    assert _safe_url("  JaVaScRiPt:alert(1)") == ""
    assert _safe_url("java\nscript:alert(1)") == ""
    assert _safe_url("data:text/html,<script>alert(1)</script>") == ""
    assert _safe_url("vbscript:msgbox(1)") == ""

    xss_payload = "<script>alert(1)</script> & </script>"
    js_url = "javascript:alert(1)"

    digest_html = render_daily_digest_html(
        {
            "title": f"Digest {xss_payload}",
            "date": "2026-12-07",
            "summary": xss_payload,
            "hourly_counts": [1, 0, 3] + [0] * 21,
            "open_loops": [
                {
                    "speaker": f"Alice {xss_payload}",
                    "chat_name": "Team Room",
                    "session": "group1@chatroom",
                    "text": xss_payload,
                    "msg_id": "101",
                }
            ],
            "sessions": [
                {
                    "display_name": f"Alice {xss_payload}",
                    "username": "wxid_alice",
                    "message_count": 5,
                    "summary": xss_payload,
                    "url": js_url,
                    "citations": [
                        {"msg_id": "101", "speaker": "Alice", "quote": xss_payload}
                    ],
                },
                {
                    "display_name": "Release Group",
                    "username": "group1@chatroom",
                    "is_group": True,
                    "message_count": 12,
                    "summary": "Safe link check",
                    "url": "https://example.com/notes",
                },
            ],
        }
    )

    fav_html = render_favorites_html(
        [
            {
                "local_id": 1,
                "type_name": "link",
                "title": f"Fav {xss_payload}",
                "description": xss_payload,
                "url": js_url,
                "source": "WeChat",
                "tags": ["security", xss_payload],
                "from_name": f"Alice {xss_payload}",
                "update_time": 1710000100,
                "starred": True,
            },
            {
                "local_id": 2,
                "type_name": "note",
                "title": "Safe Link",
                "url": "https://example.com/doc",
                "tags": ["notes"],
                "update_time": 1712600100,
            },
        ],
        title=f"Favorites {xss_payload}",
    )

    portrait_html = render_portrait_html(
        f"Alice {xss_payload}",
        [
            {
                "local_id": 1,
                "server_id": 1,
                "create_time": 1710000000,
                "sender": f"Alice {xss_payload}",
                "is_sender": False,
                "type": 1,
                "content": xss_payload,
            },
            {
                "local_id": 2,
                "server_id": 2,
                "create_time": 1710000060,
                "sender": "Me",
                "is_sender": True,
                "type": 1,
                "content": "Safe reply",
            },
        ],
    )

    transcript_path = export_offline_html_transcript(
        f"Chat {xss_payload}",
        [
            {
                "local_id": 1,
                "server_id": 501,
                "create_time": 1710000000,
                "sender": f"Alice {xss_payload}",
                "is_sender": False,
                "content": xss_payload,
                "merged_messages": [
                    {"sender": "Bob", "time": "10:00", "content": xss_payload}
                ],
            }
        ],
        tmp_path / "transcript.html",
        audio_map={"501": "audio/voice1.wav"},
    )
    transcript_html = transcript_path.read_text(encoding="utf-8")

    for doc in (digest_html, fav_html, portrait_html, transcript_html):
        assert "<script>alert(1)</script>" not in doc
        assert "javascript:alert(1)" not in doc
        assert 'href="javascript:' not in doc.lower()
        assert "<\\/" in doc  # JSON </script> breakout escaped
        # Exactly 2 closing script tags (our JSON data block + inline interactive JS)
        assert len(re.findall(r"</script>", doc, flags=re.IGNORECASE)) == 2
        # Zero external CDN links or scripts
        assert not re.search(r"<(?:script|link)\b[^>]+(?:src|href)=[\"']https?://", doc, re.IGNORECASE)
        assert "theme-toggle" in doc
        assert "search-input" in doc

    assert "<svg" in digest_html
    assert "data-filter-val=\"group\"" in digest_html
    assert "data-filter-val=\"dm\"" in digest_html
    assert "<svg" in fav_html
    assert "data-filter-group=\"tag\"" in fav_html
    assert "<svg" in portrait_html
    assert "audio/voice1.wav" in transcript_html
    assert "<details class=\"merged-forward\">" in transcript_html


def test_portrait_metrics_and_style_profile():
    # Session 1: Alice initiates at t=0; Me replies +60s; Alice replies +180s
    # Session 2 (>6h gap = 25200s): Me initiates at t=25380; Alice replies +300s; Me replies +120s
    base = 1710000000
    msgs = [
        {"local_id": 1, "create_time": base, "sender": "Alice", "is_sender": False, "type": 1, "content": "Hey, free today?"},
        {"local_id": 2, "create_time": base + 60, "sender": "Me", "is_sender": True, "type": 1, "content": "Yep! What's up?"},
        {"local_id": 3, "create_time": base + 180, "sender": "Alice", "is_sender": False, "type": 1, "content": "Reviewing PR #42."},
        {"local_id": 4, "create_time": base + 180 + 25200, "sender": "Me", "is_sender": True, "type": 1, "content": "Morning! Did PR #42 merge? Call +86 13800138000 or mail ops@example.com"},
        {"local_id": 5, "create_time": base + 180 + 25200 + 300, "sender": "Alice", "is_sender": False, "type": 1, "content": "Yes, merged!"},
        {"local_id": 6, "create_time": base + 180 + 25200 + 420, "sender": "Me", "is_sender": True, "type": 1, "content": "Awesome [旺柴]"},
    ]

    metrics = compute_portrait_metrics("Alice", msgs, self_label="Me")
    assert metrics["total_messages"] == 6
    assert metrics["self_count"] == 3
    assert metrics["contact_count"] == 3
    assert metrics["total_sessions"] == 2
    assert metrics["self_initiations"] == 1
    assert metrics["contact_initiations"] == 1
    assert metrics["self_initiator_ratio"] == 0.5
    # Me reply latencies: 60s and 120s -> median 90s
    assert metrics["self_median_reply_seconds"] == 90.0
    # Alice reply latencies: 120s and 300s -> median 210s
    assert metrics["contact_median_reply_seconds"] == 210.0
    assert len(metrics["heatmap_7x24"]) == 7
    assert all(len(row) == 24 for row in metrics["heatmap_7x24"])

    # Style distillation for Me
    style = extract_style_profile(msgs, owner_aliases=["Me"], max_exemplars=2, redact_pii=True)
    assert style["message_count"] == 3
    assert style["length_stats"]["min_chars"] > 0
    assert style["cadence"]["question_ratio"] > 0.5
    assert style["cadence"]["emoji_ratio"] > 0.0
    assert len(style["exemplars"]) <= 2
    joined_ex = " ".join(e["text"] for e in style["exemplars"])
    assert "13800138000" not in joined_ex
    assert "ops@example.com" not in joined_ex
    assert "summary" in style["style_prompt"]
    assert isinstance(style["style_prompt"]["guidelines"], list)


def test_exporters_obsidian_html_jsonl_and_safe_csv(tmp_path: Path):
    media_src = tmp_path / "photo.png"
    media_src.write_bytes(b"\x89PNG\r\n\x1a\nfakepng")

    msgs = [
        {
            "session": "wxid_alice",
            "local_id": 1,
            "server_id": 101,
            "create_time": 1710000000,
            "sender": "Alice",
            "sender_wxid": "wxid_alice",
            "is_sender": False,
            "type": 1,
            "content": "Ship tomorrow?",
            "media_path": str(media_src),
        },
        {
            "session": "wxid_alice",
            "local_id": 2,
            "server_id": 102,
            "create_time": 1710090000,
            "sender": "Me",
            "sender_wxid": "wxid_self",
            "is_sender": True,
            "type": 49,
            "content": (
                "<msg><appmsg><type>57</type><title>Yes, ready!</title>"
                "<refermsg><displayname>Alice</displayname><content>Ship tomorrow?</content></refermsg>"
                "</appmsg></msg>"
            ),
        },
    ]

    # 1. Obsidian Markdown + path traversal safety + media copy
    vault_dir = tmp_path / "vault"
    res = export_obsidian_markdown(
        "../../etc/passwd",
        msgs,
        vault_dir,
        tags=["release", "alice"],
        copy_media=True,
    )
    md_path = Path(res["path"])
    assert md_path.resolve().is_relative_to(vault_dir.resolve())
    assert ".." not in md_path.name
    if sys.platform != "win32":
        assert stat.S_IMODE(md_path.stat().st_mode) == 0o600
    md_text = md_path.read_text(encoding="utf-8")
    assert md_text.startswith("---\n")
    assert "title:" in md_text
    assert "exported_at:" in md_text
    assert "message_count: 2" in md_text
    assert "## 2024-03-09" in md_text
    assert "## 2024-03-10" in md_text
    assert "[[Alice]]" in md_text
    assert "> [!quote] Reply to [[Alice]]" in md_text
    assert len(res["copied_media"]) == 1
    copied_file = vault_dir / "attachments" / res["copied_media"][0]
    assert copied_file.is_file()
    if sys.platform != "win32":
        assert stat.S_IMODE(copied_file.stat().st_mode) == 0o600

    # 2. Offline HTML transcript blocks unsafe audio_map paths
    html_out = export_offline_html_transcript(
        "Alice",
        msgs,
        tmp_path / "chat.html",
        audio_map={
            "101": "../secret.wav",
            "102": "audio/reply_102.wav",
        },
    )
    if sys.platform != "win32":
        assert stat.S_IMODE(html_out.stat().st_mode) == 0o600
    html_text = html_out.read_text(encoding="utf-8")
    assert "../secret.wav" not in html_text
    assert "audio/reply_102.wav" in html_text

    # 3. JSONL export
    jsonl_path = export_jsonl(msgs, tmp_path / "chat.jsonl")
    if sys.platform != "win32":
        assert stat.S_IMODE(jsonl_path.stat().st_mode) == 0o600
    lines = jsonl_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["server_id"] == 101

    # 4. Safe CSV export neutralizes formula injection payloads
    csv_msgs = [
        {"local_id": 1, "sender": "Alice", "content": "=CMD|'/C calc'!A0"},
        {"local_id": 2, "sender": " +1", "content": "@SUM(1+1)"},
        {"local_id": 3, "sender": "-2+3", "content": "\t=1"},
        {"local_id": 4, "sender": "Bob", "content": "\r=HYPERLINK(\"http://x\")"},
        {"local_id": 5, "sender": "Eve", "content": "Normal text"},
    ]
    csv_path = export_safe_csv(csv_msgs, tmp_path / "safe.csv")
    if sys.platform != "win32":
        assert stat.S_IMODE(csv_path.stat().st_mode) == 0o600

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows[0]["content"] == "'=CMD|'/C calc'!A0"
    assert rows[1]["sender"] == "' +1"
    assert rows[1]["content"] == "'@SUM(1+1)"
    assert rows[2]["sender"] == "'-2+3"
    assert rows[2]["content"] == "'\t=1"
    assert rows[3]["content"] == "'\r=HYPERLINK(\"http://x\")"
    assert rows[4]["content"] == "Normal text"


def test_obsidian_merged_forward_xml_symlink_skip_and_dotdot_fallback(tmp_path: Path):
    target_secret = tmp_path / "secret.txt"
    target_secret.write_text("do not copy", encoding="utf-8")
    symlink_media = tmp_path / "link.png"
    symlink_media.symlink_to(target_secret)

    merged_xml = (
        "<msg><appmsg><type>19</type><title>Design Review Thread</title>"
        "<datalist>"
        "<dataitem><sourcename>Alice</sourcename><sourcetime>10:01</sourcetime><datadesc>Approve schema</datadesc></dataitem>"
        "<dataitem><sourcename>Bob</sourcename><sourcetime>10:02</sourcetime><datadesc>Ship &lt;script&gt;test&lt;/script&gt;</datadesc></dataitem>"
        "</datalist></appmsg></msg>"
    )
    msgs = [
        {
            "session": "group1@chatroom",
            "local_id": 1,
            "server_id": 301,
            "create_time": 1710000500,
            "sender": "Alice",
            "type": 49,
            "content": merged_xml,
            "media_path": str(symlink_media),
        }
    ]
    out_dir = tmp_path / "vault_dotdot"
    res = export_obsidian_markdown("../..", msgs, out_dir, copy_media=True)
    md_path = Path(res["path"])
    assert md_path.name == "wechat-session.md"
    assert res["copied_media"] == []  # symlink rejected
    md_text = md_path.read_text(encoding="utf-8")
    assert "> [!quote] Merged Forward: Design Review Thread" in md_text
    assert "[[Alice]]: Approve schema" in md_text

    # Also verify XML merged-forward in offline HTML transcript escapes embedded script tags
    t_path = export_offline_html_transcript(
        "Design Review",
        msgs,
        tmp_path / "merged.html",
        audio_map={"301": "data:audio/wav;base64,AAAA"},
    )
    t_html = t_path.read_text(encoding="utf-8")
    assert "<details class=\"merged-forward\">" in t_html
    assert "<script>test</script>" not in t_html
    assert "data:audio/wav" not in t_html


def test_evidence_validator_timestamps_explicit_is_sender_and_cross_session_ids():
    msgs = [
        {
            "msg_id": 0,
            "session": "wxid_alice",
            "local_id": 10,
            "server_id": 500,
            "create_time": 1710000000,
            "time": "2024-03-09 16:00:00",
            "sender": "Me",  # Contact display name happens to collide with 'Me'
            "sender_wxid": "wxid_alice",
            "is_sender": False,
            "content": "Approve the budget.",
        },
        {
            "session": "wxid_bob",
            "local_id": 500,  # Collides numerically with Alice's server_id=500
            "server_id": 900,
            "create_time": 1710000600,
            "sender": "我",
            "sender_wxid": "wxid_bob",
            "is_sender": "false",
            "content": "Deploy on Monday.",
        },
    ]

    validator = EvidenceValidator(msgs, owner_aliases=["OwnerSelf"], self_wxid="wxid_self")

    # 1. Valid citation with msg_id=0 and matching timestamps passes
    ok_res = validator.validate_claims(
        [
            {
                "claim": "Contact approved budget.",
                "citations": [
                    {
                        "msg_id": 0,
                        "speaker": "Me",
                        "quote": "Approve the budget.",
                        "create_time": 1710000001,  # within 1s tolerance
                        "time": "2024-03-09 16:00",  # prefix match
                    }
                ],
            }
        ]
    )
    assert ok_res["valid"] is True

    # 2. Forged numeric create_time and forged time string are rejected (timestamp_mismatch)
    bad_num_ts = validator.validate_claims(
        [
            {
                "claim": "Forged epoch",
                "citations": [
                    {
                        "msg_id": "500",
                        "speaker": "Me",
                        "quote": "Approve the budget.",
                        "create_time": 1710009999,
                    }
                ],
            }
        ]
    )
    assert bad_num_ts["valid"] is False
    assert bad_num_ts["rejected_citations"][0]["reason"] == "timestamp_mismatch"

    bad_str_ts = validator.validate_claims(
        [
            {
                "claim": "Forged string time",
                "citations": [
                    {
                        "msg_id": "500",
                        "speaker": "Me",
                        "quote": "Approve the budget.",
                        "time": "2024-03-09 19:00:00",
                    }
                ],
            }
        ]
    )
    assert bad_str_ts["valid"] is False
    assert bad_str_ts["rejected_citations"][0]["reason"] == "timestamp_mismatch"

    # 3. Explicit is_sender=False / "false" contact named "Me" or "我" cannot be claimed as self/owner
    spoof_me = validator.validate_claims(
        [
            {
                "claim": "Owner approved",
                "citations": [{"msg_id": "500", "speaker": "OwnerSelf", "quote": "Approve the budget."}],
            },
            {
                "claim": "Self approved",
                "citations": [{"msg_id": "500", "speaker": "self", "quote": "Approve the budget."}],
            },
        ]
    )
    assert spoof_me["valid"] is False
    assert [rc["reason"] for rc in spoof_me["rejected_citations"]] == [
        "speaker_mismatch",
        "speaker_mismatch",
    ]

    spoof_cn = validator.validate_claims(
        [
            {
                "claim": "Owner deployed",
                "citations": [{"msg_id": "900", "speaker": "self", "quote": "Deploy on Monday."}],
            }
        ]
    )
    assert spoof_cn["valid"] is False
    assert spoof_cn["rejected_citations"][0]["reason"] == "speaker_mismatch"

    # 4. Combined buckets & session hint disambiguate server_id=500 vs local_id=500
    bob_local = validator.validate_claims(
        [
            {
                "claim": "Bob said deploy on Monday.",
                "citations": [
                    {
                        "msg_id": "500",
                        "session": "wxid_bob",
                        "speaker": "wxid_bob",
                        "quote": "Deploy on Monday.",
                    }
                ],
            }
        ]
    )
    assert bob_local["valid"] is True

    wrong_sess = validator.validate_claims(
        [
            {
                "claim": "Wrong session hint",
                "citations": [
                    {
                        "msg_id": "wxid_bob:500",
                        "session": "wxid_alice",
                        "speaker": "wxid_bob",
                        "quote": "Deploy on Monday.",
                    }
                ],
            }
        ]
    )
    assert wrong_sess["valid"] is False
    assert wrong_sess["rejected_citations"][0]["reason"] == "session_mismatch"


def test_csv_newline_sanitization_jsonl_line_separators_and_string_type_resilience(tmp_path: Path):
    # P1 #3: standalone \n and leading-space + \n payloads neutralized
    assert sanitize_csv_cell("\nfoo") == "'\nfoo"
    assert sanitize_csv_cell(" \nfoo") == "' \nfoo"
    assert sanitize_csv_cell(" \t=1") == "' \t=1"
    assert sanitize_csv_cell("normal") == "normal"

    # P2 #5: \u2028 / \u2029 escaped in JSONL so splitlines() preserves 1 record per line
    msgs = [
        {
            "session": "wxid_alice",
            "local_id": 1,
            "create_time": 1710000000,
            "sender": "Alice",
            "is_sender": False,
            "type": "text",
            "content": "LineA\u2028LineB\u2029End deployment checklist",
        },
        {
            "session": "wxid_alice",
            "local_id": 2,
            "create_time": 1710000060,
            "sender": "Me",
            "is_sender": True,
            "type": "text",
            "content": "Ack deployment checklist!",
        },
    ]
    jsonl_path = export_jsonl(msgs, tmp_path / "unicode_sep.jsonl")
    raw_lines = jsonl_path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) == 2
    assert json.loads(raw_lines[0])["content"] == "LineA\u2028LineB\u2029End deployment checklist"

    # String "type": "text" works in portrait, style distillation, and string tags in favorites/obsidian
    portrait_html = render_portrait_html("Alice", msgs)
    assert "deployment" in portrait_html.lower()
    style = extract_style_profile(msgs, owner_aliases=["Me"])
    assert style["message_count"] == 1

    fav_html = render_favorites_html(
        [{"local_id": 1, "type": "text", "title": "Note", "tags": "single_tag", "update_time": 999999999999999}]
    )
    assert "#single_tag" in fav_html

    # Obsidian nested 0o700 dir, string tag handling, and %2e audio rejection
    nested_vault = tmp_path / "deep" / "vault"
    obs_res = export_obsidian_markdown("Session", msgs, nested_vault, tags="ops")
    assert obs_res["tags"] == ["ops"]
    if sys.platform != "win32":
        assert stat.S_IMODE((tmp_path / "deep").stat().st_mode) == 0o700
    if sys.platform != "win32":
        assert stat.S_IMODE(nested_vault.stat().st_mode) == 0o700

    tr_path = export_offline_html_transcript(
        "Session",
        msgs,
        tmp_path / "audio_check.html",
        audio_map={"1": "audio/%2e%2e/secret.wav"},
    )
    assert "%2e" not in tr_path.read_text(encoding="utf-8").lower()


def test_authoritative_wxid_multi_ts_empty_is_sender_msg_id_zero_and_nel_jsonl(tmp_path: Path):
    # 1. HistoryReader-style message: is_sender omitted, sender="Me", sender_wxid="wxid_alice"
    msgs = [
        {
            "msg_id": 0,
            "session": "wxid_alice",
            "local_id": 1,
            "server_id": 701,
            "create_time": 1710000000,
            "time": "2024-03-09 16:00:00",
            "sender": "Me",
            "sender_wxid": "wxid_alice",
            "content": "Schedule freeze at 5pm.",
        },
        {
            "session": "wxid_alice",
            "local_id": 2,
            "server_id": 702,
            "create_time": 1710000120,
            "sender": "Me",
            "sender_wxid": "wxid_self",
            "is_sender": "",  # empty string treated as absent -> falls back to self_wxid
            "content": "Confirmed by owner.",
        },
    ]
    validator = EvidenceValidator(msgs, self_wxid="wxid_self")

    # Authoritative sender_wxid != self_wxid rejects speaker="self" even when sender="Me"
    spoof_res = validator.validate_claims(
        [
            {
                "claim": "Owner froze schedule",
                "citations": [{"msg_id": "701", "speaker": "self", "quote": "Schedule freeze at 5pm."}],
            }
        ]
    )
    assert spoof_res["valid"] is False
    assert spoof_res["rejected_citations"][0]["reason"] == "speaker_mismatch"

    # Empty is_sender="" treated as absent -> sender_wxid == self_wxid grants self aliases
    ok_empty_flag = validator.validate_claims(
        [
            {
                "claim": "Owner confirmed",
                "citations": [
                    {
                        "msg_id": "702",
                        "speaker": "self",
                        "quote": "Confirmed by owner.",
                        "time": "2024-03-09",  # exact date-only boundary passes
                    }
                ],
            }
        ]
    )
    assert ok_empty_flag["valid"] is True

    # Both matching create_time + forged ts supplied -> rejected
    mixed_ts = validator.validate_claims(
        [
            {
                "claim": "Mixed ts",
                "citations": [
                    {
                        "msg_id": "701",
                        "speaker": "Me",
                        "quote": "Schedule freeze at 5pm.",
                        "create_time": 1710000000,
                        "ts": 1710009999,
                    }
                ],
            }
        ]
    )
    assert mixed_ts["valid"] is False
    assert mixed_ts["rejected_citations"][0]["reason"] == "timestamp_mismatch"

    # Sloppy partial prefix like "2024-03-09 1" is rejected
    sloppy_prefix = validator.validate_claims(
        [
            {
                "claim": "Sloppy time prefix",
                "citations": [
                    {
                        "msg_id": "701",
                        "speaker": "Me",
                        "quote": "Schedule freeze at 5pm.",
                        "time": "2024-03-09 1",
                    }
                ],
            }
        ]
    )
    assert sloppy_prefix["valid"] is False
    assert sloppy_prefix["rejected_citations"][0]["reason"] == "timestamp_mismatch"

    # 2. msg_id=0 preserved in HTML badges and string bullets handled safely
    digest_html = render_daily_digest_html(
        {
            "open_loops": [{"speaker": "Alice", "msg_id": 0, "text": "Ready?"}],
            "sessions": [
                {
                    "display_name": "Alice",
                    "username": "wxid_alice",
                    "bullets": "Single highlight bullet",
                    "citations": [{"msg_id": 0, "speaker": "Alice", "quote": "Ready?"}],
                }
            ],
        }
    )
    assert "#0" in digest_html
    assert "<li>Single highlight bullet</li>" in digest_html

    portrait_html = render_portrait_html("Alice", msgs)
    assert "#0" in portrait_html

    tr_zero = export_offline_html_transcript("Alice", msgs, tmp_path / "zero_id.html")
    assert "#0" in tr_zero.read_text(encoding="utf-8")

    # 3. \u0085 NEL escaped in JSONL so splitlines() keeps 1 record per line
    nel_path = export_jsonl([{"content": "A\u0085B\u2028C"}], tmp_path / "nel.jsonl")
    nel_lines = nel_path.read_text(encoding="utf-8").splitlines()
    assert len(nel_lines) == 1
    assert json.loads(nel_lines[0])["content"] == "A\u0085B\u2028C"



