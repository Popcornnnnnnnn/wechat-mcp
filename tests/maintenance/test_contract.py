# Copyright (C) 2026 chatvault-mcp contributors
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License, version 3 or later.

"""Audit the frozen maintenance outcome against the owner command and offline evidence."""

import re
from pathlib import Path

from tests.maintenance import test_cache, test_diagnostics, test_kit, test_updates, test_window
from chatvault_mcp.cli import main
from chatvault_mcp.maintenance.cache import KINDS
from chatvault_mcp.maintenance.diagnostics import DIST
from chatvault_mcp.maintenance.window import ACTIONS

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"


def test_ui07_is_covered_without_changing_the_reference_baseline():
    table = (DOCS / "FEATURE_MATRIX.md").read_text(encoding="utf-8")
    inventory = [line.split("|") for line in table.splitlines() if re.match(r"^\| [A-Z]+\d+ ", line)]
    assert len(inventory) == 103
    p7 = [(row[1].strip(), row[3].strip(), row[4].strip()) for row in inventory if row[4].strip().startswith("P7 ")]
    assert p7 == [("UI07", "Partial", "P7 U")]
    checks = (
        (DOCS / "ACCEPTANCE.md")
        .read_text(encoding="utf-8")
        .split("## P7 — maintenance and packaging")[1]
        .split("\n## ")[0]
    )
    assert re.findall(r"^\| ([A-Z]+\d+) ", checks, re.MULTILINE) == ["UI07"]
    assert all(
        callable(scenario)
        for scenario in (
            test_cache.test_preview_and_confirm_remove_only_reviewed_generated_entries,
            test_diagnostics.test_diagnostics_select_bound_instance_and_never_report_identity,
            test_updates.test_stdin_and_missing_cache_do_not_request_or_write,
            test_window.test_review_is_unique_to_the_current_profile_window_and_view,
            test_kit.test_integrity_check_is_read_only_requires_an_independent_digest_and_never_replaces,
        )
    )


def test_guide_matches_owner_commands_and_does_not_advertise_mcp_maintenance():
    guide = (DOCS / "MAINTENANCE.md").read_text(encoding="utf-8")
    commands = main.commands["maintenance"].commands
    assert set(commands) == {"about", "diagnose", "isolation", "updates", "cache", "preview", "clear"}
    assert all(f"chatvault-mcp maintenance {name}" in guide for name in commands)
    assert set(KINDS) == {"release", "vision"}
    assert all(f"| `{name}` |" in guide for name in KINDS)
    assert all(f"wechat_{action}" not in (DOCS / "TOOLS.md").read_text(encoding="utf-8") for action in ACTIONS)
    for readme in ("README.md", "README_EN.md"):
        assert "(docs/MAINTENANCE.md)" in (ROOT / readme).read_text(encoding="utf-8")
    from tools.kit_contents import PROJECT

    assert PROJECT == DIST
