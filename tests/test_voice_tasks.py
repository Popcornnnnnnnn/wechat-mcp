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

"""Synthetic local call follow-ups."""

import json
import os
import stat

from click.testing import CliRunner
import pytest

from chatvault_mcp.cli import main
from chatvault_mcp.voice import tasks


@pytest.fixture
def directory(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path / "followups"


def test_no_speech_leaves_no_files(directory):
    assert tasks.create_followup(directory, [], True) is None
    assert tasks.create_followup(directory, [" ", "\n\t", "\x00"], None) is None
    assert tasks.list_followups(directory, 10) == []
    assert not directory.exists()


def test_one_private_bounded_task_keeps_final_request(directory):
    task = tasks.create_followup(
        directory, ["discarded opening", "context " * 200, "请\n回电", "谢谢", " "], None
    )
    assert set(task) == {"id", "text", "urgent", "created", "done"}
    assert task["urgent"] is None and task["done"] is False
    assert "未核实" in task["text"] and "请 回电" in task["text"]
    assert "discarded opening" not in task["text"] and len(task["text"]) <= 240
    (path,) = directory.iterdir()
    assert json.loads(path.read_text(encoding="utf-8")) == task
    if os.name == "posix":
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_pending_order_limit_and_idempotent_completion(directory, monkeypatch):
    times = iter((100.25, 100.75, 101.0))
    monkeypatch.setattr(tasks, "time", lambda: next(times))
    first = tasks.create_followup(directory, ["Call me"], False)
    second = tasks.create_followup(directory, ["Check the draft"], True)
    third = tasks.create_followup(directory, ["About the draft " + "x" * 500 + " Call back"], None)
    assert "About the draft" in third["text"]
    assert "unverified" in third["text"] and third["text"].endswith("Call back")
    assert tasks.list_followups(directory, 2) == [third, second]
    done = tasks.complete_followup(directory, second["id"])
    assert done == {**second, "done": True}
    assert tasks.complete_followup(directory, second["id"]) == done
    assert tasks.list_followups(directory, 2) == [third, first]
    assert tasks.list_followups(directory, 0) == []


def test_rejects_mixed_role_transcript_and_invalid_saved_fields(directory):
    with pytest.raises(ValueError):
        tasks.create_followup(directory, [{"role": "assistant", "text": "Test"}], None)
    assert not directory.exists()
    task = tasks.create_followup(directory, ["Check"], False)
    (path,) = directory.iterdir()
    for invalid in ({"id": "other"}, {"transcript": []}, {"done": "false"}, {"created": float("nan")}):
        path.write_text(json.dumps({**task, **invalid}), encoding="utf-8")
        assert tasks.list_followups(directory, 10) == []
        with pytest.raises(ValueError):
            tasks.complete_followup(directory, task["id"])


def test_partial_record_does_not_hide_others_or_get_overwritten(directory):
    broken = tasks.create_followup(directory, ["Check"], True)
    (path,) = directory.iterdir()
    valid = tasks.create_followup(directory, ["Read the draft"], False)
    path.write_bytes(b'{"id":')
    assert tasks.list_followups(directory, 10) == [valid]
    with pytest.raises(ValueError):
        tasks.complete_followup(directory, broken["id"])
    assert path.read_bytes() == b'{"id":'


def test_failed_publication_preserves_pending_task(directory, monkeypatch):
    task = tasks.create_followup(directory, ["Call back"], False)

    def fail_sync(fd):
        raise OSError("synthetic write failure")

    monkeypatch.setattr(os, "fsync", fail_sync)
    with pytest.raises(OSError):
        tasks.complete_followup(directory, task["id"])
    assert tasks.list_followups(directory, 10) == [task]
    assert len(list(directory.iterdir())) == 1


@pytest.mark.skipif(os.name != "posix", reason="Requires symlink support")
def test_rejects_indirection_and_unsafe_ids(directory):
    task = tasks.create_followup(directory, ["Call back"], True)
    (path,) = directory.iterdir()
    backup = path.rename(directory.parent / "other")
    path.symlink_to(backup)
    assert tasks.list_followups(directory, 10) == []
    with pytest.raises(OSError):
        tasks.complete_followup(directory, task["id"])
    assert json.loads(backup.read_bytes()) == task
    with pytest.raises(ValueError):
        tasks.complete_followup(directory, "../other")
    alias = directory.parent / "alias"
    alias.symlink_to(directory, target_is_directory=True)
    with pytest.raises(OSError):
        tasks.list_followups(alias, 10)
    with pytest.raises(OSError):
        tasks.create_followup(alias, ["Test"], None)


def test_unreadable_entry_does_not_hide_pending_tasks(directory, caplog):
    item = tasks.create_followup(directory, ["Check"], True)
    (directory / ("a" * 24 + ".json")).mkdir()
    assert tasks.list_followups(directory, 10) == [item]
    assert "Skipped 1" in caplog.text and str(directory) not in caplog.text


def test_local_calls_reject_history_filters_before_display_or_completion(tmp_path, monkeypatch):
    monkeypatch.setenv("CHATVAULT_RUNTIME_DIR", str(tmp_path))
    directory = tmp_path / "call-tasks"
    item = tasks.create_followup(directory, ["Sample parcel"], False)
    runner = CliRunner()
    for filters in (["--session", "other"], ["--until", "2000-01-01"], ["--since", "0"],
                    ["--days", "30"], ["--db-dir", str(tmp_path)], ["--missed"], ["--all"]):
        for options in (["--tasks"], ["--tasks", "--done", item["id"]], ["--transcripts"]):
            result = runner.invoke(main, ["calls", *options, *filters, "--json"])
            assert result.exit_code == 2 and "call history" in result.output
            assert "Sample parcel" not in result.output
    assert tasks.list_followups(directory, 1) == [item]
