# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""Tests for the verify-py-edits pair: track-py-verification.py (PostToolUse) feeding
verify-py-edits-gate.py (Stop). State lives in a temp dir via CC_VERIFY_STATE_DIR.

Note: edited paths must not start with /tmp/ (the tracker deliberately ignores those), so
the tests use made-up project paths; nothing at those paths is ever read or written.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

HOOKS = Path(__file__).resolve().parent.parent / "verify-py-edits"
TRACKER = HOOKS / "track-py-verification.py"
GATE = HOOKS / "verify-py-edits-gate.py"


def call(script, state_dir, payload):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    env = dict(os.environ, CC_VERIFY_STATE_DIR=str(state_dir))
    return subprocess.run([sys.executable, str(script)], input=raw, capture_output=True,
                          text=True, timeout=10, env=env)


def edit(state, path, sid="s1", tool="Edit"):
    return call(TRACKER, state, {"session_id": sid, "tool_name": tool,
                                 "tool_input": {"file_path": path}})


def bash(state, command, sid="s1"):
    return call(TRACKER, state, {"session_id": sid, "tool_name": "Bash",
                                 "tool_input": {"command": command}})


def stop(state, sid="s1"):
    return call(GATE, state, {"session_id": sid})


def test_blocks_unverified_edit(tmp_path):
    assert edit(tmp_path, "/home/dev/proj/app.py").returncode == 0
    r = stop(tmp_path)
    assert r.returncode == 2
    assert "app" in r.stderr and "BLOCKING STOP" in r.stderr


def test_bash_mentioning_the_file_clears_the_gate(tmp_path):
    edit(tmp_path, "/home/dev/proj/app.py")
    bash(tmp_path, "python3 -m pytest tests/test_app.py")
    assert stop(tmp_path).returncode == 0


def test_explicit_skip_command_clears_the_gate(tmp_path):
    edit(tmp_path, "/home/dev/proj/app.py", tool="Write")
    bash(tmp_path, "python3 -c \"print('skip: cosmetic app.py')\"")
    assert stop(tmp_path).returncode == 0


def test_partial_verification_still_blocks_the_rest(tmp_path):
    edit(tmp_path, "/home/dev/proj/alpha.py")
    edit(tmp_path, "/home/dev/proj/beta.py", tool="MultiEdit")
    bash(tmp_path, "python3 alpha.py")
    r = stop(tmp_path)
    assert r.returncode == 2 and "beta" in r.stderr and "alpha" not in r.stderr


def test_bash_before_edit_does_not_count(tmp_path):
    bash(tmp_path, "python3 app.py")
    edit(tmp_path, "/home/dev/proj/app.py")
    assert stop(tmp_path).returncode == 2


def test_ignored_paths_never_block(tmp_path):
    edit(tmp_path, "/tmp/scratch/throwaway.py")     # scratch space is excluded
    edit(tmp_path, "/home/dev/proj/notes.md")       # not a .py file
    assert stop(tmp_path).returncode == 0


def test_sessions_are_isolated(tmp_path):
    edit(tmp_path, "/home/dev/proj/app.py", sid="s1")
    assert stop(tmp_path, sid="s2").returncode == 0
    assert stop(tmp_path, sid="s1").returncode == 2


def test_gate_fail_open(tmp_path):
    assert call(GATE, tmp_path, "garbage").returncode == 0
    assert call(GATE, tmp_path, {}).returncode == 0                     # no session_id
    assert stop(tmp_path).returncode == 0                               # no state file
    (tmp_path / "s1.json").write_text("{broken")
    assert stop(tmp_path).returncode == 0                               # corrupt state
    (tmp_path / "s1.json").write_text(json.dumps({"edited": 5}))
    assert stop(tmp_path).returncode == 0                               # wrong shape


def test_tracker_always_exits_zero(tmp_path):
    assert call(TRACKER, tmp_path, "garbage").returncode == 0
    assert call(TRACKER, tmp_path, {}).returncode == 0
    assert call(TRACKER, tmp_path, {"session_id": "s1", "tool_name": "Edit",
                                    "tool_input": None}).returncode == 0
    (tmp_path / "s1.json").write_text("{broken")                        # corrupt state is reset
    assert edit(tmp_path, "/home/dev/proj/app.py").returncode == 0
    assert stop(tmp_path).returncode == 2
