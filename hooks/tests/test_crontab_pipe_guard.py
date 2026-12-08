# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""Regression tests for hooks/crontab-pipe-guard/crontab-pipe-guard.py.

Dangerous forms (installing a crontab from stdin, crontab -r) must be denied; legitimate
ones (snapshot to a file, install from a file, crontab -l) must pass. No network; the
commands are only fed to the hook as JSON, never executed.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "crontab-pipe-guard" / "crontab-pipe-guard.py"

DENY = [
    "crontab -l | sed s/a/b/ | crontab -",
    '(crontab -l; echo "0 1 * * * x") | crontab -',
    "echo x | crontab -u alice -",
    "cat f | crontab /dev/stdin",
    'bash -c "crontab -l | sed x | crontab -"',
    "crontab -l | sed x | /usr/bin/crontab -",
    "crontab -l | sudo -u alice crontab -",
    "crontab -l |& crontab -",
    "crontab <(crontab -l; echo x)",
    "crontab - <<EOF\n0 1 * * * x\nEOF",
    "crontab < new.txt",
    "crontab /dev/fd/0 < f",
    "crontab -r",
    "crontab -u alice -r",
]
ALLOW = [
    "crontab -l > snap.txt && crontab ct-new.txt",
    "crontab -l | grep backup",
    "crontab -l | wc -l",
    "crontab -u alice -l",
    "crontab -l 2>/dev/null | head",
    "crontab ct-new.txt && diff a <(crontab -l)",
    "grep crontab ./scripts/x.sh",
    "crontab -e",
]


def run(payload):
    return subprocess.run([sys.executable, str(HOOK)], input=payload, capture_output=True,
                          text=True, timeout=10)


def denied(payload):
    return '"deny"' in run(payload).stdout


@pytest.mark.parametrize("cmd", DENY)
def test_denies_dangerous(cmd):
    assert denied(json.dumps({"tool_input": {"command": cmd}})), cmd


@pytest.mark.parametrize("cmd", ALLOW)
def test_allows_legitimate(cmd):
    assert not denied(json.dumps({"tool_input": {"command": cmd}})), cmd


def test_fail_open_on_garbage():
    out = run("garbage")
    assert out.returncode == 0 and not denied("garbage")


def test_response_format():
    out = json.loads(run(json.dumps({"tool_input": {"command": "crontab -r"}})).stdout)
    spec = out["hookSpecificOutput"]
    assert spec["hookEventName"] == "PreToolUse"
    assert spec["permissionDecision"] == "deny"
