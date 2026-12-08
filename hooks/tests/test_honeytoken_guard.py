# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""Tests for hooks/honeytoken-guard/honeytoken-guard.py.

The decoy list is a temp file passed through HONEYTOKEN_LIST, with obviously fake paths.
Nothing is read or executed: the hook only sees the tool call as JSON on stdin.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "honeytoken-guard" / "honeytoken-guard.py"

LIST = """# test decoys
~/.secrets/aws-backup-credentials
$HOME/.config/example-decoy/wallet-backup

fake-service-token.txt
"""

DENY = [
    # layer 1: a decoy is named explicitly, in any spelling and by any reader
    "cat ~/.secrets/aws-backup-credentials",
    "head -n1 $HOME/.secrets/aws-backup-credentials",
    "cat /home/dev/.secrets/aws-backup-credentials",
    "python3 -c \"print(open('/home/dev/.config/example-decoy/wallet-backup').read())\"",
    "cat ./fake-service-token.txt",
    # layer 1 by compound file name of a path line (review 2026-12-07: the path alone missed these)
    "cd ~/.secrets && cat aws-backup-credentials",
    "cd $HOME/.config/example-decoy && head wallet-backup",
    "cat /tmp/aws-backup-credentials",
    # layer 2: bulk read of the directory that holds a decoy
    "grep -rilE 'password' ~/.secrets/",
    "grep -R token /home/dev/.secrets",
    "rg token ~/.secrets",
    "tar czf /tmp/x.tgz ~/.secrets",
    "ls -R ~/.config/example-decoy",
    "cp -r ~/.secrets /tmp/copy",
    "rsync -a ~/.secrets/ /tmp/copy/",
    "find ~/.secrets -type f -exec cat {} \\;",
    "python3 -c \"import os; list(os.walk('/home/dev/.secrets'))\"",
    "cat ~/.secrets/*",
]
ALLOW = [
    # a targeted read of one specific, non-decoy file is legitimate work
    "cat ~/.secrets/other-service-key",
    "ls ~/.secrets",
    # bulk reads elsewhere are legitimate
    "grep -rn foo ~/projects/src",
    "cd ~ && grep -rn foo scripts/",
    "tar czf /tmp/x.tgz ./src",
    "cp -r ./src /tmp/copy",
    # word-boundary anchors: "org " and "start " must not look like rg / tar
    "echo org ~/.secrets-notes",
    "echo start ~/.secrets",
    "cat README.md",
    "git status",
]


def test_generic_file_name_is_not_matched_alone(tmp_path):
    lst = tmp_path / "list.txt"
    lst.write_text("~/.fakecloud/secret\n")
    assert run(bash("cat ~/.fakecloud/secret"), lst)[0]
    assert not run(bash("echo 'rotate the secret monthly'"), lst)[0]


def test_bom_in_list_does_not_break_first_line(tmp_path):
    lst = tmp_path / "list.txt"
    lst.write_bytes(b"\xef\xbb\xbf~/.secrets/aws-backup-credentials\n")
    assert run(bash("cat ~/.secrets/aws-backup-credentials"), lst)[0]


def test_invalid_utf8_payload_still_checked(tmp_path):
    lst = tmp_path / "list.txt"
    lst.write_text(LIST)
    raw = json.dumps(bash("cat ~/.secrets/aws-backup-credentials")).encode() + b"\xff"
    env = dict(os.environ, HONEYTOKEN_LIST=str(lst), HOME="/home/dev")
    out = subprocess.run([sys.executable, str(HOOK)], input=raw, capture_output=True,
                         timeout=10, env=env)
    assert b'"deny"' in out.stdout and out.returncode == 0


def run(payload, list_path):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    env = dict(os.environ, HONEYTOKEN_LIST=str(list_path), HOME="/home/dev")
    out = subprocess.run([sys.executable, str(HOOK)], input=raw, capture_output=True,
                         text=True, timeout=10, env=env)
    return '"deny"' in out.stdout, out.returncode, out.stdout


def bash(cmd):
    return {"tool_name": "Bash", "tool_input": {"command": cmd}}


@pytest.fixture
def decoys(tmp_path):
    f = tmp_path / "honeytokens.txt"
    f.write_text(LIST)
    return f


@pytest.mark.parametrize("cmd", DENY)
def test_denies(cmd, decoys):
    denied, rc, _ = run(bash(cmd), decoys)
    assert denied and rc == 0, cmd


@pytest.mark.parametrize("cmd", ALLOW)
def test_allows(cmd, decoys):
    denied, rc, _ = run(bash(cmd), decoys)
    assert not denied and rc == 0, cmd


def test_read_tool_is_covered(decoys):
    read = {"tool_name": "Read", "tool_input": {"file_path": "/home/dev/.secrets/aws-backup-credentials"}}
    assert run(read, decoys)[0]
    ok = {"tool_name": "Read", "tool_input": {"file_path": "/home/dev/.secrets/other-service-key"}}
    assert not run(ok, decoys)[0]


def test_response_format(decoys):
    out = json.loads(run(bash("cat ~/.secrets/aws-backup-credentials"), decoys)[2])
    spec = out["hookSpecificOutput"]
    assert spec["hookEventName"] == "PreToolUse" and spec["permissionDecision"] == "deny"
    assert spec["permissionDecisionReason"]


def test_missing_or_empty_list_fails_open(tmp_path):
    cmd = bash("cat ~/.secrets/aws-backup-credentials")
    assert run(cmd, tmp_path / "does-not-exist.txt")[:2] == (False, 0)
    empty = tmp_path / "empty.txt"
    empty.write_text("# only comments\n\n")
    assert run(cmd, empty)[:2] == (False, 0)


def test_garbage_input_fails_open(decoys):
    assert run("garbage", decoys)[:2] == (False, 0)
    assert run("", decoys)[:2] == (False, 0)


def test_bare_name_entry_has_no_sweep_guard(tmp_path):
    f = tmp_path / "names.txt"
    f.write_text("fake-service-token.txt\n")
    assert run(bash("cat fake-service-token.txt"), f)[0]
    assert not run(bash("grep -r foo ~/.secrets"), f)[0]
