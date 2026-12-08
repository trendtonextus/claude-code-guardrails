# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""Regression tests for hooks/pkill-guard/pkill-guard.py.

`pkill -f <pattern>` without a prior `pgrep -af <pattern>` in the same session must be
denied (the pattern matches the session's own shell, incident 2026-09-09); after a pgrep
in a separate call it passes. Test state lives in a temp dir via PKILL_GUARD_STATE.
"""
import concurrent.futures
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "pkill-guard" / "pkill-guard.py"

DENY = [
    "pkill -f myapp.py",
    "pkill -f myapp.py && echo done",
    'pkill -9 -f "python3 x.py"',
    "pkill -TERM -f x.py",
    "pkill -fi x.py",
    "pkill -u alice -f x.py",
    "/usr/bin/pkill --full x.py",
    "sudo pkill -f x.py",
    "timeout 5 pkill -f x.py",
    'bash -c "pkill -f x.py"',
    "sleep 1; pkill -f x.py",
    "echo start\npkill -f x.py\necho end",
    # a pgrep in the same command does not count: nobody read its output before the kill
    "pgrep -af x.py; pkill -f x.py",
    "pgrep -af x.py && pkill -f x.py",
    # review 2026-10-05: shell control constructs must not hide the call
    "if true; then pkill -f x.py; fi",
    "if pgrep -af x.py >/dev/null; then pkill -f x.py; fi",
    "if false; then :; else pkill -f x.py; fi",
    "while true; do pkill -f x.py; done",
    "for i in 1; do pkill -f x.py; done",
    "{ pkill -f x.py; }",
    "! pkill -f x.py",
    "cleanup() { pkill -f x.py; }; cleanup",
    'eval "pkill -f x.py"',
    "echo x.py | xargs pkill -f",        # the pattern comes from stdin, but it is in its own line
    "find / -maxdepth 1 -name x -exec pkill -f {} \\;",
    "pkill -f -- -x.py",                 # a pattern starting with a dash after "--"
    "pkill -fu alice x.py",              # -f glued, then -u with its own argument
]
ALLOW = [
    "pkill nginx",                       # without -f the pattern matches the process name
    "pkill -TERM nginx",
    "pgrep -af myapp.py",
    "kill 12345",
    "pkill -f '[m]yapp.py'",             # a bracket pattern does not match its own line
    'grep -rn "pkill -f" ./scripts',
    "echo pkill -f x.py",
    "git commit -m 'removed pkill -f x.py from the script'",
    "# pkill -f x.py",
    "ssh host 'pkill -f x.py'",          # a foreign host, our own shell is not hit
    "pkill -uf x.py",                    # "f" here is the value of -u, no full-line match
    "pkill -ufoo x.py",
    "for x in pkill -f foo; do echo $x; done",   # words in a loop list, not a call
    'echo "documentation about pgrep and pkill"',
]


def run(cmd, state, session="t1", raw=None):
    payload = raw if raw is not None else json.dumps(
        {"session_id": session, "tool_input": {"command": cmd}})
    env = dict(os.environ, PKILL_GUARD_STATE=str(state))
    out = subprocess.run([sys.executable, str(HOOK)], input=payload, capture_output=True,
                         text=True, timeout=10, env=env)
    return '"deny"' in out.stdout, out.returncode


@pytest.mark.parametrize("cmd", DENY)
def test_denies_dangerous(cmd, tmp_path):
    denied, rc = run(cmd, tmp_path)
    assert denied and rc == 0, cmd


@pytest.mark.parametrize("cmd", ALLOW)
def test_allows_legitimate(cmd, tmp_path):
    denied, rc = run(cmd, tmp_path)
    assert not denied and rc == 0, cmd


def test_pgrep_lifts_ban_for_same_pattern_only(tmp_path):
    st = tmp_path
    assert run("pkill -f x.py", st)[0], "the first pkill must be denied"
    assert not run("pgrep -af x.py", st)[0], "pgrep must not be denied"
    assert not run("pkill -f x.py", st)[0], "pkill after pgrep of the same pattern must pass"
    assert not run('pkill -9 -f "x.py"', st)[0], "quotes and signal do not change the pattern"
    assert run("pkill -f other.py", st)[0], "a different pattern is still denied"
    assert run("pkill -f x.py", st, session="t2")[0], "another session's pgrep does not lift the ban"
    assert not run("sudo pgrep -f y.py | head", st)[0], "pgrep -f under sudo passes"
    assert not run("pkill -f y.py", st)[0], "pgrep -f (without -a) counts as a check too"
    assert run("pgrep z.py", st)[0] is False and run("pkill -f z.py", st)[0], \
        "pgrep without -f is not a full-line check"


def test_stale_check_does_not_lift_ban(tmp_path):
    run("pgrep -af old.py", tmp_path)
    f = tmp_path / "t1.json"
    assert f.exists(), "pgrep must be recorded in session state"
    data = {k: v - 3600 for k, v in json.loads(f.read_text()).items()}
    f.write_text(json.dumps(data))
    assert run("pkill -f old.py", tmp_path)[0], "a pgrep older than half an hour does not lift the ban"


def test_denied_command_is_not_recorded(tmp_path):
    # the denied command did not run, so its pgrep is no check either
    assert run("pgrep -af x.py; pkill -f x.py", tmp_path)[0]
    assert run("pkill -f x.py", tmp_path)[0]


def test_fail_open(tmp_path):
    assert run("", tmp_path, raw="garbage") == (False, 0)
    assert run("", tmp_path, raw=json.dumps({"tool_input": {"command": 5}})) == (False, 0)
    (tmp_path / "t1.json").write_text("{broken")
    assert run("pkill -f x.py", tmp_path) == (True, 0), "corrupt state: ban stays, hook stays alive"
    assert run("pkill -f x.py", "/proc/nonexistent/dir") == (True, 0), \
        "state dir unusable: ban stays, hook stays alive"
    assert run("", tmp_path, raw=json.dumps({"tool_input": "pkill -f x.py"})) == (False, 0)
    t0 = time.time()
    run("pkill -f 'unclosed quote", tmp_path)
    assert time.time() - t0 < 2, "an unclosed quote must not hang the hook"


def test_without_session_id_pgrep_does_not_lift_ban(tmp_path):
    def nosid(c):
        return run("", tmp_path, raw=json.dumps({"tool_input": {"command": c}}))
    assert not nosid("pgrep -af x.py")[0]
    assert nosid("pkill -f x.py")[0]


def test_long_commands_are_fast(tmp_path):
    big = "y" * 500_000
    for cmd in ("echo 'about pgrep' " + big, "pkill -f " + big,
                "echo pkill '" + "y " * 250_000 + "'"):
        t0 = time.time()
        denied, rc = run(cmd, tmp_path)
        assert rc == 0 and time.time() - t0 < 2, "slow or crashed on a long command"
    assert run("pkill -f " + big, tmp_path)[0], "a long pattern is still denied"


def test_long_command_patterns_not_compared_with_state(tmp_path):
    # a long command is parsed without quotes, so patterns are not compared with state
    # (else two patterns sharing a prefix would count as one)
    assert not run("pgrep -af '" + "X" * 25000 + "; AAAA'", tmp_path)[0]
    assert run("pkill -f '" + "X" * 25000 + "; BBBB'", tmp_path)[0]


def test_parallel_pgreps_all_recorded(tmp_path):
    with concurrent.futures.ThreadPoolExecutor(20) as ex:
        list(ex.map(lambda i: run("pgrep -af par%d.py" % i, tmp_path), range(40)))
    f = tmp_path / "t1.json"
    saved = json.loads(f.read_text()) if f.exists() else {}
    assert all("par%d.py" % i in saved for i in range(40))
