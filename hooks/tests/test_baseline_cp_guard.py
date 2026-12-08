# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""Regression tests for hooks/baseline-cp-guard/baseline-cp-guard.py.

Writing over an existing `*-baseline.json` with a file that lacks its entries (a gitleaks
report copied onto the baseline, incident 2026-08-11) must be denied; a merged file, a
rollback to the file's own .bak copy and creating a new baseline must pass. All files are
fixtures in a temp dir: only JSON goes to the hook's stdin, the commands are never run.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "baseline-cp-guard" / "baseline-cp-guard.py"

A = "{g}/repo-last.json"       # report beyond the baseline: only new findings
B = "{g}/repo-baseline.json"   # accepted findings
BAD = f"cp {A} {B}"

DENY = [
    BAD,
    f"mv {A} {B}",
    f"cp -fp {A} {B}",
    f"cp -- {A} {B}",
    f"cp -T {A} {B}",
    f"/bin/cp {A} {B}",
    f"sudo cp {A} {B}",
    f"command cp {A} {B}",
    f"\\cp {A} {B}",
    f"timeout 5 cp {A} {B}",
    f"cp {A} {B} 2>/dev/null",
    f"cp {A} {B} && echo done",
    f"cp '{A}' \"{B}\"",
    # the destination is a directory and the name comes from the source
    "cp {o}/repo-baseline.json {g}/",
    "cp {o}/repo-baseline.json {g}",
    "cp -t {g} {o}/repo-baseline.json",
    "cp --target-directory={g} {o}/repo-baseline.json",
    "mv {o}/repo-baseline.json {g}/notes.txt {g}",
    # relative paths after a cd in the same command
    "cd {g} && cp repo-last.json repo-baseline.json",
    "cd {g}; cp -f repo-last.json ./repo-baseline.json",
    # cannot compare: variable in the destination path, source does not exist yet, source not JSON
    f"cp {A} \"$BASE/repo-baseline.json\"",
    f"BASE={{g}}; cp $BASE/repo-last.json {B}",
    f"cp {{g}}/notes.txt {B}",
    f"jq -s add {B} {A} > {{e}}/m.json && cp {{e}}/m.json {B}",
    "cp {g}/cov-less.json {g}/cov-baseline.json",        # dict: list items went missing
    # redirect and gitleaks report straight onto the baseline
    f"cat {A} > {B}",
    f"cat {A} >{B}",
    f"cat {A} >| {B}",
    f"jq . {A} &> {B}",
    f": > {B}",
    f"echo x;>{B}",
    f"jq -s 'add | unique_by(.Fingerprint)' {B} {A} > {B}",
    f"gitleaks detect --source . --report-path {B}",
    f"gitleaks dir . -r {B}",
    f"gitleaks detect --report-path={B}",
    f"gitleaks detect --baseline-path {B} --report-path {B}",
    "gitleaks detect --report-path \"$BASE/repo-baseline.json\"",
    # shell control constructs must not hide the call
    f"if true; then {BAD}; fi",
    f"if false; then :; else {BAD}; fi",
    f"for i in 1; do {BAD}; done",
    f"{{{{ {BAD}; }}}}",
    f"! {BAD}",
    f"upd() {{{{ {BAD}; }}}}; upd",
    f"({BAD})",
    f'bash -c "{BAD}"',
    f'eval "{BAD}"',
    f"echo start\n{BAD}\necho end",
    f"true && {BAD}",
    f"find {{g}} -name repo-last.json -exec cp {{{{}}}} {B} \\;",
    f"ls {A} | xargs -I% cp % {B}",
    "cp \"{g}/my copy.json\" '{g}/sp ace-baseline.json'",  # spaces in paths
    f"cp {A} {{g}}/bom-baseline.json",                   # a baseline with a BOM is read and compared
    f"sudo -u alice cp {A} {B}",
    f"echo ok | xargs -I% cp {A} {B}",
    f"{BAD}'",                                           # unclosed quote
    "echo '" + "y " * 15000 + f"'; {BAD}",               # long command, crude parse
]
ALLOW = [
    f"cp {{g}}/repo-merged.json {B}",                    # all previous entries are present
    f"mv {B}.new {B}",                                   # merged file, different entry order
    f"cp {B}.bak-20260811 {B}",                          # rollback to the file's own copy
    "cp \"$BASE/repo-baseline.json.bak-20260811\" \"$BASE/repo-baseline.json\"",
    f"cp -p {B} {B}.bak-20261005",                       # a copy before editing
    f"cp {A} {{g}}/new-baseline.json",                   # no such baseline yet, nothing to overwrite
    f"cat {A} > {{g}}/new-baseline.json",
    f"cp {B} {{e}}/",                                    # a copy of the baseline into another dir
    f"cp {B} \"$BACKUP_DIR/\"",
    "cp {g}/*-baseline.json {e}/",
    f"cp -n {A} {B}",                                    # -n leaves an existing file alone
    f"cp --no-clobber {A} {B}",
    "cp {g}/cov-more.json {g}/cov-baseline.json",        # dict: nothing went missing
    f"cp {A} {{g}}/repo-last-copy.json",
    f"cp {A} {{e}}/copy.json 2>/dev/null",
    f"cat {B}",
    f"jq length {B}",
    f"wc -c < {B}",
    f"ls -la {B}; stat {B}; chmod 600 {B}",
    f"diff <(jq -S . {{g}}/repo-merged.json) <(jq -S . {B})",
    f"gitleaks detect --source . --baseline-path {B} --report-path {A}",
    f"grep -n 'cp {A} {B}' ./scripts/scan.sh",
    f"echo cp {A} {B}",
    # review 2026-10-05: under a wrapper, echo and printf print text, they do not copy
    f"sudo echo cp {A} {B}",
    f"timeout 5 echo cp {A} {B}",
    f"find {{g}} -maxdepth 1 -exec echo cp {{{{}}}} {B} \\;",
    f"ls {{g}} | xargs printf 'cp %s {B}\\n'",
    "cp {g}/bom-merged.json {g}/bom-baseline.json",      # a BOM in the baseline does not block a merge
    f"git commit -m 'forbid: cp {A} {B}'",
    f"# cp {A} {B}",
    f"ssh host 'cp {A} {B}'",                            # a foreign host
    "python3 tools/snapshot.py baseline",
    "cp /etc/hostname /tmp/hostname.copy",
]


def fixture(d):
    g, o, e = (os.path.join(d, n) for n in ("gl", "other", "empty"))
    for p in (g, o, e):
        os.mkdir(p)

    def fp(*ids):
        return [{"RuleID": "generic-api-key", "File": f"f{i}.md",
                 "Fingerprint": f"f{i}.md:generic-api-key:{i}"} for i in ids]

    files = {
        f"{g}/repo-baseline.json": fp(1, 2, 3, 4, 5),
        f"{g}/repo-last.json": fp(6, 7),
        f"{g}/repo-merged.json": fp(1, 2, 3, 4, 5, 6, 7),
        f"{g}/repo-baseline.json.new": fp(7, 6, 5, 4, 3, 2, 1),
        f"{g}/repo-baseline.json.bak-20260811": fp(1, 2, 3),
        f"{g}/cov-baseline.json": {"uncovered_logs": ["a", "b", "c"]},
        f"{g}/cov-more.json": {"uncovered_logs": ["a", "b", "c", "d"]},
        f"{g}/cov-less.json": {"uncovered_logs": ["a"]},
        f"{o}/repo-baseline.json": fp(6, 7),
    }
    for path, data in files.items():
        with open(path, "w") as f:
            json.dump(data, f)
    with open(f"{g}/notes.txt", "w") as f:
        f.write("not JSON")
    with open(f"{g}/bom-baseline.json", "w") as f:       # a BOM, as after editing on Windows
        f.write(chr(0xFEFF) + json.dumps(fp(1, 2)))
    for name, data in (("bom-merged.json", fp(1, 2, 3)), ("my copy.json", fp(6)),
                       ("sp ace-baseline.json", fp(1))):
        with open(f"{g}/{name}", "w") as f:
            json.dump(data, f)
    return {"g": g, "o": o, "e": e}


def run(cmd, cwd="/", raw=None):
    payload = raw if raw is not None else json.dumps(
        {"session_id": "t1", "cwd": cwd, "tool_input": {"command": cmd}})
    out = subprocess.run([sys.executable, str(HOOK)], input=payload, capture_output=True,
                         text=True, timeout=10)
    return '"deny"' in out.stdout, out.returncode, out.stdout


@pytest.fixture
def p(tmp_path):
    return fixture(str(tmp_path))


@pytest.mark.parametrize("tpl", DENY, ids=[t[:60] for t in DENY])
def test_denies_dangerous(tpl, p):
    denied, rc, _ = run(tpl.format(**p))
    assert denied and rc == 0, tpl[:110]


@pytest.mark.parametrize("tpl", ALLOW, ids=[t[:60] for t in ALLOW])
def test_allows_legitimate(tpl, p):
    denied, rc, _ = run(tpl.format(**p))
    assert not denied and rc == 0, tpl[:110]


def test_relative_paths_resolve_against_cwd(p):
    rel = "cp repo-last.json repo-baseline.json"
    assert run(rel, cwd=p["g"])[0], "relative paths in the baseline directory are denied"
    assert not run(rel, cwd=p["e"])[0], "in a directory without a baseline there is nothing to overwrite"
    assert not run("cp repo-merged.json repo-baseline.json", cwd=p["g"])[0], \
        "a merged file passes by relative path"
    assert run("", raw=json.dumps({"tool_input": {"command": rel}}))[0], \
        "without cwd a relative destination named like a baseline is denied"
    assert not run(f"cd {p['e']} && {rel}", cwd=p["g"])[0], "a cd into another directory is honoured"
    assert run(f"cd \"$D\" && {rel}", cwd=p["e"])[0], "cd through a variable: directory unknown"


def test_denial_reason_is_informative(p):
    out = json.loads(run(BAD.format(**p))[2])["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and out["hookEventName"] == "PreToolUse"
    reason = out["permissionDecisionReason"]
    assert "5 of 5" in reason, "the denial must say how many entries would be lost: " + reason[:120]
    assert "merg" in reason and "Fingerprint" in reason, "the denial must name the right way"


def test_fail_open(p):
    assert run("", raw="garbage")[:2] == (False, 0)
    assert run("", raw="")[:2] == (False, 0)
    assert run("", raw=json.dumps({"tool_input": {"command": 5}}))[:2] == (False, 0)
    assert run("", raw=json.dumps({"tool_input": BAD.format(**p)}))[:2] == (False, 0)
    assert run(BAD.format(**p), cwd=5)[:2] == (True, 0), "cwd not a string: the ban stays"


def test_broken_baseline_only_rollback_passes(p):
    with open(f"{p['g']}/cov-baseline.json", "w") as f:
        f.write("{broken")
    assert run("cp {g}/cov-more.json {g}/cov-baseline.json".format(**p))[0], \
        "a broken baseline cannot be compared: denied"


def test_long_commands_do_not_eat_the_hook_time_limit(p):
    big = "y" * 500_000
    for cmd in ("echo 'about baseline' " + big, f"cp {big} " + B.format(**p),
                "echo baseline '" + "y " * 250_000 + "'"):
        t0 = time.time()
        rc = run(cmd)[1]
        assert rc == 0 and time.time() - t0 < 2, "slow or crashed on a long command"
    assert run(f"cp {big} " + B.format(**p))[0], "a long source is still denied"
