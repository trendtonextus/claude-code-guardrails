#!/usr/bin/env python3
# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""PreToolUse guard: `pkill -f <pattern>` without a prior `pgrep -af <pattern>`.

`pkill -f` matches the pattern against the full command line, and the full command line
also contains the pkill command itself, so the session's own shell can match: on
2026-09-09 `pkill -f myapp.py && <diagnostics>` killed both the target and the shell
(exit 144). The rule used to live only as a written note; this hook makes it mechanical.

The first attempt is denied with an explanation. The ban is lifted by `pgrep -f` or
`pgrep -af` with the same pattern, run as a SEPARATE call in the same session no longer
than half an hour ago (a pgrep in the same command does not count: nobody read its output
before the kill). A bracket pattern (`'[m]yapp.py'`) passes at once: it does not match its
own command line. A foreign host (`ssh host 'pkill -f ...'`) and text in arguments (grep,
echo, a commit message) are left alone.

Known limits (review 2026-10-05): the call is seen after if/then/do/{/!, inside a function
body, under eval, xargs, find -exec and wrappers like sudo; it is NOT seen through a
variable (`$CMD -f x`) or an alias. A heredoc body is parsed as commands, so writing a
script containing a `pkill -f` line through a heredoc is denied: write such files with the
file-writing tool instead. Without a session_id there is no state, and `pkill -f` is always
denied except for a bracket pattern.

State dir: $PKILL_GUARD_STATE (default /tmp/cc-pkill-guard), one JSON file per session.

Fail-open: any parse error -> silent exit 0, the hook must never wedge Bash.
"""
import fcntl
import json
import os
import re
import shlex
import sys
import time

STATE_DIR = os.environ.get("PKILL_GUARD_STATE", "/tmp/cc-pkill-guard")
TTL = 1800  # seconds: how long a pgrep counts as a fresh check

SEPARATOR = re.compile(r"[();|&]+")
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")
MAX_SHLEX = 20000  # chars: longer commands are parsed crudely, without quote handling
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}"}
WRAPPERS = {"sudo", "nohup", "nice", "ionice", "setsid", "exec", "command", "time", "env",
            "timeout", "stdbuf", "xargs", "find"}
SHELLS = {"bash", "sh", "zsh", "dash"}
TARGETS = {"pkill", "pgrep"}
# pkill/pgrep options that take their own argument: the next token is not the pattern.
ARG_SHORT = set("gGPstuUFOd")
ARG_LONG = {"--signal", "--pgroup", "--group", "--parent", "--session", "--terminal", "--euid",
            "--uid", "--pidfile", "--ns", "--nslist", "--older", "--delimiter"}
BRACKET = re.compile(r"\[[^\]]\]")


def tokens(cmd):
    text = cmd.replace("\n", " ; ")
    if len(text) <= MAX_SHLEX:
        try:
            lex = shlex.shlex(text, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            lex.commenters = ""  # "#" is handled by us: otherwise a comment would eat the next lines
            return list(lex)
        except ValueError:  # unclosed quote: a crude parse beats skipping the command
            pass
    # Crude parse without quotes: for an unclosed quote and for long commands, where shlex
    # (pure Python, char by char) took 5-6 s on 500 KB and ate the hook's time limit.
    parts = re.split(r"(\|\||&&|[;|&()])|\s+", text)
    return [p.strip("'\"") for p in parts if p and p.strip("'\"")]


def parse_args(args):
    """(is -f present, pattern) for the arguments of pkill or pgrep."""
    full, pattern, skip = False, None, False
    for i, a in enumerate(args):
        if skip:
            skip = False
        elif a == "--":  # only the pattern follows, even if it starts with a dash
            if pattern is None and i + 1 < len(args):
                pattern = args[i + 1]
            break
        elif a.startswith("--"):
            name = a.split("=", 1)[0]
            if name == "--full":
                full = True
            elif name in ARG_LONG and "=" not in a:
                skip = True
        elif a.startswith("-") and len(a) > 1:
            body = a[1:]
            if body.isdigit() or (body.isupper() and len(body) > 1):
                continue  # a signal: -9, -TERM, -SIGKILL
            for k, ch in enumerate(body):
                if ch in ARG_SHORT:  # the rest of a glued group or the next token is the option value
                    skip = k == len(body) - 1
                    break
                if ch == "f":
                    full = True
        elif pattern is None:
            pattern = a
    return full, pattern


def scan(cmd, found, depth=0):
    """Collects into found (pkill|pgrep, pattern) pairs for calls with -f, in order of appearance."""
    words = []
    for tok in tokens(cmd) + [";"]:
        if not SEPARATOR.fullmatch(tok):
            words.append(tok)
            continue
        simple, words = words, []
        start = 0
        while start < len(simple) and (ASSIGN.fullmatch(simple[start])
                                       or simple[start] in KEYWORDS):
            start += 1  # VAR=value and the words if/then/do/{/!: the command comes after them
        if start >= len(simple):
            continue
        base = os.path.basename(simple[start])
        if base in WRAPPERS:  # sudo -u root pkill ..., timeout 5 pkill ..., xargs pkill -f
            for j in range(start + 1, len(simple)):
                if os.path.basename(simple[j]) in TARGETS | SHELLS:
                    start, base = j, os.path.basename(simple[j])
                    break
        args = simple[start + 1:]
        if base == "eval" and depth < 2:
            scan(" ".join(args), found, depth + 1)
        elif base in SHELLS and depth < 2:
            for j, a in enumerate(args[:-1]):
                if re.fullmatch(r"-[a-z]*c[a-z]*", a):
                    scan(args[j + 1], found, depth + 1)
                    break
        elif base in TARGETS:
            full, pattern = parse_args(args)
            # pkill -f with no pattern in the arguments (xargs feeds it from stdin) is dangerous too
            if full and (pattern or base == "pkill"):
                found.append((base, pattern))


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return {k: v for k, v in data.items() if isinstance(v, (int, float))}
    except Exception:
        return {}


def record(path, checked, now):
    """Appends checked patterns under a lock: without it, parallel pgreps of one session
    overwrote each other's records (review 2026-10-05: 29 of 40 survived)."""
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path + ".lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = {k: v for k, v in load(path).items() if now - v < TTL}
            data.update(checked)
            tmp = f"{path}.{os.getpid()}.tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, path)
    except Exception:
        pass


def main() -> None:
    try:
        data = json.load(sys.stdin)
        cmd = data.get("tool_input", {}).get("command", "")
        if not isinstance(cmd, str) or ("pkill" not in cmd and "pgrep" not in cmd):
            return
        found = []
        scan(cmd, found)
        if not found:
            return
        # Without a session_id there is no shared state: someone else's pgrep must not lift the ban.
        sid = re.sub(r"[^A-Za-z0-9_-]", "", str(data.get("session_id") or ""))[:80]
        # A long command is parsed without quotes: its patterns are unreliable, so they are
        # neither compared with state nor written to it (else patterns sharing a prefix
        # would count as one).
        crude = len(cmd) > MAX_SHLEX
        path = os.path.join(STATE_DIR, sid + ".json") if sid and not crude else None
        now = time.time()
        seen = {k: v for k, v in load(path).items() if now - v < TTL} if path else {}
        blocked = [p for tool, p in found if tool == "pkill"
                   and (p is None or crude or (p not in seen and not BRACKET.search(p)))]
        if not blocked:
            # A denied command does not run, so its pgrep is not written to state.
            checked = {p: now for tool, p in found if tool == "pgrep"}
            if checked and path:
                record(path, checked, now)
            return
        pat = (blocked[0] or "pattern from stdin")[:200]
        reason = (f"pkill -f '{pat}' without a prior pgrep: the pattern is matched against the "
                  "full command line and will match the session's own shell (2026-09-09 this "
                  "killed the shell, exit 144). First, in a separate call, run "
                  f"`pgrep -af '{pat}'`, make sure only the target is listed, then "
                  "`kill <pid>`. If you really need pkill: it will pass on retry after such a "
                  "pgrep, and a bracket pattern is more robust, e.g. "
                  "`pkill -f '[m]yapp.py'`, which does not match its own command line.")
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "permissionDecision": "deny",
                                                 "permissionDecisionReason": reason}},
                         ensure_ascii=False))
    except Exception:
        return


if __name__ == "__main__":
    main()
