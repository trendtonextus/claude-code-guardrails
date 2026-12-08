#!/usr/bin/env python3
# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""PreToolUse guard (matcher Bash|Read): refuse any call that names a honeytoken decoy,
or that sweeps the whole directory a decoy sits in.

Why a hook and not only permissions.deny: deny rules cover the Read tool by path, but a
decoy is just as readable via `cat`/`head`/`python3 -c open(...)`, and a Bash rule can only
prefix-match one command form. Substring-matching the whole tool_input payload covers every
reader.

2026-08-02: an agent session opened a decoy credential file and the inotify watcher
alerted only AFTER the read, which is too late. This blocks before the syscall.

2026-08-06: the third trigger in a week showed a second hole. Name matching catches only
someone who names the decoy. But `grep -rilE '...' ~/.secrets/` does not name it: it opens
EVERY file in the directory, and the decoy fires silently (a credentials search by our own
agent). A decoy that your own tooling sets off loses its value: a real intruder drowns in
the noise of your own false alarms. So there is a second layer, a recursive sweep of a
directory that holds decoys. A targeted read of one specific file (`cat ~/.secrets/other`)
is deliberately NOT blocked: that is legitimate work, and it is exactly what distinguishes
an addressee from someone vacuuming up the directory.

Config: the decoy list is a text file, one path per line, `#` comments. Location:
$HONEYTOKEN_LIST, default ~/.config/claude-guardrails/honeytokens.txt. Each line is
substring-matched against the raw tool_input after stripping a leading `~/`, `$HOME/`,
`${HOME}/` or the expanded home directory, so one line matches the tilde form, the $HOME
form and the absolute form. A line without a slash is a bare name and matches anywhere. A
line with a slash also matches by its file name alone when that name is compound (contains
-, _ or .), which catches `cd <dir> && cat <name>`; so give decoys distinctive compound names.
The directory part of every line with a slash defines a "decoy directory" for layer 2.

Layer 2 denies only when BOTH hold: the tool reads in bulk (grep -r, rg, tar, ls -R, cp -r,
rsync, os.walk, rglob, iglob, listdir, scandir, -exec grep, -exec cat, or a `<decoy dir>/*`
glob) AND the payload mentions a decoy directory. Command tokens are anchored on a
word boundary (`[^a-zA-Z]rg `, not `rg `): unanchored, `rg ` matches inside "org " and
`tar ` inside "start ", and the first revision of this hook rejected harmless commands
that way.

DELIBERATELY NOT COVERED: a sweep of a bare parent such as the whole home directory
(`grep -r ... ~`). Such a rule was written and withdrawn within the same hour: the home
path appears as a prefix in every second command, and the rule rejected routine
`cd ~ && grep -rn ... scripts/`. A guard that cuts ordinary work ends up disabled
altogether, which is worse than a narrow guard. The residual gap is closed by the watcher
(inotify + auditd): it fires after the fact, but the signal is not lost.

Fail-open: a missing or empty list, an unreadable file, any exception -> exit 0. A bug
here must not wedge every Bash call.
"""
import json
import os
import re
import sys

DEFAULT_LIST = "~/.config/claude-guardrails/honeytokens.txt"

# Bulk-reading commands anchored on a word boundary (start of payload or a non-letter before).
SWEEP_ANCHORED = re.compile(r"(?:^|[^a-zA-Z])(?:grep -r|grep -R|rg |tar |ls -R)")
# Anchored on a boundary, but never at the very start of the payload.
SWEEP_MID = re.compile(r"[^a-zA-Z](?:cp -r|rsync)")
SWEEP_PLAIN = ("os.walk", "rglob", "iglob", "listdir", "scandir", "-exec grep", "-exec cat")


def home_prefixes():
    home = os.path.expanduser("~").rstrip("/")
    prefixes = ["~/", "$HOME/", "${HOME}/"]
    if home:
        prefixes.append(home + "/")
    return prefixes


def load_entries():
    """Decoy entries with the home prefix stripped. Empty list if missing or unreadable."""
    path = os.path.expandvars(os.path.expanduser(os.environ.get("HONEYTOKEN_LIST") or DEFAULT_LIST))
    try:
        with open(path, encoding="utf-8-sig") as f:   # -sig: a BOM must not break line 1
            lines = f.read().splitlines()
    except Exception:
        return []
    out = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for prefix in home_prefixes():
            if line.startswith(prefix):
                line = line[len(prefix):]
                break
        line = line.rstrip("/")
        if line and line not in ("~", "$HOME", "${HOME}"):
            out.append(line)
    return out


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": "deny",
                                             "permissionDecisionReason": reason}},
                     ensure_ascii=False))


def main() -> int:
    try:
        # bytes + replace: a stray invalid byte must not turn the whole check into fail-open
        payload = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        entries = load_entries()
        if not entries:
            return 0

        # Layer 1: a decoy is named explicitly. A path line also matches by its file name
        # alone, so `cd <decoy dir> && cat <name>` and copies elsewhere are caught too
        # (review 2026-12-07). Only compound names (with -, _ or .) are matched that way: a
        # generic name such as `credentials` would block every command that mentions it.
        names = [os.path.basename(e) for e in entries if "/" in e]
        names = [n for n in names if re.search(r"[-_.]", n.lstrip("."))]
        if any(e in payload for e in entries + names):
            deny("Honeytoken decoy: reading is forbidden. This file is a decoy (it holds no "
                 "real secrets); reading it raises a security alert. If you need to know "
                 "why it fired, check the honeytoken watcher's log.")
            return 0

        # Layer 2: the directory holding a decoy is read as a whole. Deny requires both axes
        # at once: the tool reads content in bulk AND the target includes a decoy directory.
        # One axis is not enough: `grep -r` over a source tree is legitimate, and so is
        # `cat` of a single file next to a decoy.
        decoy_dirs = []
        for e in entries:
            if "/" in e:
                d = os.path.dirname(e)
                if d and d not in decoy_dirs:
                    decoy_dirs.append(d)
        if not decoy_dirs:
            return 0

        sweep = (SWEEP_ANCHORED.search(payload) or SWEEP_MID.search(payload)
                 or any(t in payload for t in SWEEP_PLAIN)
                 or any(d + "/*" in payload for d in decoy_dirs))
        if sweep and any(d in payload for d in decoy_dirs):
            deny("A directory that holds a honeytoken decoy is being read in bulk. That opens "
                 "the decoy and raises a false security alert (this happened 2026-08-05). "
                 "Read the file you need by its exact name; if you need a recursive search, "
                 "narrow the target to a specific subdirectory.")
    except Exception:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
