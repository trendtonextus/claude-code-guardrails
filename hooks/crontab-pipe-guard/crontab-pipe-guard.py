#!/usr/bin/env python3
# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""PreToolUse guard: refuse installing a crontab from stdin (`... | crontab -`) and `crontab -r`.

On 2026-07-31 `crontab -l | sed ... | crontab -` wiped a 136-line schedule: sed failed, an
empty stdout went down the pipe, and `crontab -` happily installed an empty crontab. The
rule used to live only as a written note; this hook makes it mechanical. The safe path is
untouched: snapshot to a file -> edit the COPY -> verify -> `crontab <file>`.

Fail-open: any parse error -> silent exit 0, the hook must never wedge Bash.
"""
import json
import re
import sys

# A crontab invocation (also via a path, sudo, bash -c "...") that installs from stdin:
# the argument "-", /dev/stdin, /dev/fd/0, process substitution <(...) or a "< file"
# redirect. Plus "crontab -r" (removes the whole schedule). Widened after review 2026-09-28.
_ARG_END = r"(?=[\s'\";&|)]|$)"
PIPE_INSTALL = re.compile(
    r"(?:^|[\s;&|('\"/])crontab\b[^;&|\n]*?"
    r"(?:\s-" + _ARG_END + r"|\s-r" + _ARG_END + r"|/dev/(?:stdin|fd/0)|<\(|\s<)")

REASON = ("Installing a crontab from stdin is forbidden: if anything in the pipeline fails, "
          "an empty schedule gets installed (2026-07-31 this wiped 136 lines). Go through "
          "a file: crontab -l > ~/crontab-snapshots/<snapshot>.txt; edit a COPY; check "
          "test -s and the line count; crontab <copy>; diff the snapshot against crontab -l.")


def main() -> None:
    try:
        cmd = json.load(sys.stdin).get("tool_input", {}).get("command", "")
    except Exception:
        return
    if isinstance(cmd, str) and PIPE_INSTALL.search(cmd):
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "permissionDecision": "deny",
                                                 "permissionDecisionReason": REASON}},
                         ensure_ascii=False))


if __name__ == "__main__":
    main()
