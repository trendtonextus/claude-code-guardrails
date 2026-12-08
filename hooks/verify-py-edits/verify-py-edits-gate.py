#!/usr/bin/env python3
# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""
verify-py-edits-gate.py: Stop hook, blocks on unverified .py edits.

Pairs with track-py-verification.py (PostToolUse). If this session edited .py files that
were never referenced afterward in a Bash command (the cheap proxy for "actually ran or
tested it", not just wrote it), block Stop and name them. The gate resolves itself: verify
for real, or run one command that at least names the file and says why not (e.g. a
cosmetic-only change), and either clears the gate. Contract: exit 2 with instructions on
stderr.

Fail-open by construction: missing/corrupt state, missing session_id, any exception ->
exit 0. A bug in a Stop hook that cannot recover is the one failure mode worse than the
gate not firing at all: never let "catch unverified work" become "can't end any session".

State dir: $CC_VERIFY_STATE_DIR (default /tmp/cc-verify), shared with the tracker.

Kill switch if this ever misfires: remove the "Stop" hook entry pointing at this script
from your Claude Code settings.json, or `rm -rf` the state dir to clear all pending state.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

STATE_DIR = Path(os.environ.get("CC_VERIFY_STATE_DIR") or "/tmp/cc-verify")


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        session_id = payload.get("session_id") or ""
        if not session_id:
            return 0

        f = STATE_DIR / f"{session_id}.json"
        if not f.exists():
            return 0
        state = json.loads(f.read_text())

        edited = state.get("edited") or []
        verified = set(state.get("verified") or [])
        unverified = [s for s in edited if s not in verified]
        if not unverified:
            return 0

        names = ", ".join(sorted(unverified))
        sys.stderr.write(
            f"BLOCKING STOP: {len(unverified)} .py file(s) were edited in this session "
            f"with no trace of verification (no Bash command mentioned them): {names}\n\n"
            f"Before stopping, either actually run/test the file(s), or explain in one "
            f"command why that is not needed (e.g. python3 -c \"print('skip: cosmetic')\"; "
            f"mention the file name in the command itself so the gate clears). Do not "
            f"guess that it \"probably works\".\n"
        )
        return 2
    except Exception:
        return 0  # never let a bug here block a session permanently


if __name__ == "__main__":
    sys.exit(main())
