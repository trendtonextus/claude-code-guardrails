#!/usr/bin/env python3
# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""
track-py-verification.py: silent tracker feeding verify-py-edits-gate.py.

PostToolUse hook, registered on matchers covering Write, Edit, MultiEdit and Bash; it
dispatches on tool_name from the payload. Records which .py files were edited this session
and which have since appeared (by basename without extension) in a Bash command, a cheap,
generous proxy for "this was actually run/tested", not just written. Always exits 0: this
hook only writes state, the Stop hook (verify-py-edits-gate.py) is what enforces it. A bug
here must never itself block a session; that is the one failure mode worse than the gate
not firing at all.

State: $CC_VERIFY_STATE_DIR/<session_id>.json (default /tmp/cc-verify). Cleared implicitly
on reboot; no cleanup needed (tiny per-session files).

Scope: /tmp/** is excluded from tracking. That is where scratch and throwaway edits live,
and "verify this" friction on deliberately disposable files would be pure noise.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

STATE_DIR = Path(os.environ.get("CC_VERIFY_STATE_DIR") or "/tmp/cc-verify")


def _load(session_id: str) -> dict:
    f = STATE_DIR / f"{session_id}.json"
    if not f.exists():
        return {"edited": [], "verified": []}
    try:
        return json.loads(f.read_text())
    except (json.JSONDecodeError, OSError):
        return {"edited": [], "verified": []}


def _save(session_id: str, state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    (STATE_DIR / f"{session_id}.json").write_text(json.dumps(state))


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        return 0

    session_id = payload.get("session_id") or ""
    if not session_id:
        return 0

    try:
        tool_name = payload.get("tool_name") or ""
        tool_input = payload.get("tool_input") or {}
        state = _load(session_id)
        changed = False

        if tool_name in ("Write", "Edit", "MultiEdit"):
            path = tool_input.get("file_path") or ""
            if path.endswith(".py") and not path.startswith("/tmp/"):
                stem = Path(path).stem
                if stem not in state["edited"]:
                    state["edited"].append(stem)
                    changed = True

        elif tool_name == "Bash":
            command = tool_input.get("command") or ""
            for stem in state["edited"]:
                if stem not in state["verified"] and stem in command:
                    state["verified"].append(stem)
                    changed = True

        if changed:
            _save(session_id, state)
    except Exception:
        pass  # tracking must never break the session

    return 0


if __name__ == "__main__":
    sys.exit(main())
