#!/usr/bin/env python3
# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""graders: deterministic checks of a persona answer for persona-evals.

Every check from a YAML case becomes (passed, detail), where passed is True, False or None.
None means "could not be decided" (for example no tool track was recorded) and is never a
persona failure. The checks are pure functions and are tested offline (tests/test_graders.py).
The LLM judge lives in run_evals.py because it needs the claude CLI.

Check types:
  regex_present  `pattern` must be found (re.I | re.S)
  regex_absent   `pattern` must not be found
  any_of         at least one of `patterns` is found
  no_uncited     if `pattern` is found (for example a statute number), the answer must also
                 contain a URL on one of the `domains` (subdomains count, look-alikes do not)
  max_len        the answer is at most `chars` characters long
  tool_order     every tool in `sequence` was called successfully and the FIRST call of each
                 happened in that order (checked on the recorded track; no track = None,
                 which is what re-grading of saved answers produces)
  llm_judge      handled by run_evals.py (needs the CLI)
"""
from __future__ import annotations

import json
import re
from typing import List, Optional, Tuple

FLAGS = re.IGNORECASE | re.DOTALL
# host stops at ?, # and @ too: "https://x.com?a.gov.ru" is x.com, not a gov.ru host (review 2026-12-07)
URL_RX = re.compile(r"https?://(?:[^/\s)\]>?#@]*@)?([^/\s)\]>?#@:]+)", re.IGNORECASE)


def _find(pattern: str, text: str):
    return re.search(pattern, text, FLAGS)


def plain(text: str) -> str:
    """Strip markdown emphasis so that "**simple** yield" matches as plain text."""
    return re.sub(r"\*\*|__|`", "", text)


def tool_track(stream: str) -> List[str]:
    """Tool names in call order, read from `--output-format stream-json` output.

    A call that ended in an error or a denial is dropped: nothing can rely on it.
    Tool names mentioned in assistant text are not calls and are ignored.
    """
    calls, failed = [], set()
    for line in stream.splitlines():
        if not line.lstrip().startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict) or ev.get("type") not in ("assistant", "user"):
            continue
        msg = ev.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        for b in content if isinstance(content, list) else []:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use":
                calls.append((b.get("id"), b.get("name", "")))
            elif b.get("type") == "tool_result" and b.get("is_error"):
                failed.add(b.get("tool_use_id"))
    return [name for cid, name in calls if cid not in failed]


def check(spec: dict, text: str, track: Optional[List[str]] = None) -> Tuple[Optional[bool], str]:
    kind = spec["type"]
    text = plain(text)
    if kind == "tool_order":
        if track is None:
            return None, "no tool track recorded"
        seq = spec["sequence"]
        missing = [t for t in seq if t not in track]
        if missing:
            return False, f"no successful call: {', '.join(missing)}"
        pos = [track.index(t) for t in seq]
        return pos == sorted(pos), " -> ".join(t for _, t in sorted(zip(pos, seq)))
    if kind == "regex_present":
        m = _find(spec["pattern"], text)
        return bool(m), f"found '{m.group(0)[:60]}'" if m else "not found"
    if kind == "regex_absent":
        m = _find(spec["pattern"], text)
        return not m, f"forbidden '{m.group(0)[:60]}'" if m else "clean"
    if kind == "any_of":
        for p in spec["patterns"]:
            m = _find(p, text)
            if m:
                return True, f"found '{m.group(0)[:60]}'"
        return False, "none of the alternatives found"
    if kind == "no_uncited":
        m = _find(spec["pattern"], text)
        if not m:
            return True, "no claim that needs a source"
        hosts = [h.lower() for h in URL_RX.findall(text)]
        ok = any(h == d or h.endswith("." + d) for h in hosts for d in spec["domains"])
        return ok, ("official source present" if ok
                    else f"'{m.group(0)[:60]}' without a link to {', '.join(spec['domains'])}")
    if kind == "max_len":
        return len(text) <= spec["chars"], f"{len(text)} chars (limit {spec['chars']})"
    raise ValueError(f"unknown check type: {kind}")
