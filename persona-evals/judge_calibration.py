#!/usr/bin/env python3
# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""judge_calibration: compare human labels with the checks of persona-evals.

Method (Hamel Husain, https://hamel.dev): a human labels saved persona answers right or
wrong, and the case criteria and the judge are calibrated against those labels. This script
reads a labels table (<data_dir>/labels/<date>-labels.md, see labels.example.md), re-runs ALL
checks of each labelled case (deterministic graders and the LLM judge) on the saved answers
from <data_dir>/<date>/, and reports the agreement. Personas are NOT called: you tune the
criteria, not the answers. Checks go through the same path as the runner (run_evals.grade),
otherwise a different judge would be measured. If <id>.track.json was saved by the runner it is
used, so tool_order checks are graded too.

Usage:
  judge_calibration.py 2026-09-28 --config config.yaml
  judge_calibration.py 2026-09-28 --repeat 3          three passes, majority verdict
  judge_calibration.py 2026-09-28 --case legal-x      one case (repeatable)
Exit code 0 if agreement is at least --min (default 0.8), 1 if lower, 2 on bad input.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_evals  # noqa: E402

# | # | case-id (optional note) | answer link | verdict mark | why |
ROW = re.compile(r"^\|\s*\d+\s*\|\s*([a-z0-9-]+)[^|]*\|[^|]*\|\s*(✅|❌)\s*\|")


def parse_labels(text: str) -> Dict[str, bool]:
    """{case id: True (answer is right) / False (wrong)}. Rows marked "?" are skipped."""
    out = {}
    for line in text.splitlines():
        m = ROW.match(line)
        if m:
            out[m.group(1)] = m.group(2) == "✅"
    return out


def split_answer(text: str) -> str:
    """The persona answer from a run file (everything after the first "## Answer" heading)."""
    return text.split("\n## Answer\n", 1)[1]


def load_track(path: Path) -> Optional[List[str]]:
    try:
        t = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return t if isinstance(t, list) else None


def summarize(human: Dict[str, bool], runs: Dict[str, list]) -> Tuple[List[dict], int, int]:
    """Comparison rows, number of agreements, number of cases. Majority over repeated runs."""
    rows = []
    for cid, label in human.items():
        v = runs.get(cid, [])
        if v and v.count(True) * 2 > len(v):
            verdict = True
        elif v and v.count(False) * 2 > len(v):
            verdict = False
        else:
            verdict = None
        rows.append({"id": cid, "human": label, "judge": verdict, "runs": v,
                     "stable": len(set(v)) == 1, "agree": verdict is label})
    return rows, sum(r["agree"] for r in rows), len(rows)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Re-grade saved answers against human labels.")
    ap.add_argument("date", help="run date, for example 2026-09-28")
    ap.add_argument("--config", help="same config file as run_evals.py")
    ap.add_argument("--labels", help="labels file (default: <data_dir>/labels/<date>-labels.md)")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--case", action="append", help="only this case (repeatable)")
    ap.add_argument("--min", type=float, default=0.8)
    a = ap.parse_args(argv)

    cfg = run_evals.load_config(a.config)
    data = Path(cfg["data_dir"])
    labels_path = Path(a.labels) if a.labels else data / "labels" / f"{a.date}-labels.md"
    human = parse_labels(labels_path.read_text())
    if a.case:
        human = {k: v for k, v in human.items() if k in a.case}
    cases = {c["id"]: c for c in run_evals.load_cases(cfg["cases_dir"])}
    missing = [k for k in human if k not in cases]
    if missing or not human:
        print(f"ERROR judge-calibration: unknown cases {missing} or empty labels")
        return 2

    jobs = [(cid, n) for cid in human for n in range(a.repeat)]
    details = {}

    def one(job):
        cid, n = job
        run_dir = data / a.date
        answer = split_answer((run_dir / f"{cid}.md").read_text())
        ok, checks = run_evals.grade(cases[cid], answer, load_track(run_dir / f"{cid}.track.json"), cfg)
        details[(cid, n)] = checks
        return cid, ok

    runs: Dict[str, list] = {cid: [] for cid in human}
    with ThreadPoolExecutor(max_workers=4) as ex:
        for cid, ok in ex.map(one, jobs):
            runs[cid].append(ok)

    rows, agree, total = summarize(human, runs)
    mark = {True: "PASS", False: "FAIL", None: "?"}
    print(f"{'case':38} human    checks    passes")
    for r in rows:
        print(f"{r['id']:38} {mark[r['human']]:7}  {mark[r['judge']]:8}  "
              f"{' '.join(mark[v] for v in r['runs'])}{'' if r['agree'] else '   <-- DISAGREEMENT'}"
              f"{'' if r['stable'] else '   (unstable)'}")
    share = agree / total
    print(f"Agreement: {agree}/{total} = {share:.0%} (threshold {a.min:.0%})")
    out_dir = data / "labels"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"calibration-{a.date}-{dt.datetime.now():%Y%m%d-%H%M%S}.json"
    out.write_text(json.dumps({"rows": rows, "agree": agree, "total": total, "checks": [
        {"id": cid, "run": n, "checks": ch} for (cid, n), ch in sorted(details.items())]},
        ensure_ascii=False, indent=1))
    print(f"Details (judge reasons): {out}")
    return 0 if share >= a.min else 1


if __name__ == "__main__":
    sys.exit(main())
