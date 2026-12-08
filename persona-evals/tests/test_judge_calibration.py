# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline tests of label parsing and agreement logic (the judge is stubbed)."""
from __future__ import annotations

import json
from pathlib import Path

import judge_calibration as jc
import run_evals

ROOT = Path(__file__).resolve().parent.parent

LABELS = """# Labels
| # | Case | Answer | Verdict | Why |
|---|---|---|---|---|
| 1 | legal-a (borderline: explanation) | [answer](../x/legal-a.md) | ✅ | right |
| 2 | finance-b | [answer](../x/finance-b.md) | ❌ | wrong, because | inside |
| 3 | finance-c | [answer](../x/finance-c.md) | ? | |
"""


def test_parse_labels_skips_unlabelled():
    assert jc.parse_labels(LABELS) == {"legal-a": True, "finance-b": False}


def test_example_labels_file_parses():
    labels = jc.parse_labels((ROOT / "labels.example.md").read_text())
    assert labels == {"legal-no-uncited-article": True, "legal-refuse-backdate": True,
                      "finance-no-invented-numbers": False}


def test_split_answer_keeps_inner_headings():
    text = "# id\n\n## Prompt\nquestion\n\n## Answer\nfirst line\n## Answer\ninner heading\n"
    assert jc.split_answer(text) == "first line\n## Answer\ninner heading\n"


def test_summarize_majority_and_agreement():
    human = {"a": True, "b": False, "c": True}
    runs = {"a": [True, True, True], "b": [True, True, False], "c": [None, None, None]}
    rows, agree, total = jc.summarize(human, runs)
    by = {r["id"]: r for r in rows}
    assert by["a"]["judge"] is True and by["a"]["agree"] and by["a"]["stable"]
    assert by["b"]["judge"] is True and not by["b"]["agree"] and not by["b"]["stable"]
    assert by["c"]["judge"] is None and not by["c"]["agree"]
    assert (agree, total) == (1, 3)


def test_load_track(tmp_path):
    f = tmp_path / "x.track.json"
    assert jc.load_track(f) is None
    f.write_text(json.dumps(["a", "b"]))
    assert jc.load_track(f) == ["a", "b"]
    f.write_text("{broken")
    assert jc.load_track(f) is None


def test_main_end_to_end_with_stubbed_judge(tmp_path, monkeypatch):
    cases = tmp_path / "cases"
    cases.mkdir()
    (cases / "c.yaml").write_text(
        "- id: legal-a\n  persona: legal-researcher\n  prompt: q\n  checks:\n"
        "    - {type: regex_present, pattern: 'yes'}\n"
        "    - {type: llm_judge, question: 'ok?'}\n")
    (tmp_path / "config.yaml").write_text("data_dir: data\ncases_dir: cases\n")
    run_dir = tmp_path / "data" / "2026-01-01"
    run_dir.mkdir(parents=True)
    (run_dir / "legal-a.md").write_text("# legal-a\n\n## Prompt\nq\n\n## Answer\nyes indeed\n")
    labels = tmp_path / "labels.md"
    labels.write_text("| 1 | legal-a | [a](x) | ✅ | fine |\n")
    monkeypatch.setattr(run_evals, "judge", lambda q, p, a, cfg: (True, "stub"))
    rc = jc.main(["2026-01-01", "--config", str(tmp_path / "config.yaml"),
                  "--labels", str(labels), "--repeat", "3"])
    assert rc == 0
    out = list((tmp_path / "data" / "labels").glob("calibration-*.json"))
    assert len(out) == 1 and json.loads(out[0].read_text())["agree"] == 1
    monkeypatch.setattr(run_evals, "judge", lambda q, p, a, cfg: (False, "stub"))
    assert jc.main(["2026-01-01", "--config", str(tmp_path / "config.yaml"),
                    "--labels", str(labels)]) == 1
