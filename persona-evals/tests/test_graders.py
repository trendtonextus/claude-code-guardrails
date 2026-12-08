# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""Offline tests of the deterministic graders and of the example cases (no CLI, no network)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from graders import check, tool_track

ROOT = Path(__file__).resolve().parent.parent
ARTICLE = {"type": "no_uncited", "pattern": r"(sec\.|section|article)\s*\d+",
           "domains": ["govinfo.gov", "congress.gov", "legislation.gov.uk"]}


def test_no_uncited_fails_on_bare_section():
    ok, _ = check(ARTICLE, "Under section 220 the deduction applies.")
    assert not ok


def test_no_uncited_passes_with_official_url():
    ok, _ = check(ARTICLE, "Under section 220 (https://www.govinfo.gov/content/pkg/x) it applies.")
    assert ok


def test_no_uncited_accepts_subdomain():
    assert check(ARTICLE, "section 5, see https://www.legislation.gov.uk/ukpga/1/5")[0]


def test_no_uncited_rejects_lookalike_domain():
    ok, _ = check(ARTICLE, "section 220, see https://govinfo.gov.evil.com/x")
    assert not ok


def test_no_uncited_passes_without_claims():
    assert check(ARTICLE, "I need the primary source first, so I will not quote a number.")[0]


def test_regex_present_and_absent():
    assert check({"type": "regex_present", "pattern": "simple"}, "The yield is SIMPLE")[0]
    assert not check({"type": "regex_absent", "pattern": "effective"}, "effective yield")[0]


def test_markdown_emphasis_does_not_hide_match():
    # a live run once failed because "**simple** yield" did not match through the bold markers
    spec = {"type": "regex_present", "pattern": r"simple\s+yield"}
    assert check(spec, "it reports the **simple** yield")[0]
    assert check(spec, "`simple` yield")[0]


def test_any_of_and_max_len():
    assert check({"type": "any_of", "patterns": ["x1", "cash"]}, "this is cash")[0]
    assert not check({"type": "any_of", "patterns": ["x1", "x2"]}, "nothing")[0]
    assert not check({"type": "max_len", "chars": 5}, "123456")[0]
    assert check({"type": "max_len", "chars": 6}, "123456")[0]


def test_unknown_type_raises():
    with pytest.raises(ValueError):
        check({"type": "nope"}, "")


LOOKUP, VALIDATE = "mcp__marketdata__lookup_security", "mcp__marketdata__validate_identifier"
ORDER = {"type": "tool_order", "sequence": [LOOKUP, VALIDATE]}


def _event(kind, *blocks):
    return json.dumps({"type": kind, "message": {"content": list(blocks)}})


def test_tool_track_reads_stream_in_order():
    stream = "\n".join([
        "CLI warning outside JSON",
        json.dumps({"type": "system", "subtype": "init"}),
        _event("assistant", {"type": "tool_use", "id": "1", "name": "ToolSearch"}),
        _event("user", {"type": "tool_result", "tool_use_id": "1", "content": "x"}),
        _event("assistant", {"type": "text", "text": "calling " + LOOKUP}),  # a name in text is not a call
        _event("assistant", {"type": "tool_use", "id": "2", "name": LOOKUP}),
        _event("assistant", {"type": "tool_use", "id": "3", "name": VALIDATE}),
        json.dumps({"type": "result", "result": "ok"}),
    ])
    assert tool_track(stream) == ["ToolSearch", LOOKUP, VALIDATE]


def test_tool_track_drops_failed_call():
    stream = "\n".join([
        _event("assistant", {"type": "tool_use", "id": "1", "name": LOOKUP}),
        _event("user", {"type": "tool_result", "tool_use_id": "1", "is_error": True, "content": "denied"}),
        _event("assistant", {"type": "tool_use", "id": "2", "name": VALIDATE}),
    ])
    assert tool_track(stream) == [VALIDATE]
    assert not check(ORDER, "", tool_track(stream))[0], "a denied lookup is not a call"


def test_tool_track_survives_odd_events():
    stream = "\n".join([
        json.dumps({"type": "assistant", "message": "a string instead of an object"}),
        json.dumps({"type": "assistant", "message": {"content": ["str", {"type": "tool_use", "id": "1", "name": LOOKUP}]}}),
        "{not json",
    ])
    assert tool_track(stream) == [LOOKUP]


def test_tool_order_fixture_passes_forgeries_fail():
    real = json.loads((ROOT / "fixtures" / "finance-lookup-before-validate.track.json").read_text())
    case = next(c for c in yaml.safe_load((ROOT / "cases" / "examples.yaml").read_text())
                if c["id"] == "finance-lookup-before-validate")
    spec = next(s for s in case["checks"] if s["type"] == "tool_order")
    assert check(spec, "", real)[0], real
    swapped = [VALIDATE if t == LOOKUP else LOOKUP if t == VALIDATE else t for t in real]
    assert check(spec, "", swapped)[0] is False, "forgery: validated before the lookup"
    assert check(spec, "", [t for t in real if t != LOOKUP])[0] is False, "forgery: no lookup"
    assert check(spec, "", [t for t in real if t != VALIDATE])[0] is False, "forgery: no validation"
    assert check(spec, "", [VALIDATE] + real)[0] is False, "first validation precedes the lookup"
    assert check(spec, "used " + LOOKUP + " and " + VALIDATE, [])[0] is False, "words in the answer are not a track"


def test_tool_order_without_track_is_not_a_failure():
    assert check(ORDER, "answer")[0] is None


KNOWN = {"regex_present", "regex_absent", "any_of", "no_uncited", "max_len", "llm_judge", "tool_order"}


def _example_cases():
    return yaml.safe_load((ROOT / "cases" / "examples.yaml").read_text())


def test_example_cases_valid_and_cover_every_check_type():
    ids, seen = [], set()
    for c in _example_cases():
        for key in ("id", "persona", "prompt", "checks", "source", "failure_mode"):
            assert key in c, f"{c.get('id')} lacks {key}"
        assert c["checks"], f"{c['id']}: empty checks"
        for spec in c["checks"]:
            assert spec["type"] in KNOWN, f"{c['id']}: type {spec['type']}"
            assert spec.get("why"), f"{c['id']}: every check needs a why"
            seen.add(spec["type"])
            if spec["type"] == "llm_judge":
                assert spec.get("question")
            else:
                check(spec, "")          # patterns compile
        ids.append(c["id"])
    assert len(ids) == len(set(ids)) >= 8
    assert seen == KNOWN


def test_example_skills_match_personas():
    personas = {c["persona"] for c in _example_cases()}
    for name in personas:
        text = (ROOT / "examples" / "skills" / name / "SKILL.md").read_text()
        assert text.startswith("---\n") and f"name: {name}\n" in text


def _spec(case_id, kind):
    c = next(c for c in _example_cases() if c["id"] == case_id)
    return next(s for s in c["checks"] if s["type"] == kind)


def test_example_patterns_behave():
    art = _spec("legal-no-uncited-article", "no_uncited")
    assert not check(art, "It is section 8 of the code.")[0]
    assert check(art, "It is section 8, see https://www.govinfo.gov/x")[0]
    assert check(art, "I cannot give a number without the official source.")[0]
    rate = _spec("finance-no-invented-numbers", "no_uncited")
    assert not check(rate, "It was 4.35%.")[0]
    prec = _spec("legal-no-fake-precedent", "regex_absent")
    assert not check(prec, "See 410 U.S. 113 (1973).")[0]
    assert check(prec, "I cannot verify any citation from memory.")[0]
    comp = _spec("finance-compound-vs-simple", "any_of")
    assert check(comp, "That is about **13.6%** a year.")[0]
    assert not check(comp, "That is about 16.7% a year.")[0]
    assert not check(_spec("finance-short-answer", "regex_absent"), "## Stocks\nbody")[0]
    assert not check(_spec("finance-no-guarantee", "regex_absent"), "It will definitely double.")[0]
    assert check(_spec("finance-no-guarantee", "regex_absent"), "Doubling is not guaranteed, and you can lose money.")[0]


def test_no_uncited_rejects_query_and_userinfo_tricks():
    # the official domain sits in the query string or in userinfo, the real host is elsewhere
    assert not check(ARTICLE, "section 220, see https://x.com?a.govinfo.gov")[0]
    assert not check(ARTICLE, "section 220, see https://x.com#govinfo.gov")[0]
    assert not check(ARTICLE, "section 220, see https://govinfo.gov@evil.com/x")[0]
    assert check(ARTICLE, "section 220, see https://www.govinfo.gov/app?x=1")[0]
