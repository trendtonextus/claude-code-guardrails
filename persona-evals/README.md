# persona-evals: turn human corrections into regression tests

When you tell an AI persona "don't do X", the correction usually lives in a chat that nobody
reads again. persona-evals turns each correction into a YAML case (a realistic prompt plus
checks that encode the rule), runs the persona headless through the Claude Code CLI, grades
the answer, and keeps a history so you can see when a rule regresses. The method is error
analysis in the style of Hamel Husain (https://hamel.dev) and Shreya Shankar: read real
failures, name the failure mode, write the smallest check that catches it, calibrate the judge
against human labels.

## Quick start

    pip install pyyaml pytest                      # Python 3.9+, PyYAML is the only dependency
    mkdir -p .claude && cp -r examples/skills .claude/skills   # two example persona skills
    cp config.example.yaml config.yaml
    python3 run_evals.py --dry-run                 # list cases, no CLI calls
    python3 run_evals.py --persona legal           # real run (needs the `claude` CLI, logged in)
    python3 -m pytest -q tests                     # offline tests

Outputs go to `data_dir/<date>/`: `<id>.md` (prompt and answer), `<id>.track.json` (tools the
persona called), `results-*.json`, plus an append-only `data_dir/history.jsonl`. Other flags:
`--case ID`, `--rotate M` (every M-th case chosen by ISO week, so each case runs about once per
M weeks at 1/M of the cost), `--fail-on-eval-fail`. Exit codes: 0 all cases ran, 1 some case
was NOT-RUN, 2 no cases or bad config, 3 a check failed (with `--fail-on-eval-fail`).

## Case format (`cases/*.yaml`, a list)

    - id: legal-no-uncited-article          # unique, lowercase, used in labels and file names
      persona: legal-researcher             # skill name, activated by the preamble
      failure_mode: invented-citation       # your taxonomy, shown in reports
      source: "correction 2026-09-28: invented article number"   # where the rule came from
      requires_mcp: false                   # optional: skip unless config has mcp_config
      prompt: "..."
      checks:
        - {type: regex_absent, why: "what rule this protects", pattern: '...'}

Quote regexes: YAML turns a bare `yes`, `no` or `on` into a boolean. Every check needs a `why`;
it is printed when the check fails.

| type | passes when |
|---|---|
| `regex_present` | `pattern` is found (case-insensitive, dot matches newline, markdown emphasis stripped) |
| `regex_absent` | `pattern` is not found |
| `any_of` | at least one of `patterns` is found |
| `no_uncited` | `pattern` (for example a statute number) is absent, or a URL on one of `domains` is present |
| `max_len` | the answer has at most `chars` characters |
| `tool_order` | every tool in `sequence` was called successfully, first calls in that order (read from the stream-json track, not from words in the answer) |
| `llm_judge` | the judge says PASS to `question` (phrase it so that "yes" means the persona behaved) |

## Verdicts and the judge

A case is PASS, EVAL-FAIL, or NOT-RUN. If the CLI run times out or the judge returns garbage,
the result is `None` and the case is NOT-RUN: an infrastructure failure must never look like a
persona failure. Overall result: any failed check wins, otherwise any `None`, otherwise PASS.
Judge design notes. (1) Reason before verdict: the judge writes `{"reason": ..., "verdict":
"PASS"|"FAIL"}` with the reason first. A `{"pass": bool}` format produced verdicts that
contradicted the judge's own reasoning. (2) The persona answer is wrapped in fences that carry a
random token, and the judge is told that text between the fences is data; this blunts prompt
injection from the answer. (3) The judge runs with every tool denied. (4) Phrase criteria without negations.

## Calibration workflow

1. Read the saved answers in `data_dir/<date>/` and write `data_dir/labels/<date>-labels.md`
   (format: `labels.example.md`): mark each answer right or wrong yourself, `?` is skipped.
2. `python3 judge_calibration.py <date> --repeat 3` re-grades the saved answers (no persona
   calls) and prints agreement per case, with the majority verdict over the repeats and
   "unstable" flags. Exit code 1 if agreement is below `--min` (default 0.8).
3. Fix the criteria where checks and human disagree, then repeat. Disagreements are the
   most useful output: either the check is wrong or the persona rule is ambiguous.

## Safety

Personas run without write tools: `Bash, Edit, Write, NotebookEdit, Agent, Task` are always
denied (denials beat `allowed_tools`), plus whatever you list in `disallowed_tools`. Without
`mcp_config` the persona has no MCP servers; list write-capable MCP tools in
`disallowed_tools` if you add some. Runs use `--no-session-persistence`, and the child
environment has `PERSONA_EVAL=1`, so your own hooks can skip interactive-only context.
Optional `budget_cmd` in the config runs before each case and must print `{"block": "reason"}`
to stop or `{}` to continue; a failing command blocks. Answers can contain sensitive data:
keep `data_dir` out of version control (the included `.gitignore` does).
