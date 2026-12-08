# claude-code-guardrails

Guard hooks and a persona regression harness for [Claude Code](https://docs.claude.com/en/docs/claude-code),
extracted from a personal AI operations server where Claude Code agents run every day: interactive
sessions, headless cron jobs and several domain "personas" (skills) that give legal, finance and
accounting answers.

Every piece here exists because something went wrong once. The rule first lived as a line in the
agent's memory, the agent forgot it under pressure, and the rule became code.

[Русская версия ниже](#по-русски)

## What is inside

### `hooks/`: five guards

| Hook | Event | Prevents |
|---|---|---|
| [verify-py-edits](hooks/verify-py-edits/) | PostToolUse + Stop | Ending a turn after editing a `.py` file that was never run or tested in that session |
| [honeytoken-guard](hooks/honeytoken-guard/) | PreToolUse (Bash, Read) | Reading decoy credential files, including indirect reads (`cat`, `python -c open()`, `grep -r` over the decoy's directory). Blocks before the read, not after |
| [crontab-pipe-guard](hooks/crontab-pipe-guard/) | PreToolUse (Bash) | `... \| crontab -` and `crontab -r`: an empty pipe once silently wiped a whole schedule |
| [baseline-cp-guard](hooks/baseline-cp-guard/) | PreToolUse (Bash) | Overwriting a secret-scanner baseline (`*-baseline.json`) with a file that drops accepted findings, which turns old findings into false alarms that bury a real leak |
| [pkill-guard](hooks/pkill-guard/) | PreToolUse (Bash) | `pkill -f PATTERN` without a prior `pgrep -af PATTERN`: the pattern can match the agent's own shell and kill the session |

All hooks are fail-open: malformed input or an internal error exits 0, so a bug in a guard never
blocks every tool call. Each hook directory has a README with the incident, the decision logic and
known limits. Registration example: [`hooks/settings.example.json`](hooks/settings.example.json).

### `persona-evals/`: corrections become regression tests

When you tell an AI persona "don't do X", the correction becomes a YAML case: a realistic prompt
plus checks that encode the rule. A runner asks the persona headless through the Claude Code CLI
with write tools disabled, grades the answer with deterministic checks (regex, "claim needs an
official URL", length, tool call order) and an LLM judge, and keeps a history so a regression shows
up the night it happens. A calibration script measures how often the judge agrees with your own
labels. Details: [`persona-evals/README.md`](persona-evals/README.md).

## Quick start

    git clone https://github.com/trendtonextus/claude-code-guardrails
    cd claude-code-guardrails
    python3 -m pip install pyyaml pytest
    python3 -m pytest -q hooks/tests persona-evals/tests     # offline, no CLI calls

Then merge the hooks you want from `hooks/settings.example.json` into your `.claude/settings.json`
(project) or `~/.claude/settings.json` (user). For honeytoken-guard, list your decoy paths in
`~/.config/claude-guardrails/honeytokens.txt` (see `honeytokens.example.txt`).

Requirements: Python 3.8+ for the hooks (stdlib only), Python 3.9+ and PyYAML for persona-evals.

## Disclaimer

The example personas and cases are fictional. Nothing in them is legal, tax or financial advice.
The software is provided "as is", without warranty; see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT),
at your option (SPDX: `MIT OR Apache-2.0`). Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in this work shall be dual licensed as above, without any
additional terms or conditions.

---

## По-русски

Хуки-сторожа и движок регрессионных проверок персон для Claude Code. Всё взято из личного
сервера, где агенты Claude Code работают каждый день: интерактивные сессии, ночные кроны и
несколько персон (скиллов), которые отвечают по юридическим, финансовым и учётным вопросам.

Каждая часть появилась после реального сбоя. Сначала правило жило строкой в памяти агента,
агент его забывал, и правило стало кодом.

**`hooks/`, пять сторожей:**
- **verify-py-edits** не даёт закончить ход, если правленый `.py` в этой сессии ни разу не запускали;
- **honeytoken-guard** блокирует чтение файлов-приманок до самого чтения, в том числе обходные пути
  (`cat`, `python -c open()`, `grep -r` по каталогу приманки);
- **crontab-pipe-guard** запрещает `... | crontab -` и `crontab -r`: однажды пустой вывод стёр всё расписание;
- **baseline-cp-guard** не даёт затереть baseline сканера секретов файлом без принятых находок;
- **pkill-guard** требует `pgrep -af` перед `pkill -f`: шаблон может совпасть с шеллом самого агента.

Все сторожа fail-open: ошибка внутри хука не блокирует работу.

**`persona-evals/`:** каждое замечание персоне («так не делай») становится YAML-кейсом. Раннер
спрашивает персону без права записи, оценивает ответ кодовыми проверками и судьёй-моделью, ведёт
историю. Калибровка сверяет судью с вашей разметкой.

Примеры персон и кейсов вымышленные и не являются юридической, налоговой или финансовой
консультацией. Код предоставляется «как есть», без гарантий.

**Лицензия.** На ваш выбор: [Apache License 2.0](LICENSE-APACHE) или [MIT](LICENSE-MIT)
(SPDX: `MIT OR Apache-2.0`). Если вы явно не указали иное, любой вклад, отправленный в проект,
лицензируется так же, без дополнительных условий.

---

Copyright 2026 TrendToNext by Anthony K. See [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [NOTICE](NOTICE).
