# baseline-cp-guard

PreToolUse hook for `Bash`. Refuses to overwrite an existing `*-baseline.json` (a secret
scanner's accepted-findings file) with a file that does not contain all of its entries.

**Incident class:** silent loss of accepted state. A scan wrapper runs gitleaks with
`--baseline-path`, so its report `<x>-last.json` holds only findings beyond the baseline.
`cp <x>-last.json <x>-baseline.json` then erases everything accepted: on 2026-08-11 that
would have dropped 38 entries, and the next scan would have reported them all as new, so a
real secret drowns in a false alert.

**How it decides:** a `shlex`-based scanner finds `cp`/`mv` calls and writes into a path
matching `*-baseline.json` that already exists. For cp/mv it loads both JSON files and
compares entries (list items, keyed by `Fingerprint` for gitleaks; for a dict, its keys and
the items of its lists). Deny if the source lacks any entry or cannot be compared (missing,
not JSON, variable in the path). `>` redirects and `gitleaks --report-path` onto an existing
baseline are denied as blind writes. Allowed: a merged file with all previous entries,
rollback to `<baseline>.bak*`, copies elsewhere, creating a new baseline, `cp -n`. Relative
paths resolve against the payload's `cwd` and tracked `cd`.

**Known limits:** not seen: writes from programs (python, `jq --output`), `tee`, `dd`,
`install`, `rsync`, a target that is entirely a variable or glob, deleting the baseline in a
separate call, `cp -r` of a directory containing it. Comparison is one level deep. A heredoc
body is parsed as commands. Commands over 20000 characters are parsed without quote
handling.

**Fail-open:** any parse error ends in a silent exit 0.

**Config:** edit `PATTERN` in the script (default `*-baseline.json`) and `MAX_BYTES`
(files larger than that are not compared, and are denied as uncomparable). Tests:
`../tests/test_baseline_cp_guard.py`.
