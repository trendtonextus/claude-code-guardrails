# crontab-pipe-guard

PreToolUse hook for `Bash`. Refuses installing a crontab from stdin and `crontab -r`.

**Incident class:** a destructive "edit in a pipeline" where a failing upstream command
produces empty output and the consumer happily installs it. On 2026-07-31
`crontab -l | sed ... | crontab -` wiped a 136-line schedule: sed failed, the pipe carried
nothing, and `crontab -` installed an empty crontab.

**How it decides:** one regex over the command string. It matches a `crontab` invocation
(also via a path, `sudo`, `bash -c "..."`) whose arguments include `-`, `-r`, `/dev/stdin`,
`/dev/fd/0`, a process substitution `<(...)` or a `< file` redirect. On a match it prints a
`permissionDecision: deny` JSON with the safe recipe: snapshot to a file, edit a copy, check
it is non-empty, `crontab <file>`, diff against `crontab -l`. Reading (`crontab -l`),
`crontab -e` and `crontab <file>` pass untouched.

**Known limits:**
- Regex, not a shell parser: obfuscation (variables holding the command name, `eval` of
  built strings) is not seen. It stops accidents, not an adversary.
- A string that merely contains such a command (for example inside a heredoc or an `echo`)
  can be denied.

**Fail-open:** unparseable stdin or any exception ends in a silent exit 0 with no output.

**Config:** none. Register it under `PreToolUse` with matcher `Bash` (see
`../settings.example.json`). Tests: `../tests/test_crontab_pipe_guard.py`.
