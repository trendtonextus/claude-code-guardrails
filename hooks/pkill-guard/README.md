# pkill-guard

PreToolUse hook for `Bash`. Denies `pkill -f <pattern>` unless the same pattern was first
checked with `pgrep -f` / `pgrep -af` in a separate, recent call.

**Incident class:** self-kill. `pkill -f` matches the full command line, and that line also
contains the pkill command itself, so the session's own shell can match. On 2026-09-09
`pkill -f myapp.py && <diagnostics>` killed both the target and the shell (exit 144).

**How it decides:** the command is tokenized with `shlex`, split into simple commands, and
unwrapped through `if/then/do/{`, `sudo`/`timeout`/`env`/`xargs`/`find -exec`, `eval` and
`bash -c`. For each `pkill`/`pgrep` call with `-f` it records the pattern. A `pkill -f`
passes if (a) the pattern is a bracket pattern such as `'[m]yapp.py'`, which cannot match its
own line, or (b) a `pgrep -f` for the identical pattern ran as its own call in this session
within the last 30 minutes (state in a per-session JSON file, written under a lock). A
`pgrep` inside the same command as the `pkill` does not count, and neither does a `pgrep`
from a command that was itself denied.

**Known limits:**
- Not seen: calls through variables (`$CMD -f x`) or aliases.
- A heredoc body is parsed as commands, so a heredoc that writes a script containing
  `pkill -f` is denied; write such files with your editor tool instead.
- Without a `session_id` there is no state, so only bracket patterns pass.
- Commands over 20000 characters are parsed without quote handling and always need the
  bracket form.

**Fail-open:** any parse or state error ends in a silent exit 0 (an unusable state dir keeps
the denial but never crashes the hook).

**Config:** `PKILL_GUARD_STATE` sets the state directory (default `/tmp/cc-pkill-guard`).
Tests: `../tests/test_pkill_guard.py`.
