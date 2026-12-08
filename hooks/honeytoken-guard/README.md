# honeytoken-guard

PreToolUse hook for `Bash|Read`. Blocks any tool call that names a honeytoken decoy file, or
that sweeps the whole directory a decoy sits in.

**Incident class:** an agent opening decoy credentials. On 2026-08-02 an agent session read a
decoy credential file and the inotify watcher alerted only after the read. On 2026-08-06 a
`grep -r` over the decoy's directory set the decoy off without ever naming it, so the
watcher's own false alarms threatened to bury a real intrusion.

**How it decides:** it substring-matches the raw tool payload (so `cat`, `head`, `python -c
open(...)` and the Read tool are all covered).
- Layer 1: any decoy path from the list appears in the payload, so deny.
- Layer 2: the payload both (a) reads in bulk (`grep -r`, `rg`, `tar`, `ls -R`, `cp -r`,
  `rsync`, `os.walk`, `rglob`, `iglob`, `listdir`, `scandir`, `-exec grep|cat`, or a
  `<decoy dir>/*` glob) and (b) mentions a directory holding a decoy, so deny. Command words
  are anchored on word boundaries, so `org ` is not `rg ` and `start ` is not `tar `.
A targeted read of one non-decoy file in the same directory is allowed on purpose.

**Known limits:** a sweep of a bare parent (for example the whole home directory) is not
blocked: the rule was tried and withdrawn because it rejected routine commands. Rely on a
filesystem watcher (inotify/auditd) for that gap. Matching is by substring, so it stops
accidents and curious agents, not a determined one.

**Fail-open:** a missing, empty or unreadable list, bad stdin or any exception ends in exit 0.

**Config:** `HONEYTOKEN_LIST` points at the decoy list (default
`~/.config/claude-guardrails/honeytokens.txt`): one path per line, `#` comments, a leading
`~/`, `$HOME/` or the home directory is stripped, a line without `/` is a bare name with no
directory-sweep protection. A path line also matches by its file name alone when the name is
compound (has `-`, `_` or `.`), so `cd <decoy dir> && cat <name>` is caught; generic names such
as `credentials` are matched only with their directory. Give decoys distinctive compound names.
Copy `honeytokens.example.txt` and replace the placeholder paths with your real decoys.
Tests: `../tests/test_honeytoken_guard.py`.

This is a Python port of an earlier bash version. An independent review ran 328 payloads through
both; with the file-name rule above the port is at least as strict, and it also guards
`.aws`-style directories in every home spelling, not only one absolute path.
