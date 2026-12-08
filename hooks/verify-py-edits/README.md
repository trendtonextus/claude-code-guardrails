# verify-py-edits

A pair of hooks: `track-py-verification.py` (PostToolUse) and `verify-py-edits-gate.py`
(Stop). Together they stop a session from ending while edited Python files were never run.

**Incident class:** "written, not verified". An agent edits a `.py` file, never executes or
tests it, and declares the task done.

**How it decides:** the tracker is registered on `Write|Edit|MultiEdit|Bash`. For each
Write/Edit/MultiEdit of a `.py` file (outside `/tmp/`) it records the file's basename without
extension as "edited". For each Bash call it marks every edited name that appears as a
substring of the command as "verified" (a cheap, generous proxy for "ran or tested it"). State
is one JSON file per session. The gate, on Stop, compares the two lists: if any edited name is
unverified it exits 2 and prints the names plus instructions on stderr, which Claude Code
feeds back to the model. The gate clears itself: run or test the file, or run one command
that names the file and says why not (`python3 -c "print('skip: cosmetic foo.py')"`).

**Known limits:** a Bash command that merely mentions the name (`ls foo.py`) counts as
verification, and two files with the same basename share one entry. Edits made through Bash
(`sed -i`, redirects) are not tracked. Anything under `/tmp/` is ignored on purpose.

**Fail-open:** the tracker always exits 0; the gate exits 0 on missing or corrupt state,
a missing `session_id` or any exception. A stuck Stop hook must never trap a session.

**Config:** `CC_VERIFY_STATE_DIR` sets the shared state directory (default `/tmp/cc-verify`;
set the same value for both hooks). Kill switch: remove the `Stop` entry from settings or
delete the state directory. Tests: `../tests/test_verify_py_edits.py`.
