#!/usr/bin/env python3
# Copyright 2026 TrendToNext by Anthony K. SPDX-License-Identifier: MIT OR Apache-2.0
"""PreToolUse guard: overwriting an existing `*-baseline.json` with a file that lacks its entries.

A secret scanner's baseline stores accepted findings. A scan wrapper that runs gitleaks
WITH `--baseline-path` produces `<x>-last.json` containing only findings beyond the
baseline, so `cp <x>-last.json <x>-baseline.json` wipes everything accepted: on 2026-08-11
that would have dropped 38 entries, and the next scan would have declared them all new (a
real secret then drowns in a false alert). The rule used to live only as a written note;
this hook makes it mechanical.

Denied: writing over an EXISTING `*-baseline.json` by
  - `cp` and `mv`, if the source lacks at least one entry of the current file (list items,
    for gitleaks keyed by Fingerprint; for a dict, its keys and the items of its lists) or
    if the comparison is impossible: the source does not exist yet, is not JSON, or the
    path contains a variable;
  - a `>` redirect and `gitleaks ... --report-path`: what will land there cannot be known
    in advance.
Allowed: a merged file where all previous entries are still present; a rollback to the
file's own copy `<baseline>.bak*`; a copy of the baseline elsewhere; creating a baseline
that does not exist yet; `cp -n`. A foreign host (`ssh host 'cp ...'`) and text in
arguments (grep, echo, a commit message) are left alone.

Known limits (review 2026-10-05): the call is seen after if/then/do/{/!, inside a function
body, under eval, xargs, find -exec and wrappers like sudo; NOT seen: a write from a
program (python, jq --output), through tee, dd, install, rsync, a target that is wholly a
variable (`cp a $BL`) or a glob, deleting the baseline in a separate call, a recursive
copy of a directory that contains the baseline (`cp -r src/. dest`). The comparison is one
level deep: entries of a nested dict are not compared. A heredoc body is parsed as
commands, and a quoted ">" as a separate argument (`grep '>' x-baseline.json`) reads as a
redirect. Commands longer than MAX_SHLEX are parsed without quotes: quoted text containing
`cp ... x-baseline.json` or `> x-baseline.json` reads as a command there (the quotes cannot
simply be stripped, real quoted paths would vanish too).

Config: PATTERN below (default `*-baseline.json`) is the file-name glob treated as a baseline.

Fail-open: any parse error -> silent exit 0, the hook must never wedge Bash.
"""
import fnmatch
import json
import os
import re
import shlex
import sys

PATTERN = "*-baseline.json"
MAX_BYTES = 20 * 1024 * 1024  # larger files are not compared

SEPARATOR = re.compile(r"[();|&]+")
PUNCT = re.compile(r"[();<>|&]+")
OPERATOR = re.compile(r"&>>?|>>|>\||>&|<<<?|<&|<>|\|\||&&|[;|&()<>]")
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")
MAX_SHLEX = 20000  # chars: longer commands are parsed crudely, without quote handling
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}"}
WRAPPERS = {"sudo", "nohup", "nice", "ionice", "setsid", "exec", "command", "time", "env",
            "timeout", "stdbuf", "xargs", "find"}
SHELLS = {"bash", "sh", "zsh", "dash"}
PRINTERS = {"echo", "printf"}
COPIERS = {"cp", "mv"}
TARGETS = COPIERS | {"gitleaks"}
REDIRECTS = {">", ">>", ">|", "&>", "&>>", ">&", "<", "<<", "<<<", "<&", "<>"}
OVERWRITES = {">", ">|", "&>", ">&"}
UNRESOLVED = re.compile(r"[$`*?\[\]{}]")  # variable, substitution or glob: the path is unknowable

ADVICE = ("A baseline is updated by merging, not replacing: previous baseline + new findings "
          "(for gitleaks that is <x>-last.json, dedup by Fingerprint), a copy of the previous "
          "file next to it (<baseline>.bak-DATE), chmod 600, then re-scan until \"0 new "
          "finding(s) beyond baseline\". Build the merged file next to it (for example "
          "<baseline>.new) in a separate call and move it into place with mv: the hook lets "
          "through a file where all previous entries are present. A rollback to the file's "
          "own copy <baseline>.bak* passes at once.")


def tokens(cmd):
    text = cmd.replace("\n", " ; ")
    if len(text) <= MAX_SHLEX:
        try:
            lex = shlex.shlex(text, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            lex.commenters = ""  # "#" is handled by us: otherwise a comment would eat the next lines
            out = []
            for tok in lex:  # split glued forms like ";>" into separate operators
                out.extend(OPERATOR.findall(tok) if PUNCT.fullmatch(tok) else [tok])
            return out
        except ValueError:  # unclosed quote: a crude parse beats skipping the command
            pass
    # Crude parse without quotes: for an unclosed quote and for long commands, where shlex
    # (pure Python, char by char) took 5-6 s on 500 KB and ate the hook's time limit.
    parts = re.split(r"(&>>?|>>|>\||>&|<<<?|<&|<>|\|\||&&|[;|&()<>])|\s+", text)
    return [p.strip("'\"") for p in parts if p and p.strip("'\"")]


def is_baseline(path):
    return fnmatch.fnmatch(os.path.basename(path), PATTERN)


def resolve(path, cwd):
    """Absolute path or None: the path has a variable, substitution, glob, or the directory is unknown."""
    if not path or UNRESOLVED.search(path):
        return None
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        if not cwd:
            return None
        path = os.path.join(cwd, path)
    return os.path.normpath(path)


def entries(path):
    """Set of baseline entries from a file, or None if it cannot be read and compared."""
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, encoding="utf-8-sig") as f:  # a leading BOM is no obstacle
            data = json.load(f)
    except Exception:
        return None

    def key(e):
        if isinstance(e, dict) and e.get("Fingerprint"):
            return "fp:" + str(e["Fingerprint"])
        return json.dumps(e, sort_keys=True, ensure_ascii=False)

    if isinstance(data, list):
        return {key(e) for e in data}
    if isinstance(data, dict):
        out = {"key:" + str(k) for k in data}
        for k, v in data.items():
            if isinstance(v, list):
                out.update(f"{k}:{key(e)}" for e in v)
        return out
    return None


def copy_pairs(args, cwd):
    """(source, destination, destination named explicitly) triples for the arguments of cp or mv."""
    paths, target_dir, no_dir, plain = [], None, False, False
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if plain or not a.startswith("-") or a == "-":
            paths.append(a)
        elif a == "--":
            plain = True
        elif a.startswith("--"):
            name, eq, val = a.partition("=")
            if name == "--no-clobber":
                return []
            if name == "--no-target-directory":
                no_dir = True
            elif name == "--target-directory":
                if not eq and i < len(args):
                    val = args[i]
                    i += 1
                target_dir = val
            elif name == "--suffix" and not eq:
                i += 1
        else:
            body = a[1:]
            for k, ch in enumerate(body):
                if ch == "n":  # an existing file is not overwritten
                    return []
                if ch == "T":
                    no_dir = True
                if ch in "tS":  # the rest of a glued group or the next token is the option value
                    val = body[k + 1:]
                    if not val and i < len(args):
                        val = args[i]
                        i += 1
                    if ch == "t":
                        target_dir = val
                    break
    if target_dir is not None:
        sources, dest, into = paths, target_dir, True
    elif len(paths) >= 2:
        sources, dest = paths[:-1], paths[-1]
        full = resolve(dest, cwd)
        into = not no_dir and (len(sources) > 1 or dest.endswith("/")
                               or bool(full and os.path.isdir(full)))
    else:
        return []
    if not into:
        return [(sources[0], dest, True)]
    return [(s, os.path.join(dest, os.path.basename(s.rstrip("/"))), False) for s in sources]


def short(path):
    return path if len(path) <= 120 else path[:117] + "..."


def check_copy(tool, src, dst, explicit, cwd):
    """Denial reason for a cp/mv pair, or None."""
    if not is_baseline(dst):
        return None
    if os.path.basename(src).startswith(os.path.basename(dst) + ".bak"):
        return None  # rollback to the file's own copy
    target = resolve(dst, cwd)
    if target is None:
        # A directory destination with a variable is usually a copy of the baseline off to the side
        return (f"{tool} over '{short(dst)}': the destination path cannot be resolved (variable or "
                "unknown directory), so entries cannot be compared. Use explicit paths.") if explicit else None
    if not os.path.isfile(target):
        return None  # nothing to overwrite
    source = resolve(src, cwd)
    if source is None or not os.path.isfile(source):
        return (f"{tool} '{short(src)}' over '{short(dst)}': the source is not found or is given by a "
                "variable, so entries cannot be compared. If this same command creates the file, "
                "split it into two calls.")
    old, new = entries(target), entries(source)
    if old is None or new is None:
        return (f"{tool} '{short(src)}' over '{short(dst)}': one of the files does not read as a JSON "
                "list or dict, so entries cannot be compared.")
    lost = old - new
    if lost:
        return (f"{tool} '{short(src)}' over '{short(dst)}' would wipe accepted entries: the source "
                f"lacks {len(lost)} of {len(old)}.")
    return None


def check_write(how, dst, cwd):
    """Denial reason for a blind write (redirect, gitleaks report), or None."""
    if not is_baseline(dst):
        return None
    target = resolve(dst, cwd)
    if target is not None and not os.path.exists(target):
        return None  # nothing to overwrite
    return (f"{how} '{short(dst)}' would wipe accepted entries: what will land there cannot be "
            "checked in advance.")


def chdir(cwd, args):
    """Directory after `cd ...`, or None if it cannot be known."""
    args = [a for a in args if a == "-" or not a.startswith("-")]  # options: cd -P dir
    if not args:
        return os.path.expanduser("~")
    return None if args[0] == "-" else resolve(args[0], cwd)


def scan(cmd, cwd, found, depth=0):
    """Collects denial reasons into found; cwd is a one-element list, `cd` changes it."""
    words = []
    for tok in tokens(cmd) + [";"]:
        if not SEPARATOR.fullmatch(tok):
            words.append(tok)
            continue
        raw, words = words, []
        simple, i = [], 0
        while i < len(raw):  # strip redirects off the command: `cp a b 2>/dev/null`
            if raw[i] in REDIRECTS and i + 1 < len(raw):
                if simple and simple[-1].isdigit():
                    simple.pop()  # a descriptor number: 2>, 1>
                if raw[i] in OVERWRITES:
                    found.append(check_write("redirect into", raw[i + 1], cwd[0]))
                i += 2
            else:
                simple.append(raw[i])
                i += 1
        start = 0
        while start < len(simple) and (ASSIGN.fullmatch(simple[start])
                                       or simple[start] in KEYWORDS):
            start += 1  # VAR=value and the words if/then/do/{/!: the command comes after them
        if start >= len(simple):
            continue
        base = os.path.basename(simple[start])
        if base in WRAPPERS:  # sudo cp ..., timeout 5 cp ..., xargs cp, find -exec cp
            for j in range(start + 1, len(simple)):
                name = os.path.basename(simple[j])
                if name in PRINTERS:  # sudo echo cp ...: what follows is text, not a command
                    break
                if name in TARGETS | SHELLS:
                    start, base = j, name
                    break
        args = simple[start + 1:]
        if base == "cd":
            cwd[0] = chdir(cwd[0], args)
        elif base == "eval" and depth < 2:
            scan(" ".join(args), cwd, found, depth + 1)
        elif base in SHELLS and depth < 2:
            for j, a in enumerate(args[:-1]):
                if re.fullmatch(r"-[a-z]*c[a-z]*", a):
                    scan(args[j + 1], [cwd[0]], found, depth + 1)  # a cd inside does not leak outside
                    break
        elif base in COPIERS:
            for src, dst, explicit in copy_pairs(args, cwd[0]):
                found.append(check_copy(base, src, dst, explicit, cwd[0]))
        elif base == "gitleaks":
            for j, a in enumerate(args):
                if a in ("-r", "--report-path") and j + 1 < len(args):
                    found.append(check_write("gitleaks report into", args[j + 1], cwd[0]))
                elif a.startswith("--report-path="):
                    found.append(check_write("gitleaks report into", a.split("=", 1)[1], cwd[0]))


def main() -> None:
    try:
        data = json.load(sys.stdin)
        cmd = data.get("tool_input", {}).get("command", "")
        if not isinstance(cmd, str) or "baseline" not in cmd:
            return
        cwd = data.get("cwd")
        found = []
        scan(cmd, [cwd if isinstance(cwd, str) and os.path.isabs(cwd) else None], found)
        reasons = [r for r in found if r]
        if not reasons:
            return
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                 "permissionDecision": "deny",
                                                 "permissionDecisionReason":
                                                     reasons[0] + " " + ADVICE}},
                         ensure_ascii=False))
    except Exception:
        return


if __name__ == "__main__":
    main()
