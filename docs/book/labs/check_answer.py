#!/usr/bin/env python3
"""
check_answer.py - compare an LLM's answer with the brief it was given.

    python3 check_answer.py brief.txt answer.txt

It checks two things a program can check:
  1. Is every "Fact:" line really in the brief, word for word?
  2. Does every number, address and label in the answer appear in the brief?
It cannot tell you whether the reasoning is right. That part stays with you.
"""
import difflib
import re
import sys

TOKEN = re.compile(r"\d+(?:\.\d+){3}|(?:host|path|domain)-\d+|\d[\d,]*(?:\.\d+)?")


def clean(line):
    return re.sub(r"\s+", " ", re.sub(r"[*`]", "", line)).strip(" -\"'.")


def tokens(text):
    return {t.replace(",", "").rstrip(".") for t in TOKEN.findall(text)}


def check(brief, answer):
    """Return a list of problems, as text."""
    problems, facts = [], [clean(x) for x in brief.splitlines() if x.startswith("- ")]
    for line in answer.splitlines():
        m = re.match(r"[\s*\-\d.]*Fact:\**\s*(.+)", line)
        if not m or clean(m[1]) in facts:
            continue
        said = clean(m[1])
        near = difflib.get_close_matches(said, facts, 1, 0.6)
        if not near:
            problems.append(f"NOT IN BRIEF   {said}")
        elif near[0].startswith(said):
            problems.append(f"CUT SHORT      {said}\n    left out:  {near[0][len(said):].strip(' ;,')}")
        else:
            problems.append(f"CHANGED        {said}\n    brief says: {near[0]}")
    known = tokens(brief)
    rest = "\n".join(x for x in answer.splitlines() if "Fact:" not in x)
    rest = re.sub(r"(?m)^\s*\d+[.)]\s", "", rest)            # list numbering
    for t in sorted(tokens(rest) - known):
        problems.append(f"NEW NUMBER     {t}")
    return problems


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    found = check(*(open(p, encoding="utf-8").read() for p in sys.argv[1:]))
    print("\n".join(found) if found else "Nothing to report. Now check the reasoning yourself.")
    sys.exit(bool(found))
