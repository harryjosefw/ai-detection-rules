"""Test Sigma rules against sample logs.

For every rule in rules/, this script:
  1. reads the rule's detection logic,
  2. runs it against every event in logs/*.jsonl,
  3. checks the events it matched against tests/expected.yml.

It supports the parts of Sigma these rules use: field modifiers
(contains, startswith, endswith, re, all, cased, and the number
comparisons gt, gte, lt, lte), wildcards (* and ?),
null checks, and conditions with and / or / not / brackets / "1 of" / "all of".

Run:  python sigma_test.py
Exit code is 0 if every rule behaves as expected, 1 if not (useful for CI).
"""
import fnmatch
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).parent


# ---------- 1. Matching one field ----------

def value_matches(event_value, rule_value, modifiers):
    """Does one value from the event match one value from the rule?"""
    if rule_value is None:                      # "field: null" means the field is missing or empty
        return event_value in (None, "")
    if event_value is None:
        return False
    numeric = {"gt": float.__gt__, "gte": float.__ge__, "lt": float.__lt__, "lte": float.__le__}
    for name, compare in numeric.items():       # number comparisons, e.g. total_tokens|gte: 50000
        if name in modifiers:
            try:
                return compare(float(event_value), float(rule_value))
            except (TypeError, ValueError):
                return False                    # not a number, so it can't match
    text, pattern = str(event_value), str(rule_value)
    cased = "cased" in modifiers
    if "re" in modifiers:
        return re.search(pattern, text, 0 if cased else re.IGNORECASE) is not None
    if not cased:                               # Sigma is case-insensitive by default
        text, pattern = text.lower(), pattern.lower()
    if "contains" in modifiers:
        return pattern in text
    if "startswith" in modifiers:
        return text.startswith(pattern)
    if "endswith" in modifiers:
        return text.endswith(pattern)
    if "*" in pattern or "?" in pattern:        # plain values may use wildcards
        return fnmatch.fnmatchcase(text, pattern)
    return text == pattern


def field_matches(event, key, rule_values):
    """key is like 'message|contains|all'; rule_values is one value or a list."""
    field, *modifiers = key.split("|")
    values = rule_values if isinstance(rule_values, list) else [rule_values]
    event_value = event.get(field)
    results = [value_matches(event_value, v, modifiers) for v in values]
    return all(results) if "all" in modifiers else any(results)


def selection_matches(event, selection):
    """A selection is a map (every field must match) or a list of maps (any one)."""
    if isinstance(selection, list):
        return any(selection_matches(event, s) for s in selection)
    return all(field_matches(event, k, v) for k, v in selection.items())


# ---------- 2. The condition line ----------

TOKEN = re.compile(r"\(|\)|1 of \S+|all of \S+|[A-Za-z0-9_*]+")


def evaluate_condition(condition, event, detection):
    tokens = TOKEN.findall(condition)
    pos = 0

    def names_for(pattern):
        names = [n for n in detection if n != "condition"]
        return names if pattern == "them" else [n for n in names if fnmatch.fnmatch(n, pattern)]

    def atom():
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        if tok == "(":
            result = expr()
            pos += 1  # skip ")"
            return result
        if tok == "not":
            return not atom()
        if tok.startswith("1 of "):
            return any(selection_matches(event, detection[n]) for n in names_for(tok[5:]))
        if tok.startswith("all of "):
            return all(selection_matches(event, detection[n]) for n in names_for(tok[7:]))
        return selection_matches(event, detection[tok])

    def term():  # "and" binds tighter than "or"
        nonlocal pos
        result = atom()
        while pos < len(tokens) and tokens[pos] == "and":
            pos += 1
            right = atom()
            result = result and right
        return result

    def expr():
        nonlocal pos
        result = term()
        while pos < len(tokens) and tokens[pos] == "or":
            pos += 1
            right = term()
            result = result or right
        return result

    return expr()


def rule_matches(rule, event):
    detection = rule["detection"]
    return evaluate_condition(detection["condition"], event, detection)


# ---------- 3. Run every rule against every event ----------

def load_events():
    events = []
    for path in sorted((ROOT / "logs").glob("*.jsonl")):
        for line in path.read_text().splitlines():
            if line.strip():
                events.append(json.loads(line))
    return events


def main():
    events = load_events()
    expected = yaml.safe_load((ROOT / "tests" / "expected.yml").read_text()) or {}
    failures = 0
    rule_files = sorted((ROOT / "rules").glob("*.yml"))
    print(f"Testing {len(rule_files)} rule(s) against {len(events)} event(s)\n")

    for path in rule_files:
        rule = yaml.safe_load(path.read_text())
        hits = sorted(e["event_id"] for e in events if rule_matches(rule, e))
        want = expected.get(path.stem)
        if want is None:
            print(f"?    {path.stem}: matched {hits} (no expected results in tests/expected.yml)")
            continue
        missed = sorted(set(want.get("should_match", [])) - set(hits))
        false_pos = sorted(set(hits) & set(want.get("should_not_match", [])))
        if missed or false_pos:
            failures += 1
            print(f"FAIL {path.stem}")
            if missed:
                print(f"     missed (should have matched): {missed}")
            if false_pos:
                print(f"     false positives (should not have matched): {false_pos}")
        else:
            print(f"PASS {path.stem}: matched {hits}")

    print(f"\n{len(rule_files) - failures} passed, {failures} failed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
