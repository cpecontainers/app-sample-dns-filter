#!/usr/bin/env python3
"""Checks compatibility.yaml as the cpecontainers catalogue reads it.

The catalogue shows none of an app's records when one of them breaks a
rule, so a mistake is caught here, before it is merged. An app with no
compatibility.yaml passes: it has not been run on a gateway yet.

    python3 scripts/check-compatibility.py [file]

Needs PyYAML. Exits 1 if a record would not be shown.
"""

import datetime
import re
import sys
from urllib.parse import urlsplit

try:
    import yaml
except ImportError:
    sys.exit("check-compatibility.py needs PyYAML: pip install pyyaml, or apt install python3-yaml")

SLUG = r"[a-z0-9][a-z0-9.-]{0,62}"
problems = []


def bad(where, what):
    problems.append(f"{where}: {what}")


def mapping(value, where):
    if isinstance(value, dict):
        return value
    bad(where, "is missing" if value is None else "is not a set of names and values")
    return {}


def line(parent, name, where, most, needed=True):
    """One line of printable text."""
    value = parent.get(name)
    if value is None:
        if needed:
            bad(f"{where}.{name}", "is missing")
    elif not isinstance(value, str):
        bad(f"{where}.{name}", f"{value!r} is not text. Put it in quotes")
    elif len(value) > most:
        bad(f"{where}.{name}", f"is {len(value)} characters, and at most {most} are shown")
    elif re.search(r"[\x00-\x1f\x7f]", value):
        bad(f"{where}.{name}", "is more than one line")


def matching(parent, name, where, pattern, what):
    value = parent.get(name)
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        bad(f"{where}.{name}", "is missing" if value is None else f"{value!r} is not {what}")


def one_of(parent, name, where, choices):
    if parent.get(name) not in choices:
        bad(f"{where}.{name}", f"{parent.get(name)!r} is not one of {', '.join(choices)}")


def https(parent, name, where, needed):
    value = parent.get(name)
    if value is None and not needed:
        return
    if not isinstance(value, str) or len(value) > 300 or urlsplit(value).scheme != "https":
        bad(f"{where}.{name}", "is missing" if value is None else "is not an https address")


def record(r, where):
    matching(r, "appVersion", where, r"\d+\.\d+\.\d+[0-9A-Za-z.+-]{0,40}", "a version such as 0.1.0")
    if not isinstance(r.get("date"), datetime.date):
        matching(r, "date", where, r"\d{4}-\d{2}-\d{2}", "a date such as 2026-12-10")
    firmware = mapping(r.get("firmware"), f"{where}.firmware")
    for name, most in (("name", 60), ("version", 40), ("build", 80)):
        line(firmware, name, f"{where}.firmware", most)
    matching(firmware, "architecture", f"{where}.firmware", SLUG, "a name such as x86-64")
    one_of(firmware, "target", f"{where}.firmware", ("hardware", "emulated"))
    line(r, "executionEnvironment", where, 80, needed=False)
    evidence = mapping(r.get("evidence"), f"{where}.evidence")
    one_of(evidence, "tier", f"{where}.evidence", ("reproduced", "reported"))
    if evidence.get("tier") == "reproduced":
        https(evidence, "harness", f"{where}.evidence", True)
        https(evidence, "procedure", f"{where}.evidence", False)
    elif evidence.get("tier") == "reported":
        by = mapping(evidence.get("reportedBy"), f"{where}.evidence.reportedBy")
        line(by, "name", f"{where}.evidence.reportedBy", 80)
        https(by, "url", f"{where}.evidence.reportedBy", False)
    one_of(r, "result", where, ("pass", "partial", "fail"))
    if "measured" in r:
        memory = mapping(r["measured"], f"{where}.measured").get("memoryBytes", 1)
        if type(memory) is not int or not 0 < memory <= 10**12:
            bad(f"{where}.measured.memoryBytes", f"{memory!r} is not a number of bytes")
    checks = r.get("checks", [])
    if not isinstance(checks, list) or len(checks) > 40:
        bad(f"{where}.checks", "is not a list of at most 40")
        return
    for n, c in enumerate(checks, 1):
        c = mapping(c, f"{where}.checks {n}")
        here = f"{where} {c.get('name', f'check {n}')}"
        matching(c, "name", here, SLUG, "a name such as uninstall")
        one_of(c, "result", here, ("pass", "fail", "unavailable"))
        line(c, "note", here, 240, needed=False)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "compatibility.yaml"
    try:
        with open(path, "rb") as f:
            text = f.read()
    except FileNotFoundError:
        print(f"PASS  no {path} yet")
        return 0
    try:
        whole = mapping(yaml.safe_load(text), path)
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        print(f"FAIL  {path} is not YAML: {e}")
        return 1
    if len(text) > 128 * 1024:
        bad(path, "is over 128 KB")
    one_of(whole, "apiVersion", path, ("cpecontainers.io/v1alpha1",))
    one_of(whole, "kind", path, ("CompatibilityRecords",))
    records = whole.get("records")
    if not isinstance(records, list) or len(records) > 500:
        bad("records", "is not a list of at most 500")
        records = []
    for n, r in enumerate(records, 1):
        r = mapping(r, f"record {n}")
        name = r["firmware"].get("name") if isinstance(r.get("firmware"), dict) else None
        record(r, f"record {n} ({name})" if name else f"record {n}")
    for p in problems:
        print(f"FAIL  {p}")
    if not problems:
        print(f"PASS  {len(records)} compatibility records")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
