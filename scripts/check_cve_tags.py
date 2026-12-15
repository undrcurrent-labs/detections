#!/usr/bin/env python3
"""Check the CVE tags on detection rules.

A rule that detects exploitation of one specific CVE says so with a tag in SigmaHQ's form,
`cve.YYYY-NNNN` (lower case, a dot, the year, a dash, four to seven digits). Sigma rules put
it in their `tags` list; SQL rules put it on their `-- tags:` header line.

Offline (the default) this fails on any tag that starts with "cve" but is not exactly that
form. With --online it also asks the CVE Program's public API whether each CVE exists and is
PUBLISHED. A network failure fails the check: an unverified tag is not a passing tag.

Standard library only. Run: python3 -I scripts/check_cve_tags.py [--online] [--rules DIR]
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request

# Same pattern as cves_of() in intel/intel_bot.py, which reads SigmaHQ's tags. That function
# lower-cases first; here case is part of the format, so "CVE.2021-44228" is malformed.
TAG_RE = re.compile(r"^cve\.(\d{4}-\d{4,7})$")
API = "https://cveawg.mitre.org/api/cve/{}"
TIMEOUT = 20  # seconds per request


def sigma_tags(text: str) -> list[str]:
    """The entries of a Sigma rule's top-level `tags` list, block or flow style."""
    tags: list[str] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^tags:\s*(.*)$", line)
        if not m:
            continue
        rest = _strip_comment(m.group(1)).strip()
        if rest.startswith("["):
            inner = rest.strip("[]")
            tags += [_unquote(t) for t in inner.split(",") if t.strip()]
            continue
        for item in lines[i + 1:]:
            if not item.strip() or item.lstrip().startswith("#"):
                continue
            if not item[:1].isspace():
                break  # next top-level key
            im = re.match(r"^\s+-\s*(.*)$", item)
            if im:
                tags.append(_unquote(_strip_comment(im.group(1))))
    return [t for t in tags if t]


def sql_tags(text: str) -> list[str]:
    """The tags on a SQL rule's `-- tags:` line, read from the leading comment header only."""
    for line in text.splitlines():
        if not line.startswith("--"):
            if line.strip():
                break  # header ends at the first line of SQL
            continue
        m = re.match(r"^--\s*tags:\s*(.+)$", line)
        if m:
            return [t.strip() for t in m.group(1).split(",") if t.strip()]
    return []


def _strip_comment(s: str) -> str:
    return re.split(r"\s+#", s, maxsplit=1)[0]


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        s = s[1:-1]
    return s.strip()


def classify(tag: str) -> str | None:
    """'CVE-YYYY-NNNN' for a well-formed cve tag, 'malformed' for a bad one, None otherwise."""
    if not tag.lower().startswith("cve"):
        return None
    m = TAG_RE.match(tag)
    return "CVE-" + m.group(1) if m else "malformed"


def scan(rules: pathlib.Path) -> list[tuple[pathlib.Path, str, str]]:
    """Every cve-looking tag in the rules tree, as (file, tag, CVE id or 'malformed')."""
    found = []
    files = sorted(rules.rglob("*.yml")) + sorted(rules.rglob("*.yaml")) + sorted(rules.rglob("*.sql"))
    for f in files:
        text = f.read_text(encoding="utf-8")
        tags = sql_tags(text) if f.suffix == ".sql" else sigma_tags(text)
        for t in tags:
            c = classify(t)
            if c:
                found.append((f, t, c))
    return found


def record_state(cve: str, body: bytes) -> str:
    """The state of a CVE record from the API's JSON. The JSON is data: only two fields are read."""
    try:
        doc = json.loads(body)
        meta = doc["cveMetadata"]
        if str(meta["cveId"]).upper() != cve:
            return "mismatched id"
        return str(meta["state"]).upper()
    except (ValueError, KeyError, TypeError):
        return "unreadable record"


def lookup(cve: str) -> tuple[bool, str]:
    """(ok, reason) for one CVE id from the CVE Program's API."""
    req = urllib.request.Request(API.format(cve), headers={
        "Accept": "application/json", "User-Agent": "detections-cve-tag-check"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            if r.status != 200:
                return False, f"HTTP {r.status}"
            state = record_state(cve, r.read(2_000_000))
    except urllib.error.HTTPError as e:
        return False, "not found" if e.code == 404 else f"HTTP {e.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return False, f"network failure ({getattr(e, 'reason', e)}): could not verify"
    return (state == "PUBLISHED"), state


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rules", default="rules", help="rules folder (default: rules)")
    ap.add_argument("--online", action="store_true", help="also check each CVE exists and is PUBLISHED")
    args = ap.parse_args(argv)

    rules = pathlib.Path(args.rules)
    if not rules.is_dir():
        print(f"no rules folder at {rules}")
        return 2

    found = scan(rules)
    bad = 0
    cache: dict[str, tuple[bool, str]] = {}
    for f, tag, cve in found:
        if cve == "malformed":
            print(f"FAIL {f}: {tag!r} is not a cve tag in the form cve.YYYY-NNNN (lower case)")
            bad += 1
            continue
        if not args.online:
            print(f"ok   {f}: {tag} (format)")
            continue
        if cve not in cache:
            cache[cve] = lookup(cve)
        ok, why = cache[cve]
        print(f"{'ok  ' if ok else 'FAIL'} {f}: {tag} ({cve} {why})")
        bad += 0 if ok else 1

    mode = "format and CVE record" if args.online else "format only"
    print(f"{len(found)} cve tag(s) checked ({mode}), {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
