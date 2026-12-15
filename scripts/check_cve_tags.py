#!/usr/bin/env python3
"""Check the CVE tags on detection rules.

A rule that detects exploitation of one specific CVE says so with a tag in SigmaHQ's form,
`cve.YYYY-NNNN` (lower case, a dot, the year, a dash, four to seven digits). Sigma rules put
it in their `tags` list; SQL rules put it on their `-- tags:` header line.

Offline (the default) this fails on any tag that starts with "cve" but is not exactly that
form. With --online it also asks the CVE Program's public API whether each CVE exists and is
PUBLISHED. A network failure fails the check: an unverified tag is not a passing tag.

Standard library only. When PyYAML is installed (it is in CI) Sigma tags are also read
with it, and the check fails if the two readings differ. Run: python3 -I scripts/check_cve_tags.py [--online] [--rules DIR]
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


class TagError(Exception):
    """A rule's tags could not be read with confidence. The check fails on it."""


def sigma_tags(text: str) -> list[str]:
    """The entries of a Sigma rule's top-level `tags` key, standard library only.

    Reads a block list (indented or at zero indent), a flow list (on one line or several) and
    a single scalar. Raises TagError when a `tags:` key is present but yields nothing this can
    read, so an unusual form fails the check instead of slipping past it.
    """
    tags: list[str] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^tags:(.*)$", line)
        if not m:
            continue
        rest = _strip_comment(m.group(1)).strip()
        got: list[str] = []
        if rest.startswith("["):
            buf, j = rest, i
            while "]" not in buf:
                j += 1
                if j >= len(lines):
                    raise TagError(f"line {i + 1}: flow list under tags is never closed")
                buf += " " + _strip_comment(lines[j]).strip()
            inner = buf[buf.index("[") + 1:buf.rindex("]")]
            got = [_unquote(t) for t in inner.split(",") if t.strip()]
        elif rest[:1] in ("|", ">", "{", "&", "*", "!"):
            raise TagError(f"line {i + 1}: tags in a form this checker does not read: {rest!r}")
        elif rest:
            got = [_unquote(rest)]
        else:
            for item in lines[i + 1:]:
                if not item.strip() or item.lstrip().startswith("#"):
                    continue
                im = re.match(r"^\s*-(?:\s+(.*))?$", item)
                if im:
                    got.append(_unquote(_strip_comment(im.group(1) or "")))
                elif not item[:1].isspace():
                    break  # next top-level key
                else:
                    raise TagError(f"line {i + 1}: unexpected line under tags: {item.strip()!r}")
        got = [t for t in got if t]
        if not got:
            raise TagError(f"line {i + 1}: tags key present but no tag could be read")
        tags += got
    return tags


def yaml_tags(text: str, yaml) -> list[str]:
    """The top-level tags of every document in a Sigma file, as PyYAML reads them."""
    tags: list[str] = []
    for doc in yaml.safe_load_all(text):
        if not isinstance(doc, dict) or "tags" not in doc:
            continue
        t = doc["tags"]
        items = t if isinstance(t, list) else [t]
        tags += [str(x) for x in items if x is not None]
    return tags


def rule_tags(path: pathlib.Path, text: str, yaml=None) -> list[str]:
    """A rule's tags. For Sigma, when PyYAML is given, both parsers must agree or this fails."""
    if path.suffix == ".sql":
        return sql_tags(text)
    tags = sigma_tags(text)
    if yaml is not None:
        try:
            ytags = yaml_tags(text, yaml)
        except yaml.YAMLError as e:
            raise TagError(f"YAML does not parse: {e}") from None
        if sorted(ytags) != sorted(tags):
            raise TagError(f"tag parsers disagree: YAML read {sorted(ytags)}, "
                           f"standard library read {sorted(tags)}")
    return tags


def sql_tags(text: str) -> list[str]:
    """The tags on a SQL rule's `-- tags:` line, read from the leading comment header only.

    Tags must sit on that one line. A `--` line right after it that starts with attack. or
    cve. looks like a continuation, so it raises TagError instead of being silently dropped.
    """
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not line.startswith("--"):
            if line.strip():
                break  # header ends at the first line of SQL
            continue
        m = re.match(r"^--\s*tags:\s*(.+)$", line)
        if m:
            nxt = lines[i + 1] if i + 1 < len(lines) else ""
            if re.match(r"^--\s*(attack\.|cve\.)", nxt, re.I):
                raise TagError(f"line {i + 2}: looks like more tags after the -- tags: line; "
                               "keep all tags on that one line")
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


def load_yaml():
    """PyYAML if it is installed (it is in CI), else None and the standard-library parser alone."""
    try:
        import yaml
    except ImportError:
        return None
    return yaml


def scan(rules: pathlib.Path, yaml=None) -> tuple[list[tuple[pathlib.Path, str, str]], list[str]]:
    """Every cve-looking tag in the rules tree, as (file, tag, CVE id or 'malformed'), and
    every file whose tags could not be read."""
    found, errors = [], []
    files = sorted(rules.rglob("*.yml")) + sorted(rules.rglob("*.yaml")) + sorted(rules.rglob("*.sql"))
    for f in files:
        try:
            tags = rule_tags(f, f.read_text(encoding="utf-8"), yaml)
        except TagError as e:
            errors.append(f"{f}: {e}")
            continue
        for t in tags:
            c = classify(t)
            if c:
                found.append((f, t, c))
    return found, errors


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

    yaml = load_yaml()
    found, errors = scan(rules, yaml)
    for e in errors:
        print(f"FAIL {e}")
    bad = len(errors)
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
    mode += ", Sigma tags read by PyYAML and the standard library" if yaml else ", standard library parser only"
    print(f"{len(found)} cve tag(s) checked ({mode}), {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
