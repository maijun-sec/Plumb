# -*- coding: utf-8 -*-
"""Build the CVE manifest of every language, with the fix commit when the
collection cache knows it.

The CWE and the summary come from OSV's own record for the CVE.  The fix
commit comes from the collection cache: the sample is the state BEFORE that
commit, so the commit pins the sample exactly.

usage: make_cve_manifest.py
"""
import io
import json
import os
import re
import urllib.request

CVE_ROOT = paths.CVE
CACHE = os.path.join(paths.CVE, "_work")
OSV = "https://osv.dev/v1/vulns/%s"

HEADER = "cve_id\tproject\tfix_commit\tfiles\tcwe\tsummary"


def fix_commits():
    """Every (cve -> fix sha) the collection cache knows."""
    found = {}
    if not os.path.isdir(CACHE):
        return found
    for root, _, names in os.walk(CACHE):
        for name in names:
            if not name.endswith(".json"):
                continue
            path = os.path.join(root, name)
            try:
                with io.open(path, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
            except Exception:
                continue
            for row in walk_records(data):
                cve = str(row.get("cve") or row.get("id") or "").upper()
                sha = row.get("fix_sha") or row.get("fix") or row.get("sha")
                if cve.startswith("CVE-") and sha:
                    found.setdefault(cve, str(sha))
    return found


def walk_records(data):
    if isinstance(data, list):
        for item in data:
            for row in walk_records(item):
                yield row
    elif isinstance(data, dict):
        if "cve" in data or "fix_sha" in data:
            yield data
        for value in data.values():
            if isinstance(value, (list, dict)):
                for row in walk_records(value):
                    yield row


def fetch(cve_id):
    try:
        with urllib.request.urlopen(OSV % cve_id, timeout=30) as handle:
            return json.loads(handle.read().decode("utf-8"))
    except Exception:
        return {}


def cwe_of(record):
    cwes = []
    for entry in record.get("database_specific", {}).get("cwe_ids", []) or []:
        cwes.append(str(entry).upper())
    for item in record.get("affected", []) or []:
        for entry in item.get("database_specific", {}).get("cwe_ids", []) or []:
            cwes.append(str(entry).upper())
    seen = []
    for cwe in cwes:
        if cwe not in seen:
            seen.append(cwe)
    return ",".join(seen) if seen else "?"


def summary_of(record):
    text = str(record.get("summary") or "").strip()
    if not text:
        details = str(record.get("details") or "").strip()
        text = details.split("\n")[0] if details else ""
    text = re.sub(r"\s+", " ", text)
    return text[:200] if text else "?"


def project_of(directory):
    for root, _, files in os.walk(directory):
        for name in files:
            rel = os.path.relpath(os.path.join(root, name), directory)
            rel = rel.replace("\\", "/")
            head = rel.split("/")[0]
            if head in ("src", "lib", "libs", "internal", "pkg", "cmd",
                        "framework", "django", "setuptools", "aiohttp"):
                parts = rel.split("/")
                return parts[1] if len(parts) > 1 else head
            return head
    return "?"


def main():
    fixes = fix_commits()
    print("fix commits known for %d CVEs" % len(fixes))
    languages = sorted(name for name in os.listdir(CVE_ROOT)
                       if os.path.isdir(os.path.join(CVE_ROOT, name))
                       and not name.startswith("_"))
    for language in languages:
        base = os.path.join(CVE_ROOT, language)
        cves = sorted(name for name in os.listdir(base)
                      if os.path.isdir(os.path.join(base, name)))
        if not cves:
            continue
        rows = [HEADER]
        for cve_id in cves:
            directory = os.path.join(base, cve_id)
            files = sum(len(names) for _, _, names in os.walk(directory))
            record = fetch(cve_id)
            rows.append("\t".join([
                cve_id,
                project_of(directory),
                fixes.get(cve_id, "?"),
                str(files),
                cwe_of(record),
                summary_of(record),
            ]))
        path = os.path.join(base, "manifest.tsv")
        with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(rows) + "\n")
        print("%-8s %d CVEs -> %s" % (language, len(cves), path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
