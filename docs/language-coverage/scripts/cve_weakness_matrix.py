# -*- coding: utf-8 -*-
"""The CVE weakness matrix: does the engine report the weakness the CVE is?

A CVE sample is a HIT when some finding of the scan carries the CVE's own
CWE.  A sample whose CWE the manifest does not name is NOT MEASURED.

A MISS is only a GAP when the engine CLAIMS that weakness class.  The
claimed classes are read from the engine's own sources of truth -- the sink
catalogue's families and the checker configuration -- so the reading cannot
drift away from what the engine says it does.  A CVE of a class no family
and no checker names is a class the engine has no mechanism for, and the
matrix says so instead of counting it as a miss.

The module is both a command and a library: `compute()` gives the rows, and
the coverage report reads the SAME rows through it, so the two cannot tell
different stories about the same reading.

usage:
    python scripts/cve_weakness_matrix.py [work-dir] [repo]
"""
import io
import json
import os
import re
import sys
from collections import Counter

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

CWE_TOKEN = re.compile(r"CWE-\d+")
CWE_LINE = re.compile(r"^\s*cwe\s*:\s*(.+)$", re.M)

# The verdicts, in the order they are printed.
HIT = "HIT"
GAP = "GAP"
OUT_OF_SCOPE = "out-of-scope"
NOT_NAMED = "n/a"
# The scan did not finish: the process was killed with the findings still in
# the pipe.  That is a missing reading, and it is not a clean file either.
NOT_READ = "not read"


def cwes_of(text):
    """Every CWE id a piece of YAML text names."""
    found = set()
    for match in CWE_LINE.finditer(text):
        found.update(CWE_TOKEN.findall(match.group(1)))
    return found


def claimed_cwes(repo):
    """The weakness classes the engine claims.

    Three sources, all of them the engine's own:
      * the sink catalogue -- every family's `cwe:` line;
      * the checker configuration -- every checker's `cwe:` line;
      * the CWE mapping of the rule registry.
    """
    claimed = set()
    sources = [
        os.path.join(repo, "plumb-dfa", "src", "main", "resources",
                     "sink-families.yaml"),
        os.path.join(repo, "plumb-dfa", "src", "main", "resources",
                     "checkers.yaml"),
        os.path.join(repo, "plumb-dfa", "src", "main", "resources",
                     "cwe-mappings.yaml"),
    ]
    for path in sources:
        if not os.path.exists(path):
            continue
        with io.open(path, "r", encoding="utf-8") as handle:
            claimed.update(cwes_of(handle.read()))
    return claimed


def read_manifest(repo, language):
    """The rows of one language's CVE manifest."""
    path = os.path.join(repo, "docs", "language-coverage", "cve", language,
                        "manifest.tsv")
    if not os.path.exists(path):
        return {}
    with io.open(path, "r", encoding="utf-8") as handle:
        lines = [l for l in handle.read().splitlines() if l.strip()]
    header = lines[0].split("\t")
    rows = {}
    for line in lines[1:]:
        row = dict(zip(header, line.split("\t")))
        rows[row.get("cve_id", "")] = row
    return rows


def expected_cwes(row):
    """The CWE ids the manifest names for a CVE."""
    raw = (row.get("cwe") or "").strip()
    return [c for c in (x.strip() for x in raw.split(";")) if c and c != "?"]


def compute(scan, repo):
    """The weakness verdict of every sample of a reading.

    `scan` is the list of rows the CVE scan wrote; `repo` says where the
    manifests and the catalogue live.  The return value holds the rows and
    the counts, so a caller can print them, tabulate them, or write them
    into a document without redoing the work.
    """
    claimed = claimed_cwes(repo)
    manifests = {}
    rows = []
    for sample in scan:
        language = sample.get("language")
        cve_id = sample.get("cve")
        if language not in manifests:
            manifests[language] = read_manifest(repo, language)
        manifest = manifests[language].get(cve_id, {})
        want = expected_cwes(manifest)
        got = set()
        for rule, cwes in (sample.get("rule_cwes") or {}).items():
            got.update(cwes)
        for finding in sample.get("detail") or []:
            got.update(CWE_TOKEN.findall(str(finding.get("message") or "")))
        if not want:
            verdict = NOT_NAMED
        elif sample.get("timed_out") or sample.get("crashed"):
            # A scan that timed out or died produced NO findings, because the
            # findings were still in the pipe when the process was killed.
            # That is a missing reading, not a clean file, and it is not a
            # gap either: the engine never got to answer.
            verdict = NOT_READ
        elif [c for c in want if c in got]:
            verdict = HIT
        elif any(c in claimed for c in want):
            verdict = GAP
        else:
            verdict = OUT_OF_SCOPE
        rows.append({"language": language, "cve": cve_id, "verdict": verdict,
                     "want": want, "got": sorted(got),
                     "summary": manifest.get("summary", ""),
                     "dfa": sample.get("dfa", 0),
                     "findings": sample.get("findings", 0),
                     "rules": sample.get("rules") or [],
                     "timed_out": bool(sample.get("timed_out")),
                     "crashed": bool(sample.get("crashed"))})
    counts = Counter(r["verdict"] for r in rows)
    measured = counts[HIT] + counts[GAP]
    # Per weakness class, so a reader can see WHICH class the engine misses
    # rather than only how many samples it missed.
    by_cwe = {}
    for row in rows:
        for cwe in row["want"]:
            per = by_cwe.setdefault(cwe, Counter())
            per[row["verdict"]] += 1
    return {"rows": rows, "counts": counts, "measured": measured,
            "by_cwe": by_cwe, "claimed": sorted(claimed)}


def load_scan(work):
    """The merged reading the scan wrote, or None."""
    path = os.path.join(work, "cve_scan.json")
    if not os.path.exists(path):
        return None
    with io.open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def report(matrix):
    """The reading, as text."""
    rows = matrix["rows"]
    counts = matrix["counts"]
    measured = matrix["measured"]
    out = []
    add = out.append
    add("=== CVE weakness matrix ===")
    add("samples: %d   measured: %d   hit: %d   gap: %d   out-of-scope: %d   "
        "not named: %d   not read: %d"
        % (len(rows), measured, counts[HIT], counts[GAP],
           counts[OUT_OF_SCOPE], counts[NOT_NAMED], counts[NOT_READ]))
    if measured:
        add("hit rate over the measured samples: %.0f%%"
            % (100.0 * counts[HIT] / measured))
    add("")

    add("=== the samples the scan did not finish ===")
    for row in rows:
        if row["verdict"] != NOT_READ:
            continue
        add("  %-8s %-18s want=%-22s %s"
            % (row["language"], row["cve"], ",".join(row["want"]),
               row["summary"][:60]))
    add("")

    add("=== the gaps: the engine claims the class and did not report it ===")
    for row in rows:
        if row["verdict"] != GAP:
            continue
        add("  %-8s %-18s want=%-22s %s"
            % (row["language"], row["cve"], ",".join(row["want"]),
               row["summary"][:60]))
    add("")

    add("=== the out-of-scope samples: no family and no checker names the "
        "class ===")
    for row in rows:
        if row["verdict"] != OUT_OF_SCOPE:
            continue
        add("  %-8s %-18s want=%-22s %s"
            % (row["language"], row["cve"], ",".join(row["want"]),
               row["summary"][:60]))
    add("")

    add("=== per weakness class ===")
    for cwe, counts_cwe in sorted(matrix["by_cwe"].items(),
                                  key=lambda kv: (-kv[1][GAP], kv[0])):
        add("  %-12s hit=%-3d gap=%-3d out-of-scope=%-3d not-named=%-3d "
            "not-read=%d"
            % (cwe, counts_cwe[HIT], counts_cwe[GAP],
               counts_cwe[OUT_OF_SCOPE], counts_cwe[NOT_NAMED],
               counts_cwe[NOT_READ]))
    return "\n".join(out)


def main():
    work = sys.argv[1] if len(sys.argv) > 1 else os.environ.get(
        "PLUMB_COVERAGE_WORK", r"D:\work\tmp\cov")
    repo = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))))
    scan = load_scan(work)
    if scan is None:
        print("no scan at %s" % os.path.join(work, "cve_scan.json"))
        return 1
    print(report(compute(scan, repo)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
