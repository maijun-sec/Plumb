# -*- coding: utf-8 -*-
"""Where the coverage work lives.

The corpus is GENERATED, not stored: `gen_all.py` writes the thirty
cases of every language into the work directory, and `bench.py` measures
them there.  The work directory is outside the repository by default, so the
generated sources never end up in a commit.

    PLUMB_COVERAGE_WORK=D:\\work\\tmp\\cov   python scripts/gen_all.py
"""
import os

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(SCRIPTS, os.pardir, os.pardir, os.pardir))
WORK = os.environ.get("PLUMB_COVERAGE_WORK") or os.path.join(
    REPO, "docs", "language-coverage", "work")
CASES = os.path.join(WORK, "cases")
CVE = os.path.join(WORK, "cve")
SUMMARY = os.path.join(WORK, "summary.json")
CVE_SCAN = os.path.join(WORK, "cve_scan.json")

# The languages the analysis supports, in the order the report lists them.
LANGUAGES = ["java", "kotlin", "scala", "python", "php",
             "ts", "js", "arkts", "go", "csharp"]
