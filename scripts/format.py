#!/usr/bin/env python3
"""Format the Java sources, or report the ones that are not formatted.

This is the single implementation of the formatting rule; `format.ps1`
and `format.sh` are thin wrappers around it so that Windows, Linux and
macOS all enforce exactly the same set of files and the same exclusions.

Usage:
    python scripts/format.py            # rewrite the sources in place
    python scripts/format.py --check    # report unformatted files, change nothing

Exit code:
    0  everything is formatted (or was just formatted)
    1  --check found unformatted files
    2  the formatter could not be run

Why a script and not a Maven plugin:
    fmt-maven-plugin 2.9 bundles google-java-format 1.7, which predates
    text blocks and cannot parse this codebase -- it fails with
    "需要';'" on a triple-quoted string literal. Pinning a standalone
    jar keeps the formatter version explicit.

Why the exclusions:
    `plumb-dfa/src/test/resources/juliet-corpus/` holds Juliet corpus
    fixtures. They are TEST DATA, not Plumb source: they are deliberately
    malformed (two of them do not even parse), and reformatting them
    would corrupt the corpus the engine is measured against. The
    `testcase/` tree holds measurement fixtures with hand-placed line
    pins; reformatting those would move the lines the manifests point
    at, so they are excluded too.

Why the whole tree in one formatter run:
    The pre-commit hook calls --check on every commit. Invoking the
    formatter once per file costs a JVM start-up per file -- 11 minutes
    over this repository, which is exactly long enough that people
    start passing --no-verify. One run over all the files costs about
    30 seconds. The gate is only useful if it is cheap enough to keep.
"""
import argparse
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _formatter import format_paths, formatter_jar  # noqa: E402

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Directory prefixes (relative to the repo root) that are NOT Plumb source.
#
# Each exclusion has a REASON, and the reason is not "it was easier".
# A file that is excluded is a file that no gate looks at, so the
# reason has to say who is responsible for it instead -- otherwise the
# exclusion is a silent hole that looks like coverage.
EXCLUDED_PREFIXES = (
    # The Juliet corpus: measurement data, not Plumb sources. A licence
    # header on a fixture would move the line numbers the manifests pin.
    "plumb-dfa/src/test/resources/juliet-corpus/",
    # The same, at the top level.
    "testcase/",
    # Third-party sources carried VERBATIM as parity fixtures. These
    # are not Plumb's code and not under Plumb's licence: the upstream
    # java-sca-ast-dsl project is Apache-2.0, and its test case is
    # copied byte for byte so the parity test runs against the real
    # file. Putting Plumb's MIT header on an Apache-2.0 file would
    # (a) misattribute it and (b) break the "copied verbatim" claim
    # that makes the parity test worth running.
    "plumb-dsl-kotlin/src/test/resources/upstream/",
    ".aethercode/",
    "target/",
)

# The module source roots that hold Plumb's own code.
#
# `plumb-build` is a parent pom with three focused modules, so its
# sources live under `plumb-build/plumb-build-*/src`. Listing the old
# `plumb-build/src` path would match nothing -- and a source root that
# matches nothing is a silent hole: those files would be neither
# formatted nor gated, and nobody would notice.
SOURCE_ROOTS = (
    "plumb-parser/src",
    "plumb-tac/src",
    "plumb-rules/src",
    "plumb-style/src",
    "plumb-reporter/src",
    "plumb-dfa/src",
    "plumb-build/plumb-build-core/src",
    "plumb-build/plumb-build-maven/src",
    "plumb-build/plumb-build-capture/src",
    "plumb-ai/src",
    "plumb-main/src",
    # The language frontends. They are the module this project spends most of
    # its TAC work on -- six frontends, the shared wire mapper, and their
    # tests -- and they were NOT on this list, which means neither this gate
    # nor the licence gate (which reads the same list) had ever looked at
    # them: 121 files, of which 46 were not in the formatter's shape and 37
    # carried no licence header.
    #
    # A module that is not on the list is a module nothing checks -- and the
    # gap is invisible from the gate's own output, because a gate that never
    # reads a file cannot report it.
    "plumb-frontend/src",
    # The Kotlin DSL module. The FORMATTER has nothing to say about it --
    # google-java-format reads .java only -- but the root is listed
    # because these roots are the project's list of where source lives,
    # and the licence gate reads the same list. A module that is not on
    # the list is a module nothing checks.
    "plumb-dsl-kotlin/src",
)

# Source roots the gate deliberately checks no file of, and the reason.
#
# A root in this list is not a hole: the Java files it holds are
# third-party sources carried verbatim, or measurement fixtures with
# hand-placed line pins, and both are excluded on purpose.
#
# A root that is swallowed by an exclusion and is NOT on this list IS a
# hole: the gate would check nothing there and say nothing about it,
# which is the same silence the root list above was written to prevent.
# The list is short on purpose -- adding a name to it is a decision, and
# a decision that a reader can see.
UNCOVERED_ROOTS = {
    "plumb-dsl-kotlin/src": (
        "the module's Java files are third-party parity fixtures and "
        "measurement fixtures, both excluded on purpose"
    ),
}


def matching_prefixes(rel_path):
    """The exclusion prefixes that cover this path, most specific first."""
    norm = rel_path.replace(os.sep, "/")
    hits = []
    for prefix in EXCLUDED_PREFIXES:
        if norm.startswith(prefix) or ("/" + prefix) in ("/" + norm):
            hits.append(prefix)
    return sorted(hits, key=len, reverse=True)


def is_excluded(rel_path):
    return bool(matching_prefixes(rel_path))


def java_sources():
    """Every Plumb source file, excluding the fixtures.

    The second value is the list of source roots that hold Java files but
    contribute NONE of them to the gate.  Whether such a root is a hole is
    decided against UNCOVERED_ROOTS: a root that is on the list is skipped
    on purpose, and a root that is not is a hole the gate has to report.
    """
    out = []
    swallowed = []
    for root in SOURCE_ROOTS:
        base = os.path.join(REPO, root)
        if not os.path.isdir(base):
            continue
        found = 0
        kept = 0
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d != "target"]
            for name in filenames:
                if not name.endswith(".java"):
                    continue
                found += 1
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, REPO)
                if is_excluded(rel):
                    continue
                kept += 1
                out.append(full)
        if found and not kept:
            swallowed.append(root)
    return sorted(out), swallowed


def ensure_formatter():
    try:
        return formatter_jar()
    except Exception as exc:  # noqa: BLE001 - report and stop
        print("FAILED to obtain the formatter: %s" % exc)
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="report unformatted files instead of rewriting them")
    args = parser.parse_args()

    jar = ensure_formatter()
    if not jar:
        return 2

    files, swallowed = java_sources()
    if not files:
        print("no source files found")
        return 2
    if swallowed:
        print("these source roots hold Java files but contribute none of them:")
        for root in swallowed:
            reason = UNCOVERED_ROOTS.get(root)
            if reason is None:
                print("    %s -- not on the list of roots the gate skips" % root)
            else:
                print("    %s -- skipped on purpose: %s" % (root, reason))
        if any(root not in UNCOVERED_ROOTS for root in swallowed):
            print("a source root nobody checks is a hole in the gate's answer")
            return 2

    try:
        if args.check:
            unformatted = format_paths(jar, files, replace=False)
        else:
            format_paths(jar, files, replace=True)
            # After rewriting, ask again so the report names the files
            # that are STILL not formatted. Anything left here is a
            # file the formatter could not converge on, which is worth
            # surfacing rather than hiding behind "reformatted N".
            unformatted = format_paths(jar, files, replace=False)
    except RuntimeError as exc:
        print("the formatter could not process the sources:")
        print(str(exc))
        return 2

    print("checked %d source files" % len(files))
    if unformatted:
        print("%d file(s) are NOT formatted:" % len(unformatted))
        for path in unformatted[:40]:
            print("    " + os.path.relpath(path, REPO).replace(os.sep, "/"))
        if len(unformatted) > 40:
            print("    ... and %d more" % (len(unformatted) - 40))
        if args.check:
            return 1
        return 2

    print("all files are formatted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
