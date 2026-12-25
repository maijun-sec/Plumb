#!/usr/bin/env python3
"""Prove that the measurement gate bites.

A gate that checks nothing reports success. This script breaks the
measurement on purpose -- one defect at a time -- and checks that the gate
FAILS each time. A mutation that survives is a hole in the gate.

    python scripts/mutate_juliet_measurement.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# A gate that dies while printing its result has measured nothing. The
# console's code page is not UTF-8 on every machine, so force the streams
# to UTF-8 and replace what cannot be encoded instead of crashing.
#
# reconfigure() and not a fresh TextIOWrapper: this file is imported as a
# module by another gate, and a second wrapper would take over the same
# buffer. The first wrapper would then be collected, and collecting it
# closes the buffer the new one is still using -- the next gate to wrap
# the stream would die on a closed buffer, having measured nothing.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


REPO = Path(__file__).resolve().parent.parent
MEASUREMENT = REPO / "docs" / "juliet-coverage" / "scripts" / "measurement"
GATE = REPO / "scripts" / "check_juliet_measurement.py"


def run_gate() -> bool:
    """True when the gate passes."""
    proc = subprocess.run(
        [sys.executable, str(GATE)],
        capture_output=True, encoding="utf-8", errors="replace",
        text=True,
        cwd=str(REPO),
    )
    return proc.returncode == 0


# Each mutation is (name, file to patch, original text, replacement text).
MUTATIONS = [
    (
        "a method's span is dropped",
        MEASUREMENT / "measure.py",
        "        m = DECL.match(stripped) or DECL_WITH_COMMENT.match(stripped)\n"
        "        if not m:\n"
        "            continue\n"
        "        name = m.group(\"name\")",
        "        m = DECL.match(stripped) or DECL_WITH_COMMENT.match(stripped)\n"
        "        if not m:\n"
        "            continue\n"
        "        name = m.group(\"name\")\n"
        "        if name == 'helperBad':\n"
        "            continue",
    ),
    (
        "a declaration with a trailing comment stops matching",
        MEASUREMENT / "measure.py",
        "        m = DECL.match(stripped) or DECL_WITH_COMMENT.match(stripped)",
        "        m = DECL.match(stripped)",
    ),
    (
        "the helper is attributed to nobody",
        MEASUREMENT / "measure.py",
        "                out.setdefault(callee, method)",
        "                pass",
    ),
    (
        "a helper is attributed to any method, not just bad*/good*",
        MEASUREMENT / "measure.py",
        '        if not (helper.startswith("bad") or helper.startswith("good"))\n'
        '        and (caller.startswith("bad") or caller.startswith("good"))',
        "        True",
    ),
    (
        "the sink helper is counted as a testcase of its own",
        MEASUREMENT / "score.py",
        "    canonical: set[tuple[str, str]] = set()\n"
        "    for group in (groups or {}).get(cwe, []):",
        "    canonical: set[tuple[str, str]] = set()\n"
        "    for name in files:\n"
        "        for m in span_cache.get(name, {}):\n"
        "            if m.startswith(\"bad\") or m.startswith(\"good\"):\n"
        "                canonical.add((name, m))\n"
        "    for group in []:",
    ),
    (
        "the call that leaves the file is not followed",
        MEASUREMENT / "score.py",
        "                out.setdefault((target, callee), (name, method))",
        "                pass",
    ),
    (
        "the method identity is the name instead of the declaration site",
        MEASUREMENT / "score.py",
        '    tp_method_list = sorted("%s::%s" % (f, m) for (f, m) in tp_methods)',
        '    tp_method_list = sorted("%s::%s" % (m, f) for (f, m) in tp_methods)',
    ),
    (
        "the missed methods are not named",
        MEASUREMENT / "score.py",
        '    fn_method_list = sorted("%s::%s" % (f, m)\n'
        '                            for (f, m) in set(positives) - tp_methods)',
        "    fn_method_list = []",
    ),
    (
        "the corpus's label is ignored",
        MEASUREMENT / "score.py",
        '        label = labels_for_cwe.get((f, m))',
        "        label = None",
    ),
    (
        "a call in the middle of an expression is not seen",
        MEASUREMENT / "measure.py",
        "            pattern = call_pattern(callee)",
        '            pattern = re.compile(r"^\\s*" + re.escape(callee) + r"\\s*\\(")',
    ),
    (
        "a comment that names a method is taken for a call",
        MEASUREMENT / "measure.py",
        "    body_lines = strip_comments(lines)",
        "    body_lines = lines",
    ),
    (
        "the previous run's findings survive a failed scan",
        MEASUREMENT / "measure.py",
        "    dest.parent.mkdir(parents=True, exist_ok=True)\n"
        "    dest.unlink(missing_ok=True)\n",
        "    dest.parent.mkdir(parents=True, exist_ok=True)\n",
    ),
    (
        "a jar replaced while the scan runs is accepted",
        MEASUREMENT / "measure.py",
        "        jar_after = jar_identity()\n"
        "        if jar_after != jar_before:\n",
        "        jar_after = jar_identity()\n"
        "        if False:\n",
    ),
    (
        "a run with a family that did not measure exits zero",
        MEASUREMENT / "measure.py",
        "        if failed:\n"
        "            print(f\"FAILED: {failed} of {len(wanted)} families did not measure\",\n"
        "                  flush=True)\n"
        "            return 1\n",
        "        if failed:\n"
        "            print(f\"FAILED: {failed} of {len(wanted)} families did not measure\",\n"
        "                  flush=True)\n"
        "            return 0\n",
    ),
]


def main() -> int:
    if not run_gate():
        print("FAIL: the gate does not pass on the unmodified tree")
        return 1

    survivors = []
    for name, path, original, replacement in MUTATIONS:
        backup = path.read_text(encoding="utf-8")
        if original not in backup:
            # A mutation whose pattern is missing was never applied, so it
            # proves nothing. SKIPPING it says "the gate bites" about a
            # mutation that never ran -- the silence is the failure mode
            # this script exists to catch, so it fails instead.
            print(f"MISSING {name}: the pattern is not in {path.name}")
            return 1
        try:
            path.write_text(backup.replace(original, replacement, 1), encoding="utf-8")
            if run_gate():
                survivors.append(name)
                print(f"SURVIVED  {name}")
            else:
                print(f"KILLED    {name}")
        finally:
            path.write_text(backup, encoding="utf-8")

    if not run_gate():
        print("FAIL: the gate does not pass after the mutations were reverted")
        return 1

    if survivors:
        print()
        print(f"FAIL: {len(survivors)} mutation(s) survived")
        for s in survivors:
            print(f"  - {s}")
        return 1
    print()
    print(f"OK: all {len(MUTATIONS)} mutations were killed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
