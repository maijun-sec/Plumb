#!/usr/bin/env python3
"""Check that the measurement attributes a finding to the method that reaches it.

THE DEFECT THIS GATE EXISTS FOR

A Juliet testcase often puts the DEFECT in a helper and calls the helper from
the canonical method::

    static private void helperBad() { LOCK.lock(); ... LOCK.unlock(); }
    public void bad() { helperBad(); }

The measurement attributed a finding by LINE, so a finding inside `helperBad`
was classified as "in a method that is neither bad* nor good*". That counts
the corpus's SHAPE as a miss, not the engine's precision: the engine found the
double unlock exactly where it is, and the measurement refused to credit it.

The same shape broke the method-span parser itself. The corpus writes the
flaw description into the declaration line::

    static public void helperBad() /* FLAW: No synchronization in this fn */

The declaration pattern required the line to END after the parameter list, so
that line did not match, `helperBad` had no span at all, and every finding
inside it was "outside any method".

THE INVARIANT

For a file in the corpus's own shape:

1. the helper method HAS a span, even when its declaration carries a comment;
2. the helper is attributed to the `bad*`/`good*` method that calls it;
3. a finding inside the helper is credited to that caller.

    python scripts/check_juliet_measurement.py
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MEASUREMENT = REPO / "docs" / "juliet-coverage" / "scripts" / "measurement"
sys.path.insert(0, str(MEASUREMENT))

import measure  # noqa: E402
import score as scorer  # noqa: E402

# A file per shape, written out here rather than read from the corpus, so the
# gate does not depend on the corpus being present.
CASES = {
    "helper with a comment on the declaration line": (
        "class T {\n"
        "    static public void helperBad() /* FLAW: No synchronization */\n"
        "    {\n"
        "        LOCK.lock();\n"
        "        LOCK.unlock();\n"
        "    }\n"
        "    public void bad()\n"
        "    {\n"
        "        helperBad();\n"
        "    }\n"
        "}\n"
    ),
    "helper without a comment": (
        "class T {\n"
        "    static public void helperBad()\n"
        "    {\n"
        "        LOCK.lock();\n"
        "    }\n"
        "    public void bad()\n"
        "    {\n"
        "        helperBad();\n"
        "    }\n"
        "}\n"
    ),
}


def check(tmp: Path) -> list[str]:
    failures: list[str] = []
    for name, source in CASES.items():
        path = tmp / ("T_" + name.replace(" ", "_") + ".java")
        path.write_text(source, encoding="utf-8")

        spans = measure.all_method_spans(path)

        # EVERY method the file declares must have a span. A method that
        # silently loses its span is a finding that cannot be attributed to
        # anything, and the measurement would count it as "outside any
        # method" -- a statement about the parser, not about the engine.
        for declared in ("helperBad", "bad"):
            if declared not in spans:
                failures.append(
                    f"{name}: the method {declared!r} has no span, so a finding "
                    f"inside it cannot be attributed to any method"
                )

        callers = measure.helper_callers(path, spans)
        if "helperBad" in spans and callers.get("helperBad") != "bad":
            failures.append(
                f"{name}: the helper is attributed to {callers.get('helperBad')!r}, "
                f"not to the 'bad' method that calls it"
            )

        if "helperBad" not in spans:
            # Without a span there is no body to check.
            continue

        # The span must actually COVER the helper's body, so a finding on a
        # body line is attributed to the helper and then to its caller.
        start, end = spans["helperBad"]
        if not start <= 3 <= end:
            failures.append(
                f"{name}: the helper's span {start}-{end} does not cover its body"
            )

    # A helper that is NOT called by a bad*/good* method stays unattributed:
    # the gate must not credit a helper that nothing reaches.
    orphan = tmp / "T_orphan.java"
    orphan.write_text(
        "class T {\n"
        "    static public void helperBad()\n"
        "    {\n"
        "        LOCK.lock();\n"
        "    }\n"
        "    public void unrelated()\n"
        "    {\n"
        "        helperBad();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    spans = measure.all_method_spans(orphan)
    if measure.helper_callers(orphan, spans).get("helperBad") == "bad":
        failures.append(
            "an orphan helper was attributed to 'bad' even though nothing "
            "bad* calls it"
        )
    if "helperBad" in measure.helper_callers(orphan, spans):
        failures.append(
            "a helper called only by an unrelated method was attributed to a "
            "caller at all"
        )

    # A helper called by BOTH a bad* and a good* method is ambiguous, and the
    # map must not claim it belongs to one of them by accident.
    both = tmp / "T_both.java"
    both.write_text(
        "class T {\n"
        "    static public void helperShared()\n"
        "    {\n"
        "        LOCK.lock();\n"
        "    }\n"
        "    public void bad()\n"
        "    {\n"
        "        helperShared();\n"
        "    }\n"
        "    public void good()\n"
        "    {\n"
        "        helperShared();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    spans = measure.all_method_spans(both)
    callers = measure.helper_callers(both, spans)
    if callers.get("helperShared") not in (None, "bad", "good"):
        failures.append(
            f"a helper called by two methods was attributed to {callers.get('helperShared')!r}"
        )
    return failures


def check_cross_file(tmp: Path) -> list[str]:
    """The CROSS-FILE variant: one testcase, two files, one sink.

    The corpus writes such a variant as TWO files -- the testcase that holds
    the vulnerable method, and the helper that holds the sink -- and the
    ground truth lists the two as ONE testcase.  The sink is therefore in a
    method of the SECOND file, and the method that reaches the defect is in
    the first.

    Two things have to hold, and both are about the MEASUREMENT rather than
    the engine:

      1. the helper that holds the sink is not a positive.  It holds no
         source and no defect of its own, so counting it puts a guaranteed
         miss into the denominator of the coverage and the coverage reads
         lower than it is;
      2. a finding inside that helper belongs to the vulnerable method of
         the FIRST file.  The call crosses the file boundary, so a scorer
         that only looks inside one file cannot see it, and the finding
         belongs to no testcase at all.

    The fixture is written here rather than read from the corpus, so the
    gate does not depend on the corpus being present.
    """
    failures: list[str] = []

    corpus = tmp / "corpus"
    family = corpus / "CWE999_Cross_File"
    family.mkdir(parents=True, exist_ok=True)

    case_file = family / "T_case.java"
    case_file.write_text(
        "package demo;\n"
        "\n"
        "public class T_case\n"
        "{\n"
        "    public void bad() throws Throwable\n"
        "    {\n"
        "        int data = 1;\n"
        "        (new T_sink()).badSink(data);\n"
        "    }\n"
        "    public void good() throws Throwable\n"
        "    {\n"
        "        int data = 2;\n"
        "        (new T_sink()).goodG2BSink(data);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    sink_file = family / "T_sink.java"
    sink_file.write_text(
        "package demo;\n"
        "\n"
        "public class T_sink\n"
        "{\n"
        "    public void badSink(int data) throws Throwable\n"
        "    {\n"
        "        IO.writeLine((byte)data);\n"
        "    }\n"
        "    public void goodG2BSink(int data) throws Throwable\n"
        "    {\n"
        "        IO.writeLine((byte)data);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    # The finding: inside the sink helper of the SECOND file, on the line
    # that converts the value.
    sink_body = sink_file.read_text(encoding="utf-8").splitlines()
    sink_line = next(i + 1 for i, l in enumerate(sink_body) if "writeLine" in l)
    findings = tmp / "findings.ndjson"
    findings.write_text(
        json.dumps({
            "file": str(sink_file),
            "line": sink_line,
            "rule_id": "dfa-taint-test",
            "cwe": ["CWE-999"],
            "message": "the sink",
        }) + "\n",
        encoding="utf-8",
    )

    files = {"T_case.java": {"methods": ["bad", "goodG2B"]},
             "T_sink.java": {"methods": ["bad", "goodG2B"]}}
    groups = {"999": [{"files": ["T_case.java", "T_sink.java"],
                       "methods": ["bad", "goodG2B"],
                       "variant": "cross_file", "flow": "68"}]}
    rule_cwes = {"dfa-taint-test": ["999"]}

    root = measure.JULIET_ROOT
    try:
        measure.JULIET_ROOT = corpus
        scorer._CWE_INDEX.clear()
        spans, callers = scorer.build_span_cache("999", files, 1)
        result = scorer.score_cwe("999", findings, {"999": files}, rule_cwes,
                                  spans, callers,
                                  only_files={"T_case.java", "T_sink.java"},
                                  groups=groups)
        # The measurement has ONE scorer.  The path the harness takes and the
        # path a caller of measure.py takes have to answer the same question
        # the same way, or a round can report a number the instrument does
        # not stand behind.
        via_measure = measure.score_findings("999", findings, {"999": files},
                                             rule_cwes,
                                             only_files={"T_case.java", "T_sink.java"},
                                             groups=groups)
    finally:
        measure.JULIET_ROOT = root
        scorer._CWE_INDEX.clear()

    for field in ("methods_positive", "tp_methods", "fn_methods", "fp_methods",
                  "tp_findings", "fp_findings"):
        if via_measure.get(field) != result.get(field):
            failures.append(
                "measure.py's scoring path reports %s=%r while the method-level "
                "scorer reports %r; the measurement has two scorers again"
                % (field, via_measure.get(field), result.get(field))
            )

    if result["methods_positive"] != 1:
        failures.append(
            "the cross-file variant has %d positive methods; the helper that "
            "holds the sink is not a testcase of its own, so the only "
            "positive is the vulnerable method of the testcase file"
            % result["methods_positive"]
        )
    if result["tp_methods"] != 1:
        failures.append(
            "%d method(s) carry a true positive; the finding inside the sink "
            "helper belongs to the vulnerable method that calls it, across the "
            "file boundary" % result["tp_methods"]
        )
    if result["fn_methods"] != 0:
        failures.append(
            "%d positive method(s) have no finding; the vulnerable method was "
            "reached, so nothing is missing" % result["fn_methods"]
        )
    if result["tp_findings"] != 1:
        failures.append(
            "%d finding(s) were credited to the vulnerable method; the one "
            "finding inside the sink helper belongs to it"
            % result["tp_findings"]
        )
    if result["fp_findings"] != 0:
        failures.append(
            "%d finding(s) were counted as false positives; a finding in the "
            "sink helper of the vulnerable method is not a false positive"
            % result["fp_findings"]
        )

    # The scorer has to NAME the methods, not only count them: the count says
    # how many are missed, the list says which ones, and the next round's work
    # list is built from the list.
    if "T_case.java::bad" not in result["tp_method_list"]:
        failures.append(
            "the covered methods are %r; the vulnerable method of the testcase "
            "file is not among them" % (result["tp_method_list"],)
        )
    if any(m.split("::")[-1] in ("badSink", "goodG2BSink")
           for m in result["tp_method_list"]):
        failures.append(
            "the covered methods are %r; a sink helper holds no defect of its "
            "own and must not be named as a testcase"
            % (result["tp_method_list"],)
        )
    if result["fn_method_list"]:
        failures.append(
            "the missed methods are %r; the only positive was reached, so "
            "nothing is missed" % (result["fn_method_list"],)
        )

    # A positive that no finding reached has to be NAMED as missed.  A score
    # that only counts cannot answer the question the next round asks.
    empty = tmp / "findings_empty.ndjson"
    empty.write_text("", encoding="utf-8")
    root = measure.JULIET_ROOT
    try:
        measure.JULIET_ROOT = corpus
        scorer._CWE_INDEX.clear()
        spans, callers = scorer.build_span_cache("999", files, 1)
        missed = scorer.score_cwe("999", empty, {"999": files}, rule_cwes,
                                  spans, callers,
                                  only_files={"T_case.java", "T_sink.java"},
                                  groups=groups)
    finally:
        measure.JULIET_ROOT = root
        scorer._CWE_INDEX.clear()
    if missed["fn_method_list"] != ["T_case.java::bad"]:
        failures.append(
            "the missed methods are %r; with no finding at all the vulnerable "
            "method of the testcase file is the one that is missed"
            % (missed["fn_method_list"],)
        )
    if missed["tp_method_list"]:
        failures.append(
            "the covered methods are %r; no finding reached anything"
            % (missed["tp_method_list"],)
        )
    return failures


def check_labels(tmp: Path) -> list[str]:
    """The corpus's LABEL decides which side of the measurement a method is on.

    The corpus calls the vulnerable action of a testcase `action`, and calls
    the fixed one `action` as well -- in two files of the SAME testcase.  A
    rule that reads the name prefix calls both "neither": a real positive
    and a real negative both fall out of the measurement, and the coverage
    is measured over a set the corpus never described.

    The corpus labels every example it ships, so the fixture passes those
    labels in.  The invariant:

      1. a method the corpus labels POSITIVE is a positive, whatever its
         name says;
      2. a method the corpus labels NEGATIVE is a negative, whatever its
         name says;
      3. a method the corpus does not label at all still follows the name
         prefix -- the label table is an addition, not a replacement.

    The fixture is written here rather than read from the corpus, so the
    gate does not depend on the corpus being present.
    """
    failures: list[str] = []

    corpus = tmp / "corpus"
    family = corpus / "CWE998_Labels"
    family.mkdir(parents=True, exist_ok=True)

    case_file = family / "T_case.java"
    case_file.write_text(
        "package demo;\n"
        "\n"
        "public class T_case\n"
        "{\n"
        "    public void bad() throws Throwable\n"
        "    {\n"
        "        (new T_action_bad()).action();\n"
        "    }\n"
        "    public void good() throws Throwable\n"
        "    {\n"
        "        (new T_action_good()).action();\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    for name, body in (("T_action_bad.java", "IO.writeLine(1);"),
                       ("T_action_good.java", "IO.writeLine(2);")):
        (family / name).write_text(
            "package demo;\n"
            "\n"
            "public class %s\n"
            "{\n"
            "    public void action() throws Throwable\n"
            "    {\n"
            "        %s\n"
            "    }\n"
            "}\n" % (name[:-5], body),
            encoding="utf-8",
        )

    files = {"T_case.java": {"methods": ["bad", "good", "action"]},
             "T_action_bad.java": {"methods": ["bad", "good", "action"]},
             "T_action_good.java": {"methods": ["bad", "good", "action"]}}
    groups = {"998": [{"files": ["T_case.java", "T_action_bad.java",
                                 "T_action_good.java"],
                       "methods": ["bad", "good", "action"],
                       "variant": "labels", "flow": "81"}]}
    labels = {"998": {("T_action_bad.java", "action"): "POSITIVE",
                      ("T_action_good.java", "action"): "NEGATIVE"}}
    rule_cwes = {"dfa-taint-test": ["998"]}

    findings = tmp / "findings_labels.ndjson"
    lines = []
    # One finding in each of the four methods: the two `action` methods, whose
    # side of the measurement only the corpus's label can say, and the two
    # methods of the testcase file, whose side the name prefix says.
    for name, needle in (("T_action_bad.java", "writeLine"),
                         ("T_action_good.java", "writeLine"),
                         ("T_case.java", "(new T_action_bad()).action();"),
                         ("T_case.java", "(new T_action_good()).action();")):
        path = family / name
        body = path.read_text(encoding="utf-8").splitlines()
        line = next(i + 1 for i, l in enumerate(body) if needle in l)
        lines.append(json.dumps({
            "file": str(path), "line": line,
            "rule_id": "dfa-taint-test", "cwe": ["CWE-998"],
            "message": "the sink",
        }))
    findings.write_text("\n".join(lines) + "\n", encoding="utf-8")

    root = measure.JULIET_ROOT
    try:
        measure.JULIET_ROOT = corpus
        scorer._CWE_INDEX.clear()
        spans, callers = scorer.build_span_cache("998", files, 1)
        result = scorer.score_cwe("998", findings, {"998": files}, rule_cwes,
                                  spans, callers,
                                  only_files=set(files),
                                  groups=groups, labels=labels)
        via_measure = measure.score_findings("998", findings, {"998": files},
                                              rule_cwes, only_files=set(files),
                                              groups=groups, labels=labels)
    finally:
        measure.JULIET_ROOT = root
        scorer._CWE_INDEX.clear()

    for field in ("methods_positive", "tp_methods", "fn_methods", "fp_methods",
                  "tp_findings", "fp_findings"):
        if via_measure.get(field) != result.get(field):
            failures.append(
                "measure.py's scoring path reports %s=%r while the method-level "
                "scorer reports %r; the measurement has two scorers again"
                % (field, via_measure.get(field), result.get(field))
            )

    if "T_action_bad.java::action" not in result["tp_method_list"]:
        failures.append(
            "the covered methods are %r; the corpus labels the action of "
            "T_action_bad.java a POSITIVE, and its name does not say so"
            % (result["tp_method_list"],)
        )
    if "T_action_good.java::action" in result["tp_method_list"]:
        failures.append(
            "the covered methods are %r; the corpus labels the action of "
            "T_action_good.java a NEGATIVE" % (result["tp_method_list"],)
        )
    if "T_action_good.java::action" not in result["fp_method_list"]:
        failures.append(
            "the false-positive methods are %r; the corpus labels the action "
            "of T_action_good.java a NEGATIVE" % (result["fp_method_list"],)
        )
    if "T_case.java::bad" not in result["tp_method_list"]:
        failures.append(
            "the covered methods are %r; a method the corpus does not label "
            "still follows the name prefix" % (result["tp_method_list"],)
        )
    if "T_case.java::good" not in result["fp_method_list"]:
        failures.append(
            "the false-positive methods are %r; a method the corpus does not "
            "label still follows the name prefix" % (result["fp_method_list"],)
        )
    if result["tp_findings"] != 2 or result["fp_findings"] != 2:
        failures.append(
            "%d finding(s) are true positives and %d are false positives; two "
            "of each are expected"
            % (result["tp_findings"], result["fp_findings"])
        )
    return failures


def check_calls(tmp: Path) -> list[str]:
    """The call map has to see every call, not only the ones that happen to
    start a line with no arguments.

    The corpus writes its calls in every shape a Java program can::

        data = bad_source();      // a call in the middle of an expression
        badSink(data);            // a call with arguments
        bad_source();             // a call on its own line
        /* goodG2B() - ... */      // a COMMENT that names a method: not a call

    A map that only sees the third shape calls the first two helpers
    CANONICAL, and the name prefix then counts them as positive methods
    that can never carry a finding: a guaranteed miss in the denominator.

    The invariants:

      1. a call in the middle of an expression is a call;
      2. a call with arguments is a call;
      3. a comment that names a method is NOT a call;
      4. the corpus's `main` is the driver: a call from it is not a call
         that says which method reaches the defect.
    """
    failures: list[str] = []

    source = (
        "class T {\n"
        "    private int bad_source() throws Throwable\n"
        "    {\n"
        "        return 1;\n"
        "    }\n"
        "    private void badSink(int data) throws Throwable\n"
        "    {\n"
        "        IO.writeLine(data);\n"
        "    }\n"
        "    private void helperBad() throws Throwable\n"
        "    {\n"
        "        IO.writeLine(0);\n"
        "    }\n"
        "    public void bad() throws Throwable\n"
        "    {\n"
        "        /* helperBad() - a comment that names a method */\n"
        "        int data = bad_source();\n"
        "        badSink(data);\n"
        "    }\n"
        "    public static void main(String[] args) throws Throwable\n"
        "    {\n"
        "        new T().bad();\n"
        "    }\n"
        "}\n"
    )
    path = tmp / "T_calls.java"
    path.write_text(source, encoding="utf-8")
    spans = measure.all_method_spans(path)
    callers = measure.callers_of(path, spans)

    for callee, expected in (("bad_source", "bad"), ("badSink", "bad")):
        if callee not in spans:
            failures.append(
                "the method %r has no span, so the call map cannot see it"
                % callee
            )
            continue
        if callers.get(callee) != expected:
            failures.append(
                "the call to %r is attributed to %r, not to the %r method that "
                "makes it; the map only sees a call that starts a line with no "
                "arguments" % (callee, callers.get(callee), expected)
            )
    if "helperBad" in spans and "helperBad" in callers:
        failures.append(
            "a method that only a COMMENT names was taken for a callee"
        )
    if "bad" in callers and callers.get("bad") == "main":
        failures.append(
            "the testcase's own method was taken for a helper of the JUnit "
            "driver"
        )
    return failures


def check_scan_integrity(tmp: Path) -> list[str]:
    """A failed scan must not leave the previous run's findings behind.

    THE DEFECT THIS EXISTS FOR

    A scan that dies (out of memory, a full disk, a jar replaced mid-run) wrote
    no findings file, so the file from the PREVIOUS run stayed where the reader
    expected this run's. The two are indistinguishable once the file is there:
    a diff against it reports "nothing changed", which is the same answer a
    scan with a different jar gives. That is how a whole family of measurements
    was read as "unchanged" when it had never been measured with that jar.

    So: the destination is emptied BEFORE the scan, the jar's identity is
    checked around it, and a run with a family that did not measure exits
    non-zero.
    """
    failures: list[str] = []

    # --- a failed scan leaves no findings file ------------------------------
    dest = tmp / "CWE999.ndjson"
    dest.write_text('{"stale": true}\n', encoding="utf-8")

    class _DeadProc:
        returncode = 1
        stdout = b""
        stderr = b"the scan died"

    real_run = measure.subprocess.run
    try:
        measure.subprocess.run = lambda *a, **k: _DeadProc()
        status = measure.scan_to_file("999", "CWE999_Whatever/s01", [], dest)
    finally:
        measure.subprocess.run = real_run

    if status.get("ok"):
        failures.append(
            "a scan that exited non-zero was reported as a measurement")
    if dest.exists():
        failures.append(
            f"a failed scan left the previous run's findings at {dest.name}: "
            "a stale file reads as a fresh result, because a diff against it "
            "reports 'nothing changed'")

    # --- a jar replaced mid-scan invalidates the result ----------------------
    class _LiveProc:
        returncode = 0
        stdout = b""
        stderr = b""

    def _live_run(cmd, *a, **k):
        out = cmd[cmd.index("-o") + 1]
        Path(out).write_text('{"file": "x", "line": 1}\n', encoding="utf-8")
        return _LiveProc()

    identities = iter(["jar-before", "jar-after"])
    real_identity = measure.jar_identity
    real_run = measure.subprocess.run
    try:
        measure.subprocess.run = _live_run
        measure.jar_identity = lambda: next(identities)
        try:
            measure.scan("999", "CWE999_Whatever/s01", [])
            failures.append(
                "a scan whose jar was replaced while it ran was accepted as a "
                "measurement: the findings are a mixture of two engines")
        except RuntimeError:
            pass
    finally:
        measure.subprocess.run = real_run
        measure.jar_identity = real_identity

    # --- a family that did not measure makes the run exit non-zero ----------
    real_dirs = measure.cwe_dirs
    real_scan_to_file = measure.scan_to_file
    try:
        measure.cwe_dirs = lambda: {"999": "CWE999_Whatever"}
        measure.scan_to_file = lambda *a, **k: {
            "ok": False, "error": "the scan died", "findings": 0, "seconds": 0.0,
            "exit_code": 1, "jar_before": None, "jar_after": None,
            "jar_stable": True, "whitelist_mode": "whitelist", "rules": 0,
            "stderr_tail": "", "cwe": "999", "dir": "CWE999_Whatever",
        }
        import sys as _sys
        argv = _sys.argv
        _sys.argv = ["measure.py", "999", "--scan-only", "--out", str(tmp / "out"),
                     "--findings-dir", str(tmp / "out" / "findings"),
                     "--status-dir", str(tmp / "out" / "status")]
        try:
            rc = measure.main()
        finally:
            _sys.argv = argv
    finally:
        measure.cwe_dirs = real_dirs
        measure.scan_to_file = real_scan_to_file

    if rc == 0:
        failures.append(
            "a run in which a family did not measure exited 0: the caller "
            "cannot tell a failed sweep from a complete one")

    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--tmp-dir",
        default="",
        help="where to write the fixture files (a temp dir by default)",
    )
    args = parser.parse_args()

    if args.tmp_dir:
        tmp = Path(args.tmp_dir)
        tmp.mkdir(parents=True, exist_ok=True)
        failures = check(tmp)
        failures += check_cross_file(tmp)
        failures += check_labels(tmp)
        failures += check_calls(tmp)
        failures += check_scan_integrity(tmp)
    else:
        import tempfile

        with tempfile.TemporaryDirectory() as raw:
            failures = check(Path(raw))
            failures += check_cross_file(Path(raw))
            failures += check_labels(Path(raw))
            failures += check_calls(Path(raw))
            failures += check_scan_integrity(Path(raw))

    if failures:
        print("FAIL: the measurement does not attribute a helper to its caller")
        for f in failures:
            print(f"  - {f}")
        print()
        print(
            "A finding inside a helper belongs to the bad*/good* method that\n"
            "reaches it. Otherwise the measurement reports the corpus's shape\n"
            "as a miss and the engine's precision is unreadable."
        )
        print(
            "A scan that did not finish is not a measurement either: its\n"
            "findings file must not survive, because a stale file reads as a\n"
            "fresh result and a diff against it reports 'nothing changed'."
        )
        return 1
    print("OK: a finding inside a helper is attributed to the method that reaches it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
