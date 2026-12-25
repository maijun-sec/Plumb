#!/usr/bin/env python3
"""Juliet measurement with EXACT CWE matching and method-level ground truth.

The lessons this script encodes (all of them learned the hard way):

1. THE UNIT IS THE METHOD.  A Juliet testcase file holds BOTH the vulnerable
   method (`bad*`) and the fixed one (`good*`).  A file-level measurement
   calls every finding a TP and reports recall > 1.

2. ONLY STRONGLY-RELATED RULES ARE ENABLED.  A scan emits every rule the
   engine has; the style rules fire everywhere.  Each CWE therefore gets a
   whitelist, and the whitelist is AUDITED: an entry that does not map to the
   CWE under test is reported as a defect, because it manufactures FPs.

3. THE MATCH MUST BE CWE-EXACT.  A finding for `ldap-injection` does NOT
   count for CWE-89, even when both are "injection".  The finding's own CWE
   label must equal the CWE under test.

4. THE CALL GRAPH MUST BE GLOBAL.  Cross-file taint (source in one file,
   sink in another) only appears when the CallGraph spans TUs.

5. EVERY FINDING IS CLASSIFIED, NOT COUNTED.  Each FP gets a reason, so the
   report says WHY the engine is wrong rather than just how often.

Outputs:
  <out>/findings/<cwe>.ndjson      the raw findings
  <out>/<cwe>.json                 the per-CWE scoring
  <out>/summary.json               everything
  <out>/fp_analysis.json           every FP with its cause
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent.parent.parent
JULIET_ROOT = Path(r"D:\work\tmp\Juliet_Java\src\testcases")
JULIET_CSV = Path(r"D:\work\tmp\Juliet_Java\testcases_detail.csv")
# The corpus's own per-example labels: which method of which file is a
# vulnerable example and which is a fixed one.
JULIET_EXAMPLES_CSV = Path(r"D:\work\tmp\Juliet_Java\examples_detail.csv")
CONFIG_DIR = REPO / "docs" / "juliet-coverage" / "configs"
JAR = REPO / "plumb-main" / "target" / "plumb-main-0.1.0-SNAPSHOT-all.jar"

# The corpus's support library.
#
# A Juliet testcase is not a self-contained program: `CWE571_...__static_01.java`
# reads `IO.staticTrue`, and `IO` lives in `src/testcasesupport`, a sibling of
# `src/testcases`. Without that directory the scan sees a program that cannot
# compile, and the testcase's constant references cannot be resolved -- so the
# findings the engine misses are an artifact of the measurement setup rather
# than a defect of the engine.
#
# The directory is passed as a SOURCE ROOT, not as an input: the support
# library is not part of the corpus under test, it is the program the corpus
# is written against. Adding it as an input would score its own findings
# against the CWE under test.
JULIET_SUPPORT = Path(r"D:\work\tmp\Juliet_Java\src\testcasesupport")

# The heap the scan runs with.
#
# The JVM's default is a quarter of the physical memory, which on a 16 GB
# machine is 4 GB. The largest Juliet categories -- the merged DFA analysis
# over a few thousand files -- need more than that, and they die with
# "OutOfMemoryError: Java heap space". A scan that dies is not a measurement:
# the harness has to be able to give a scan the room it needs.
JAVA_HEAP = os.environ.get("PLUMB_JULIET_HEAP", "6g")

# The rule -> CWE table.
#
# It is read from the LIVE engine (`--list-rule-cwes`), because the DFA
# rule ids come from constructor-provided TaintRules and a table
# maintained beside the engine drifts from it. A cached file is used
# only when the jar is not built.
RULE_CWES_TXT = Path(__file__).resolve().parent / "rule-cwes.txt"


def live_rule_cwes() -> dict[str, list[str]]:
    """rule id -> [CWE numbers], from the engine's own --list-rule-cwes."""
    if JAR.is_file():
        try:
            proc = subprocess.run(
                ["java", "-jar", str(JAR), "--list-rule-cwes"],
                capture_output=True, cwd=str(REPO), timeout=600)
            if proc.returncode == 0:
                out: dict[str, list[str]] = {}
                for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
                    parts = line.rstrip("\n").split("\t")
                    if not parts or not parts[0]:
                        continue
                    out[parts[0].strip()] = [norm_cwe(c) for c in parts[1:] if c]
                if out:
                    return out
        except (OSError, subprocess.SubprocessError):
            pass
    return load_rule_cwes_file()

# The scratch directory for the per-scan findings files.
#
# IT IS ON D:, NOT ON THE SYSTEM TEMP DIRECTORY.
#
# A scan's findings file is as big as the scan's output: the widest CWE
# produced 110,000 findings, so a few hundred megabytes each. Two workers
# running at once filled the C: drive, and the scan died in
# `Files.newBufferedWriter` with "no space left on device" -- which reads
# like a crash in the engine and is not one.
#
# The system temp directory is on C:, and C: is nearly full. So the
# scratch space is chosen explicitly, and it is checked for room before
# each scan.
SCRATCH_DIR = Path(r"D:\cache\juliet-scratch")

# How many processes build the method-span tables in parallel.
# The corpus is 46,793 files and reading them all on one thread is the slowest
# part of the scoring.
SCORE_JOBS = max(1, (os.cpu_count() or 4) - 1)

# Juliet's own driver files: they are not testcases.
DRIVER_FILES = {"Main.java", "ServletMain.java"}


# ---------------------------------------------------------------------------
# The live rule -> CWE map
# ---------------------------------------------------------------------------
def load_rule_cwes_file() -> dict[str, list[str]]:
    """rule id -> [CWE labels], read from a cached file.

    The file is read with `utf-8-sig` because PowerShell wrote it with a
    BOM, and a BOM left on the first rule id makes that rule unfindable.
    The CWE labels are NORMALISED to bare numbers, because the engine writes
    them as "CWE-15" and a comparison against "15" would silently fail.
    """
    out: dict[str, list[str]] = {}
    if not RULE_CWES_TXT.is_file():
        return out
    raw = RULE_CWES_TXT.read_bytes()
    text = None
    for enc in ("utf-8-sig", "utf-16", "utf-8"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        return out
    for line in text.splitlines():
        parts = line.rstrip("\n").split("\t")
        if not parts or not parts[0]:
            continue
        out[parts[0].strip()] = [norm_cwe(c) for c in parts[1:] if c]
    return out


def load_rule_cwes() -> dict[str, list[str]]:
    """The rule -> CWE map, from the LIVE engine."""
    return live_rule_cwes()


def norm_cwe(label: str) -> str:
    """'CWE-89' / 'CWE89' / '89' -> '89'."""
    m = re.search(r"(\d+)", label or "")
    return m.group(1) if m else ""


# ---------------------------------------------------------------------------
# Juliet ground truth
# ---------------------------------------------------------------------------
def load_ground_truth() -> dict:
    """{cwe: {filename: {'methods': [...], 'variant': ..., 'flow': ...}}}"""
    truth: dict = {}
    with JULIET_CSV.open(newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            cwe = norm_cwe(row.get("CWE_ID") or "")
            files = (row.get("FILES") or "").strip()
            methods = (row.get("METHODS") or "").strip()
            if not cwe or not files:
                continue
            names = [m.strip() for m in re.split(r"[;,]", methods) if m.strip()]
            bucket = truth.setdefault(cwe, {})
            for name in files.split(";"):
                name = name.strip()
                if not name:
                    continue
                entry = bucket.setdefault(
                    name,
                    {"methods": [], "variant": (row.get("FUNCTIONAL_VARIANT") or "").strip(),
                     "flow": (row.get("FLOW_VARIANT") or "").strip(),
                     "has_bad": (row.get("HAS_BAD_METHOD") or "").strip().lower() == "true"},
                )
                for m in names:
                    if m not in entry["methods"]:
                        entry["methods"].append(m)
    return truth


def cwe_dirs() -> dict[str, str]:
    """cwe -> the Juliet directory name, discovered from the filesystem.

    Juliet ships SEVERAL directories for the same CWE, and only one of them
    holds the testcases:

        CWE134_Uncontrolled_Format_String                    (the testcases)
        CWE134_Use_of_Externally_Controlled_Format_String   (empty)

        CWE789_Uncontrolled_Mem_Alloc                         (the testcases)
        CWE789_Uncontrolled_Memory_Allocation                (empty)

    Picking the first match by name means picking the empty one half the
    time, and the scan then reports "no .java files found" -- which reads
    as "the rules found nothing" rather than "the measurement looked in
    the wrong directory".

    So the directory with the most .java files wins.
    """
    out: dict[str, str] = {}
    best: dict[str, tuple[int, str]] = {}
    if not JULIET_ROOT.is_dir():
        return out
    for d in sorted(JULIET_ROOT.iterdir()):
        if not d.is_dir() or not d.name.startswith("CWE"):
            continue
        m = re.match(r"CWE(\d+)_", d.name)
        if not m:
            continue
        cwe = m.group(1)
        count = sum(1 for _ in d.rglob("*.java"))
        if cwe not in best or count > best[cwe][0]:
            best[cwe] = (count, d.name)
    for cwe, (count, name) in best.items():
        out[cwe] = name
    return out


def role_of(method: str) -> str:
    if method.startswith("bad"):
        return "bad"
    if method.startswith("good"):
        return "good"
    return "other"


def method_spans(path: Path, wanted: list[str]) -> dict:
    """{method_name: (first_line, last_line)} for the wanted methods."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    lines = text.splitlines()
    spans: dict[str, tuple[int, int]] = {}
    for name in wanted:
        pattern = re.compile(r"\b" + re.escape(name) + r"\s*\(")
        for index, line in enumerate(lines):
            if not pattern.search(line):
                continue
            stripped = line.strip()
            if stripped.startswith(("if", "for", "while", "switch", "catch", "return",
                                    "}", "else")):
                continue
            depth = 0
            started = False
            for cursor in range(index, len(lines)):
                chunk = lines[cursor]
                depth += chunk.count("{") - chunk.count("}")
                if "{" in chunk:
                    started = True
                if started and depth <= 0:
                    spans[name] = (index + 1, cursor + 1)
                    break
            if name in spans:
                break
    return spans


def load_case_groups() -> dict:
    """{cwe: [ {"files": [...], "methods": [...]} ]} -- the ground truth's grouping.

    A CROSS-FILE variant spans several files, and the CSV lists them together
    in ONE row: the row is one testcase, made of a testcase file and the
    helper files it reaches.  The per-file truth cannot keep that -- it keys
    by file name -- and the scorer needs it, because the call that carries the
    defect from the source file to the sink file crosses the group.

    @return the groups, keyed by CWE number; never null
    """
    groups: dict[str, list[dict]] = {}
    with JULIET_CSV.open(newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            cwe = norm_cwe(row.get("CWE_ID") or "")
            files = (row.get("FILES") or "").strip()
            methods = (row.get("METHODS") or "").strip()
            if not cwe or not files:
                continue
            names = [m.strip() for m in re.split(r"[;,]", methods) if m.strip()]
            bucket = groups.setdefault(cwe, [])
            bucket.append({
                "files": [f.strip() for f in files.split(";") if f.strip()],
                "methods": names,
                "variant": (row.get("FUNCTIONAL_VARIANT") or "").strip(),
                "flow": (row.get("FLOW_VARIANT") or "").strip(),
            })
    return groups


def load_example_labels() -> dict:
    """{cwe: {(file, method): "POSITIVE" | "NEGATIVE"}} -- the corpus's labels.

    The corpus labels every EXAMPLE it ships: which method of which file is
    a vulnerable one and which is a fixed one.  That label is the ground
    truth, and it says things the NAME cannot.

    The corpus calls the vulnerable action of a testcase `action`, and calls
    the fixed one `action` as well -- in two files of the SAME testcase.  A
    rule that reads the name prefix calls both "neither", so a real positive
    and a real negative both fall out of the measurement.  The corpus's own
    labels are what tells them apart.

    The label of a method is the label of its DECLARATION SITE: the same
    name in two files of one testcase is a positive in one and a negative
    in the other.

    @return the labels, keyed by CWE number; never null
    """
    labels: dict[str, dict[tuple[str, str], str]] = {}
    if not JULIET_EXAMPLES_CSV.is_file():
        return labels
    with JULIET_EXAMPLES_CSV.open(newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            cwe = norm_cwe(row.get("CWE_ID") or "")
            label = (row.get("LABEL") or "").strip().upper()
            method = (row.get("METHOD") or "").strip()
            path = (row.get("FILE_PATH") or "").strip()
            if not cwe or label not in ("POSITIVE", "NEGATIVE"):
                continue
            if not method or method.startswith("file:"):
                continue
            name = os.path.basename(path)
            if not name.endswith(".java"):
                continue
            labels.setdefault(cwe, {})[(name, method)] = label
    return labels


def callers_of(path: Path, spans: dict) -> dict:
    """callee method name -> the method that calls it.

    The FULL call map of one file: every method that some method in the file
    calls, and the caller.

    This is what tells a CANONICAL method from a HELPER.  A method that
    nothing in the file calls is canonical -- it is the method the corpus
    calls the vulnerable one or the fixed one.  A method that something calls
    is a helper of that something, and a finding inside it belongs to the
    caller.

    The NAME cannot make that distinction: Juliet names a helper after its
    role, so the sink helper of the vulnerable method is called `badSink` and
    the sink helper of a fixed method is called `goodG2BSink`.  Both start
    with "bad"/"good", so a rule that reads the name calls them canonical.

    @param path the file
    @param spans the file's method spans
    @return the call map; empty when the file cannot be read
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    lines = text.splitlines()

    out: dict[str, str] = {}
    body_lines = strip_comments(lines)
    for method, (start, end) in spans.items():
        if method == "main":
            # The corpus's `main` is the JUnit driver: it RUNS the testcase,
            # it is not part of the testcase's flow.  A call from it says
            # nothing about which method reaches the defect, and taking it
            # for a call would make the testcase's own method a helper of
            # the driver.
            continue
        body = body_lines[start - 1 : end]
        for callee in spans:
            if callee == method:
                continue
            pattern = call_pattern(callee)
            for line in body:
                if pattern.search(line) is None:
                    continue
                out.setdefault(callee, method)
                break
    return out


def strip_comments(lines: list) -> list:
    """The lines with the comments removed, and the line count unchanged.

    A comment can NAME a method: the corpus writes
    `/* goodG2B() - use goodsource and badsink */`.  A call map that reads
    the comment believes a call that is not there, and the method it names
    stops being a testcase method of its own.

    @param lines the file's lines
    @return the same lines, with the comments blanked out
    """
    out: list = []
    in_block = False
    for line in lines:
        stripped = line
        if in_block:
            end = stripped.find("*/")
            if end == -1:
                out.append("")
                continue
            stripped = stripped[end + 2:]
            in_block = False
        while True:
            start = stripped.find("/*")
            if start == -1:
                break
            end = stripped.find("*/", start + 2)
            if end == -1:
                stripped = stripped[:start]
                in_block = True
                break
            stripped = stripped[:start] + " " + stripped[end + 2:]
        # A line comment.  `//` inside a URL is not a comment, so the search
        # skips the one that follows a colon.
        pos = stripped.find("//")
        while pos != -1 and pos > 0 and stripped[pos - 1] == ":":
            pos = stripped.find("//", pos + 1)
        if pos != -1:
            stripped = stripped[:pos]
        out.append(stripped)
    return out


def call_pattern(callee: str) -> "re.Pattern":
    """The pattern of a call to this method, anywhere in a line.

    A call may be anywhere in the line and may have arguments:
    `data = bad_source();` and `badSink(data);` are calls just as much as
    `bad_source();` is.  The name has to be the WHOLE name, so
    `myBadSource(` is not a call to `badSource`.

    @param callee the method's name
    @return the pattern that matches a call to it
    """
    return re.compile(r"(?<![\w])" + re.escape(callee) + r"\s*\(")


def helper_callers(path: Path, spans: dict) -> dict:
    """helper method name -> the bad*/good* method that calls it.

    A Juliet testcase often puts the DEFECT in a helper and calls it from the
    canonical method::

        static private void helperBad() { LOCK.lock(); ... LOCK.unlock(); }
        public void bad() { helperBad(); }

    The finding is in `helperBad`, and `helperBad` is neither a `bad*` nor a
    `good*` method, so attributing the finding by line alone calls it "in a
    method that is neither" -- which measures the corpus's SHAPE rather than
    the engine's precision.

    The helper belongs to its caller. This map says which caller, so the
    scorer can attribute the finding to the `bad*` or `good*` method that
    reaches the defect.

    Only a DIRECT call counts, and only from a `bad*`/`good*` method: the
    corpus's helpers are called from exactly one place.

    This is the narrow view of {@link #callers_of}: the wide one.  The wide
    one is the single implementation -- a second copy of the call-matching
    rules would drift from this one, and the drift would be invisible.

    @param path the file
    @param spans the file's method spans
    @return the helper -> caller map
    """
    full = callers_of(path, spans)
    return {
        helper: caller
        for helper, caller in full.items()
        if not (helper.startswith("bad") or helper.startswith("good"))
        and (caller.startswith("bad") or caller.startswith("good"))
    }


# A method DECLARATION in a Juliet testcase: a visibility modifier or a
# type, then a name, then a parameter list.  Juliet's ground truth only
# names the `bad` method for many files, so locating ONLY the ground-truth
# methods leaves every `goodG2B1()` finding unattributed -- it would be
# counted as "outside any method" instead of "inside a fixed method", and
# the false-positive count would be wrong.
DECL = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native)\s+)*"
    r"(?:[A-Za-z_$][\w$.<>\[\], ]*?\s+)?"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*\([^;{]*\)\s*(?:throws\s[\w., ]+)?\s*$"
)

# The same, but a trailing COMMENT is allowed after the parameter list.
#
# The corpus writes the flaw description into the declaration line:
#
#     static public void helperBad() /* FLAW: No synchronization in this fn */
#
# The strict pattern does not match that line, so the method has NO SPAN at
# all -- and a finding inside it is then "outside any method", which is a
# statement about the parser, not about the engine.
DECL_WITH_COMMENT = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native)\s+)*"
    r"(?:[A-Za-z_$][\w$.<>\[\], ]*?\s+)?"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*\([^;{]*\)\s*(?:throws\s[\w., ]+)?"
    r"\s*(?:/\*.*\*/|//.*)?\s*$"
)


def all_method_spans(path: Path) -> dict:
    """Every method declared in the file, with its line span.

    A declaration is a line that LOOKS like one: modifiers, a return type, a
    name, a parameter list, and an opening brace on one of the next few
    lines.  Control-flow keywords and constructors are excluded.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    lines = text.splitlines()
    spans: dict[str, tuple[int, int]] = {}
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "*", "/*")):
            continue
        if stripped.startswith(("if", "for", "while", "switch", "catch", "return",
                                "else", "do", "try", "new", "}", ";")):
            continue
        m = DECL.match(stripped) or DECL_WITH_COMMENT.match(stripped)
        if not m:
            continue
        name = m.group("name")
        if name in ("if", "for", "while", "switch", "catch", "return", "new",
                    "synchronized", "try"):
            continue
        if name in spans:
            continue
        # The body starts at the first '{' at or after the declaration.
        depth = 0
        started = False
        for cursor in range(index, len(lines)):
            chunk = lines[cursor]
            depth += chunk.count("{") - chunk.count("}")
            if "{" in chunk:
                started = True
            if started and depth <= 0:
                spans[name] = (index + 1, cursor + 1)
                break
    return spans


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------
def read_whitelist(cwe: str) -> list[str]:
    """The rule ids a per-CWE config enables."""
    config = CONFIG_DIR / f"CWE{cwe}.yaml"
    if not config.is_file():
        return []
    rules: list[str] = []
    in_enabled = False
    for raw in config.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        if re.match(r"^\s*enabled\s*:", line):
            in_enabled = True
            continue
        if in_enabled:
            stripped = line.strip()
            if stripped.startswith("- "):
                rules.append(stripped[2:].strip())
                continue
            if stripped and not stripped.startswith("-"):
                in_enabled = False
    return rules


def whitelist_mode(cwe: str) -> str:
    config = CONFIG_DIR / f"CWE{cwe}.yaml"
    if not config.is_file():
        return "missing"
    text = config.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^\s*mode\s*:\s*(\w+)", text, re.M)
    return m.group(1) if m else "unknown"


def jar_identity():
    """The scanner jar's identity: (size, mtime_ns), or None.

    A scan that starts while the jar is being replaced dies with a
    NoClassDefFoundError and leaves an empty findings file, which reads
    exactly like "the rules found nothing".  So the identity is taken
    before and after every scan, and a changed jar makes the result
    unreproducible rather than merely empty.
    """
    try:
        st = JAR.stat()
    except OSError:
        return None
    return (st.st_size, st.st_mtime_ns)


def scan_to_file(cwe: str, cwe_dir: str, rules: list[str], dest: Path) -> dict:
    """Scan one CWE directory and stream the findings to `dest`.

    Returns a STATUS dict, and never raises for a failed scan: a CWE that
    could not be measured must not discard the CWEs that were measured.

    The findings are streamed to disk rather than parsed in memory.  The
    widest CWE produces 200,000 findings and 190 MB of NDJSON; parsed into
    Python objects that is gigabytes, and two workers doing it at once is
    how the machine runs out of memory.
    """
    directory = JULIET_ROOT / cwe_dir
    config = CONFIG_DIR / f"CWE{cwe}.yaml"
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    status = {
        "cwe": cwe, "dir": cwe_dir, "ok": False, "findings": 0,
        "exit_code": None, "seconds": 0.0, "error": None,
        "jar_before": None, "jar_after": None, "jar_stable": True,
        "whitelist_mode": whitelist_mode(cwe), "rules": len(rules),
    }
    jar_before = jar_identity()
    status["jar_before"] = jar_before
    # A failed scan must not leave the PREVIOUS run's findings where the reader
    # expects this run's. Once the file is there, the two are indistinguishable,
    # and a stale file reads as a fresh result: a diff against it reports
    # "nothing changed", which is the answer a wrong jar also gives.
    #
    # So the destination is emptied BEFORE the scan, not after it: whatever the
    # scan does, the file on disk afterwards belongs to this run -- or does not
    # exist, which says the scan failed.
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.unlink(missing_ok=True)
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="juliet-m-", dir=str(SCRATCH_DIR)) as tmp:
        ndjson = Path(tmp) / "f.ndjson"
        cmd = ["java", "-Xmx" + JAVA_HEAP, "-jar", str(JAR), "scan",
               "-i", str(directory), "-f", "ndjson", "-o", str(ndjson)]
        if JULIET_SUPPORT.is_dir():
            cmd += ["--source-root", str(JULIET_SUPPORT)]
        if config.is_file():
            cmd += ["-c", str(config)]
        else:
            for rule in rules:
                cmd += ["--rule", rule]
        # The child's stdout carries bytes that are not valid GBK, and the
        # default locale codec raises UnicodeDecodeError inside
        # subprocess' reader thread -- which kills the run and leaves an
        # empty findings file that reads as "the rules found nothing".
        # Read BYTES and decode explicitly.
        try:
            proc = subprocess.run(cmd, capture_output=True, cwd=str(REPO), timeout=14400)
        except subprocess.TimeoutExpired:
            status["error"] = "the scan timed out after 4 hours"
            status["seconds"] = time.time() - started
            status["jar_after"] = jar_identity()
            return status
        stderr = proc.stderr.decode("utf-8", errors="replace")[-2000:]
        status["exit_code"] = proc.returncode
        status["stderr_tail"] = stderr[-500:]
        # A non-zero exit means the scan DIED (an out-of-memory kill under
        # a parallel scan, most often).  An empty findings file then means
        # "the scan died", not "the rules found nothing" -- and the two
        # are indistinguishable to every reader downstream.  A scan that
        # did not finish is not a measurement.
        if proc.returncode != 0:
            # A scan that died because the disk filled up is NOT an engine
            # crash, and saying so saves a long hunt in the wrong place.
            disk_note = ""
            try:
                free_mb = shutil.disk_usage(str(SCRATCH_DIR)).free // (1024 * 1024)
                disk_note = (" The scratch volume has %d MB free -- the scan may "
                             "have died because the disk filled up." % free_mb)
            except OSError:
                pass
            status["error"] = (
                f"the scan exited {proc.returncode}. The measurement is not "
                f"valid for this CWE. stderr tail: {stderr[-400:]}{disk_note}")
            status["seconds"] = time.time() - started
            status["jar_after"] = jar_identity()
            status["jar_stable"] = status["jar_after"] == jar_before
            return status
        if "no .java files found" in stderr:
            # The scan found nothing to analyse.  This is NOT "the rules
            # found nothing" -- it is "the measurement looked in the wrong
            # place".  Juliet ships several directories per CWE and only
            # one of them holds the testcases.
            status["error"] = (
                f"the scan found no .java files in {directory}. "
                "The measurement is not valid for this CWE.")
            status["seconds"] = time.time() - started
            status["jar_after"] = jar_identity()
            status["jar_stable"] = status["jar_after"] == jar_before
            return status
        if not ndjson.is_file():
            status["error"] = ("the scan produced no findings file. "
                               "The measurement is not valid for this CWE.")
            status["seconds"] = time.time() - started
            status["jar_after"] = jar_identity()
            status["jar_stable"] = status["jar_after"] == jar_before
            return status
        # Stream the findings out of the scratch file, counting the lines
        # as they go, so nothing is held in memory.
        lines = 0
        with ndjson.open("r", encoding="utf-8", errors="replace") as src, \
                dest.open("w", encoding="utf-8") as out:
            for line in src:
                if not line.strip():
                    continue
                out.write(line if line.endswith("\n") else line + "\n")
                lines += 1
        status["findings"] = lines
        status["ok"] = True
    status["seconds"] = time.time() - started
    status["jar_after"] = jar_identity()
    status["jar_stable"] = status["jar_after"] == jar_before
    if not status["jar_stable"]:
        status["ok"] = False
        status["error"] = ("the scanner jar was replaced while the scan ran; "
                           "the result is not reproducible")
    return status


def scan(cwe: str, cwe_dir: str, rules: list[str]) -> tuple[list[dict], str]:
    """Scan one CWE directory with the per-CWE config. Returns (findings, stderr)."""
    directory = JULIET_ROOT / cwe_dir
    config = CONFIG_DIR / f"CWE{cwe}.yaml"
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    # The jar is the engine. A jar that is replaced while the scan runs makes
    # the result a property of the schedule, not of the program, so the identity
    # is taken before and after and a change invalidates the measurement.
    jar_before = jar_identity()
    with tempfile.TemporaryDirectory(prefix="juliet-m-", dir=str(SCRATCH_DIR)) as tmp:
        ndjson = Path(tmp) / "f.ndjson"
        cmd = ["java", "-Xmx" + JAVA_HEAP, "-jar", str(JAR), "scan",
               "-i", str(directory), "-f", "ndjson", "-o", str(ndjson)]
        if JULIET_SUPPORT.is_dir():
            cmd += ["--source-root", str(JULIET_SUPPORT)]
        if config.is_file():
            cmd += ["-c", str(config)]
        else:
            for rule in rules:
                cmd += ["--rule", rule]
        # The child's stdout carries bytes that are not valid GBK, and the
        # default locale codec raises UnicodeDecodeError inside
        # subprocess' reader thread -- which kills the run and leaves an
        # empty findings file that reads as "the rules found nothing".
        # Read BYTES and decode explicitly.
        proc = subprocess.run(cmd, capture_output=True, cwd=str(REPO), timeout=14400)
        stderr = proc.stderr.decode("utf-8", errors="replace")[-2000:]
        findings = []
        # A non-zero exit means the scan DIED (an out-of-memory kill under
        # a parallel scan, most often).  An empty findings file then means
        # "the scan died", not "the rules found nothing" -- and the two
        # are indistinguishable to every reader downstream.  A scan that
        # did not finish is not a measurement.
        if proc.returncode != 0:
            # A scan that died because the disk filled up is NOT an engine
            # crash, and saying so saves a long hunt in the wrong place.
            disk_note = ""
            try:
                free_mb = shutil.disk_usage(str(SCRATCH_DIR)).free // (1024 * 1024)
                disk_note = (" The scratch volume has %d MB free -- the scan may "
                             "have died because the disk filled up." % free_mb)
            except OSError:
                pass
            raise RuntimeError(
                f"the scan for CWE-{cwe} exited {proc.returncode}. "
                "The measurement is not valid for this CWE. "
                f"stderr tail: {stderr[-400:]}{disk_note}")
        if "no .java files found" in stderr:
            # The scan found nothing to analyse.  This is NOT "the rules
            # found nothing" -- it is "the measurement looked in the wrong
            # place".  Juliet ships several directories per CWE and only
            # one of them holds the testcases.
            raise RuntimeError(
                f"the scan for CWE-{cwe} found no .java files in {directory}. "
                "The measurement is not valid for this CWE.")
        if not ndjson.is_file():
            raise RuntimeError(
                f"the scan for CWE-{cwe} produced no findings file. "
                "The measurement is not valid for this CWE.")
        for line in ndjson.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        jar_after = jar_identity()
        if jar_after != jar_before:
            # The jar was replaced while the scan ran. The findings are a
            # mixture of two engines, so they are not a measurement of either.
            raise RuntimeError(
                f"the scanner jar was replaced while the scan for CWE-{cwe} ran; "
                "the result is not reproducible and is not a measurement.")
        return findings, stderr


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------
def score_findings(cwe, findings_path, truth, rule_cwes, only_files=None,
                   groups=None, labels=None):
    """Score one CWE's findings with the METHOD-level scorer.

    The unit of the measurement is the METHOD: a `bad*` method is a positive
    and a `good*` method is a negative, and a finding inside a helper method
    belongs to the `bad*`/`good*` method that calls it.  That is what
    `score.py` measures, and `score.py` is the scorer the measurement README
    documents.

    **Why the file-level scorer is gone.**  It disagreed with the method-level
    one on every CROSS-FILE variant, and it disagreed in the direction that
    flatters the engine:

      * a cross-file variant spans two files -- the testcase that holds the
        sink and the helper that holds the source -- and the ground truth
        lists the two as ONE testcase.  The file-level scorer counted the
        helper as a testcase of its own, so every cross-file variant put a
        guaranteed miss into the denominator of the recall;
      * a finding that lands in a helper method was attributed to "a method
        that is neither bad* nor good*", so a true positive was counted as a
        false positive.

    Neither is a rounding difference: both change what the number MEANS.  So
    the measurement has one scorer now, and this function is the only path it
    takes -- two scorers cannot drift apart again when only one of them is
    reachable.

    @param cwe the CWE number, as a string
    @param findings_path the NDJSON file with the CWE's findings
    @param truth the ground truth, from {@link #load_ground_truth}
    @param rule_cwes the rule -> CWE table
    @param only_files the files the scan covered, when it covered a subset
    @return the score, in {@code score.py}'s shape
    """
    # Imported here, not at the top: score.py imports measure, so a module
    # level import in both directions would be circular.
    import score as scorer

    if groups is None:
        groups = load_case_groups()
    if labels is None:
        labels = load_example_labels()
    spans, helpers = scorer.build_span_cache(
        cwe, truth.get(cwe, {}), SCORE_JOBS)
    return scorer.score_cwe(cwe, findings_path, truth, rule_cwes, spans, helpers,
                             only_files=only_files, groups=groups, labels=labels)


DIR_SUFFIX: dict[str, str] = {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cwes", nargs="*")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "out"))
    ap.add_argument("--limit", type=int, default=0, help="only the first N CWEs")
    ap.add_argument("--findings-dir", default="",
                    help="where the per-CWE NDJSON lands; default <out>/findings. "
                         "Two workers can share one findings directory because "
                         "they own disjoint CWEs.")
    ap.add_argument("--scan-only", action="store_true",
                    help="scan and write the NDJSON, do not score. Scoring is a "
                         "separate step so a statistics change never costs a "
                         "re-scan, and so the findings never sit in memory.")
    ap.add_argument("--status-dir", default="",
                    help="where the per-CWE scan status lands; default <out>/status")
    args = ap.parse_args()

    dirs = cwe_dirs()
    for cwe, name in dirs.items():
        DIR_SUFFIX[cwe] = name[len(f"CWE{cwe}_"):]

    wanted = sorted(dirs) if args.all else [c.lstrip("CWE") for c in args.cwes]
    if args.limit:
        wanted = wanted[: args.limit]

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    findings_dir = Path(args.findings_dir) if args.findings_dir else out / "findings"
    status_dir = Path(args.status_dir) if args.status_dir else out / "status"
    findings_dir.mkdir(parents=True, exist_ok=True)
    status_dir.mkdir(parents=True, exist_ok=True)

    truth = load_ground_truth()
    rule_cwes = load_rule_cwes()

    results = []
    failed = 0
    for cwe in wanted:
        if cwe not in dirs:
            print(f"SKIP CWE-{cwe}: no Juliet directory", flush=True)
            continue
        rules = read_whitelist(cwe)
        mode = whitelist_mode(cwe)
        print(f"=== CWE-{cwe}  dir={dirs[cwe]}  mode={mode}  rules={len(rules)}",
              flush=True)

        if args.scan_only:
            dest = findings_dir / f"CWE{cwe}.ndjson"
            status = scan_to_file(cwe, dirs[cwe], rules, dest)
            (status_dir / f"CWE{cwe}.json").write_text(
                json.dumps(status, ensure_ascii=False, indent=2), encoding="utf-8")
            if status["ok"]:
                print(f"    findings={status['findings']} "
                      f"{status['seconds']:.0f}s  jar_stable={status['jar_stable']}",
                      flush=True)
            else:
                # A family that did not measure is not a family with no findings.
                # The count is what makes the run's exit code say so.
                failed += 1
                print(f"    FAILED: {status['error']}", flush=True)
            continue

        dest = findings_dir / f"CWE{cwe}.ndjson"
        # Same reason as in scan_to_file: the previous run's findings must not
        # survive a scan that fails, because a stale file reads as a fresh one.
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.unlink(missing_ok=True)
        try:
            findings, err = scan(cwe, dirs[cwe], rules)
        except RuntimeError as exc:
            failed += 1
            print(f"    FAILED: {exc}", flush=True)
            continue
        with dest.open("w", encoding="utf-8") as fh:
            for f in findings:
                fh.write(json.dumps(f, ensure_ascii=False) + "\n")
        res = score_findings(cwe, dest, truth, rule_cwes)
        res["whitelist_mode"] = mode
        res["whitelist"] = rules
        res["raw_findings"] = len(findings)
        if err.strip():
            res["stderr_tail"] = err.strip()[-500:]
        results.append(res)
        coverage = res["tp_coverage"]
        coverage_text = "%.3f" % coverage if coverage is not None else "n/a"
        print(f"    findings={len(findings)} TP={res['tp_methods']} "
              f"FN={res['fn_methods']} FP={res['fp_methods']} "
              f"TN={res['tn_methods']} coverage={coverage_text}", flush=True)

    if args.scan_only:
        # The scan-only mode's output is the NDJSON and the per-CWE status
        # files. There is no summary: the statistics are a separate step,
        # and a summary written here would be scored by the OLD engine's
        # findings whenever the two drifted apart.
        #
        # The exit code still says whether every family measured: a run that
        # failed for one family is not a run whose other families can be read
        # as a complete measurement.
        if failed:
            print(f"FAILED: {failed} of {len(wanted)} families did not measure",
                  flush=True)
            return 1
        return 0
    (out / "summary.json").write_text(json.dumps(results, ensure_ascii=False, indent=2),
                                       encoding="utf-8")
    if failed:
        print(f"FAILED: {failed} of {len(wanted)} families did not measure", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
