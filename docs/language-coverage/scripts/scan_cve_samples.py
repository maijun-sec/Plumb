# -*- coding: utf-8 -*-
"""Scan the real-world CVE samples and write the readings the coverage
document quotes.

WHY ONE SAMPLE AT A TIME.  The engine's directory input takes the whole tree,
so a scan of one language answers every sample of that language in one run -
and that run reports nothing for some samples of some languages, while the
same files scanned on their own do report findings.  The directory scan's zero
is a property of the scan, not of the code, so the per-sample numbers are the
ones that mean something.  The default is therefore one sample at a time;
`--by-language` keeps the cheaper run for a quick look.

WHAT A ROW SAYS.  Four verdicts, never merged:

  * `dfa` - how many data-flow findings the sample produced;
  * `not_analysed` - the front end could not read the file at all;
  * `degraded` - the front end read the file, but lowered only part of it;
  * `parse_problems` - the file has compile errors, and was still analysed.

A `PARSE_PROBLEM` line is NOT a verdict about the file: the scanner logs one
per compile error, and a file with 48 functions and 6 type errors was
analysed.  Counting those files as "not analysed" says the opposite of what
happened.

The samples live in the work directory, one directory per CVE:

    $PLUMB_COVERAGE_WORK/cve/<language>/<CVE-ID>/<the upstream files>

usage:
    python scripts/scan_cve_samples.py <jar> [language ...] [--by-language]
"""
import io
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

REPO = paths.REPO
CVE_ROOT = paths.CVE


def shutil_which(name):
    """The first executable of that name on the PATH."""
    for folder in (os.environ.get("PATH") or "").split(os.pathsep):
        candidate = os.path.join(folder, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return name


JAVA = os.environ.get("PLUMB_JAVA") or shutil_which("java")

PARSE_PROBLEM = re.compile(r"\[PARSE_PROBLEM\].*? at (.+?):\[")
NOT_ANALYSED = re.compile(
    r"file\(s\) could not be parsed and were not analysed:(.*)")
DEGRADED = re.compile(r"\[SOURCE_LOWERED\] (\S+)")
# A scan that died. The engine's findings are written to stdout as they are
# found, so a process that dies leaves the pipe unflushed and the output file
# EMPTY -- which reads exactly like a clean file. Counting that as "no
# findings" is the one thing this scanner must never do.
CRASHED = re.compile(
    r"Exception in thread \"[^\"]+\"|NoClassDefFoundError|"
    r"OutOfMemoryError|StackOverflowError")


def sidecar_env():
    """The environment the side cars of the front ends need."""
    env = dict(os.environ)
    env["PLUMB_TS_SIDECAR"] = os.path.join(
        REPO, "plumb-frontend", "ts-sidecar", "src", "main.mjs")
    env["PLUMB_ARKTS_SIDECAR"] = os.path.join(
        REPO, "plumb-frontend", "arkts-sidecar", "src", "main.mjs")
    env["PLUMB_PHP_SIDECAR"] = os.path.join(
        REPO, "plumb-frontend", "php-sidecar", "src", "main.mjs")
    env["PLUMB_PYTHON_SIDECAR"] = os.path.join(
        REPO, "plumb-frontend", "python-sidecar", "src", "main.py")
    return env


def scan(jar, directory, timeout):
    """Scan a directory with the engine jar.

    stdout/stderr go to FILES and the whole process tree is killed on timeout.
    The scan spawns a node side car that keeps the pipe open, so a pipe-based
    capture deadlocks the measurement script itself: killing the JVM leaves
    the side car holding the pipe and `communicate()` waits for an EOF that
    never comes.
    """
    env = sidecar_env()
    cmd = [JAVA, "-Xmx900m", "-jar", jar, "-i", directory, "-f", "ndjson",
           "--cg-strategy", "global"]
    scratch = os.path.join(CVE_ROOT, "_out")
    os.makedirs(scratch, exist_ok=True)
    out_path = os.path.join(scratch, "out_%d.ndjson" % os.getpid())
    err_path = os.path.join(scratch, "err_%d.txt" % os.getpid())
    timed_out = False
    with open(out_path, "wb") as fout, open(err_path, "wb") as ferr:
        proc = subprocess.Popen(cmd, stdout=fout, stderr=ferr, cwd=REPO, env=env)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
    findings = []
    with io.open(out_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                findings.append(json.loads(line))
            except Exception:
                continue
    with io.open(err_path, "r", encoding="utf-8", errors="replace") as fh:
        stderr = fh.read()
    failed = set()
    parse_problems = set()
    for match in PARSE_PROBLEM.finditer(stderr):
        parse_problems.add(os.path.normcase(os.path.basename(match.group(1).strip())))
    for match in NOT_ANALYSED.finditer(stderr):
        for part in match.group(1).split(","):
            part = part.strip()
            if part:
                failed.add(os.path.normcase(os.path.basename(part)))
    degraded = set(os.path.normcase(os.path.basename(m.group(1)))
                   for m in DEGRADED.finditer(stderr))
    crashed = bool(CRASHED.search(stderr))
    return findings, failed, degraded, timed_out, parse_problems, crashed


def sample_files(directory):
    """Every file of a sample."""
    files = []
    for root, _, names in os.walk(directory):
        for name in names:
            files.append(os.path.join(root, name))
    return files


def row_of(language, cve_id, files, findings, failed, degraded, timed_out,
           parse_problems, crashed=False):
    """The reading of one sample."""
    dfa = [f for f in findings if str(f.get("rule_id") or "").startswith("dfa-")]
    # EVERY rule the sample produced, with the CWE ids it carries.  The
    # `detail` list keeps the data-flow findings only, so a rule that is not
    # one of them -- an AST rule, a style rule -- is invisible there.  The
    # weakness matrix asks whether the sample produced a finding of the
    # CVE's own weakness class, and that question is about ALL the rules.
    rule_cwes = {}
    for finding in findings:
        rule_id = str(finding.get("rule_id") or "")
        if not rule_id:
            continue
        cwes = rule_cwes.setdefault(rule_id, set())
        for cwe in finding.get("cwe") or []:
            cwes.add(str(cwe))
    return {"language": language, "cve": cve_id, "files": len(files),
            "findings": len(findings), "dfa": len(dfa),
            "rules": sorted({str(f.get("rule_id")) for f in dfa}),
            "rule_cwes": {rule: sorted(cwes)
                          for rule, cwes in sorted(rule_cwes.items())},
            "not_analysed": sorted(
                os.path.basename(f) for f in files
                if os.path.normcase(os.path.basename(f)) in failed),
            "parse_problems": sorted(
                os.path.basename(f) for f in files
                if os.path.normcase(os.path.basename(f)) in parse_problems),
            "degraded": sorted(
                os.path.basename(f) for f in files
                if os.path.normcase(os.path.basename(f)) in degraded),
            "timed_out": timed_out,
            "crashed": crashed,
            "detail": [
                {"file": os.path.basename(str(f.get("file") or "")),
                 "line": f.get("line"), "rule": f.get("rule_id"),
                 "severity": f.get("severity"),
                 "message": str(f.get("message") or "")[:150]}
                for f in dfa]}


def measure_one(jar, language, cve_id, timeout):
    """The reading of ONE sample, from a scan of that sample's own directory."""
    directory = os.path.join(CVE_ROOT, language, cve_id)
    files = sample_files(directory)
    findings, failed, degraded, timed_out, parse_problems, crashed = scan(
        jar, directory, timeout)
    return row_of(language, cve_id, files, findings, failed, degraded,
                  timed_out, parse_problems, crashed)


def measure_language(jar, language, timeout):
    """The readings of one language, from ONE scan of the whole language."""
    base = os.path.join(CVE_ROOT, language)
    cves = sorted(name for name in os.listdir(base)
                  if os.path.isdir(os.path.join(base, name)))
    findings, failed, degraded, timed_out, parse_problems, crashed = scan(
        jar, base, timeout)
    by_cve = {}
    for finding in findings:
        rel = os.path.relpath(str(finding.get("file") or ""), base)
        key = rel.split(os.sep)[0].split("/")[0]
        by_cve.setdefault(key, []).append(finding)
    rows = []
    for cve_id in cves:
        directory = os.path.join(base, cve_id)
        files = sample_files(directory)
        rows.append(row_of(language, cve_id, files, by_cve.get(cve_id, []),
                           failed, degraded, timed_out, parse_problems,
                           crashed))
    return rows


def write_merged(rows):
    """Write the merged readings to both places the readers look.

    The merged file is assembled from the PER-LANGUAGE files, not from the rows
    this process happens to hold: the languages are scanned by separate
    processes, and each of them writes its own file. A merged file built from
    one process's rows would hold one language's samples and look like a
    complete reading of eighty-five.
    """
    merged = []
    for name in sorted(os.listdir(CVE_ROOT)):
        if not name.startswith("cve_scan_") or not name.endswith(".json"):
            continue
        path = os.path.join(CVE_ROOT, name)
        try:
            with io.open(path, "r", encoding="utf-8") as handle:
                part = json.load(handle)
        except Exception:
            continue
        if isinstance(part, list):
            merged.extend(part)
    if not merged:
        merged = list(rows)
    out = os.path.join(CVE_ROOT, "cve_scan.json")
    with io.open(out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(merged, ensure_ascii=False, indent=1))
    # The document generator reads the merged file from the work root.
    mirror = os.path.join(os.path.dirname(CVE_ROOT), "cve_scan.json")
    with io.open(mirror, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(merged, ensure_ascii=False, indent=1))
    return merged


def main():
    args = sys.argv[1:]
    timeout = 600
    if "--timeout" in args:
        index = args.index("--timeout")
        timeout = int(args[index + 1])
        del args[index:index + 2]
    by_language = False
    if "--by-language" in args:
        args.remove("--by-language")
        by_language = True
    if not args:
        print("usage: scan_cve_samples.py <jar> [language ...] [--by-language]")
        return 1
    jar = args[0]
    languages = args[1:] or sorted(
        name for name in os.listdir(CVE_ROOT)
        if os.path.isdir(os.path.join(CVE_ROOT, name)) and not name.startswith("_"))
    merged = []
    for language in languages:
        base = os.path.join(CVE_ROOT, language)
        if not os.path.isdir(base):
            continue
        cves = [name for name in os.listdir(base)
                if os.path.isdir(os.path.join(base, name))]
        if not cves:
            continue
        if by_language:
            rows = measure_language(jar, language, timeout)
        else:
            rows = [measure_one(jar, language, cve_id, timeout)
                    for cve_id in sorted(cves)]
        path = os.path.join(CVE_ROOT, "cve_scan_%s.json" % language)
        with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(rows, ensure_ascii=False, indent=1))
        merged.extend(rows)
        # The merged file is rewritten after EVERY language: a scan that stalls
        # in a later language must not throw away the readings of the earlier
        # ones, which are the expensive part.
        write_merged(merged)
        for row in rows:
            print("%-8s %-22s files=%-4d findings=%-5d dfa=%-4d not-analysed=%-3d %s"
                  % (language, row["cve"], row["files"], row["findings"], row["dfa"],
                     len(row["not_analysed"]),
                     ("CRASHED " if row.get("crashed") else "")
                     + ("TIMED OUT " if row["timed_out"] else "")
                     + ", ".join(row["rules"][:3])))
        sys.stdout.flush()
    write_merged(merged)
    print("wrote %s and %s (%d samples)"
          % (os.path.join(CVE_ROOT, "cve_scan.json"),
             os.path.join(os.path.dirname(CVE_ROOT), "cve_scan.json"),
             len(merged)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
