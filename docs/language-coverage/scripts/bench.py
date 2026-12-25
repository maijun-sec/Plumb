# -*- coding: utf-8 -*-
"""The measurement bench, second round.

What changed and WHY [measured]:

  1. It tells "ANALYSED AND SILENT" apart from "NOT ANALYSED".  A case that
     expects no finding is only a pass when the file was analysed; a file the
     front end could not parse produces no finding either, and counting that
     as a pass would turn a broken corpus into a green row.

  2. It records the files the front end degraded (SOURCE_LOWERED), because a
     degraded file is analysed but not at full precision -- a finding missing
     there is a different thing from a finding missing in a whole file.

usage: bench2.py <jar> <language> [<language> ...]
"""
import io
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import paths  # noqa: E402
from cases_spec import BY_ID  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

REPO = r"D:\work\workspace\idea\engine\Plumb"
JAVA = r"D:\development\jdk-25.0.1\bin\java.exe"
ROOT = paths.CASES

PARSE_PROBLEM = re.compile(r"\[PARSE_PROBLEM\].*? at (.+?):\[")
NOT_ANALYSED = re.compile(
    r"file\(s\) could not be parsed and were not analysed:(.*)")
DEGRADED = re.compile(r"\[SOURCE_LOWERED\] (\S+)")


def scan(jar, language):
    directory = os.path.join(ROOT, language)
    env = dict(os.environ)
    env["PLUMB_TS_SIDECAR"] = os.path.join(
        REPO, "plumb-frontend", "ts-sidecar", "src", "main.mjs")
    env["PLUMB_ARKTS_SIDECAR"] = os.path.join(
        REPO, "plumb-frontend", "arkts-sidecar", "src", "main.mjs")
    env["PLUMB_PHP_SIDECAR"] = os.path.join(
        REPO, "plumb-frontend", "php-sidecar", "src", "main.mjs")
    env["PLUMB_PYTHON_SIDECAR"] = os.path.join(
        REPO, "plumb-frontend", "python-sidecar", "src", "main.py")
    cmd = [JAVA, "-Xmx900m", "-jar", jar, "-i", directory, "-f", "ndjson",
           "--cg-strategy", "global"]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", cwd=REPO, env=env)
    findings = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except Exception:
            continue
    return findings, proc.stderr or ""


def failed_files(stderr):
    """The files the front end could not parse, and the ones it degraded.

    The PARSE_PROBLEM line names the file as it was handed to the front end,
    and the side cars copy the file into a temporary directory first, so that
    path does not match the file on disk.  The file's NAME does, and the
    name is what this returns alongside the full paths.
    """
    failed = set()
    names = set()
    for match in PARSE_PROBLEM.finditer(stderr):
        path = match.group(1).strip()
        failed.add(os.path.normcase(path))
        names.add(os.path.normcase(os.path.basename(path)))
    for match in NOT_ANALYSED.finditer(stderr):
        for part in match.group(1).split(","):
            part = part.strip()
            if part:
                failed.add(os.path.normcase(part))
                names.add(os.path.normcase(os.path.basename(part)))
    degraded = set(os.path.normcase(m.group(1)) for m in DEGRADED.finditer(stderr))
    degraded_names = set(os.path.normcase(os.path.basename(f)) for f in degraded)
    return failed, names, degraded, degraded_names


def case_of(path):
    name = os.path.basename(path)
    match = re.match(r"[Cc]?(\d\d)", name)
    return "c%s" % match.group(1) if match else None


def case_files(language, case_id):
    directory = os.path.join(ROOT, language)
    names = []
    for name in sorted(os.listdir(directory)):
        if name.lower().endswith(".json"):
            continue
        if case_of(name) == case_id:
            names.append(os.path.normcase(os.path.join(directory, name)))
    return names


def main():
    jar = sys.argv[1]
    languages = sys.argv[2:]
    summary = {}
    for language in languages:
        directory = os.path.join(ROOT, language)
        manifest_path = os.path.join(directory, "manifest.json")
        if not os.path.isfile(manifest_path):
            print("NO MANIFEST: %s" % manifest_path)
            continue
        with io.open(manifest_path, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        findings, stderr = scan(jar, language)
        failed, failed_names, degraded, degraded_names = failed_files(stderr)
        by_case = {}
        for finding in findings:
            case = case_of(str(finding.get("file") or ""))
            if case is None:
                continue
            by_case.setdefault(case, []).append(
                (str(finding.get("rule_id") or ""), finding.get("line")))
        print("=" * 92)
        print("LANGUAGE: %s   findings: %d   not-analysed: %d   degraded: %d"
              % (language, len(findings), len(failed), len(degraded)))
        hits = misses = na = broken = 0
        misses_list = []
        for case_id in sorted(BY_ID):
            capability, rule_kind, expect, desc = BY_ID[case_id][1:]
            rule = manifest.get(case_id, "__missing__")
            if rule == "__missing__":
                print("  %-5s %-11s %-8s NO MANIFEST ENTRY" % (case_id, capability, rule_kind))
                misses += 1
                continue
            if rule is None:
                na += 1
                print("  %-5s %-11s %-8s %-8s n/a    (no such rule for this language)"
                      % (case_id, capability, rule_kind, expect))
                continue
            files = case_files(language, case_id)
            broken_files = [f for f in files
                            if f in failed
                            or os.path.normcase(os.path.basename(f)) in failed_names]
            # A case may name more than one rule: the same shape is reported
            # by different rules in different languages, and the case is
            # covered when ANY of the rules it names fired.
            wanted = rule if isinstance(rule, list) else [rule]
            matched = [g for g in by_case.get(case_id, []) if g[0] in wanted]
            if broken_files:
                broken += 1
                status = "BROKEN"
                detail = "the file was not analysed: %s" % os.path.basename(
                    broken_files[0])
            else:
                ok = (len(matched) > 0) if expect == "finding" else (len(matched) == 0)
                status = "OK" if ok else "MISS"
                detail = ""
                hits += 1 if ok else 0
                misses += 0 if ok else 1
                if not ok:
                    misses_list.append((case_id, capability, rule_kind, desc, rule))
            print("  %-5s %-11s %-8s %-8s %-6s hits=%d  %s %s"
                  % (case_id, capability, rule_kind, expect, status, len(matched),
                     desc, detail))
        print("-" * 92)
        print("%s: EXPECTED-HIT %d   MISSED %d   n/a %d   BROKEN %d   of %d cases"
              % (language, hits, misses, na, broken, len(BY_ID)))
        summary[language] = {"hits": hits, "misses": misses, "na": na,
                             "broken": broken, "findings": len(findings),
                             "not_analysed": sorted(failed_names),
                             "degraded": sorted(os.path.basename(f) for f in degraded),
                             "missed": misses_list}
        with io.open(os.path.join(directory, "_findings.json"), "w",
                     encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(findings, ensure_ascii=False, indent=1))
    print("=" * 92)
    print("SUMMARY")
    for language, row in summary.items():
        print("  %-8s hits=%-3d missed=%-3d n/a=%-3d broken=%-3d findings=%d"
              % (language, row["hits"], row["misses"], row["na"], row["broken"],
                 row["findings"]))
    out_path = paths.SUMMARY
    merged = {}
    if os.path.isfile(out_path):
        with io.open(out_path, "r", encoding="utf-8") as handle:
            merged = json.load(handle)
    merged.update(summary)
    with io.open(out_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(merged, ensure_ascii=False, indent=1))

if __name__ == "__main__":
    main()
