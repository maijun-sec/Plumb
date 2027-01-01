#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Juliet full-corpus run that CANNOT hang.

This is the runner that produced the 2026-12-31 corpus numbers, plus the guard
that run did not have.  The 2026-12-31 run lost three chunks to a non-terminating
loop in the engine and needed a human to kill the JVMs; the run before it would
have done the same.  Nothing about that is specific to that bug: any unbounded
loop in a checker stalls a scan forever, and a stalled scan produces no report
at all.

So the runner now bounds every scan and recovers from a stall on its own:

1.  **A deadline per scan.**  Two independent triggers, because neither alone is
    safe.  A wall-clock deadline alone would cut a legitimately slow chunk; a
    stall deadline alone would not fire on a loop that keeps logging.  The
    defaults are 3600 s wall clock and 1200 s of silence -- a working chunk
    writes a DEBUG line per finding, so twenty silent minutes is a stall, and
    the three chunks that hung in December went silent 54 s in.

2.  **A thread dump before the kill.**  The dump is what turns "the scan hung"
    into "the scan hung in BoundaryConstraintChecker.integerSqrt".  Without it a
    stall is only observable by attaching jcmd by hand, which is exactly the
    human intervention this runner exists to remove.

3.  **An automatic bisect.**  A failed chunk is split in half along testcase
    boundaries and each half is scanned again, recursively, down to a single
    file.  One bad file costs one file, not a chunk.

4.  **A skip, not a stop.**  A single file that still fails is recorded in
    `skipped.json` with its log and thread dump, and the run continues.

What the bisect costs, stated plainly: a chunk is analysed as ONE program, so a
half-chunk is a different program and can produce different findings.  The
bisect is a last resort -- it only runs when a chunk has already failed -- and
every chunk that was split is marked `degraded` in its result json, so a report
built from these numbers can say which chunks were not analysed as planned.

Everything else -- the per-CWE whitelist config, the exclusion of the drivers
and the antbuild trees, the support source root, one JVM per chunk -- is what
the 2026-12-31 run did.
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
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

import jvm_mem as mem

JULIET = Path(r"D:\work\tmp\Juliet_Java")
ROOT = JULIET / "src" / "testcases"
CSV_PATH = JULIET / "testcases_detail.csv"
JAVA = Path(os.environ.get("PLUMB_JAVA", r"D:\development\jdk-25.0.1\bin\java.exe"))
JCMD = JAVA.with_name("jcmd.exe")

REPO = Path(os.environ.get("PLUMB_REPO", r"D:\work\tmp\r58a\wt"))
JAR = Path(os.environ.get(
    "PLUMB_JAR",
    str(REPO / "plumb-main" / "target" / "plumb-main-0.1.0-SNAPSHOT-all.jar"),
))
CONFIG_DIR = REPO / "docs" / "juliet-coverage" / "configs"

WORK = Path(os.environ.get("PLUMB_WORK", r"D:\work\tmp\r59full"))
CAPTURES = Path(r"D:\work\tmp\r42\captures")
SUPPORT_ROOT = Path(r"D:\work\tmp\r42\support")

DRIVERS = ("Main.java", "ServletMain.java")
EXCLUDES = ("/antbuild", "Main.java")

WORKERS = 7
CHUNK = 200

# Defaults for the two deadlines.  See the module docstring for why there are two.
HARD_TIMEOUT_S = 3600
STALL_TIMEOUT_S = 1200
# How many scans one chunk may spend before the rest of its files are given up.
MAX_PART_SCANS = 40

FINDINGS = WORK / "findings"
PARTS = FINDINGS / "_parts"
LOGS = WORK / "logs"
RESULTS = WORK / "results"

# The memory of the JVMs that are scanning right now.  The monitor thread sums
# their CURRENT working sets every two seconds, so the figure it records is the
# memory the run actually asked the machine for, not 6 x a per-scan peak that
# never happened at the same moment.
LIVE: set[int] = set()
LIVE_LOCK = threading.Lock()
MON = {"running": False, "max_bytes": 0, "at": 0.0, "samples": 0, "started": 0.0}


def register(pid: int) -> None:
    with LIVE_LOCK:
        LIVE.add(pid)


def unregister(pid: int) -> None:
    with LIVE_LOCK:
        LIVE.discard(pid)


def monitor() -> None:
    while MON["running"]:
        with LIVE_LOCK:
            pids = list(LIVE)
        total = 0
        for pid in pids:
            current = mem.working_set(pid)
            if current:
                total += current
        if total > MON["max_bytes"]:
            MON["max_bytes"] = total
            MON["at"] = round(time.time() - MON["started"], 1)
        MON["samples"] += 1
        time.sleep(2.0)


def cwe_dirs() -> list[Path]:
    return sorted(p for p in ROOT.iterdir() if p.is_dir() and p.name != "common")


def cwe_number(name: str) -> str:
    m = re.match(r"CWE(\d+)", name)
    return f"CWE{m.group(1)}" if m else name


def testcase_files(directory: Path) -> list[Path]:
    return sorted(
        p
        for p in directory.rglob("*.java")
        if "antbuild" not in p.parts and p.name not in DRIVERS
    )


def suites(cwe_dir: Path) -> list[tuple[str, Path, list[Path]]]:
    found = sorted(
        p
        for p in cwe_dir.iterdir()
        if p.is_dir() and re.match(r"^s\d+$", p.name) and any(p.rglob("*.java"))
    )
    if not found:
        return [(cwe_dir.name, cwe_dir, testcase_files(cwe_dir))]
    out = [(f"{cwe_dir.name}/{s.name}", s, testcase_files(s)) for s in found]
    loose = [p for p in sorted(cwe_dir.glob("*.java")) if p.name not in DRIVERS]
    if loose:
        out.insert(0, (f"{cwe_dir.name}/loose", cwe_dir, loose))
    return out


def group_of_files() -> dict[str, int]:
    """{file base name: testcase row index} from the corpus's own ground truth."""
    out: dict[str, int] = {}
    with CSV_PATH.open(newline="", encoding="utf-8", errors="replace") as fh:
        for index, row in enumerate(csv.DictReader(fh)):
            for f in (row.get("FILES") or "").split(";"):
                f = f.strip()
                if f:
                    out.setdefault(Path(f).name, index)
    return out


def units_of(files: list[Path], group_of: dict[str, int]) -> list[list[Path]]:
    """The files grouped by the testcase they belong to, in a stable order.

    A testcase is the unit both the packing and the bisect respect: splitting
    one would leave half a testcase in each scan, and the numbers would stop
    meaning what they meant.
    """
    order: list[int] = []
    groups: dict[int, list[Path]] = {}
    loose: list[Path] = []
    for p in files:
        g = group_of.get(p.name)
        if g is None:
            loose.append(p)
            continue
        if g not in groups:
            groups[g] = []
            order.append(g)
        groups[g].append(p)
    return [groups[g] for g in order] + [[p] for p in loose]


def pack(files: list[Path], group_of: dict[str, int], target: int) -> list[list[Path]]:
    """Whole testcase groups packed into chunks of about `target` files."""
    chunks: list[list[Path]] = []
    cur: list[Path] = []
    for unit in units_of(files, group_of):
        if cur and len(cur) + len(unit) > target:
            chunks.append(cur)
            cur = []
        cur.extend(unit)
        if len(cur) >= target:
            chunks.append(cur)
            cur = []
    if cur:
        chunks.append(cur)
    return chunks


def split_units(files: list[Path], group_of: dict[str, int]):
    """Two halves of `files` along testcase boundaries, or None when it cannot split."""
    us = units_of(files, group_of)
    if len(us) < 2:
        return None
    half = len(us) // 2
    left = [p for u in us[:half] for p in u]
    right = [p for u in us[half:] for p in u]
    if not left or not right:
        return None
    return left, right


def stage_chunk(tag: str, files: list[Path]) -> Path:
    d = WORK / "chunks" / tag.replace("/", "_")
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    for p in files:
        target = d / p.name
        try:
            os.link(p, target)
        except OSError:
            shutil.copy2(p, target)
    return d


def build_config(cwe: str, tag: str) -> Path:
    src = CONFIG_DIR / f"{cwe}.yaml"
    rules: list[str] = []
    if src.is_file():
        data = yaml.safe_load(src.read_text(encoding="utf-8")) or {}
        rules = list((data.get("rules") or {}).get("enabled") or [])
    else:
        print(f"  NOTE: {src.name} does not exist -- no rule whitelist", flush=True)
    cfg = {
        "maxParallelism": WORKERS,
        "cgStrategy": "global",
        "rules": {"mode": "whitelist", "enabled": rules},
        "exclude": list(EXCLUDES),
        "ai": {"enabled": False},
    }
    out = WORK / "configs" / f"{tag.replace('/', '_')}.yaml"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return out


def decode(raw: bytes) -> str:
    for enc in ("utf-8", "gbk", "cp936", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def thread_dump(pid: int, dest: Path) -> str:
    """`jcmd <pid> Thread.print` into `dest`; returns the path it wrote."""
    try:
        done = subprocess.run(
            [str(JCMD), str(pid), "Thread.print"],
            capture_output=True, timeout=120,
        )
        dest.write_bytes(done.stdout or b"")
    except Exception as exc:  # noqa: BLE001 - a failed dump must not stop the run
        dest.write_text(f"thread dump failed: {exc}\n", encoding="utf-8")
    return str(dest)


def scan_once(
    chunk_dir: Path,
    out: Path,
    log: Path,
    capture: dict,
    cwe: str,
    tag: str,
    heap: str,
    hard_s: float,
    stall_s: float,
) -> dict:
    """One scan of `chunk_dir`, bounded by both deadlines.

    Returns the scan record.  A record that ran to completion has `timed_out`
    None; one that was killed has it set to "hard" or "stall" and carries the
    path of the thread dump taken before the kill.
    """
    cfg = build_config(cwe, tag)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    log.parent.mkdir(parents=True, exist_ok=True)

    cmd = [str(JAVA), f"-Xmx{heap}", "-jar", str(JAR), "scan", "-i", str(chunk_dir),
           "-f", "ndjson", "-o", str(out), "-c", str(cfg), "--language", "java"]
    for entry in capture.get("classpath") or []:
        cmd += ["--classpath", entry]
    for entry in capture.get("sourcePath") or []:
        cmd += ["--source-root", entry]

    start = time.time()
    peak = 0
    timed_out = None
    dump_path = None
    last_size = -1
    last_growth = start
    with log.open("wb") as fh:
        proc = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=str(REPO))
        register(proc.pid)
        try:
            while True:
                rc = proc.poll()
                # PeakWorkingSetSize is kept by the OS, so a read once a second
                # cannot miss the peak even when the process exits between reads.
                current_peak = mem.peak_working_set(proc.pid)
                if current_peak:
                    peak = max(peak, current_peak)
                if rc is not None:
                    break
                now = time.time()
                try:
                    size = log.stat().st_size
                except OSError:
                    size = last_size
                if size != last_size:
                    last_size = size
                    last_growth = now
                if hard_s > 0 and now - start > hard_s:
                    timed_out = "hard"
                elif stall_s > 0 and now - last_growth > stall_s:
                    timed_out = "stall"
                if timed_out:
                    # The dump first: it is the only thing that says WHERE the
                    # scan was stuck, and it cannot be taken after the kill.
                    dump_path = thread_dump(proc.pid, log.with_suffix(".threads.txt"))
                    proc.terminate()
                    try:
                        proc.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(timeout=20)
                        except subprocess.TimeoutExpired:
                            pass
                    break
                time.sleep(1.0)
        finally:
            unregister(proc.pid)
    elapsed = time.time() - start
    err = decode(log.read_bytes()) if log.is_file() else ""

    findings = 0
    if out.is_file():
        for line in out.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip():
                findings += 1

    phase1 = dfa = None
    for line in err.splitlines():
        m = re.search(r"phase-1 parse\+translate\+style on \d+ of \d+ files in (\d+) ms", line)
        if m:
            phase1 = int(m.group(1))
        m = re.search(r"DfaEngine run \(global, sequential\): .*?, (\d+) ms", line)
        if m:
            dfa = int(m.group(1))
    return {
        "rc": proc.returncode,
        "seconds": round(elapsed, 2),
        "findings": findings,
        "phase1_ms": phase1,
        "dfa_ms": dfa,
        "peak_working_set_bytes": peak,
        "rules": yaml.safe_load(cfg.read_text(encoding="utf-8"))["rules"]["enabled"],
        "timed_out": timed_out,
        "threads": dump_path,
        "log": str(log),
        "out": str(out),
        "files": 0,
    }


def _failed(sc: dict) -> bool:
    return sc["timed_out"] is not None or sc["rc"] != 0


def scan_guarded(
    tag: str,
    cwe: str,
    files: list[Path],
    capture: dict,
    heap: str,
    opts: dict,
    state: dict,
    depth: int = 0,
    part: int = 0,
) -> dict:
    """Scan `files`; on failure, bisect.  Never raises, never loops forever."""
    key = tag.replace("/", "_")
    part_key = f"{key}__d{depth}p{part}"
    chunk_dir = stage_chunk(part_key, files)
    out = PARTS / f"{part_key}.ndjson"
    log = LOGS / f"{part_key}.log"
    sc = scan_once(chunk_dir, out, log, capture, cwe, tag, heap,
                   opts["hard_s"], opts["stall_s"])
    sc["files"] = len(files)
    state["scans"] += 1

    if not _failed(sc):
        return {"scans": [sc], "skipped_files": []}

    if len(files) == 1:
        return {
            "scans": [sc],
            "skipped_files": [{
                "file": files[0].name,
                "reason": sc["timed_out"] or f"rc={sc['rc']}",
                "log": sc["log"],
                "threads": sc["threads"],
            }],
        }

    split = split_units(files, state["group_of"])
    if split is None or state["scans"] >= opts["max_part_scans"]:
        reason = "unsplittable" if split is None else "bisect-budget-exhausted"
        return {
            "scans": [sc],
            "skipped_files": [
                {"file": p.name, "reason": reason, "log": sc["log"], "threads": sc["threads"]}
                for p in files
            ],
        }

    left, right = split
    a = scan_guarded(tag, cwe, left, capture, heap, opts, state, depth + 1, part * 2)
    b = scan_guarded(tag, cwe, right, capture, heap, opts, state, depth + 1, part * 2 + 1)
    return {
        "scans": a["scans"] + b["scans"],
        "skipped_files": a["skipped_files"] + b["skipped_files"],
    }


def aggregate(scans: list[dict], findings: int) -> dict:
    """The one `scan` record a result json carries, built from however many scans ran."""
    bad = [s for s in scans if _failed(s)]
    phase1 = [s["phase1_ms"] for s in scans if s["phase1_ms"] is not None]
    dfa = [s["dfa_ms"] for s in scans if s["dfa_ms"] is not None]
    return {
        "rc": bad[0]["rc"] if bad else 0,
        "seconds": round(sum(s["seconds"] for s in scans), 2),
        "findings": findings,
        "phase1_ms": sum(phase1) if phase1 else None,
        "dfa_ms": sum(dfa) if dfa else None,
        "peak_working_set_bytes": max((s["peak_working_set_bytes"] or 0) for s in scans),
        "rules": scans[0]["rules"] if scans else [],
    }


def run_chunk(args) -> dict:
    tag, cwe, files, capture, heap, opts, group_of = args
    key = tag.replace("/", "_")
    final_out = FINDINGS / f"{key}.ndjson"
    FINDINGS.mkdir(parents=True, exist_ok=True)
    PARTS.mkdir(parents=True, exist_ok=True)
    if final_out.exists():
        final_out.unlink()

    state = {"scans": 0, "group_of": group_of}
    res = scan_guarded(tag, cwe, files, capture, heap, opts, state)

    # Only a scan that RAN TO COMPLETION contributes findings.  A scan that was
    # killed or that died may have written a partial file, and its files are
    # re-scanned by the halves below -- concatenating both would count the same
    # finding twice.
    total = 0
    with final_out.open("wb") as writer:
        for sc in res["scans"]:
            if _failed(sc):
                continue
            part = Path(sc["out"])
            if not part.is_file():
                continue
            data = part.read_bytes()
            writer.write(data)
            total += sum(1 for line in data.splitlines() if line.strip())

    scans = res["scans"]
    record = {
        "cwe": cwe,
        "chunk": tag,
        "files": len(files),
        "file_names": [p.name for p in files],
        "scan": aggregate(scans, total),
        "degraded": len(scans) > 1 or bool(res["skipped_files"]),
        "scans_run": len(scans),
        "skipped_files": res["skipped_files"],
        "parts": [
            {
                "files": s["files"],
                "rc": s["rc"],
                "seconds": s["seconds"],
                "findings": s["findings"],
                "timed_out": s["timed_out"],
                "log": s["log"],
                "threads": s["threads"],
            }
            for s in scans
        ],
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"{key}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    note = ""
    if res["skipped_files"]:
        note = f" SKIPPED={len(res['skipped_files'])}"
    elif len(scans) > 1:
        note = f" BISECTED={len(scans)}"
    print(f"[{tag}] files={len(files)} scans={len(scans)} "
          f"seconds={record['scan']['seconds']} findings={total} "
          f"rc={record['scan']['rc']}{note}", flush=True)
    return record


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cwes", nargs="*")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--chunk", type=int, default=CHUNK)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--heap", default="2g")
    ap.add_argument("--chunk-timeout", type=float, default=HARD_TIMEOUT_S,
                    help="wall-clock deadline for ONE scan, seconds; 0 disables")
    ap.add_argument("--stall-timeout", type=float, default=STALL_TIMEOUT_S,
                    help="kill a scan that writes nothing for this long, seconds; 0 disables")
    ap.add_argument("--max-part-scans", type=int, default=MAX_PART_SCANS,
                    help="how many scans one chunk may spend before its files are given up")
    ap.add_argument("--suite", default=None,
                    help="only the suites whose tag matches this regex, e.g. 's04'")
    ap.add_argument("--resume", action="store_true",
                    help="skip chunks whose result json exists with rc=0")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the plan and stop; no scan is started")
    args = ap.parse_args()

    dirs = cwe_dirs()
    if args.cwes:
        wanted = {c.upper() for c in args.cwes}
        dirs = [d for d in dirs if d.name.upper() in wanted or cwe_number(d.name).upper() in wanted]
    if not dirs:
        print("ERROR: nothing to do")
        return 2

    opts = {
        "hard_s": args.chunk_timeout,
        "stall_s": args.stall_timeout,
        "max_part_scans": args.max_part_scans,
    }

    print(f"jar      : {JAR}", flush=True)
    print(f"configs  : {CONFIG_DIR}", flush=True)
    print(f"work     : {WORK}", flush=True)
    print(f"chunk={args.chunk} workers={args.workers} heap={args.heap}", flush=True)
    print(f"deadlines: hard={args.chunk_timeout}s stall={args.stall_timeout}s "
          f"max_part_scans={args.max_part_scans}", flush=True)

    group_of = group_of_files()
    started = time.time()
    tasks = []
    missing_capture = []
    for cwe_dir in dirs:
        cwe = cwe_number(cwe_dir.name)
        for suite_tag, _suite_dir, files in suites(cwe_dir):
            if not files:
                continue
            if args.suite and not re.search(args.suite, suite_tag):
                continue
            key = suite_tag.replace("/", "_")
            cap_file = CAPTURES / key / "capture.json"
            if not cap_file.is_file():
                missing_capture.append(suite_tag)
                continue
            capture = json.loads(cap_file.read_text(encoding="utf-8"))
            for i, part in enumerate(pack(files, group_of, args.chunk)):
                tasks.append((f"{suite_tag}/c{i:03d}", cwe, part, capture, args.heap,
                              opts, group_of))

    if missing_capture:
        print(f"WARNING: {len(missing_capture)} suite(s) have no capture: {missing_capture[:5]}",
              flush=True)
    print(f"{len(tasks)} chunk(s) planned, {sum(len(t[2]) for t in tasks)} file(s)", flush=True)

    if args.resume:
        kept = []
        skipped = 0
        for task in tasks:
            result = RESULTS / f"{task[0].replace('/', '_')}.json"
            ok = False
            if result.is_file():
                try:
                    rec = json.loads(result.read_text(encoding="utf-8"))
                    ok = int(rec["scan"]["rc"]) == 0
                except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                    ok = False
            if ok:
                skipped += 1
            else:
                kept.append(task)
        print(f"--resume: {skipped} chunk(s) already done, {len(kept)} to scan", flush=True)
        tasks = kept

    if args.dry_run:
        sizes = sorted(len(t[2]) for t in tasks)
        if sizes:
            print(f"chunk sizes: min={sizes[0]} median={sizes[len(sizes) // 2]} max={sizes[-1]}",
                  flush=True)
        by_cwe: dict[str, int] = defaultdict(int)
        for task in tasks:
            by_cwe[task[1]] += len(task[2])
        print(f"{len(by_cwe)} CWE(s): " + ", ".join(f"{k}={v}" for k, v in sorted(by_cwe.items())),
              flush=True)
        return 0

    MON["running"] = True
    MON["started"] = time.time()
    watcher = threading.Thread(target=monitor, daemon=True)
    watcher.start()

    done = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for _ in pool.map(run_chunk, tasks):
            done += 1
            if done % 20 == 0 or done == len(tasks):
                print(f"--- {done}/{len(tasks)} chunks, {time.time() - started:.0f}s elapsed",
                      flush=True)

    MON["running"] = False
    watcher.join(timeout=5)
    wall = time.time() - started
    print(f"scanned in {wall:.0f}s", flush=True)

    peaks = []
    skipped_files: list[dict] = []
    degraded = 0
    scans_run = 0
    files_planned = 0
    for task in tasks:
        files_planned += len(task[2])
        result = RESULTS / f"{task[0].replace('/', '_')}.json"
        if not result.is_file():
            continue
        try:
            rec = json.loads(result.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        peaks.append(int(rec["scan"].get("peak_working_set_bytes") or 0))
        skipped_files.extend(rec.get("skipped_files") or [])
        degraded += 1 if rec.get("degraded") else 0
        scans_run += int(rec.get("scans_run") or 1)
    peaks.sort()
    (WORK / "skipped.json").write_text(
        json.dumps(skipped_files, indent=2), encoding="utf-8")
    (WORK / "run.json").write_text(
        json.dumps({"jar": str(JAR), "chunk": args.chunk, "workers": args.workers,
                    "heap": args.heap, "wall_seconds": round(wall, 1),
                    "chunks": len(tasks),
                    "files_planned": files_planned,
                    "files_skipped": len(skipped_files),
                    "chunks_degraded": degraded,
                    "scans_run": scans_run,
                    "chunk_timeout_s": args.chunk_timeout,
                    "stall_timeout_s": args.stall_timeout,
                    "max_concurrent_jvm_bytes": MON["max_bytes"],
                    "max_concurrent_jvm_at_seconds": MON["at"],
                    "monitor_samples": MON["samples"],
                    "per_scan_peak_bytes": {
                        "count": len(peaks),
                        "min": peaks[0] if peaks else 0,
                        "median": peaks[len(peaks) // 2] if peaks else 0,
                        "max": peaks[-1] if peaks else 0,
                    }}, indent=2),
        encoding="utf-8")
    if skipped_files:
        print(f"WARNING: {len(skipped_files)} file(s) were NOT analysed; see "
              f"{WORK / 'skipped.json'}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
