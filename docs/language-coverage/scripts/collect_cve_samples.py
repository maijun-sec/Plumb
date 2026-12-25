# -*- coding: utf-8 -*-
"""Collect the CVE samples of every language from the upstream repositories.

The manifest of a language pins, for every CVE, the project, the commit that
fixed it and the files the fix touched.  The sample is the state of those
files BEFORE that commit - the vulnerable code the engine is asked to judge -
so the fix commit is the pin that makes the sample exact.

Two things the manifest does NOT carry are resolved here:

  * the repository URL - it comes from OSV's own record for the CVE, which
    names the repository the advisory is about.  A manifest project name is
    often a DIRECTORY inside a monorepo, and only the advisory knows the
    monorepo.

  * the commit the sample is taken at - the parent of the fix commit.

The network here cannot reach the git endpoint of the forge, so the sample is
read over its HTTP API instead: the API names the parent of a commit, and the
file content comes from the CDN that mirrors the forge.  The API's rate limit
is the slow part, so the plan file remembers every answer and a run resumes
where the last one stopped.

usage:
    collect_cve_samples.py plan     # resolve every sample, write the plan
    collect_cve_samples.py fetch    # download the files the plan names
"""
import io
import json
import os
import sys
import time
import urllib.error
import urllib.request

import paths

CVE_ROOT = paths.CVE
# The manifests live in the repository; the SAMPLES live in the work
# directory, which is outside the repository by default.
MANIFEST_ROOT = os.path.join(paths.REPO, "docs", "language-coverage", "cve")
WORK = os.environ.get("PLUMB_CVE_WORK") or os.path.join(paths.CVE, "_work")

OSV = "https://api.osv.dev/v1/vulns/%s"
GITHUB = "https://api.github.com/repos/%s/commits/%s"
CDN = "https://cdn.jsdelivr.net/gh/%s@%s/%s"

HEADERS = {"User-Agent": "plumb-cve-collector",
            "Accept": "application/vnd.github+json"}

# The advisories that are not in the database under their CVE id, or that
# name a project the manifest cannot map on its own.  The value is the
# repository the sample lives in.
OVERRIDES = {
    "CVE-2024-12798": "qos-ch/logback",
    "CVE-2024-12801": "qos-ch/logback",
    "CVE-2026-68762": "ktorio/ktor",
}


def log(message):
    sys.stdout.write(str(message) + "\n")
    sys.stdout.flush()


# ── the manifest ────────────────────────────────────────────────────────────

def read_manifest(language):
    """The rows of one language's manifest."""
    path = os.path.join(MANIFEST_ROOT, language, "manifest.tsv")
    if not os.path.exists(path):
        return []
    with io.open(path, "r", encoding="utf-8") as handle:
        lines = [l for l in handle.read().splitlines() if l.strip()]
    if not lines:
        return []
    header = lines[0].split("\t")
    rows = []
    for line in lines[1:]:
        cells = line.split("\t")
        row = dict(zip(header, cells))
        row["files_list"] = [f for f in (row.get("files") or "").split(",") if f]
        rows.append(row)
    return rows


# ── OSV ─────────────────────────────────────────────────────────────────────

def osv_record(cve_id):
    """OSV's record for a CVE, or an empty dict."""
    url = OSV % cve_id
    try:
        request = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(request, timeout=40) as handle:
            return json.loads(handle.read().decode("utf-8"))
    except Exception as error:            # a missing record is not an error
        log("    OSV has no record (%s)" % error)
        return {}


def repos_of(record):
    """Every forge repository the record names."""
    found = []
    for item in record.get("affected") or []:
        for rng in item.get("ranges") or []:
            repo = str(rng.get("repo") or "")
            if "github.com" not in repo:
                continue
            parts = repo.split("github.com/", 1)[1].split("/")
            if len(parts) < 2:
                continue
            slug = "%s/%s" % (parts[0], parts[1].replace(".git", ""))
            if slug not in found:
                found.append(slug)
    return found


def events_of(record, kind):
    """Every commit the record ties to the CVE, by event kind."""
    found = []
    for item in record.get("affected") or []:
        for rng in item.get("ranges") or []:
            for event in rng.get("events") or []:
                sha = event.get(kind)
                if not sha or sha in found:
                    continue
                if kind == "introduced" and sha == "0":
                    continue
                found.append(sha)
    return found


# ── the forge ───────────────────────────────────────────────────────────────

def parent_of(slug, sha):
    """The commit before this one, or None.

    <p>None means two different things: the API's rate limit is spent (the
    caller waits), or the commit has no parent (the root commit - and then
    the commit itself is the sample).</p>
    """
    url = GITHUB % (slug, sha)
    request = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(request, timeout=40) as handle:
            data = json.loads(handle.read().decode("utf-8"))
            parents = data.get("parents") or []
            if not parents:
                return sha
            return str(parents[0].get("sha") or sha)
    except urllib.error.HTTPError as error:
        if error.code in (403, 429):
            reset = error.headers.get("X-RateLimit-Reset")
            wait = 60
            if reset and reset.isdigit():
                wait = max(30, int(reset) - int(time.time()) + 5)
            log("    rate limit spent - waiting %d s" % wait)
            time.sleep(min(wait, 3700))
            return parent_of(slug, sha)
        log("    API says %s for %s@%s" % (error.code, slug, sha[:12]))
        return None
    except Exception as error:
        log("    API failed for %s@%s (%s)" % (slug, sha[:12], error))
        return None


def file_at(slug, sha, source):
    """The content of a file at a commit, or None."""
    url = CDN % (slug, sha, source)
    request = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(request, timeout=60) as handle:
            return handle.read()
    except Exception as error:
        log("    CDN has no %s@%s (%s)" % (source, sha[:12], error))
        return None


# ── the plan ───────────────────────────────────────────────────────────────

def plan_path():
    return os.path.join(WORK, "collect_plan.json")


def build_plan():
    """Resolve every sample of every language."""
    plan = []
    languages = sorted(name for name in os.listdir(MANIFEST_ROOT)
                       if os.path.isdir(os.path.join(MANIFEST_ROOT, name))
                       and not name.startswith("_"))
    for language in languages:
        rows = read_manifest(language)
        if not rows:
            continue
        log("== %s (%d samples)" % (language, len(rows)))
        for row in rows:
            cve_id = row["cve_id"]
            record = osv_record(cve_id)
            slugs = repos_of(record)
            project = row.get("project") or ""
            if cve_id in OVERRIDES:
                slugs = [OVERRIDES[cve_id]]
            elif not slugs and "/" in project:
                slugs = [project]
            fix = row.get("fix_commit") or "?"
            last_affected = events_of(record, "last_affected")
            if fix == "?":
                fixed = events_of(record, "fixed")
                fix = fixed[0] if fixed else "?"
            item = {
                "language": language,
                "cve": cve_id,
                "project": project,
                "files": row.get("files_list") or [],
                "manifest_fix": row.get("fix_commit") or "?",
                "manifest_tag": row.get("tag") or "?",
                "fix_commit": fix,
                "last_affected": last_affected[0] if last_affected else "",
                "repo": slugs[0] if slugs else "",
                "sample_commit": "",
                "status": "planned",
            }
            plan.append(item)
            log("   %-18s %-24s fix=%-12s repo=%s"
                % (cve_id, project, fix[:12], item["repo"] or "-"))
    os.makedirs(WORK, exist_ok=True)
    with io.open(plan_path(), "w", encoding="utf-8", newline="\n") as handle:
        json.dump(plan, handle, indent=1, sort_keys=True)
    log("plan written: %s (%d samples)" % (plan_path(), len(plan)))
    return 0


def fetch_samples():
    """Download the file of every planned sample."""
    with io.open(plan_path(), "r", encoding="utf-8") as handle:
        plan = json.load(handle)
    done = 0
    for item in plan:
        if item.get("status") == "done":
            continue
        slug = item.get("repo")
        if not slug:
            item["status"] = "no-repo"
            continue
        sample = item.get("sample_commit")
        if not sample:
            if item.get("last_affected"):
                # The advisory names the LAST affected commit: that state
                # is the vulnerable one.
                sample = item["last_affected"]
            elif item.get("fix_commit") and item["fix_commit"] != "?":
                sample = parent_of(slug, item["fix_commit"])
                if sample is None:
                    item["status"] = "no-parent"
                    continue
            else:
                item["status"] = "no-fix-commit"
                continue
            item["sample_commit"] = sample
        base = os.path.join(CVE_ROOT, item["language"], item["cve"])
        written = 0
        for source in item.get("files") or []:
            content = file_at(slug, sample, source)
            if content is None:
                continue
            target = os.path.join(base, source.replace("/", os.sep))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with io.open(target, "wb") as handle:
                handle.write(content)
            written += 1
        item["status"] = "done" if written else "no-file"
        item["written"] = written
        done += 1
        log("   %-18s %-10s %d/%d files at %s"
            % (item["cve"], item["status"], written,
               len(item.get("files") or []), sample[:12]))
        with io.open(plan_path(), "w", encoding="utf-8", newline="\n") as handle:
            json.dump(plan, handle, indent=1, sort_keys=True)
    log("resolved %d samples" % done)
    return 0


def main(argv):
    command = argv[1] if len(argv) > 1 else "plan"
    if command == "plan":
        return build_plan()
    if command == "fetch":
        return fetch_samples()
    log("unknown command: %s" % command)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
