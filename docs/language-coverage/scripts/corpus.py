# -*- coding: utf-8 -*-
"""Shared helpers for the case generators: the manifest each language writes.

The manifest says which rule a case is expected to produce. A null value means
the rule does not exist for that language -- the catalogue has no sink family
that names one of its callees -- so the case is not applicable rather than
missed.
"""
import io
import json
import os

COMMAND = "dfa-taint-command-injection"
SQL = "dfa-taint-sql-injection"
XSS = "dfa-taint-xss-injection"
OOB = "dfa-boundary-array-out-of-bounds"
UNCHECKED_INDEX = "dfa-taint-unchecked-array-index"
NULL = "dfa-taint-null-deref-from-return"
# The log family has two rules: the one that watches the family of the
# ordinary log call, and the one that watches the family of the log
# CALLS.  Go matches both, so the case names both.
LOG = ["dfa-taint-log-injection", "dfa-taint-log-injection-family"]
# The format-string family: the tainted value is the format string.
FORMAT = "dfa-taint-format-string"
# The regex family: the tainted value is the PATTERN.
REGEX = "dfa-taint-regex-injection"
# The file-path family: the tainted value is the PATH.
PATH = "dfa-taint-path-traversal"
# The privacy family: the tainted value is what the program writes out.
PRIVACY = "dfa-taint-privacy-violation"

BASE = {
    "c01": COMMAND, "c02": COMMAND, "c03": COMMAND, "c04": COMMAND, "c05": COMMAND,
    "c06": COMMAND, "c07": COMMAND, "c08": COMMAND, "c09": COMMAND, "c10": COMMAND,
    "c11": COMMAND, "c12": COMMAND, "c13": COMMAND, "c14": COMMAND,
    "c15": SQL, "c16": XSS, "c17": [OOB, UNCHECKED_INDEX], "c18": OOB,
    "c19": NULL, "c20": NULL,
    "c21": COMMAND, "c22": COMMAND, "c23": COMMAND, "c24": COMMAND,
    "c25": COMMAND,
    "c26": COMMAND, "c27": COMMAND, "c28": COMMAND, "c29": COMMAND,
    "c30": COMMAND, "c31": COMMAND, "c33": LOG, "c34": FORMAT, "c35": REGEX,
    "c36": PATH, "c37": LOG, "c38": COMMAND, "c39": PATH, "c40": COMMAND,
    "c41": COMMAND,
}


def manifest_for(sql=False, xss=True, c15=None, c16=None, extra=None):
    """The manifest for one language.

    sql   : the catalogue has a SQL sink for this language
    xss   : the catalogue has an XSS sink for this language
    c15   : the rule the "second family" case targets (None = not applicable)
    c16   : the rule the "response write" case targets (None = not applicable)
    extra : per-case overrides
    """
    manifest = dict(BASE)
    manifest["c15"] = c15 if c15 is not None else (SQL if sql else None)
    manifest["c16"] = c16 if c16 is not None else (XSS if xss else None)
    if extra:
        manifest.update(extra)
    return manifest


def write_manifest(directory, manifest):
    path = os.path.join(directory, "manifest.json")
    with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(manifest, ensure_ascii=False, indent=1))
    return path
