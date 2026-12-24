#!/usr/bin/env python3
"""Mutation battery for `scripts/format.py --check`.

A formatting gate drifts by *stopping to look*. Two ways matter here, and
both are silent when they happen:

  - a file that is NOT formatted slips through, so the tree stops being
    formatted and nobody is told;
  - the FORMATTER ITSELF fails -- a file it cannot parse, a JVM that dies
    -- and the failure is read as "nothing would change". The file nobody
    could read is precisely the file that must not pass, and the failure
    is invisible in the gate's own output.

The second one is not hypothetical. It is how this gate read "all files
are formatted" on a tree that held eight unformatted files: the
formatter's exit code was 1 with an empty stdout, which the gauge could
not tell apart from success.

The battery has two halves, and they assert opposite things on purpose.

  The MUTANTS break the TREE -- not the gate -- and each one must make
  the gate refuse. A mutant that survives is a hole in the gate, and the
  battery fails.

  The HOLE PROOF asks the other question: with the old rule for reading
  the formatter's exit code, does the gate really pass a tree that holds
  a file the formatter cannot read? It must, or the hole was never real;
  and with the rule as it stands, the same tree must be refused, or the
  fix does nothing.

    python scripts/mutate_format.py
"""
import pathlib
import subprocess
import sys

# A gate that dies while printing its result has measured nothing. The
# console's code page is not UTF-8 on every machine, so force the streams
# to UTF-8 and replace what cannot be encoded instead of crashing.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


REPO = pathlib.Path(__file__).resolve().parent.parent
GATE = REPO / "scripts" / "format.py"
FORMATTER = REPO / "scripts" / "_formatter.py"
PYTHON = sys.executable

# The file the tree mutants mangle. It is a real source file, it is
# checked by the gate, and it is not one of the files this round touches:
# the battery restores the bytes, but a file nobody else is editing is
# one less thing to get in the way of.
TARGET = REPO / "plumb-parser" / "src" / "main" / "java" / "io" / "github" / "maijunsec" / "plumb" \
    / "parser" / "JavaModule.java"

# A file the formatter cannot parse: the brace is never closed.
UNPARSABLE = b"""package io.github.maijunsec.plumb.parser;

class JavaModule {
  String name() {
    return "x";
"""

# The rule as it was before the fix: "exit 1 with nothing on stdout" read
# as "nothing would change". Restoring it must bring the false green
# back, or the hole was never there.
OLD_RULE = (
    """            elif proc.returncode == 1 and not stdout.strip():
                failed.append((
                    chunk,
                    stderr[:2000]
                    or "the formatter reported a change but named no file"))
""",
    "",
)


def run_gate():
    proc = subprocess.run([PYTHON, str(GATE), "--check"], capture_output=True,
                          text=True, cwd=str(REPO), encoding="utf-8",
                          errors="replace")
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def normalise(text):
    """Collapse the line endings so an anchor matches either way."""
    return text.replace("\r\n", "\n")


def indent_wrong(original):
    """The same source, indented wrongly: the formatter would rewrite it."""
    text = original.decode("utf-8")
    # A line indented by four spaces becomes a line indented by two. The
    # formatter would put the four back, so the file is not formatted.
    index = text.find("\n    ")
    if index < 0:
        return None
    return (text[:index] + "\n  " + text[index + 5:]).encode("utf-8")


# (name, payload, must_name)
#
# `payload` is the file's new content (bytes) or a callable that rewrites
# the original bytes.
#
# `must_name` is the path the gate has to name in its output. A gate that
# refuses the tree without saying which file is wrong leaves the reader
# with a verdict and no address.
MUTANTS = [
    # --- a file that is not formatted slips through -------------------
    ("a-source-file-is-not-formatted",
     indent_wrong,
     "JavaModule.java"),

    # --- a file the formatter cannot parse slips through -------------
    #
    # This is the hole the gauge had. The formatter exits 1 with an
    # empty stdout, and the old gauge read that as "nothing would
    # change".
    ("a-source-file-the-formatter-cannot-parse",
     UNPARSABLE,
     "JavaModule.java"),

    # --- the gate stops scanning the tree at all --------------------
    ("the-gate-stops-scanning-the-tree",
     None,
     None),

    # --- an exclusion swallows a whole source root ------------------
    #
    # The root list exists so that no module is left unchecked by
    # accident. An exclusion that swallows one of those roots leaves the
    # gate saying nothing about it.
    ("an-exclusion-swallows-a-source-root",
     None,
     None),
]

# The mutants that change the GATE rather than the tree.
GATE_MUTANTS = {
    "the-gate-stops-scanning-the-tree": (
        GATE,
        ("    files, swallowed = java_sources()",
         "    files, swallowed = [], []")),
    "an-exclusion-swallows-a-source-root": (
        GATE,
        ('    "testcase/",\n',
         '    "testcase/",\n    "plumb-tac/src/",\n')),
}


def apply(target, payload):
    """Return (original, new) bytes of `target`, or None when it cannot be built.

    `payload` is either the file's new content (bytes), a callable that
    rewrites the original bytes, or an (old, new) pair of texts to
    substitute in a script.
    """
    original = target.read_bytes()
    if isinstance(payload, bytes):
        return original, payload
    if callable(payload):
        rewritten = payload(original)
        if rewritten is None:
            return None
        return original, rewritten
    old, new = payload
    text = original.decode("utf-8")
    crlf = "\r\n" in text
    flat = normalise(text)
    if flat.count(old) != 1:
        return None
    flat = flat.replace(old, new)
    if crlf:
        flat = flat.replace("\n", "\r\n")
    return original, flat.encode("utf-8")


def with_changes(changes):
    """Run the gate with `changes` applied, and restore the bytes after.

    `changes` is a list of (target, payload) pairs.
    """
    prepared = []
    for target, payload in changes:
        built = apply(target, payload)
        if built is None:
            for path, original, _ in prepared:
                path.write_bytes(original)
            return None, None
        prepared.append((target, built[0], built[1]))
    try:
        for target, _, new_bytes in prepared:
            target.write_bytes(new_bytes)
        return run_gate()
    finally:
        # Restore the EXACT bytes. A `git checkout --` would discard any
        # uncommitted work in the tree.
        for target, original, _ in prepared:
            target.write_bytes(original)


def prove_the_hole():
    """The old rule lets a tree with an unreadable file through; the rule
    as it stands does not.

    Both halves have to hold. The first says the hole was real; the
    second says the fix closes it.
    """
    print("")
    print("the hole proof")
    ok = True

    # Half A: the old rule, and a file the formatter cannot read.
    code, out = with_changes([(TARGET, UNPARSABLE), (FORMATTER, OLD_RULE)])
    if code is None:
        print("  FAIL: the old rule could not be put back")
        return False
    if code == 0:
        print("  the old rule passes a tree with a file the formatter "
              "cannot read -- the hole was real")
    else:
        print("  FAIL: the old rule refused the tree -- the hole was never "
              "there, or this run did not reproduce it")
        ok = False

    # Half B: the rule as it stands, same tree.
    code, out = with_changes([(TARGET, UNPARSABLE)])
    if code is None:
        print("  FAIL: the tree could not be broken")
        return False
    if code != 0 and "JavaModule.java" in out:
        print("  the rule as it stands refuses the same tree, and names "
              "the file")
    else:
        print("  FAIL: the rule as it stands did not refuse the tree, or "
              "did not name the file")
        ok = False
    return ok


def main():
    for path in (GATE, FORMATTER, TARGET):
        if not path.is_file():
            print("FAIL: %s does not exist" % path)
            return 1

    code, out = run_gate()
    if code != 0:
        print("FAIL: the gate does not pass on the current tree")
        print(out)
        return 1

    killed = 0
    survived = []
    broken = []

    for name, payload, must_name in MUTANTS:
        if payload is None:
            target, text = GATE_MUTANTS[name]
            changes = [(target, text)]
        else:
            changes = [(TARGET, payload)]
        code, out = with_changes(changes)
        if code is None:
            print("FAIL: %s -- could not build the mutant" % name)
            broken.append(name)
            continue
        named = must_name is None or must_name in out
        if code != 0 and named:
            killed += 1
            print("killed    %s" % name)
        else:
            survived.append(name)
            if code == 0:
                why = "the gate passed the tree"
            else:
                why = "the gate refused without naming the file"
            print("SURVIVED  %s (%s)" % (name, why))

    hole_ok = prove_the_hole()

    print("")
    print("%d killed, %d survived, %d could not be built"
          % (killed, len(survived), len(broken)))

    if survived or broken or not hole_ok:
        print("")
        print("FAIL: the gate is not checking what it claims to check")
        for name in survived:
            print("  survived: %s" % name)
        for name in broken:
            print("  could not build: %s" % name)
        if not hole_ok:
            print("  the hole proof did not hold")
        return 1

    print("OK: every mutant was killed, and the hole proof held")
    return 0


if __name__ == "__main__":
    sys.exit(main())
