#!/usr/bin/env python3
"""Check that the rule catalogues hold no duplicate YAML key.

A YAML mapping cannot hold the same key twice, but a FILE CAN. The second
occurrence does not add to the first: the parser keeps the LAST value and
throws the earlier one away. Nothing fails, nothing is logged, and the file
still parses.

That is silent for a catalogue of plain values, because a value that is
replaced by an equal value changes nothing. It is NOT silent for a list:
the whole list is replaced, and every entry the earlier list held is gone.

THE MISTAKE THIS GATE EXISTS TO CATCH. The catalogue names a language GROUP
with one key -- `typescript,javascript,arkts` -- so that one entry serves
three languages. Adding a second group of entries for the same languages
means adding a second key with the same name. The second key replaced the
first: the browser's own request data (`location.search`, `document.cookie`)
stopped being read, and the engine lost the sources it had always had. The
file parsed. The family count did not change. The rule count did not change.
Only the behaviour changed, and it changed by going back.

WHY A GATE AND NOT A REVIEW. The parser that reads the catalogue is
SnakeYAML, configured by `new Yaml()` in `ConfigLoader`, whose default is
to ALLOW a duplicate key and keep the last one. The parser that reads it in
the tooling is PyYAML, which does the same. Two parsers, the same silent
behaviour, and no warning from either. The only place the mistake can be
caught is where the file is written.

WHAT IS JUDGED. Every YAML file the engine loads from the classpath -- the
rule catalogue, the checker list, the sanitizer list, the argument
pass-through lists, the configuration defaults. These are the files whose
duplicate key changes what the engine DETECTS.

    python scripts/check_yaml_duplicate_keys.py
"""
import io
import os
import pathlib
import sys
import tempfile

try:
    import yaml
except ImportError:  # pragma: no cover - the gate cannot run without PyYAML
    print("FAIL: PyYAML is not available, so the gate did not run")
    sys.exit(1)

REPO = pathlib.Path(__file__).resolve().parents[1]

# The catalogues the engine loads from the classpath. A duplicate key in
# one of them changes what the engine detects, so these are the files the
# gate judges.
RESOURCE_ROOTS = ("plumb-main", "plumb-dfa", "plumb-tac", "plumb-rules",
                   "plumb-frontend", "plumb-parser", "plumb-reporter",
                   "plumb-ai", "plumb-style", "plumb-dsl-kotlin")

# The minimum number of catalogues the gate must have read. Below this the
# gate is not looking at the catalogues, and a gate that is not looking
# finds nothing and passes.
MIN_FILES_SCANNED = 5


class StrictLoader(yaml.SafeLoader):
    """A loader that refuses a mapping that holds the same key twice."""


def _construct_mapping(loader, node, deep=False):
    """Build a mapping, and say so when a key appears twice.

    PyYAML's own constructor overwrites the earlier value and reports
    nothing. The whole point of this gate is to see the overwrite.
    """
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark,
                "found duplicate key %r" % (key,), key_node.start_mark)
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def catalogue_files(root):
    """The catalogue files under the root."""
    found = []
    for module in RESOURCE_ROOTS:
        base = root / module / "src" / "main" / "resources"
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix in (".yaml", ".yml"):
                found.append(path)
    return found


def duplicate_keys(path):
    """The problems of a file, as (kind, key, line) triples.

    Two kinds are reported, and they are reported apart:

      "duplicate" -- a mapping holds the same key twice;
      "invalid"   -- the file is not valid YAML at all.

    The second kind is not this gate's business -- a catalogue that does not
    parse is caught by the scan that loads it -- but it is reported here
    rather than passed over, because a file that does not parse cannot be
    checked for duplicates either, and a gate that skips it silently is a
    hole shaped exactly like "the file we could not read".

    @return the triples, or an empty list when the file holds neither
    """
    text = io.open(path, encoding="utf-8").read()
    problems = []
    try:
        yaml.load(text, Loader=StrictLoader)
    except yaml.constructor.ConstructorError as error:
        mark = error.problem_mark
        key = error.problem.split("found duplicate key ")[-1].strip()
        problems.append(("duplicate", key, mark.line + 1 if mark is not None else 0))
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        problems.append(("invalid", str(error).split("\n")[0],
                         mark.line + 1 if mark is not None else 0))
    return problems


def self_check():
    """The gate checks that it can still find a duplicate key.

    A gate that finds nothing because it stopped looking is
    indistinguishable from a gate that has nothing to find. So the gate
    plants a duplicate key in a scratch file and proves it is caught.

    The planted file holds the SAME key twice under one parent -- a key
    with two DIFFERENT names under one parent is not a duplicate, and a
    planted sample that is not a duplicate would make the gate look broken
    when it is working.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        planted = root / "planted.yaml"
        planted.write_text(
            "families:\n"
            "  one:\n"
            "    sources:\n"
            "      - 'a'\n"
            "  one:\n"
            "    sources:\n"
            "      - 'b'\n",
            encoding="utf-8")
        clean = root / "clean.yaml"
        clean.write_text("one: 1\ntwo: 2\n", encoding="utf-8")

        problems = duplicate_keys(planted)
        if not problems:
            return "the gate cannot find a duplicate key it planted"
        if problems[0][0] != "duplicate":
            return ("the gate reported the wrong kind of problem: %s"
                    % problems[0][0])
        if problems[0][1] != "'one'":
            return ("the gate found the wrong duplicate key: %s" % problems[0][1])
        if duplicate_keys(clean):
            return "the gate reports a problem in a file that holds none"
    return None


def main():
    problem = self_check()
    if problem is not None:
        print("FAIL: the gate is not checking")
        print("  %s" % problem)
        return 1

    files = catalogue_files(REPO)
    print("scanned %d catalogue file(s)" % len(files))

    if len(files) < MIN_FILES_SCANNED:
        print("")
        print("FAIL: the gate read too few catalogues to be meaningful")
        print("  %d file(s) read, at least %d expected" % (len(files), MIN_FILES_SCANNED))
        return 1

    violations = []
    for path in files:
        rel = path.relative_to(REPO).as_posix()
        for kind, key, lineno in duplicate_keys(path):
            violations.append((rel, kind, key, lineno))

    if violations:
        print("")
        print("FAIL: a catalogue holds a duplicate key")
        for rel, kind, key, lineno in violations:
            print("  %s:%d: %s: %s" % (rel, lineno, kind, key))
        print("")
        print("A parser keeps the LAST value of a duplicated key and drops")
        print("the earlier one. For a list, every earlier entry is lost.")
        print("Merge the two lists under one key instead.")
        return 1

    print("")
    print("OK: no catalogue holds a duplicate key")
    return 0


if __name__ == "__main__":
    sys.exit(main())
