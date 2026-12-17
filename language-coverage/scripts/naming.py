# -*- coding: utf-8 -*-
"""Per-case UNIQUE names for the case corpora.

WHY THIS EXISTS [measured].  The TAC's function identity is the function's
name, so two files that declare the SAME top-level name are ONE function as
far as the analysis is concerned, and the later declaration overwrites the
earlier one.  The PHP probe showed it directly: two files, both declaring
`function run($x)`, and only the SECOND file produced a finding.

So every case's top-level names carry the case id.  The shapes are unchanged;
only the names differ, which is what lets the twenty-four cases live in one
directory.
"""
import re

# The names a case may declare at the top level, per language.  A name that
# is not in the list is already unique (the cases give it a Cxx prefix).
PHP_IDS = ["run", "read", "readHelper", "first", "second", "go",
           "Box", "Holder", "Runner", "Shell", "Base", "Child"]

GO_IDS = ["run", "read", "maybe", "apply", "first", "second", "go",
          "Box", "Holder", "NewHolder", "Runner", "Shell", "Base", "Child"]

KOTLIN_IDS = ["run", "read", "readHelper", "maybe", "first", "second", "go",
              "Box", "Holder", "Runner", "Shell", "Base", "Child"]

SCALA_IDS = ["run", "read", "maybe", "first", "second", "go",
             "Box", "Holder", "Runner", "Shell", "Base", "Child"]

# The C# cases share one NAMESPACE, so two types of the same name in it do
# not compile.  The methods do not need renaming: a method belongs to its
# type, and every type has its own name.
CSHARP_IDS = ["Holder", "Box", "Base", "Child", "IRunner", "Shell"]


def rename(source, suffix, identifiers):
    """Give every top-level name of a case the case's own suffix.

    @param source     the case's source text
    @param suffix     the case id in upper case, e.g. "C07"
    @param identifiers the names to rename
    @return the source text with the names renamed
    """
    for name in identifiers:
        source = re.sub(r"\b%s\b" % re.escape(name), name + suffix, source)
    return source


def drop_lines(source, needles):
    """Remove the lines that contain any of the needles.

    @param source the source text
    @param needles the substrings that mark a line to remove
    @return the source text without those lines
    """
    kept = []
    for line in source.splitlines(True):
        if any(needle in line for needle in needles):
            continue
        kept.append(line)
    return "".join(kept)


# The command sink each language's front end can actually name.
#
# [measured] Java's front end names a constructor call `java.lang.ProcessBuilder.<init>/1`,
# which the catalogue has, so Java uses the constructor.  Kotlin's and Scala's
# front ends do NOT name a constructor call with an owner -- `ProcessBuilder(...)`
# and `Regex(...)` reach no sink at all in those two languages -- so those two
# use the JVM call whose owner every front end resolves.
KOTLIN_SINK_OLD = re.compile(r"ProcessBuilder\((.*)\)\.start\(\)")
KOTLIN_SINK_NEW = r"Runtime.getRuntime().exec(\1)"
SCALA_SINK_OLD = re.compile(r"ProcessBuilder\((.*)\)\.run\(\)")
SCALA_SINK_NEW = r"Runtime.getRuntime().exec(\1)"

# `sys.getenv` was a member of the `scala.sys` PACKAGE OBJECT in Scala 2.
# Scala 3's `scala.sys` has `env()` and no `getenv`, so the short form does
# not exist there; the JVM's own `System.getenv` is the spelling that works,
# and it is the one the catalogue's JVM-wide environment source names.
SCALA_ENV_OLD = re.compile(r"(?<![.\w])(?:scala\.)?sys\.getenv\(")
SCALA_ENV_NEW = "System.getenv("
