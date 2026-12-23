# -*- coding: utf-8 -*-
"""Per-case UNIQUE names for the case corpora.

WHY THIS EXISTS [measured].  The TAC's function identity is the function's
name, so two files that declare the SAME top-level name are ONE function as
far as the analysis is concerned, and the later declaration overwrites the
earlier one.  The PHP probe showed it directly: two files, both declaring
`function run($x)`, and only the SECOND file produced a finding.

So every case's top-level names carry the case id.  The shapes are unchanged;
only the names differ, which is what lets the thirty cases live in one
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

# The Java front end records a method's SIGNATURE without the class that
# declares it -- the class is the enclosing class, and the signature is
# "name(params):ret" -- so two classes that declare the same method name and
# the same parameters are ONE entry in the engine's per-signature tables.
#
# [measured] The Java corpus had 52 functions and 25 distinct signatures: 17
# functions shared "run():void", 9 shared "run(String):void", and the pairs
# "maybe():String", "setCmd(String):void" and "read():String" collided too.
# The cost was a MISSING finding: with one more "run" in the directory, the
# nested-field case (c30) lost its command-injection finding, because the
# engine's per-signature state was shared with the function that had been
# registered last.
#
# The method names therefore carry the case id, like the other languages.
JAVA_IDS = ["run", "read", "maybe", "setCmd", "getCmd", "store", "handle",
            "first", "second", "go", "makeHandler"]


def rename(source, suffix, identifiers, keep=()):
    """Give every top-level name of a case the case's own suffix.

    @param source     the case's source text
    @param suffix     the case id in upper case, e.g. "C07"
    @param identifiers the names to rename
    @param keep       the member calls that name a JDK method and must keep
                      their name -- renaming them changes what the program
                      calls, and the file stops compiling
    @return the source text with the names renamed
    """
    marks = []
    for literal in keep:
        placeholder = "\x00%d\x00" % len(marks)
        source = source.replace(literal, placeholder)
        marks.append((placeholder, literal))
    for name in identifiers:
        source = re.sub(r"\b%s\b" % re.escape(name), name + suffix, source)
    for placeholder, literal in marks:
        source = source.replace(placeholder, literal)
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
# [measured] A construction is named `owner.<init>/arity`: that is the IR's own
# convention, and the Java, Scala, C#, PHP and Python front ends all follow it.
# The Kotlin front end wrote the CLASS's own name instead, so a Kotlin
# construction matched no catalogue entry -- so the Kotlin cases used the JVM
# call whose owner every front end resolves.
#
# The Kotlin front end now names a construction the way the convention says.
# The corpus still uses the JVM call, because the corpus keeps ONE shape
# across the three JVM languages and the languages are compared on the same
# shape; the CONSTRUCTION shape has its own case (c31), where the value is
# passed to a construction and the construction is the sink.
#
# Scala's front end names a companion object's factory by its MODULE CLASS
# (`scala.sys.process.ProcessBuilder$.apply`), and the catalogue names the class
# (`scala.sys.process.ProcessBuilder.apply`), so Scala still uses the JVM call.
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
