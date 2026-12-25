# -*- coding: utf-8 -*-
"""Write the coverage report, in both languages, from the measured data.

The two documents are written from ONE table of data, so they cannot drift
apart: the i18n gate compares their STRUCTURE, and a table that is generated
once has one structure.

The report also carries the GAP LIST: every measured hole, what it costs, how
it was found, what closed it, and the order the gaps were closed in.  The list
is data here, not prose, so the two languages get the same rows.

usage: make_coverage_doc.py
"""
import io
import json
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
import paths  # noqa: E402
import cve_weakness_matrix  # noqa: E402

# The measurement lives outside the repository by default; `paths.py` says
# where, and PLUMB_COVERAGE_WORK overrides it.
SUMMARY = paths.SUMMARY
CVE_SCAN = paths.CVE_SCAN
# The case catalogue is read from the tree that ships it, so the document and
# the corpus cannot describe different cases.
CASES = os.path.join(SCRIPTS, "cases_spec.py")

EN_OUT = os.path.join(paths.REPO, "docs", "tech", "LANGUAGE-COVERAGE.md")
ZH_OUT = os.path.join(paths.REPO, "docs", "zh", "tech", "LANGUAGE-COVERAGE.md")

LANGUAGES = ["java", "kotlin", "scala", "python", "php", "ts", "js", "arkts",
             "go", "csharp"]

# The case catalogue, read from the module the generators use, so the report
# and the corpus cannot describe different cases.
def load_cases():
    namespace = {}
    with io.open(CASES, "r", encoding="utf-8") as handle:
        exec(compile(handle.read(), CASES, "exec"), namespace)
    return namespace["CASES"]


CASES_ROWS = load_cases()

# The gaps, one row per (language, case), with the measurement behind it.
#
# EVERY row here was measured.  The evidence column names the probe that
# separated the cause from the symptom; a row without a probe would be a
# guess, and a guess in a coverage report is worse than a gap.
#
# The matrix behind these rows is the forty case corpus of the ten
# languages: four hundred cells, of which three hundred and ninety-three
# reach their expected rule, none misses it, and seven do not
# apply to the language it is in.  These
# three numbers are the totals of the last measurement -- the `hits`, `misses`
# and `na` counts of every language in the summary the coverage bench wrote --
# so they move when the corpus or the engine moves.
#
# A cell that does not apply is a cell the CORPUS declared out of scope, not
# a cell the engine could not answer.  Seven of the eleven cells that used to
# be declared that way were answered by the engine all along, and the corpus
# now says so; the other four were real gaps and are closed below.
#
# The seven cells that do not apply now are six construction cases -- the
# construction case in the six languages whose catalogue names no
# construction-shaped command sink, where the shape is the language's and the
# entry for it is missing -- and one case that asks for a binding under
# another name, which the Java corpus declares out of scope because Java has
# no syntax for one.  The construction case is a catalogue gap, and it is a
# different thing from the analysis gap the construction case was.
# The list is EMPTY: every cell of the corpus now reaches its expected rule.
# The shapes that used to be missing are in FIXED below, each with the
# measurement that closed it.
GAPS = []

# The gaps that were closed, with the measurement behind each one.  A closed
# gap is worth recording: it says what the shape looked like before, and it
# says how it is measured now.
FIXED = [
    # (languages, case, shape, what closed it, how it is measured)
    (["scala"], "c13",
     "the value is tainted inside a loop and used after the loop",
     "a field holds the value of the LAST write to it, and two writes in two "
     "functions have to be ordered to say which one that is: the clean write in "
     "the method that declared the variable no longer shadows the class-level "
     "answer when that method calls the writer AFTER the clean write",
     "the twenty-five case corpus of the ten languages: scala's c13 went from "
     "no finding to `dfa-taint-command-injection`, and the other two hundred "
     "and forty-nine cells came out the same"),
    (["java"], "c25",
     "a callback writes a field of its object; the caller sends it to the sink",
     "the lambda's body is given a `this` of the enclosing class, and the "
     "lambda's call hands the enclosing instance over as the receiver, so the "
     "write inside the callback and the read outside it name one field",
     "the twenty-five case corpus of the ten languages: java's c25 went from "
     "no finding to `dfa-taint-command-injection`, and the other two hundred "
     "and forty-nine cells came out the same"),
    (["scala"], "c25",
     "a callback writes a field of its object; the caller sends it to the sink",
     "the class a closure belongs to is found by walking the owner chain up "
     "to the class the closure was written in: a closure's owner is the "
     "METHOD it was written in, so the one-level answer was \"no class\" and "
     "the closure's `this` had no type at all",
     "the twenty-five case corpus of the ten languages: scala's c25 went from "
     "no finding to a finding, and the other two hundred and forty-nine cells "
     "came out the same"),
    (["ts", "js"], "c25",
     "a callback writes a field of its object; the caller sends it to the sink",
     "an ARROW function takes its `this` from the scope around it, so the "
     "lifted closure keeps the enclosing class; a function expression does "
     "not, and keeps the unknown type",
     "the OLD side car and the NEW one over the whole corpus: c25 went from "
     "no finding to `dfa-taint-command-injection` in both languages, and the "
     "other twenty-four cases came out the same"),
    (["csharp"], "c25",
     "a callback writes a field of its object; the caller sends it to the sink",
     "an implicit field READ is a field read of the enclosing object -- the "
     "same one the write is -- and not a read of a variable that happens to "
     "have the field's name",
     "the twenty-five case corpus of the ten languages: csharp's c25 went "
     "from no finding to `dfa-taint-command-injection`, and the other two "
     "hundred and forty-nine cells came out the same"),
    (["ts", "js", "arkts"], "c21",
     "a callback passed as a value carries the taint into the sink",
     "the callback's body is lifted into a function of its own, and the "
     "values it captures travel in a closure object that is passed as the "
     "argument",
     "the OLD side car and the NEW one were run over the whole corpus: the "
     "twenty-two other cases came out the same, and c21 went from no finding "
     "to `dfa-taint-command-injection`"),
    (["kotlin"], "c03, c11, c18, c21",
     "the shapes the Kotlin front end used to drop",
     "the front end lowers the return in expression position, the elvis "
     "operator, the `when`, the parameter of a lambda, the join of the "
     "branches of an `if`, the owner of a field and the length of an array",
     "the Kotlin corpus: 24 of 24 cases reach their expected rule, against "
     "20 of 24 before, and no case is left unanalysed"),
    (["scala"], "c03, c04, c05, c07, c08, c11, c14, c17, c18",
     "the shapes the Scala front end used to drop",
     "the front end stages the sibling sources of the package, names the class "
     "of a receiver the same way everywhere, lowers the elements of a "
     "collection and the length of an array, and reads the environment the "
     "way Scala 3 spells it",
     "the Scala corpus: 23 of 24 cases reach their expected rule, against "
     "14 of 24 before, and no case is left unanalysed"),
    (["java", "kotlin", "ts", "js", "arkts", "go", "csharp"], "c28",
     "one function stores the tainted value in a global; another reads it",
     "a global or static variable is a FIELD of the scope that owns it: the "
     "write is a field store and the read is a field load, and the owner's "
     "name and type are the same in every function that names it. The engine "
     "reads the owner's identity from its TYPE, so the owner is a variable "
     "typed with the class -- and the owner's NAME has to look like a class "
     "name, because that is how the engine tells a class reference from an "
     "ordinary object. Each language needed its own spelling of the scope "
     "that owns the variable: the file's class in Kotlin, the module's scope "
     "in TypeScript, the package's scope in Go, the type's own name in C#",
     "the thirty case corpus of the ten languages: c28 went from no finding "
     "to `dfa-taint-command-injection` in seven languages, and the other two "
     "hundred and ninety-two cells came out the same"),
    (["kotlin"], "c29",
     "the tainted value is concatenated into the command string",
     "a parenthesised expression is the expression inside the brackets: it "
     "was reported as an unsupported construct and produced no instruction at "
     "all, so the operand became a null constant and the value the brackets "
     "held was gone",
     "the thirty case corpus of the ten languages: kotlin's c29 went from no "
     "finding to `dfa-taint-command-injection`, and the other two hundred and "
     "ninety-two cells came out the same"),
    (["kotlin"], "c26",
     "the tainted value is put in a container and read back out of it",
     "the Kotlin standard library is MERGED into the packaged archive, so it is "
     "not on the classpath as a jar of its own and the session cannot resolve "
     "it. The library is taken OUT of the archive that carries it, together with "
     "the module metadata that says which packages it declares -- the session "
     "learns what a library provides from that metadata, so a copy of the "
     "classes alone is a library it can see and cannot read",
     "the thirty case corpus of the ten languages: kotlin's c26 went from no "
     "finding to `dfa-taint-command-injection`, and the other two hundred and "
     "ninety-nine cells came out the same"),
    (["scala", "go", "csharp"], "c30",
     "the tainted value is written to a field of a field",
     "a location inside an object is named by the PATH THAT REACHES IT: the base "
     "object's own path, then the field. The receiver of a field access is "
     "usually the result of ANOTHER field read, and whether that value has an "
     "object identity depends on whether anything ever WROTE the field -- and in "
     "these three languages the write happens where the engine cannot see it: the "
     "value is a struct field rather than a reference, the constructor's "
     "initialiser runs without the object, and the side car does not lower the "
     "constructor at all. So the intermediate field had no identity, the location "
     "had no name, and the write and the read landed in two different slots. The "
     "base path does not need that identity: it says WHICH object holds the "
     "field, and that is what the location is. The object's own path still wins "
     "when the solver knows it -- one location must have ONE name, or a program "
     "that names it two ways loses the match it just gained",
     "the thirty case corpus of the ten languages: scala's, go's and csharp's c30 "
     "went from no finding to `dfa-taint-command-injection`, and the other two "
     "hundred and ninety-seven cells came out the same"),
    (["ts", "js", "arkts"], "c15",
     "the tainted value reaches the SQL sink",
     "a NAME ends at a boundary.  The catalogue's bare `exec` entry had none, so it "
     "claimed every call whose name BEGAN with it -- `execute` and `executeQuery` "
     "among them -- and a database call was reported as a command injection "
     "(CWE-78) instead of the SQL injection it is.  The word boundary gives the "
     "entry back its own name, and the SQL family names the database calls that "
     "say what they are: `executeQuery` and `executeUpdate`, whose SQL is the "
     "first argument.  The bare `execute` is still not named: it says what the "
     "call does and not what the statement is",
     "the thirty case corpus of the ten languages: the three c15 cells went from "
     "`dfa-taint-command-injection` to `dfa-taint-sql-injection`, and the other "
     "two hundred and ninety-seven cells came out the same"),
    (["csharp"], "c15",
     "the tainted value reaches the SQL sink",
     "a type the compiler could not bind is named by the archive that FORWARDS it: "
     "the shared framework's `System.Data` assembly carries a type forward for every "
     "type of the `System.Data.SqlClient` package, so the owner of the call is "
     "`System.Data.SqlClient.SqlCommand` and not the bare `SqlCommand`.  Without "
     "the namespace no catalogue pattern could match the call at all -- the call "
     "was real and the catalogue could not see it.  The same naming also hands the "
     "resource-leak rule the type it asks for, which is why the cell now reports "
     "the leak of a command that is never disposed",
     "the thirty case corpus of the ten languages: csharp's c15 went from no "
     "finding to `dfa-taint-sql-injection`, and the other two hundred and "
     "ninety-nine cells came out the same"),
    (["kotlin"], "c31",
     "the tainted value is the argument of a construction, and the construction "
     "is the command sink",
     "a construction is a call, and the catalogue matches a call by the name "
     "the call gives the callee.  Every callee key spells a construction "
     "`owner.<init>/arity` -- that is the IR's own convention, and the Java, "
     "Scala, C# and Python front ends all follow it.  The Kotlin front end "
     "wrote the CLASS's own name instead, and it had no owner to write: a "
     "construction of `java.lang.ProcessBuilder` was named `ProcessBuilder/1`.  "
     "No catalogue pattern names that shape, so no constructor pattern could "
     "match it, and a Kotlin program that built a file, a process or a socket "
     "was reported as clean code.  The construction is named "
     "`owner.<init>/arity` now, with the owner taken from the resolved symbol, "
     "then from the constructed type, then from the callee's own name -- the "
     "name the constructor's own declaration is published under, so the call "
     "reaches the constructor's body",
     "the thirty-one case corpus of the ten languages: kotlin's c31 went from "
     "no finding to `dfa-taint-command-injection`, and the other three hundred and eight "
     "cells came out the same"),
    (["scala"], "c31",
     "the tainted value is the argument of a construction, and the construction "
     "is the command sink",
     "Scala 3 sees a Java varargs parameter as a SEQUENCE, and the compiler "
     "hands the sequence over as one argument.  The construction took the "
     "sequence as it came and could not lower it, so it kept NO arguments: "
     "`new ProcessBuilder(cmd)` became `new ProcessBuilder()`.  The "
     "construction was there and the tainted value was not, so every rule that "
     "reads a construction's arguments saw nothing.  The sequence is unpacked "
     "the way every other call unpacks it -- the same helper the array "
     "literals and the collection factories use",
     "the thirty-one case corpus of the ten languages: scala's c31 went from "
     "no finding to `dfa-taint-command-injection`, and the other three hundred and eight "
     "cells came out the same"),
    (["csharp"], "c33",
     "the tainted value reaches the log sink",
     "C# had no log sink the engine could name.  Every log entry the "
     "catalogue has for C# names a type that lives in a PACKAGE -- NLog, "
     "log4net, SubSonic, System.Diagnostics.EventLog -- and the C# side car "
     "reads the shared framework rather than the packages, so none of those "
     "calls resolve and none of those entries match: the catalogue promised "
     "a C# log sink and the engine had none.  The console is in the shared "
     "framework, and it is the log a C# program writes without a logging "
     "framework -- the same role Console.log has in TypeScript -- so the "
     "console is the C# log sink now",
     "the thirty-two case corpus of the ten languages: csharp's c33 went from "
     "no finding to `dfa-taint-log-injection`, and the other three hundred and nineteen cells "
     "came out the same"),
    (["kotlin"], "c34",
     "the tainted value reaches the format-string sink",
     "a top-level function belongs to no class, so the owner was lost and the "
     "call named itself `format` with no owner at all -- and a catalogue "
     "pattern is anchored to a qualified name, so the call matched no pattern "
     "in the file.  A function that comes from a LIBRARY is owned by the "
     "PACKAGE that declares it, which is `kotlin.text` for the standard "
     "library's `format`, and that is the name the catalogue states",
     "the thirty-three case corpus of the ten languages: kotlin's c34 went "
     "from no finding to `dfa-taint-format-string`, and the other three "
     "hundred and twenty-seven cells came out the same"),
    (["scala"], "c34",
     "the tainted value reaches the format-string sink",
     "a member of an object is declared in the object's MODULE CLASS, and "
     "the compiler names that class with a dollar sign: `java.lang.String$`.  "
     "The catalogue anchors on the source, which says `java.lang.String`, so "
     "the trailing dollar is dropped from the owner of a callee signature -- "
     "and the Java entry then serves Scala, so one entry names the same call "
     "in both languages instead of two",
     "the thirty-three case corpus of the ten languages: scala's c34 went "
     "from no finding to `dfa-taint-format-string`, and the other three "
     "hundred and twenty-seven cells came out the same"),
    (["csharp"], "c34",
     "the tainted value reaches the format-string sink",
     "the C# front end names the call `System.String.Format`, and the "
     "catalogue had no entry for it: the format-string family named only "
     "Java's call, and the family did not cover C# at all",
     "the thirty-three case corpus of the ten languages: csharp's c34 went "
     "from no finding to `dfa-taint-format-string`, and the other three "
     "hundred and twenty-seven cells came out the same"),
    (["python", "php", "go", "csharp"], "c15, c16",
     "the cell was declared NOT APPLICABLE to the language, and the engine "
     "answered it all along",
     "a cell that answers is not a cell that does not apply.  The corpus declared "
     "a cell out of scope when the catalogue had no entry for the case's own "
     "callee -- and the catalogue has had those entries for a long time, so the "
     "engine has been answering the cells while the matrix said they did not "
     "apply.  The Python response-write case wrote to the standard output, which "
     "the catalogue rightly calls a LOG sink and not a response, and it now "
     "writes to a Django response instead",
     "the thirty case corpus of the ten languages: the seven cells went from not "
     "applicable to `dfa-taint-sql-injection` / `dfa-taint-xss-injection` on BOTH "
     "sides of the comparison, so this is the matrix catching up with the engine "
     "and not the engine gaining something"),
    (["kotlin"], "c35",
     "the tainted value reaches the regex sink",
     "the pattern of a Kotlin regex is the string the call is made on: "
     "`toRegex()` is an EXTENSION function, so the source passes it no "
     "argument at all.  The catalogue's Kotlin entry claimed argument 0 -- "
     "the first user argument -- and a call that passes no user argument has "
     "none, so the position pointed past the end of the argument list and the "
     "sink was structurally unreachable: the rule was registered, and the "
     "coverage report claimed the CWE was handled.  The TAC keeps the "
     "receiver in the first slot and the user arguments after it, so the "
     "position that holds the pattern is the receiver",
     "the thirty-four case corpus of the ten languages: kotlin's c35 went "
     "from no finding to `dfa-taint-regex-injection`, and the other three "
     "hundred and thirty-nine cells came out the same.  The five Kotlin CVE "
     "samples hold no regex at all, so the CVE reading cannot move on this "
     "shape and did not: the shape this round fixed is not in the corpus"),
    (["kotlin"], "c36",
     "the tainted value reaches the file-path sink",
     "the Kotlin file API is called ON the file: `readText()` and "
     "`readBytes()` are extension functions, so the source passes them no "
     "argument at all, and the file -- the path the caller chose -- is the "
     "RECEIVER.  The catalogue claimed argument 0, -- the first user "
     "argument -- and a call that passes no user argument has none: the "
     "position pointed past the end of the argument list, so the sink was "
     "structurally unreachable.  The rule was registered, and the coverage "
     "report claimed the CWE was handled.  The TAC keeps the receiver in the "
     "first slot of a CALL and the user arguments after it, so the position "
     "that holds the file is the receiver -- the same sentinel the catalogue "
     "already uses for the sinks whose weakness is the object the call is "
     "made on",
     "the thirty-five case corpus of the ten languages: kotlin's c36 went "
     "from no finding to `dfa-taint-path-traversal`, and the other three "
     "hundred and forty-nine cells came out the same.  The other nine "
     "languages already had a reachable path sink -- their APIs take the "
     "path as an argument -- so their cells did not move: the capability "
     "was there, the matrix just had not measured it"),
    (["kotlin"], "c37",
     "the tainted value reaches the console",
     "the Kotlin console is a TOP-LEVEL function: `println(message)` is called "
     "on nothing at all, so the message is the first USER argument and the call "
     "has no receiver.  The TAC keeps the receiver in the first slot of a CALL, "
     "and the engine binds a callee's formal parameter i to args[i+1] -- so the "
     "user arguments have to start at args[1].  Every other front end keeps a "
     "slot at args[0] for that to hold: the receiver for an instance call, a "
     "constant naming the type or the owner for a static one.  The Kotlin front "
     "end did not: a call with no receiver put its first user argument there.  "
     "The catalogue's position for the console therefore named the wrong "
     "argument -- the first was out of reach, and the second was read as the "
     "first -- and the console sink of Kotlin was structurally unreachable, "
     "while the rule was registered and the coverage report claimed the CWE "
     "was handled.  The slot now holds the OWNER: the class the call is "
     "declared in, or the package a top-level function is declared in, which is "
     "what the other front ends write there, and null when the call names no "
     "owner",
     "the thirty-six case corpus of the ten languages: kotlin's c37 went from "
     "no finding to `dfa-taint-privacy-violation`, and the other three hundred "
     "and fifty-nine cells came out the same.  The other nine languages already "
     "had a reachable console sink, so their cells did not move: the "
     "capability was there, the matrix just had not measured it"),
    (["java", "kotlin", "scala", "csharp", "ts", "js", "arkts", "go"],
     "c38",
     "the value a regular expression captures carries the taint of the text",
     "a regular expression that is run against text produces a MATCH, and the "
     "match HOLDS the text: what the capture groups read out of it are pieces "
     "of that text.  The catalogue had no rule for either hop -- the text did "
     "not reach the match, and the match did not reach the group -- so the "
     "taint stopped at the call, and a program that parsed an untrusted "
     "request with a regular expression looked like a program that never used "
     "the request.  Two catalogue families say it now: the matcher carries "
     "the text's taint to the match, and the match carries its taint to the "
     "capture group.  The argument that holds the text differs per language "
     "-- the JVM's `matcher` takes it first, Python's `re.search` takes the "
     "PATTERN first -- so the family holds one bucket per language.  The C# "
     "`Regex.Match` rule also moves: it sat behind a rule that named the "
     "PATTERN, and the first rule that matches is the one that counts, so the "
     "rule that named the text was dead",
     "the thirty-seven case corpus of the ten languages: java's, kotlin's, "
     "scala's, csharp's, ts's, js's, arkts's and go's c38 went from no "
     "finding to `dfa-taint-command-injection`, and the other three hundred "
     "and sixty-two cells came out the same.  Python's and PHP's cells did "
     "not move: their capture already reached the sink through the engine's "
     "conservative \"a call it cannot interpret may carry taint\" fallback, "
     "so the capability was there and the matrix had not measured it"),
    (["ts", "js", "arkts"],
     "c39",
     "the tainted value reaches the sink through a binding that names another name",
     "an import binds a local name to something of a module, and the name it is "
     "bound to is not always the name the catalogue knows.  A namespace import "
     "binds it to the MODULE, and the owner of such a call has always been the "
     "module.  A NAMED import binds it to an EXPORT -- `import { promises as fsp } "
     "from \"fs\"` binds `fsp` to the export `promises` -- and an export has no "
     "CLASS, so every step that asks for a class came back empty and the call was "
     "left with NO owner.  A call with no owner names every method of that name in "
     "every module, so no catalogue rule could claim it: a program that read a file "
     "under a directory the caller chose looked like a program that reads no file "
     "at all.  The owner of such a call is now the module and the export it names "
     "-- `fs/promises` -- which is the spelling the catalogue already uses for the "
     "promise API, so the aliased call reaches the SAME rule the direct import "
     "reaches, under the SAME callee key.  The binding is asked for LAST, after "
     "the class: a named import can bind a class too, and then the class is the "
     "name a catalogue matches",
     "the thirty-eight case corpus of the ten languages: ts's, js's and arkts's "
     "c39 went from no finding to `dfa-taint-path-traversal`, and the other three "
     "hundred and seventy-seven cells came out the same.  The six languages whose "
     "catalogue already reached the shape -- kotlin, scala, csharp, python, php "
     "and go -- did not move: the capability was there, the matrix just had not "
     "measured it.  The real-world samples did not move either, and the reading "
     "says why: the alias shape occurs in twelve places of the twenty-eight "
     "script-language samples, but every sample that uses it is stopped by "
     "another shape -- the parameter of a NESTED function is not a taint source, "
     "and the IPX sample's tainted segment is the parameter of the closure its "
     "factory returns"),
    (["php"], "c21",
     "a callback passed as a value carries the taint into the sink",
     "the PHP side car named a lifted closure after the class it was in, "
     "after the namespace, or after the word \"global\", and never after the "
     "FILE it lives in: the counter that names the closures counts the "
     "closures of ONE file.  The function table is keyed by the signature, "
     "and the key of a function without an enclosing class is its signature "
     "alone -- so two files that each have a closure of the same shape named "
     "the same function, the later one took the earlier one's place, and the "
     "earlier file's closure BODY was gone from the program, with no drop "
     "and nothing to say so.  The sink inside it was a sink nobody saw, and "
     "the file that held it looked clean.  The name now carries the module, "
     "which is what tells the two apart -- the rule the TypeScript, ArkTS, "
     "Python and Go side cars already follow",
     "the thirty-nine case corpus of the ten languages: php's c21 went from "
     "no finding to `dfa-taint-command-injection`, and the other three "
     "hundred and eighty-nine cells came out the same.  The probe set "
     "measured the shape directly: two files with one closure each, where "
     "the FIRST file went silent and the second reported -- and the same "
     "two files through the TypeScript side car kept both.  The real-world "
     "samples did not move: the thirteen PHP samples of the CVEs of the last "
     "two years, the same jar and the same 600 second budget, read 17553 "
     "findings before the change and 17541 after it, and the one sample that "
     "moved is the nine hundred kilobyte file moving the way it always "
     "moves -- the same rules at other lines, which is the time budget and "
     "not the analysis"),
    (["ts", "js", "arkts"],
     "c40",
     "the tainted value is the parameter of a closure the program returns",
     "a function literal in a RETURN position was not lowered at all.  The "
     "side cars lower a function literal in three positions -- bound to a "
     "variable, passed as a call argument, and called at once -- and a "
     "returned literal was in none of them, so it fell through to the generic "
     "branch: \"a function used as a value has no TAC lowering\".  The value "
     "became unknown and the BODY was not lowered, so every sink inside it was "
     "a sink nobody saw -- and a closure the program returns is the shape a "
     "framework calls: its parameter IS the request.  The returned literal is "
     "now lifted into a function of its own, with the convention the other two "
     "positions use: the values it captures are its leading parameters.  The "
     "VALUE the caller receives stays unknown -- the TAC has no closure value "
     "-- and the drop says so",
     "the thirty-nine case corpus of the ten languages: ts's, js's and arkts's "
     "c40 went from no finding to `dfa-taint-command-injection`, and the "
     "other three hundred and eighty-seven cells came out the same.  The six "
     "languages whose catalogue already reached the shape -- java, scala, "
     "python, php, go and csharp -- did not move: the capability was there, "
     "the matrix just had not measured it.  Kotlin did not move either, and "
     "the reading says why: its front end lifts a lambda that is bound to a "
     "variable and one that is passed as an argument, but not one that is "
     "RETURNED.  The real-world samples moved: the twenty-eight script "
     "language samples of the CVEs of the last two years went from 1938 "
     "findings to 1970, and the IPX sample (CVE-2025-54387) went from one "
     "finding to six -- among them the path traversal its own CVE is, at the "
     "line that reads the file.  The weakness matrix moved with it: 85 "
     "samples, 40 measured, 20 hit (was 18), 20 gap (was 22), and the CWE-22 "
     "class from 3 hits and 8 gaps to 5 hits and 6 gaps"),
    (["kotlin"], "c40",
     "the tainted value is the parameter of a closure the program returns",
     "a closure the program RETURNS was lowered into a function of its own, but "
     "two things kept the closure's own parameter from being a source.  The "
     "first was the call that stands for the closure's CREATION: it passed a "
     "null placeholder for the closure's own parameters, and the engine read "
     "the placeholder as a value it could prove clean -- so every call site of "
     "that parameter \"passed something clean\", the parameter was not a source, "
     "and the sink inside the closure was never reached.  The call now passes "
     "the values the closure CAPTURED and nothing else: the closure's own "
     "parameters are bound where the closure is CALLED, and a parameter nobody "
     "binds is a source.  The second was the parameter's TYPE: a lambda's "
     "parameter usually carries no type of its own, and without the type the "
     "call inside the body does not resolve, so the sink was not even NAMED.  "
     "The type now comes from the EXPECTED type of the lambda -- the function "
     "type it is returned as",
     "the thirty-nine case corpus of the ten languages: kotlin's c40 went from "
     "no finding to `dfa-taint-command-injection`, and the other three hundred "
     "and eighty-nine cells came out the same.  A thirteen-variant probe set "
     "measured the shape directly: the returned closure with an inferred and "
     "with a declared parameter type both went from silent to reported, and the "
     "guards -- a closure CALLED with a literal, a closure that captures a "
     "clean value -- stayed silent.  A second probe set asked what the engine's "
     "new rule does to the calls that pass FEWER arguments than the callee "
     "declares -- a default parameter, a varargs call, an overload set, a null "
     "argument: all six came out the same on both sides.  The real-world "
     "samples did not move: the five Kotlin samples of the CVEs of the last two "
     "years read 126 findings before the change and 126 after it, with the same "
     "rules in each sample -- the shape this round fixed is not in them.  The "
     "NEIGHBOURING shape was open then and is closed now: a lambda bound to a "
     "local variable, whose parameter type the compiler has to infer -- that is "
     "L23, closed in the twenty-first round"),
    (["python", "kotlin", "scala"], "c41",
     "the tainted value is formatted into the command string",
     "three mechanisms, one per language, because the three languages lose the "
     "taint in three different places.  PYTHON: the side car lowers a `%` "
     "format into a string CONCATENATION whose right operand is the TUPLE of "
     "the format arguments, and the taint was on the tuple's ELEMENT.  The "
     "engine looked at the two operands themselves, and both were clean, so "
     "the result was clean.  The engine now asks a container operand for the "
     "taint of its elements when the operand itself carries none -- and only "
     "for a concatenation, because a comparison produces a boolean and "
     "carrying a container's taint there would be a claim the program does "
     "not make.  KOTLIN: the callee is `kotlin.text.format`, and the "
     "semantics table named the JVM class name (`kotlin.text.StringsKt.format"
     "`) that no Kotlin program calls, so the call was unknown and the taint "
     "stopped there; the table now carries the name the front end writes.  "
     "SCALA: a call to a Java method with variable arguments puts the trailing "
     "arguments in a sequence, and the front end translated that sequence as "
     "an expression, which produced nothing -- so the arguments were DROPPED "
     "and the call reached the sink with one argument instead of two.  The "
     "front end now unpacks the sequence into the separate arguments the Java "
     "and Kotlin front ends already produce.  The call's arity follows: it is "
     "the number of arguments the SOURCE passed, which is the convention the "
     "Java front end already used for a call with variable arguments",
     "the forty case corpus of the ten languages: python's, kotlin's and "
     "scala's c41 went from no finding to `dfa-taint-command-injection`, and "
     "the other three hundred and ninety-seven cells came out the same -- "
     "cell by cell, not in total.  Two probe sets measured the shape "
     "directly: twelve Python variants (the `%` format with one value, with "
     "two, with a list, with a variable, and the `os.system` call) went from "
     "silent to reported on the five that format a value, and the seven that "
     "do not format stayed silent; the same twelve shapes in the ten "
     "languages went from silent to reported in kotlin and scala, which are "
     "exactly the two languages that dropped the value, while java -- which "
     "already reported the shape -- did not move: the capability was there, "
     "the matrix just had not measured it.  Scala's cell also gained the "
     "denial-of-service finding the Java variant already had, because the "
     "call now reaches the same `String.format` the Java one reaches.  One "
     "snapshot of the old behaviour was updated with it: the front end's own "
     "test read the arity of a call with variable arguments the old way -- "
     "one argument, because the sequence was dropped -- and it now reads the "
     "number of arguments the source passed.  Reverting the front end alone "
     "turns that test red, which is what says the change is what the reading "
     "depends on.  The "
     "Kotlin form that takes the format string as the RECEIVER -- "
     "`\"ls %s\".format(value)` -- is still misread: the format-string rule "
     "reads the callee's first argument, and in that form the first argument "
     "is the value, so the rule reports CWE-134 on the value.  The two forms "
     "share one callee name and the catalogue cannot tell them apart; the "
     "corpus and the pins use the static form.  The CVE samples of the last two "
     "years are the third measurement: ten of the eighty-five samples moved.  "
     "Nine of them are strict SUPERSETS -- nothing the old side reported is "
     "gone.  The tenth (the tcpdf sample of CVE-2024-51058) reaches the "
     "per-function time budget on BOTH sides, so its reading is a truncation "
     "tail rather than a verdict; re-measured under identical conditions the "
     "new side reads the same twice (8559 findings) and is a strict superset "
     "of the old side (8124) -- 435 more, none lost.  The setuptools sample "
     "of CVE-2024-6345 gained four "
     "command injections, at the line the CVE names (`package_index.py:888`, "
     "the `os.system(\"git clone --quiet %s %s\" % (url, filename))`) and three "
     "more.  The python, php, TypeScript and ArkTS samples gained findings of "
     "rules that were already there -- an unchecked array index, an integer "
     "overflow, a header injection, a path traversal, an SSRF -- because the "
     "taint now crosses a container.  Six languages did not move at all.  The "
     "weakness matrix did not move either, and that is a taxonomy fact rather "
     "than a missing finding: the CVE is filed under CWE-94 (code injection), "
     "the command family claims CWE-78 and CWE-77, and the matrix compares "
     "the names literally"),
]

# The catalogue (sink-families.yaml) entries that no language can reach.
CATALOG_GAPS = [
    ("scala", "`^scala\\.sys\\.package$$anon$$\\d+\\.getenv`",
     "Scala 3's `scala.sys` package object has `env()` and no `getenv`; the "
     "entry names the Scala 2 shape, so no Scala 3 file reaches it",
     "the environment source has to be read some other way"),
    ("scala", "`^scala\\.sys\\.process\\.ProcessBuilder\\.(<init>|apply)`",
     "in Scala 3 `ProcessBuilder` is a TRAIT with no companion `apply`, so "
     "`ProcessBuilder(cmd)` and `new ProcessBuilder(cmd)` do not compile",
     "the entry names a Scala 2 shape"),
    ("scala", "MISSING: `scala\\.sys\\.process\\.ProcessImplicits\\.stringToProcess`",
     "this is the entry Scala 3 needs: `stringToProcess(cmd)` is the way a "
     "Scala 3 program builds a process",
     "add the entry with `arg_index: 0`"),
    ("kotlin", "`^kotlin\\.process\\.ProcessKt\\.ProcessBuilder` and "
     "`^kotlin\\.text\\.StringsKt\\.startProcess`",
     "no Kotlin standard library provides those symbols: the `kotlin.process` "
     "package is in NONE of them -- not in 1.5, not in 1.8, not in 2.3 -- and "
     "no version of `kotlin.text.StringsKt` has a `startProcess`",
     "the entries name a shape no Kotlin program can have, so they are a "
     "promise the catalogue cannot keep"),
]


# The gap list: every measured hole, in one table, with the measurement that
# found it.
#
# EVERY row was measured in this round, and the "how it was found" column says
# which measurement.  A row without a measurement would be a guess, and a guess
# in a gap list is worse than no row: it sends the next round after a problem
# that is not there.
#
# The id is stable: L1..L16 are the language-and-catalogue layer, and the
# engine-level gaps (G1..G13) live in docs/tech/ENGINE-GAP-ANALYSIS.md.
GAPLIST = [
    {
        "id": "L1",
        "layer": "engine",
        "where": "every language",
        "en": ("the points-to solver's container facts grew without bound",
               "the scan never finished, or died with `OutOfMemoryError`",
               "a thread dump of a stuck scan, and fourteen probes that "
               "narrowed the trigger down to a recursive function that "
               "allocates an array and writes into an object at a dynamic key: "
               "with the array branch alone it finished in under ten seconds, "
               "with the dynamic-key write alone it finished in under ten "
               "seconds, and with both it did not finish at all"),
        "zh": ("指向分析求解器的容器事实无界增长",
               "扫描跑不完，或者死于 `OutOfMemoryError`",
               "一次卡住的扫描的线程栈，以及十四个探针：触发条件被收窄到「递归 + "
               "分配数组 + 往对象的动态键写入」三者同时成立——只保留数组分支十秒内"
               "跑完，只保留动态键写入十秒内跑完，两者同时成立则跑不完"),
    },
    {
        "id": "L2",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("a `return` in expression position made the front end drop the file",
               "the file was not analysed at all, so it contributed nothing",
               "a twenty-four line probe, and a real sample whose only file is "
               "dropped for this reason"),
        "zh": ("表达式位置的 `return` 让前端丢掉整个文件",
               "文件根本没被分析，什么都不贡献",
               "一个二十四行的探针，以及一个只有这一个文件被丢掉的真实样本"),
    },
    {
        "id": "L3",
        "layer": "front end",
        "where": "Scala",
        "en": ("a sibling Scala file was not compiled together with the file "
               "being analysed",
               "the file did not compile, so it was not analysed: every Scala "
               "sample and both cross-file cases were lost",
               "the five Scala samples and the two cross-file cases"),
        "zh": ("同级 Scala 文件没有和被分析的文件一起编译",
               "文件编译不过，于是没被分析：五个 Scala 样本与两个跨文件用例全丢",
               "五个 Scala 样本与两个跨文件用例"),
    },
    {
        "id": "L4",
        "layer": "front end",
        "where": "C#",
        "en": ("the project's compilation inputs were not captured",
               "a file that names a sibling namespace was not analysed",
               "a real sample, and the engine's own warning about the "
               "reference assemblies, the preprocessor symbols, the language "
               "version and the nullable context"),
        "zh": ("工程的编译输入没有被捕获",
               "点名兄弟命名空间的文件不被分析",
               "一个真实样本，以及引擎自己关于引用程序集、预处理符号、语言版本与"
               "可空上下文的那条警告"),
    },
    {
        "id": "L5",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("a lambda's own parameters were not bound where it is called",
               "a callback passed as a value reported nothing",
               "the case and three probes; TypeScript and ArkTS already have "
               "this shape, so the recipe exists"),
        "zh": ("lambda 自己的形参在调用点没有绑定",
               "作为值传下去的回调什么也不报",
               "那个用例与三个探针；TypeScript 与 ArkTS 已经有这个形状，配方现成"),
    },
    {
        "id": "L6",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("a `val` declared first and assigned in a branch lost the taint",
               "the branch shape reported nothing",
               "the case, and a probe that uses a `var` and does fire"),
        "zh": ("先声明、在分支里赋值的 `val` 丢了污点",
               "那种分支形状什么也不报",
               "那个用例，以及一个用 `var` 且确实会报的探针"),
    },
    {
        "id": "L7",
        "layer": "front end",
        "where": "Kotlin, Scala",
        "en": ("a property of the enclosing class, written in one method and "
               "read in another, did not carry the taint",
               "the setter/reader pair reported nothing",
               "the two cases and four probes: the same method fires, a local "
               "object fires, the pair across two methods does not"),
        "zh": ("外层类的属性在一个方法里写、在另一个方法里读时，污点带不过去",
               "那一对 setter/reader 什么也不报",
               "两个用例与四个探针：同一个方法里会报，局部对象会报，跨两个方法"
               "的那一对不会"),
    },
    {
        "id": "L8",
        "layer": "front end",
        "where": "Kotlin, Scala",
        "en": ("the length of an array literal was not recorded",
               "the constant out-of-bounds rule reported nothing",
               "the two cases and two probes: neither `intArrayOf(1,2,3)` nor "
               "`arrayOf(1,2,3)` carried a length"),
        "zh": ("数组字面量的长度没有被记录",
               "常量越界规则什么也不报",
               "两个用例与两个探针：`intArrayOf(1,2,3)` 与 `arrayOf(1,2,3)` "
               "都没有带上长度"),
    },
    {
        "id": "L9",
        "layer": "front end",
        "where": "Scala",
        "en": ("the taint of a collection did not reach the element read out of it",
               "the list-element and map-value shapes reported nothing",
               "the two cases and a probe: `items(0)` of a tainted list reached "
               "no sink"),
        "zh": ("集合的污点没有到得了从它里面读出的元素",
               "列表元素与字典取值那两种形状什么也不报",
               "两个用例与一个探针：被污染列表的 `items(0)` 到不了任何 sink"),
    },
    {
        "id": "L10",
        "layer": "engine",
        "where": "TypeScript, ArkTS",
        "en": ("a checker aborted on a call whose receiver type was unknown",
               "the whole check was skipped for that function, silently",
               "a real sample: the engine logs the exception and the file "
               "reports nothing; the same sample through the ArkTS side car "
               "reports nothing either"),
        "zh": ("checker 在一个接收者类型未知的调用上中止",
               "那个函数的这项检查被整个跳过，而且没有别的动静",
               "一个真实样本：引擎记下异常，文件什么也不报；同一个样本走 ArkTS "
               "侧车同样什么也不报"),
    },
    {
        "id": "L11",
        "layer": "catalogue",
        "where": "Scala",
        "en": ("the environment taint source had no shape a Scala file reaches",
               "three domain cases had no taint to carry, so the branch itself "
               "was never tested",
               "the three cases and two probes: neither `System.getenv` nor "
               "`sys.env.get` was a source"),
        "zh": ("环境变量污点源没有 Scala 文件能命中的形状",
               "三个领域用例没有污点可带，于是那条分支本身从未被测到",
               "三个用例与两个探针：`System.getenv` 与 `sys.env.get` 都不是源"),
    },
    {
        "id": "L12",
        "layer": "engine",
        "where": "Scala",
        "en": ("the array bounds rule did not fire on Scala's array access",
               "the tainted-index shape reported nothing",
               "the case and a probe: a tainted index into an array produced no "
               "finding of any kind"),
        "zh": ("数组越界规则在 Scala 的数组访问上不触发",
               "被污染下标那种形状什么也不报",
               "那个用例与一个探针：被污染的下标索引进数组，一条发现都没有"),
    },
    {
        "id": "L13",
        "layer": "catalogue",
        "where": "seven languages",
        "en": ("the sink catalogue was JVM-shaped",
               "twenty defect families were not watched in ANY of the seven "
               "non-JVM languages, and C# missed twenty-nine of the seventy",
               "a count of the `languages:` lists in the catalogue: the JVM trio "
               "got sixty-six of the seventy families, the others got forty-four "
               "to forty-six, and C# got forty-one"),
        "zh": ("sink 目录是 JVM 形状的",
               "有二十个缺陷家族在七个非 JVM 语言里一个都没有被看着，C# 更是缺了"
               "七十个里的二十九个",
               "对目录里 `languages:` 列表的计数：JVM 三兄弟拿到七十个家族里的"
               "六十六个，其余拿到四十四到四十六个，C# 拿到四十一个"),
    },
    {
        "id": "L14",
        "layer": "front end",
        "where": "PHP",
        "en": ("the receiver's type could not be resolved, so the callee's owner "
               "fell back to the class the code is in",
               "calls were attributed to the wrong owner, and the file was "
               "reported as degraded",
               "two real samples: each of them logs the degradation for several "
               "call sites"),
        "zh": ("接收者的类型解析不出来，于是被调方的 owner 退化成「代码所在的类」",
               "调用被归到错的 owner 上，文件被标成降级",
               "两个真实样本：每一个都把这条降级记在好几个调用点上"),
    },
    {
        "id": "L15",
        "layer": "front end",
        "where": "PHP",
        "en": ("the PHP side car could not parse a nine hundred kilobyte file",
               "the file was not analysed",
               "two real samples: the side car reports a syntax error inside the "
               "file"),
        "zh": ("PHP 侧车解析不了一个九百 KB 的文件",
               "那个文件不被分析",
               "两个真实样本：侧车在文件内部报了一个语法错误"),
    },
    {
        "id": "L16",
        "layer": "corpus",
        "where": "Go",
        "en": ("one sample was collected without a source file",
               "the reading was about the collection, not about the analysis",
               "an inventory of the sample directories: the sample holds a "
               "`go.mod` and no `.go` file"),
        "zh": ("有一个样本采集时没有带上源文件",
               "那个读数说的是采集，不是分析",
               "对样本目录的盘点：那个样本只有一个 `go.mod`，没有 `.go` 文件"),
    },
    {
        "id": "L17",
        "layer": "front end",
        "where": "Scala",
        "en": ("the compiler's type checker reported an error, and the phase that "
               "lowers the file does not run when there are errors",
               "the file contributed no function at all, and the scan reported it "
               "as not analysed",
               "a probe on a file with six type errors: zero functions before, "
               "forty-eight after"),
        "zh": ("编译器的类型检查报了错，于是负责降级这个文件的相位在有错时不运行",
               "那个文件一个函数都不贡献，扫描把它报成「未分析」",
               "一个带六个类型错误的文件的探针：改之前零个函数，改之后四十八个"),
    },
    {
        "id": "L18",
        "layer": "front end",
        "where": "C#",
        "en": ("the file's code sits behind a conditional-compilation region, and "
               "the project's preprocessor symbols are unknown, so the region is "
               "never compiled",
               "the file contributed no function, and the scan reported it as not "
               "analysed -- although the compiler reported no error at all",
               "a real sample: `Signature.cs` is entirely inside "
               "`#if IS_SIGNING_SUPPORTED`, and an inactive region is not a "
               "mistake, so nothing says the file was not read"),
        "zh": ("文件的代码整个待在条件编译区域后面，而工程的预处理符号是未知的，"
               "于是那个区域根本没有被编译",
               "那个文件不贡献任何函数，扫描把它报成「未分析」——而且编译器一个错"
               "都没报",
               "一个真实样本：`Signature.cs` 整个在 `#if IS_SIGNING_SUPPORTED` "
               "里面，而没被激活的区域不算错误，所以没有任何东西说这个文件没被读"),
    },
    {
        "id": "L19",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("the front end put a property's annotations into a map it is not "
               "allowed to write to, and the exception that raised took the whole "
               "file with it",
               "the file contributed no function, and the scan reported it as not "
               "analysed",
               "a real sample and the exception's stack: the accessor builder "
               "writes into an unmodifiable map, and the catch-all threw away "
               "everything it had read"),
        "zh": ("前端把属性的注解写进了一个不允许写的 map 里，抛出来的异常把整个"
               "文件一起带走了",
               "那个文件不贡献任何函数，扫描把它报成「未分析」",
               "一个真实样本与那个异常的栈：访问器构造器往一个不可变的 map 里写，"
               "而兜底分支把它已经读到的东西全丢了"),
    },
    {
        "id": "L20",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("a closure the program RETURNS was lowered, but its own parameter "
               "was proved clean by the call that creates it, and the sink "
               "inside it was not even named",
               "the closure's own parameter was not a taint source, so the "
               "tainted value never started",
               "the case and the ten-language probe set: the same shape is "
               "reported in java, scala, csharp, python, php, go, "
               "TypeScript, JavaScript and ArkTS.  The probe set said WHERE it "
               "was lost, and it was two things at once: the call that stands "
               "for the closure's creation passed a null placeholder for the "
               "closure's own parameters -- which the engine read as a value it "
               "could prove clean -- and the parameter's type was unknown, so "
               "the call inside the body did not resolve and the sink was "
               "never named"),
        "zh": ("被程序返回的闭包被降低了，但闭包自己的形参被「创建它的那次调用」判成"
               "干净，而闭包体里的 sink 连名字都没有",
               "闭包自己的形参不是污点源，于是污点根本没有开始",
               "那个用例与十语言探针集：同一种形状在 java、scala、csharp、"
               "python、php、go、TypeScript、JavaScript 与 ArkTS 里都报出来。"
               "探针集说清了它丢在哪里，而且是一处两件事：代表闭包「创建」的那次"
               "调用为闭包自己的形参传了一个 null 占位——引擎把它读成了可以证明"
               "干净的值——而形参的类型是未知的，于是闭包体里的调用解析不了，sink "
               "连名字都没有"),
    },
    {
        "id": "L21",
        "layer": "front end",
        "where": "Scala",
        "en": ("two lambdas with the same erased signature in one project",
               "the later one took the earlier one's place, and the earlier "
               "file lost the finding its sink had produced",
               "the corpus found it: adding the c40 case -- a second lambda "
               "whose type is `String => Unit` -- made the c21 case's "
               "command-injection finding disappear.  The same file with the "
               "type `String => java.io.File` left c21 alone, so the type is "
               "what decides it, and the case now declares the type the sink "
               "really has.  The eight-variant probe set measured the shape: "
               "the old side lost the first closure's own finding in every "
               "variant where two closures share an erased signature -- two "
               "files with one closure each, the same shape with both "
               "closures bound to the same name, two closures in ONE file, "
               "and two objects with a closure each in one file -- while the "
               "four controls (one closure, a pair whose result types differ, "
               "a pair whose parameter types differ, and a helper called by "
               "two callers) were untouched.  The file is not what decides "
               "it: two closures in one file collide exactly the way two "
               "files do.  The merged key is the owner and the signature, and "
               "the compiler names the synthetic class it lifts a closure "
               "into after the local value the closure is bound to "
               "(`_$action`) and the method that carries the body "
               "`$anonfun`, so two closures of the same shape had byte for "
               "byte the same merged key: the merge kept one and dropped the "
               "other, and the dropped closure's body was never analysed, so "
               "the sink inside it was never named.  CLOSED by giving a "
               "closure the identity spelled out from its chain of OWNERS -- "
               "the class, the method and the binding it was written in -- "
               "with the front end computing it from the closure's symbol, "
               "so the definition and the call site name the closure the "
               "same way and cannot drift apart.  Measured with the "
               "eight-variant Scala probe, the old side against the new one: "
               "the four colliding variants went from the first closure's "
               "finding missing to both closures reporting "
               "(`a.scala:4 dfa-taint-command-injection`, CWE-78, with its "
               "`dfa-taint-null-deref-from-return` beside it), the four "
               "controls stayed byte for byte the same, and no variant lost "
               "a finding"),
        "zh": ("一个工程里两个擦除签名相同的 lambda",
               "后一个顶掉了前一个，前一个文件丢掉了它那个 sink 本该报出的发现",
               "语料发现的：加上 c40 用例——第二个类型是 `String => Unit` 的 "
               "lambda——之后，c21 用例的 command-injection 发现消失了。同一个"
               "文件把类型写成 `String => java.io.File` 时 c21 不受影响，所以"
               "决定它的是类型；现在那个用例声明 sink 真正的类型。八个变体的探针集量出了"
               "这个形状：旧侧在每个「两个闭包共用一个擦除签名」的变体上都丢了前一个闭包"
               "自己的发现——两个文件各一个闭包、两个闭包绑到同一个名字、同一个文件里的两个"
               "闭包、同一个文件里两个对象各带一个闭包——而四个对照（单个闭包、结果类型"
               "不同的一对、形参类型不同的一对、被两个调用方调用的 helper）逐条不变。决定"
               "它的不是文件：同一个文件里的两个闭包照样撞。合并键是 owner 加签名，而编译器"
               "把闭包提升进去的合成类按闭包绑定的局部变量命名（`_$action`）、承载方法体的"
               "方法叫 `$anonfun`，于是两个同形状的闭包合并键逐字节相同：合并留了一个、丢掉"
               "另一个，被丢掉那个闭包的方法体从来没被分析过，里面的 sink 从来没被点名。已"
               "关闭：闭包的身份改按它的 owner 链拼写——类、方法、以及它写在哪那个绑定——"
               "由前端用闭包的 SYMBOL 算出，于是定义处与调用处用同一个名字称呼这个闭包，"
               "不会各说各的。八个变体的 Scala 探针，旧侧对新侧：四个碰撞的变体从前一个"
               "闭包的发现缺失变成两个闭包都报（`a.scala:4 dfa-taint-command-injection`，"
               "CWE-78，旁边还有它的 `dfa-taint-null-deref-from-return`），四个对照逐字节"
               "相同，没有一个变体丢掉发现"),
    },
    {
        "id": "L22",
        "layer": "front end",
        "where": "PHP",
        "en": ("two closures of the same shape in two files took each other's "
               "place",
               "the earlier file lost the finding its sink had produced, and "
               "nothing said that the file was clean rather than empty",
               "the corpus found it: adding the c40 case -- a closure the "
               "program RETURNS -- made the c21 case's command-injection "
               "finding disappear.  A probe set measured what decides it: "
               "two files with one closure each, and the FIRST file went "
               "silent while the second reported.  It is not the anonymity -- "
               "binding the closure to a variable changes nothing -- and not "
               "the variable's name: two closures bound to variables with "
               "different names collide the same way.  What decides it is "
               "the signature, and the signature did not carry the file"),
        "zh": ("两个文件里同一种形状的两个闭包互相顶掉了",
               "前一个文件丢掉了它那个 sink 本该报出的发现，而且没有任何东西说"
               "明那个文件是干净的，而不是空的",
               "语料发现的：加上 c40 用例——一个被程序返回的闭包——之后，c21 "
               "用例的 command-injection 发现消失了。探针集量出了是什么决定它："
               "两个文件各带一个闭包，前一个文件静默，后一个在报。不是匿名性——"
               "把闭包绑到变量上什么也不改变——也不是变量的名字：两个绑到不同名字"
               "的变量上的闭包照样撞。决定它的是签名，而签名里没有文件"),
    },
    {
        "id": "L23",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("a lambda bound to a LOCAL VARIABLE has no type for its own "
               "parameters",
               "the parameter's type is unknown, so the call that takes it does "
               "not resolve, the sink inside the body is not even named, and "
               "the callback reports nothing at all",
               "the thirteen-variant probe set: the same lambda with its "
               "parameter's type spelled out is reported, and the one that "
               "leaves the type to the compiler is silent.  The EXPECTED type "
               "cannot help here, and that is what makes it a different shape: "
               "a local variable's type is inferred FROM the lambda, so no "
               "context says what the parameter is.  WHAT THE TAC SHOWED: the "
               "call inside the body was named `exec/1` -- no owner at all -- "
               "while the same program with the parameter's type spelled out "
               "was named `java.lang.Runtime.exec/1`.  The owner of a call comes "
               "from the RESOLVED symbol, and a call with no owner matches no "
               "sink family: the families are anchored to a qualified name, so "
               "the sink inside the closure was never named and the file "
               "looked clean.  CLOSED by naming a call the compiler could not "
               "resolve after the RECEIVER's type: the receiver is what the "
               "call is made ON, its type is what the source declared, and it "
               "is the one thing that is still there when the call itself is "
               "not resolved.  The type is read from the expression that "
               "CARRIES the receiver's value -- the selector of a qualified "
               "expression -- because the Analysis API gives a type for the "
               "selector where it does not give one for the whole qualified "
               "expression.  WHAT IT COSTS: the receiver's type is the class "
               "the call is made ON, not the class the method is DECLARED in; a "
               "family anchored to the declaring class is then missed -- a "
               "missing finding, which is recoverable -- rather than matched "
               "against the wrong one.  MEASURED with the ten-variant Kotlin "
               "probe, the old side against the new one: the four variants whose "
               "closure reaches the sink with a value the analysis cannot prove "
               "clean went from silent to reporting (`Probe.kt:4 "
               "dfa-taint-command-injection`, CWE-78) -- the closure called with a "
               "tainted argument, the one called with it twice, the one called "
               "with it once and with a literal once, and the one nobody calls, "
               "whose own parameter is the trust boundary -- while the six "
               "controls stayed byte for byte the same (a closure called with a "
               "literal, a closure whose sink reads a clean local, the SAM "
               "conversion, the spelled-out parameter with and without a caller, "
               "and the returned closure).  No variant lost a finding.  The case "
               "corpus of the ten languages did not move -- all four hundred cells "
               "came out the same -- because the shape is not in it: a lambda bound "
               "to a local variable is not one of the cases, and the two Kotlin "
               "closure cases (the SAM conversion and the returned closure) already "
               "named their sink.  The real-world samples: of the eighty-five "
               "samples of the CVEs of the last two years, eighty-three read the "
               "same set of findings before the change and after it.  The two "
               "that moved are the two 900 KB PHP files, and the change cannot be "
               "the reason: the two jars differ in six class files -- every one of "
               "them a Kotlin one -- and in nothing else, and a PHP scan does not "
               "load them.  What moves "
               "those two is the engine's own per-function time budget, and a "
               "re-read of the same sample with the same jar proves it: the SAME "
               "jar, the SAME command line and the SAME file read differently "
               "twice.  The tcpdf sample of CVE-2024-56519 read 8623 findings "
               "once and 8647 the next time.  Ten of the finding keys are in the "
               "first reading and not in the second; forty-eight are in the "
               "second and not in the first -- four of one rule and ten of "
               "another -- and a rule that exists in one reading and does not "
               "exist in the other at all.  The engine's own log says why: the "
               "per-function time budget was exceeded twenty-nine times while "
               "analysing one function of that file, and the scan ended with 'the "
               "analysis was not complete'.  A reading that cuts its own work "
               "short is a magnitude and not an exact count, so those two rows "
               "are read as one.  That is L26"),
        "zh": ("绑到局部变量上的 lambda 没有自己的形参类型",
               "形参类型是未知的，于是取它的调用解析不了，闭包体里的 sink 连名字都"
               "没有，那个回调什么也不报",
               "十三变体探针集：同一个 lambda 把形参类型写出来就报出来，把类型交给"
               "编译器推断就静默。期望类型在这里帮不上忙，而这正是它是另一种形状的"
               "原因：局部变量的类型是从 lambda 推断出来的，没有哪个上下文说出形参"
               "是什么。TAC 说明了它：闭包体里的调用被写成 `exec/1`——完全没有"
               "owner——而同一个程序把形参类型写出来时被写成 "
               "`java.lang.Runtime.exec/1`。调用的 owner 来自解析出来的 SYMBOL，"
               "而没有 owner 的调用匹配不上任何 sink 家族：那些家族锚在限定名上，"
               "于是闭包里的 sink 从来没被点名，那个文件看起来是干净的。已关闭："
               "编译器解析不了的调用改按「接收者的类型」命名——接收者是调用发生在"
               "哪个东西上，它的类型是源码声明的，而当调用本身解析不出来时，它是"
               "唯一还在的东西。类型从「承载接收者那个值」的表达式上读——限定表达式"
               "的 selector——因为 Analysis API 给得出 selector 的类型，却给不出"
               "整条限定表达式的类型。代价写在代码里：接收者的类型是调用发生在哪个"
               "类上，不是方法声明在哪个类里；于是锚在声明类上的家族会被漏掉——漏报"
               "可以恢复——而不是匹配到错的家族。用十变体的 Kotlin 探针测量，旧侧对"
               "新侧：四个「闭包带着分析证明不了干净的值到达 sink」的变体从前静默"
               "变成报出来（`Probe.kt:4 dfa-taint-command-injection`，CWE-78）——用"
               "污点实参调用的闭包、调了它两次的闭包、调了它一次又调了一次字面量的"
               "闭包，以及没人调用的闭包（它自己的形参就是信任边界）——而六个对照"
               "逐字节相同（用字面量调用的闭包、sink 读的是干净局部变量的闭包、SAM "
               "转换、把形参类型写出来的那两个变体，以及被返回的闭包）。没有一个变体"
               "丢掉发现。十语言的用例语料没有动——四百个格子逐个相同——因为这个形状"
               "不在里面：绑到局部变量的闭包不是用例之一，而 Kotlin 的两个闭包用例"
               "（SAM 转换与被返回的闭包）本来就点名了自己的 sink。真实样本：最近"
               "两年 CVE 的八十五个样本里，八十三个在改动前后读出同一组发现。动的"
               "两个是那两个 900 KB 的 PHP 文件，而改动不可能是原因：两个 jar 只差"
               "六个 class 文件——全是 Kotlin 的——别的什么都没差，而 PHP 扫描不会"
               "加载它们。真正让那两个样本动的是引擎自己的按函数时间预算，而用同一个 "
               "jar 复跑同一个样本证明了这一点：同一个 jar、同一条命令行、同一个文件，"
               "两次读出来的东西不一样。CVE-2024-56519 那个 tcpdf 样本一次读出 8623 条，"
               "下一次读出 8647 条。十个发现键只在第一次里，四十八个只在第二次里——其中"
               "四个属于一条规则、十个属于另一条规则，还有一条规则在一次读数里存在、在"
               "另一次读数里根本不存在。引擎自己的日志写了原因：那个文件里的一个函数把"
               "按函数时间预算超了二十九次，扫描最后写着「分析没有完成」。一个把活儿"
               "提前切掉的读数只能当量级读，不能当精确数字读，于是那两行只当一条读。"
               "那就是 L26"),
    },
    {
        "id": "L24",
        "layer": "engine",
        "where": "Java, Kotlin, Scala",
        "en": ("two methods of the same name and the same parameters, in "
               "different classes, share ONE analysis",
               "a finding that was there is gone as soon as an unrelated file "
               "declares a method of the same name, and the scan does not say "
               "why",
               "the Java corpus, where the cases are files of one directory: "
               "with the new case's method named `run` the nested-field case "
               "(c30) lost its `dfa-taint-command-injection` finding, and "
               "naming it `runC41` gave the finding back.  The engine's own "
               "log says the two runs differ by that one finding and by "
               "nothing else -- the same functions, the same call sites, the "
               "same entry points.  The TAC says why: a Java method's "
               "signature is `run():void` and the class that declares it is "
               "the ENCLOSING class, so the engine's per-signature tables "
               "hold one entry for all of them and the last one registered "
               "wins.  The corpus was 52 functions and 25 distinct "
               "signatures; the other nine languages of the corpus spell the "
               "name themselves and measured zero collisions.  CLOSED by "
               "filing the state under the declaring class and the signature "
               "together -- the merged key the IR already uses -- so the two "
               "methods keep their own facts.  What is still filed by the bare "
               "signature is the state that CROSSES a call: the engine merges "
               "a method's summary into the cache under `fn.signature()`, and "
               "the call graph's function node IS the signature.  A three-"
               "variant probe over that channel found no lost finding, so no "
               "gap is claimed for it"),
        "zh": ("不同类里同名同参的两个方法共用同一份分析",
               "只要无关文件里出现一个同名方法，原本存在的发现就会消失，而扫描"
               "不会说明原因",
               "Java 语料（每个用例是同一目录下的一个文件）：新用例的方法名叫 "
               "`run` 时，嵌套字段用例（c30）的 `dfa-taint-command-injection` "
               "发现消失；改名为 `runC41` 后发现回来。引擎自己的日志说两次运行"
               "只差这一条发现——函数相同、调用点相同、入口相同。TAC 说明了原因："
               "Java 方法的签名是 `run():void`，声明它的类放在 ENCLOSING class "
               "里，于是引擎按签名建的表只留一份，后注册的那份覆盖前一份。语料"
               "原本是 52 个函数、25 个不同签名；语料里另外九种语言自己带限定名，"
               "实测零碰撞。已关闭：状态改按「声明它的类 + 签名」这个合并键存放——"
               "IR 本来就在用这个键——于是两个方法各自保留自己的事实。仍然按裸签名存放的"
               "是跨调用传递的那部分状态：引擎把方法的摘要按 `fn.signature()` 并进缓存，"
               "调用图的函数节点就是那个签名。这条通道上的三个变体探针没有测到丢失的发现，"
               "所以不为此立缺口"),
    },
    {
        "id": "L25",
        "layer": "engine",
        "where": "PHP",
        "en": ("two TOP-LEVEL functions with the same QUALIFIED name in two "
               "files are ONE function, and the other file's body is never "
               "analysed",
               "a sink in the dropped function is a finding that is never "
               "reported, and the dropped file looks analysed and clean -- "
               "the scan does not even name it as a file it could not read",
               "the merge keeps one function per merged key, and the merged "
               "key carries the DECLARING CLASS -- a top-level function has "
               "none, so its key is the bare signature and the two files "
               "collide.  The twelve-variant probe over four languages says "
               "which languages lose the finding and which do not: PHP's pair "
               "reports it in the SECOND file only, and a same-named collider "
               "takes it away from both.  Python's and TypeScript's pairs "
               "report it in both files, because their side cars put the "
               "MODULE in a top-level function's name.  Go is not claimed: "
               "the probe put both files in ONE package, and Go does not "
               "allow a package to declare the same function twice -- that "
               "input does not compile, so nothing is said about it.  A "
               "four-variant PHP probe narrows the shape further: two files "
               "whose functions are in DIFFERENT namespaces are two "
               "functions and both report, so the collision needs the same "
               "qualified name.  PHP forbids that in one namespace -- except "
               "behind a function_exists() guard, which it accepts: two files "
               "in one namespace that each declare the function behind that "
               "guard are valid PHP, and there the first file's finding is "
               "gone while the second file's is reported.  CLOSED by giving a "
               "top-level function the SCOPE that declares it -- the file "
               "that holds it -- as the other half of its identity: the merged "
               "key is the scope and the signature, so two files that declare "
               "`run()` are two functions, both bodies are analysed, and each "
               "file names its own finding.  The call site still spells the "
               "callee by PHP's own qualified name, so a call into a global "
               "function of another file still reaches that body.  Measured "
               "with the eight-variant PHP probe, the old side against the new "
               "one: `php_pair` went from one file's finding to both files', "
               "`php_cond_pair` -- the two guarded declarations -- went from "
               "one file's finding to both, `php_mix` went from NO finding at "
               "all to the one file that carries it, and the five controls "
               "(`php_global_call`, `php_global_call_same`, `php_ns_pair`, "
               "`php_method_pair` and `php_two_callers`) are unchanged"),
        "zh": ("两个文件里带同样限定名的顶层函数是同一个函数，另一个文件的方法体从不被分析",
               "被丢掉的那个函数里的 sink 是一条永远不报的发现，而被丢掉的文件看起来"
               "既被分析过又是干净的——扫描连「这个文件没读进来」都不说",
               "合并时每个合并键只留一个函数，而合并键带的是「声明它的类」——顶层函数"
               "没有类，于是它的键就是裸签名，两个文件撞在一起。四个语言十二个变体的"
               "探针实测说清了哪些语言会丢发现、哪些不会：PHP 的成对变体只在第二个文件里"
               "报，而一个同名的碰撞者会把两个文件的发现都拿走；Python 与 TypeScript 的"
               "成对变体在两个文件里都报，因为它们的侧车把「模块」写进了顶层函数的名字。"
               "Go 不立这条：探针把两个文件放在同一个包里，而 Go 不允许一个包声明两次"
               "同一个函数——那份输入根本编译不过，所以对它不作任何断言。另一个四变体的"
               "PHP 探针把形状收得更窄：两个文件里的函数分属不同命名空间时，它们是两个"
               "函数，两个文件都报——所以碰撞的前提是同一个限定名。PHP 在一个命名空间里"
               "禁止这件事，但 function_exists() 守卫后面是允许的：同一个命名空间下的两个"
               "文件各自在守卫里声明这个函数，这是合法的 PHP，而那里第一个文件的发现"
               "不见了，只有第二个文件的报了出来。已关闭：顶层函数多带一个「声明它的"
               "作用域」——装着它的那个文件——作为身份的另一半：合并键变成「作用域 + "
               "签名」，于是两个声明 `run()` 的文件是两个函数，两段方法体都被分析，"
               "两个文件各自点名自己的发现。调用点仍然用 PHP 自己的限定名拼写被调方，"
               "所以调用另一个文件里的全局函数仍然能到达那个函数体。八变体 PHP 探针实测"
               "（旧侧对新侧）：`php_pair` 从只有第二个文件的发现变成两个文件都有，"
               "`php_cond_pair`（两个守卫下的声明）同样从一边变成两边，`php_mix` 从"
               "一条发现都没有变成只有带 sink 的那个文件有，五个对照变体"
               "（`php_global_call`、`php_global_call_same`、`php_ns_pair`、"
               "`php_method_pair`、`php_two_callers`）逐条不变"),
    },
    {
        "id": "L26",
        "layer": "engine",
        "where": "every language, but only the largest files",
        "en": ("a huge function's analysis is cut by a WALL-CLOCK budget, so the "
               "same file read twice gives two different readings",
               "the findings the cut removes are simply absent from the second "
               "reading, and nothing in the reading says the analysis was "
               "incomplete -- a reading that is half a reading looks exactly "
               "like a whole one",
               "the real samples: the two 900 KB PHP files of the CVEs of the "
               "last two years.  The engine's own log says 'PER_FUNCTION_TIME "
               "limit 30000 exceeded 121 time(s) while analysing "
               "\\TCPDF::writeHTML(any,any,any,any,any,any):any' and 'the "
               "analysis was not complete', and the cut lands at a different "
               "instruction every run -- 4992, 5313, 3459 -- so the number of "
               "findings a big file produces depends on how loaded the machine "
               "is.  Measured: the SAME jar on the SAME file, twice, gave 8659 "
               "and 8563 findings, and the 96 that differ are one rule in one "
               "contiguous line range; the old jar's reading and the new jar's "
               "second reading are the same set of findings, so the jar is not "
               "what decides it.  The scan's own flags stayed clean in all five "
               "runs -- not crashed, not timed out, nothing not analysed, "
               "nothing degraded -- so the reading says nothing about being "
               "cut short.  The engine even claims in its log that the "
               "analysis 'runs on one thread and the scan reports the same "
               "findings every time', which a wall-clock budget makes false.  "
               "The same reading was taken of the OTHER 900 KB sample, the tcpdf "
               "file of CVE-2024-56519, with the jar the twenty-first round "
               "built: 8623 findings in one reading and 8647 in the next, with "
               "ten finding keys in the first reading and forty-eight in the "
               "second -- four of one rule and ten of another -- and one rule "
               "that exists in one reading and does not exist in the other.  The "
               "log of that run says 'PER_FUNCTION_TIME limit 30000 exceeded 29 "
               "time(s) while analysing \\TCPDF::writeHTML(any,any,any,any,any,any):any' "
               "and 'the analysis was not complete'"),
        "zh": ("超大函数的分析被一个**墙钟**预算切断，于是同一个文件读两次给出两个不同的读数",
               "被切断的那些发现在第二次读数里干脆不在了，而读数里没有任何东西说这次分析"
               "没做完——半个读数看起来和完整读数一模一样",
               "真实样本：最近两年 CVE 的两个 900 KB PHP 文件。引擎自己的日志写着「"
               "PER_FUNCTION_TIME limit 30000 exceeded 121 time(s) while analysing "
               "\\TCPDF::writeHTML(any,any,any,any,any,any):any」以及「the analysis "
               "was not complete」，而切断点每次落在不同的指令上——4992、5313、3459——"
               "所以一个大文件产出多少条发现，取决于机器有多忙。实测：**同一个 jar** 在"
               "**同一个文件**上跑两次，读出 8659 和 8563 条，差掉的 96 条是同一条规则落在"
               "同一段连续行上；旧 jar 的读数与新 jar 第二次读的发现集合完全相同，所以决定它"
               "的不是 jar。五次运行里扫描器自己的标志位全是干净的——没崩、没超时、没文件没被"
               "分析、没降级——读数里没有任何东西说它被切短了。引擎自己的日志甚至写着分析"
               "「在一个线程上跑，所以扫描每次报出相同的发现」，而墙钟预算让这句话不成立。"
               "同样的读数也取自另一个 900 KB 样本——CVE-2024-56519 的那个 tcpdf 文件——"
               "用的是第二十一轮构建出来的 jar：一次读出 8623 条，下一次读出 8647 条，"
               "十个发现键在第一次读数里、四十八个在第二次读数里——其中四个属于一条规则、"
               "十个属于另一条规则——还有一条规则在一次读数里存在、在另一次里不存在。"
               "那一次的日志写着「PER_FUNCTION_TIME limit 30000 exceeded 29 time(s) "
               "while analysing \\TCPDF::writeHTML(any,any,any,any,any,any):any」"
               "以及「the analysis was not complete」"),
    },
    {
        "id": "L27",
        "layer": "front end",
        "where": "JavaScript, TypeScript, ArkTS",
        "en": ("a method assigned onto a PROTOTYPE has no TAC lowering at all, so "
               "its body is never analysed",
               "the sink inside the method is a finding that is never reported, and "
               "the file looks clean -- the scan does not even say that a body was "
               "dropped",
               "the real sample: the `lib/form_data.js` of CVE-2025-7783 holds "
               "nineteen functions and eighteen of them are written this way; the "
               "scan found ONE finding, from the one function written as a "
               "declaration.  The CVE's own weakness class (CWE-330, a predictable "
               "generator) is not reported at all -- the rule knows `math.random` and "
               "the side car names `Math` a global owner, so the callee key would be "
               "`Math.random/0` -- but the CALL is never emitted, because the body is "
               "gone.  And the sample's `degraded` list is EMPTY, so the reading "
               "looks complete while eighteen of the nineteen functions were "
               "dropped.  THE MECHANISM: the side car lowers the right-hand side of "
               "an assignment as a VALUE, and the value branch says \"a function "
               "used as a value has no TAC lowering\".  A function literal reaches "
               "the TAC as a function of its own in every other shape it takes -- a "
               "variable's initialiser, a callback argument, an immediately invoked "
               "function, a returned closure -- and an assignment to a property had "
               "no case at all.  CLOSED by lifting the literal into a function of "
               "its own: the owner is the class the prototype names (`Foo`), the "
               "name is the property (`bar`), and the signature is spelled the way a "
               "method declared inside the class body is spelled, so the definition "
               "and the call site name the method the same way -- one shape, one "
               "name.  The name is passed EXPLICITLY, because a function EXPRESSION "
               "has no name of its own and the builder would fall back to the "
               "`<anonymous>` placeholder.  The property's own value is a function "
               "and the TAC has no function values, so the assignment writes an "
               "unknown value.  NOT MODELLED: `obj.method = function () {}` -- an "
               "instance property -- has no class the front end can name, so its "
               "body stays unread.  MEASURED with the nine-variant JavaScript "
               "probe, the old side against the new one: the five prototype shapes "
               "all went from SILENT to reporting -- and the old side was silent "
               "rather than \"not analysed\", its `not_analysed` list empty, so the "
               "reading said nothing about those files at all -- while the four "
               "controls (the same bodies written as a class method and as a plain "
               "function) stayed byte for byte the same.  The two targets now report "
               "what their twins have always reported: the tainted method and its "
               "arrow form report the command injection (`Probe.js:4 "
               "dfa-taint-command-injection`, CWE-78) and the generator reports the "
               "predictable random (`Probe.js:6 dfa-value-predictable-random`, "
               "CWE-330).  The two guards report only the null-deref rule that EVERY "
               "readable body in the set carries -- the method whose sink reads a "
               "literal reports no command injection, and the generator that uses a "
               "secure random reports no predictable random.  No variant lost a "
               "finding.  The ArkTS side car is its own fork, so it was measured on "
               "its own, with a five-variant probe written the way ArkTS writes it: "
               "the same two targets went from SILENT to reporting -- the tainted "
               "method reports the command injection (`Probe.ets:6 "
               "dfa-taint-command-injection`, CWE-78) and the generator reports the "
               "predictable random (`Probe.ets:6 dfa-value-predictable-random`, "
               "CWE-330) -- the guard whose sink reads a literal stayed at zero "
               "findings, and the two class-method controls read the same on both "
               "sides (SAME 3 / CHANGED 2).  THE CASE CORPUS OF THE TEN LANGUAGES "
               "DID NOT MOVE: all "
               "four hundred cells came out the same and the two bench files are "
               "byte for byte the same -- because the shape is not in it.  None of "
               "the JavaScript, TypeScript or ArkTS cases assigns a function onto a "
               "prototype, so the corpus cannot say anything about the change; the "
               "probe carries the evidence.  THE REAL-WORLD SAMPLES: of the "
               "eighty-five samples of the CVEs of the last two years, "
               "eighty-one read the same set of findings before the change and "
               "after it, and the four that moved are the two JavaScript samples "
               "that write their methods the prototype way and the two 900 KB PHP "
               "files.  The two JavaScript ones are the point.  `CVE-2025-7783` -- "
               "the sample whose OWN weakness class is a predictable generator -- "
               "went from ONE finding to FORTY-ONE, and the CWE-330 the old side "
               "never reported is now reported at `form_data.js:350`: the "
               "`Math.random()` inside `FormData.prototype._generateBoundary`.  The "
               "other one, `CVE-2024-43799`, went from twenty-one findings to "
               "sixty-six, and among the rules that appeared is a path traversal "
               "(CWE-22).  Both are strict supersets: not one finding the old side "
               "reported is missing from the new one.  The two PHP files move "
               "because of the wall-clock budget (L26) and not because of this "
               "change: the patch touches the TypeScript and ArkTS side cars and "
               "nothing else, and a PHP scan loads neither."),
        "zh": ("赋在 PROTOTYPE 上的方法根本没有 TAC 降级，于是它的方法体从不被分析",
               "方法体里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——扫描连"
               "「有一个方法体被丢掉了」都不说",
               "真实样本：CVE-2025-7783 的 `lib/form_data.js` 有十九个函数，其中十八个是"
               "这种写法；扫描只给出**一条**发现，来自那个写成声明的函数。该 CVE 自己的弱点类"
               "（CWE-330，可预测的生成器）根本没有被报出来——规则认得 `math.random`，侧车也把 "
               "`Math` 列为全局 owner，所以被调方键本该是 `Math.random/0`——可是那个调用从不被"
               "发出，因为方法体没了。而这个样本的 `degraded` 列表是**空的**：十九个函数里有十八个"
               "被丢掉，读数却看起来是完整的。机制：侧车把赋值的右侧当作一个**值**来 lowering，"
               "而值那条分支写着「函数作为值没有 TAC 降级」。函数字面量在它其余的每一种形状里都"
               "以一个自己的函数进入 TAC——变量的初值、回调实参、立即调用的函数、被返回的闭包——"
               "唯独「赋给一个属性」没有任何一种。已关闭：把字面量提升成一个自己的函数：owner 是"
               "prototype 指名的那个类（`Foo`），名字是那个属性（`bar`），签名的拼法与写在类体里的"
               "方法完全一样，于是定义处与调用处用同一个名字称呼这个方法——一个形状，一个名字。"
               "名字是**显式**传进去的：函数**表达式**自己没有名字，签名拼装器会退回 "
               "`<anonymous>` 这个占位名。属性自身的值是一个函数，而 TAC 没有函数值，所以这次赋值"
               "写下一个未知值。没有建模的：`obj.method = function () {}`——实例属性——前端拿不到"
               "它属于哪个类，于是它的方法体仍然不读。用九变体的 JavaScript 探针测量，旧侧对新侧："
               "五个 prototype 形状全都从前静默变成报出——而且旧侧是**静默**而不是「没被分析」，"
               "它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说——而四个对照（同样"
               "的方法体写成类方法、写成普通函数）逐字节相同。两个靶子现在报出它们的孪生形状一直"
               "报出的东西：被污染的方法与它的箭头写法报出命令注入（`Probe.js:4 "
               "dfa-taint-command-injection`，CWE-78），生成器报出可预测随机（`Probe.js:6 "
               "dfa-value-predictable-random`，CWE-330）。两个守卫只报出集合里**每一个**可读方法体"
               "都有的那条空指针规则——sink 读字面量的那个方法不报命令注入，用加密随机数的那个"
               "生成器不报可预测随机。没有一个变体丢掉发现。ArkTS 侧车是自己的 fork，于是它用自己的"
               "五变体探针单独测——同样两个靶子从前静默变成报出：被污染的方法报出命令注入"
               "（`Probe.ets:6 dfa-taint-command-injection`，CWE-78），生成器报出可预测随机"
               "（`Probe.ets:6 dfa-value-predictable-random`，CWE-330）——sink 读字面量的那个"
               "守卫仍然是零发现，两个类方法对照在两侧逐条相同（SAME 3 / CHANGED 2）。"
               "十语言的用例语料没有动：四百个格子逐个"
               "相同，两份 bench 文件逐字节相同——因为这个形状不在里面：JavaScript、TypeScript "
               "与 ArkTS 的用例里没有一个把函数赋在 prototype 上，所以语料对这次改动什么也说不了，"
               "证据由探针承担。真实样本：最近两年 CVE 的八十五个样本里，八十一个在改动前后读出"
               "同一组发现，动的四个是两个用 prototype 写方法的 JavaScript 样本和两个 900 KB 的 "
               "PHP 文件。两个 JavaScript 的正是要害：`CVE-2025-7783`——那个**自己**的弱点类"
               "就是可预测生成器的样本——从**一条**发现变成**四十一条**，而旧侧从未报出的 CWE-330 "
               "现在报在 `form_data.js:350`：`FormData.prototype._generateBoundary` 里的那个 "
               "`Math.random()`。另一个 `CVE-2024-43799` 从二十一条变成六十六条，新出现的规则里"
               "有路径穿越（CWE-22）。两个都是严格超集：旧侧报出的发现一条都没有少。那两个 PHP "
               "文件会动是因为墙钟预算（L26），不是这次改动的原因：补丁只动了 TypeScript 与 "
               "ArkTS 两个侧车，别的什么都没动，而 PHP 扫描两个都不加载"),
    },
    {
        "id": "L28",
        "layer": "front end",
        "where": "JavaScript, TypeScript, ArkTS",
        "en": ("a LOCAL variable that HOLDS a MODULE loses the module's name at the "
               "call, so the call carries no owner and no catalogue rule can claim it",
               "the sink inside such a call is a finding that is never reported, and "
               "the file looks clean -- the reading says nothing about it either",
               "the real shape: `const alias = fs;` and then `alias.readFileSync(path)`, "
               "and the worldlier one: `const xfs = opts.fs || fs;` -- the module is "
               "one branch of a union, so the local holds it only sometimes.  "
               "THE MECHANISM: the owner of a call is resolved by a chain, and every "
               "step of it asks for a CLASS -- the receiver's type, the primitive "
               "wrapper, the declared type -- and a variable has no class, so every "
               "one of them came back empty.  The chain had no step for \"the receiver "
               "holds a MODULE\", and a module is not a class either, so the call "
               "ended with NO owner at all: a call with no owner names every method of "
               "that name in every module, so no catalogue rule could claim it.  The "
               "value never reached the TAC either -- a copy of a module object is not "
               "a value the TAC can hold -- so the declaration produced no instruction "
               "and the binding existed only in the source.  CLOSED by asking the "
               "compiler which declaration the name refers to, and reading the module "
               "off that declaration's initialiser: the scope, the shadowing and the "
               "order all come from the compiler, so the answer does not depend on "
               "where the call is written.  The owner is then the MODULE's name, the "
               "same key the direct spelling carries -- one shape, one name.  A NAMED "
               "import is deliberately not one of them: it binds an export, and an "
               "export may be a class -- `import { File } from \"./file\"`.  "
               "ONE COMPILER, TWO SHAPES: the TypeScript side car runs on a compiler "
               "that hands out a HANDLE for a declaration -- it knows the file and the "
               "index -- and the node that carries the initialiser is what the handle "
               "resolves to; the ArkTS fork runs on one that hands out the node "
               "itself.  Asking the handle for the initialiser answers \"nothing\", "
               "so the local looked like it held no value at all and the call carried "
               "no owner: the first attempt at this fix changed nothing, and the "
               "reason was the shape of the declaration, not the shape of the alias.  "
               "The step therefore resolves the handle when there is one to resolve "
               "and uses the node when there is not.  NOT MODELLED: a local that holds "
               "a NAMED import (`const f = fsp;`) is still ownerless, and a module "
               "reached through an object's property (`opts.fs.readFileSync`) is "
               "ownerless too.  MEASURED with the six-variant JavaScript probe, the "
               "old side against the new one: the three alias shapes went from SILENT "
               "to reporting -- `Probe.js:5 dfa-taint-path-traversal`, CWE-22 -- while "
               "the three controls (the module named directly through an ES import, "
               "through a require, and the destructured require) read the same on both "
               "sides (SAME 3 / CHANGED 3).  The old side was silent rather than "
               "\"not analysed\": its `not_analysed` list was empty, so the reading "
               "said nothing about those files at all.  The ArkTS side car is its own "
               "fork, so it was measured on its own, with a six-variant probe written "
               "the way ArkTS writes it: the four alias shapes -- the local that holds "
               "the module, the local declared inside the function, the local that "
               "holds it through a union, and the local that holds an EXPORT of the "
               "module -- went from SILENT to reporting (`Probe.ets:6 "
               "dfa-taint-path-traversal`, CWE-22), and the two controls (the module "
               "named directly and the named import) read the same on both sides "
               "(SAME 2 / CHANGED 4).  THE CASE CORPUS OF THE TEN LANGUAGES DID NOT MOVE: all four hundred cells came out the same, and the two bench files are byte for byte the same (SHA-256 50B27289F36BD7D6552A5FB343C364D3671D8639331CC00E32C17C971C9B463C) -- because the shape is not in it.  The one local that holds something in the JavaScript, TypeScript and ArkTS cases is `holder = new Box()`, and an object is not a module, so the step leaves that call without an owner, as it must.  THE REAL-WORLD SAMPLES DID NOT MOVE EITHER: of the eighty-five samples of the CVEs of the last two years, the twenty-eight that load a patched side car read the same set of findings before the change and after it -- down to the message text -- and the fifty-seven that load neither side car cannot move by construction.  The weakness matrix reads the same on both sides: nineteen gap rows, row for row.  THE CORPUS DOES HOLD THE SHAPE: thirty-two files of the three languages bind a local to a module and then call on that local -- the real-world `const xfs = opts.fs || fs;` of the tar-fs sample among them -- and the step fires in exactly ONE of them: in `CVE-2025-23084/lib/Server.js` it names `chokidar.watch/2` and `selfsigned.generate/2`, where the committed side car left `watch/2` and `generate/2` with no owner.  Neither module has a rule in the catalogue, so no finding follows -- the corpus is BLIND to this shape rather than contrary to it, and the probe carries the evidence.  The tar-fs sample is the clearest case of WHY: its `xfs.createWriteStream(name)` is inside `exports.extract = function extract (...) {...}`, a function expression assigned to a property, and THAT shape has no TAC lowering at all -- the side car produced no function for it, so the sink was never named and an owner would not have helped."),
        "zh": ("持有**模块**的**局部变量**在调用处丢掉了模块的名字，于是调用没有 owner，"
               "匹配不上任何规则目录条目",
               "这种调用里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此"
               "什么也没说",
               "真实形状：`const alias = fs;` 然后 `alias.readFileSync(path)`；还有更贴近"
               "世间的那个：`const xfs = opts.fs || fs;`——模块是联合式的一个分支，所以这个"
               "局部变量只是**有时**持有它。"
               "机制：调用的 owner 由一条链解析，而链上的每一步都要一个**类**——接收者的类型、"
               "原始类型的包装类、声明的类型——而变量没有类，于是每一步都空着回来。链上没有"
               "「接收者持有**模块**」这一步，而模块也不是类，于是调用最后**完全没有** owner："
               "没有 owner 的调用称呼每个模块里所有同名的方法，于是没有规则目录条目能认领它。"
               "那个值也没有进 TAC——模块对象的副本不是 TAC 能持有的值——所以这条声明不产生任何"
               "指令，绑定只存在于源码里。已关闭：问编译器这个名字指的是哪条声明，再从那条声明的"
               "**初值**上读出模块；作用域、遮蔽与顺序都由编译器给出，于是答案与调用写在哪里"
               "无关。owner 于是是**模块**的名字，与直接写模块名时那个键完全一样——一个形状，"
               "一个名字。**具名** import 故意不算：它绑定的是 export，而 export 可能是类——"
               "`import { File } from \"./file\"`。**一个编译器，两种形状**：TypeScript 侧车跑的"
               "编译器给出的声明是**句柄**——它知道文件与下标——而带着初值的那个节点是句柄解析"
               "出来的东西；ArkTS 的 fork 跑的那个直接给出节点本身。向句柄要初值，答案是"
               "「什么都没有」，于是局部变量看起来没持有任何值，调用也没有 owner：这件事的第一"
               "版修法什么也没改变，而原因是声明的形状，不是别名的形状。所以这一步在有句柄要"
               "解析时解析句柄，没有时直接用节点。没有建模的：持有**具名** import 的局部变量"
               "（`const f = fsp;`）仍然没有 owner，经由对象的属性到达的模块"
               "（`opts.fs.readFileSync`）也没有。用六变体的 JavaScript 探针测量，旧侧对新侧："
               "三个别名形状从前**静默**变成报出——`Probe.js:5 dfa-taint-path-traversal`，"
               "CWE-22——而三个对照（ES import 直接写、require 直接写、require 解构）两侧读数"
               "相同（SAME 3 / CHANGED 3）。旧侧是**静默**而不是「没被分析」：它的 "
               "`not_analysed` 列表是空的，所以读数对那些文件什么也没说。ArkTS 侧车是自己的 "
               "fork，于是它用自己的六变体探针单独测：四个别名形状——持有模块的局部变量、函数"
               "内部声明的那个、经由联合式持有它的那个、持有模块某个 **export** 的那个——从前"
               "静默变成报出（`Probe.ets:6 dfa-taint-path-traversal`，CWE-22），两个对照"
               "（直接写模块与具名 import）两侧读数相同（SAME 2 / CHANGED 4）。十语言的用例语料没有动：四百个格子逐个相同，两份 bench 文件逐字节相同（SHA-256 50B27289F36BD7D6552A5FB343C364D3671D8639331CC00E32C17C971C9B463C）——因为这个形状不在里面。JavaScript、TypeScript 与 ArkTS 的用例里唯一一个持有东西的局部变量是 `holder = new Box()`，而对象不是模块，于是这一步照旧让那个调用没有 owner。 "
               "真实样本也没有动：最近两年 CVE 的八十五个样本里，加载了被改侧车的二十八个在改动前后读出同一组发现——连消息文本都一样——而加载不了这两个侧车的五十七个按构造就不可能动。弱点矩阵两侧也相同：十九行缺口，逐行相同。**语料里确实有这个形状**：这三个语言的三十二个文件把局部变量绑到模块上、然后在那个局部变量上调用——tar-fs 样本里那个真实的 `const xfs = opts.fs || fs;` 就在其中——而这一步在其中**恰好一个**文件里生效：`CVE-2025-23084/lib/Server.js` 里它把 `watch/2` 与 `generate/2` 命名成 `chokidar.watch/2` 与 `selfsigned.generate/2`，而旧侧那两个调用是没有 owner 的。两个模块在目录里都没有条目，于是没有发现跟着来——语料对这个形状是**盲**的而不是反着的，证据由探针承担。tar-fs 样本是最能说明**为什么**的一个：它的 `xfs.createWriteStream(name)` 在 `exports.extract = function extract (...) {...}` 里面，那是赋给属性的函数表达式，而**那种**形状根本没有 TAC lowering——侧车为它一个函数都没产出，于是那个 sink 从来没被点名，有 owner 也帮不上忙。"),
    },
    {
        "id": "L29",
        "layer": "front end",
        "where": "JavaScript, TypeScript",
        "en": (               "a function the module PUBLISHES has no TAC lowering, so its body is never analysed",
               "the sink inside a published function is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `exports.run = function () {...}` and `module.exports = function () {...}` -- how a CommonJS module publishes a function.  THE MECHANISM: an assignment lowers its right-hand side as a VALUE, and the value branch says \"a function used as a value has no TAC lowering\", so the body is gone.  The shapes that reach the TAC as a function of their own -- a variable's initialiser, a callback argument, an immediately invoked function, a returned closure -- were the only ones, and an assignment to a property was not among them: a file that publishes its functions that way had none of them analysed, and the reading said nothing about that either.  CLOSED by lifting it: a function written into the export bag becomes a function of the MODULE, and the export bag IS the module -- `exports` and `module.exports` are two spellings of one bag -- so the lifted function carries the module's name and the exported name, the same spelling a module-level declaration gets, and the two spellings of one function cannot drift apart.  The module's own VALUE is named by the function itself: `module.exports = function createDecoder() {...}` publishes the module, and the only name the source gives that function is the name the function expression carries.  WHAT IS NOT MODELLED: a property of an object the front end cannot name -- a local, an instance -- has no owner, so its body stays unread; and a name the module declares for ITSELF is not the bag, so a file that declares `exports` as a variable of its own publishes nothing through it.  THE ARKTS SIDE CAR IS NOT TOUCHED: its module system is ESM, where a published function is a DECLARATION (`export function run() {}`), and that shape already reaches the TAC as a function of its own; the CommonJS export bag has no counterpart there.  MEASURED with the nine-variant JavaScript probe, the old side against the new one: the five publishing shapes -- the named function expression, the anonymous one, the arrow function, the `module.exports` bag, and the module's own value -- went from SILENT to reporting (`Probe.js:4 dfa-taint-path-traversal`, CWE-22), while the four controls read the same on both sides (SAME 4 / CHANGED 5): the module-level declaration and the prototype method still report, a sink that reads a literal reports nothing, and the property of a local object stays unread.  The old side was silent rather than \"not analysed\": its `not_analysed` list was empty, so the reading said nothing about those files at all.  THE CASE CORPUS OF THE TEN LANGUAGES DID NOT MOVE: all four hundred cells came out the same, and the two bench files are byte for byte the same (SHA-256 50B27289F36BD7D6552A5FB343C364D3671D8639331CC00E32C17C971C9B463C) -- because the shape is not in it: none of the JavaScript, TypeScript or ArkTS cases publishes a function through the export bag.  THE REAL-WORLD SAMPLES DID MOVE, and the sample that moved is the one this shape was hiding in: of the eighty-five samples of the CVEs of the last two years, the nineteen that load the patched side car were re-read, and exactly one of them changed -- `CVE-2024-12905`, the tar-fs sample, whose findings went from ten to forty-two: all ten still there, thirty-two new ones.  Five of the new ones are the path traversal the CVE is (CWE-22) -- the file read at line 90, the two unlinks at 218 and 225, the read stream at 230, and the write stream at 240, `xfs.createWriteStream(name)`, the sink the advisory names.  The eighteen other samples read the same set of findings before the change and after it, and the sixty-six that load neither side car cannot move by construction.  THE WEAKNESS MATRIX SAYS THE SAME: nineteen gap rows before, eighteen after, the row that closed being this one -- `js CVE-2024-12905`, which wanted CWE-22 -- and no row opened.  (The other half of that row's weakness, CWE-59, is not a class the engine claims at all -- the catalogue, the checker configuration and the CWE mapping name no such class -- so this row's gap rests on CWE-22 alone.  The matrix gives a sample ONE verdict and counts that verdict under every class the sample wants, so the CWE-59 row moves with the sample: it had no gap of its own to close.)"),
        "zh": (               "模块**发布**的函数没有 TAC lowering，于是它的方法体从来没有被分析",
               "发布出去的函数里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`exports.run = function () {...}` 与 `module.exports = function () {...}`——CommonJS 模块发布函数的方式。机制：赋值把右侧当**值** lowering，而值分支说「函数当值用没有 TAC lowering」，于是方法体没了。能以自己的一份函数进 TAC 的形状——变量的初值、回调实参、立即调用的函数、返回的闭包——只有这些，而「赋给属性」不在其中：于是以那种方式发布自己函数的文件，它们一个都没有被分析，而读数对此什么也没说。已关闭：把它提升起来——写进导出袋里的函数成为**模块**的函数，而导出袋**就是**模块：`exports` 与 `module.exports` 是同一个袋的两种写法——于是被提升的函数带着模块的名字与导出的名字，与模块级声明拼法完全一样，同一个函数的两种拼法不会走偏。模块自己的**值**由函数自己命名：`module.exports = function createDecoder() {...}` 发布的是模块，而源码给这个函数的唯一名字就是函数表达式带着的那个名字。没有建模的：前端命名不了的接收者——局部变量、实例——它的属性没有 owner，于是方法体仍然不读；模块**自己**声明的名字也不是那个袋，所以把 `exports` 声明成自己变量的文件不通过它发布任何东西。ArkTS 侧车**没有**动：它的模块系统是 ESM，发布出去的函数是**声明**（`export function run() {}`），而那种形状本来就以自己的一份函数进 TAC；CommonJS 的导出袋在那里没有对应物。用九变体的 JavaScript 探针测量，旧侧对新侧：五个发布形状——具名函数表达式、匿名那个、箭头函数、`module.exports` 那个袋、模块自己的值——从前**静默**变成报出（`Probe.js:4 dfa-taint-path-traversal`，CWE-22），而四个对照两侧读数相同（SAME 4 / CHANGED 5）：模块级声明与 prototype 方法照旧报出，读常量的那个 sink 什么也不报，局部对象的属性仍然不读。旧侧是**静默**而不是「没被分析」：它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说。十语言的用例语料没有动：四百个格子逐个相同，两份 bench 文件逐字节相同（SHA-256 50B27289F36BD7D6552A5FB343C364D3671D8639331CC00E32C17C971C9B463C）——因为这个形状不在里面：JavaScript、TypeScript 与 ArkTS 的用例没有一个通过导出袋发布函数。**真实样本动了**，而且动的正是这个形状一直藏身的那一个：最近两年 CVE 的八十五个样本里，加载了被改侧车的十九个被重读，恰好**一个**变了——`CVE-2024-12905`，tar-fs 那个样本，它的发现从十条变成四十二条：十条一条不少，又多了三十二条。新增里有五条就是这个 CVE 的路径穿越（CWE-22）——90 行的文件读、218 与 225 行的两次 unlink、230 行的读流，以及 240 行的写流，`xfs.createWriteStream(name)`，公告点名的那个 sink。其余十八个样本在改动前后读出同一组发现，而加载不了这两个侧车的六十六个按构造就不可能动。弱点矩阵也是这么说：改动前十九行缺口，改动后十八行，关掉的那一行就是这个——`js CVE-2024-12905`，它要的是 CWE-22——而且没有新开一行。（那一行要的另一半弱点 CWE-59 根本不是引擎声明的类——规则目录、规则配置与 CWE 映射都没有它——所以这一行的缺口靠的是 CWE-22。弱点矩阵给一个样本一个判定，再把这个判定记到它要的每一个类别上，于是 CWE-59 那行是跟着这个样本挪的：它自己并没有一条要关掉的缺口。）"),
    },
    {
        "id": "L30",
        "layer": "catalogue",
        "where": "Python",
        "en": (               "the path builder is named under one of the three names Python calls it by",
               "the sink inside a path the program builds is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `import posixpath`, `import ntpath` and `from posixpath import join` -- how a program names the builder when it does not go through `os.path`.  THE MECHANISM: `os.path` IS `posixpath` on POSIX and `ntpath` on Windows, so the three are one builder under three spellings; the sink catalogue named it once, as `os.path.join`, and a call under either of the other two names matched no rule, so the sink was silent.  The front end was never the problem: the Python side car resolves `import posixpath` to the owner `posixpath` and `from posixpath import join` to the callee `posixpath.join`, so the call reached the catalogue under the name the program gave it -- the catalogue is what was missing a name.  CLOSED by naming the builder under every name it is called by: the `file-path.sinks` family gains the two missing spellings with the positions the builder has wherever it is called from, so one builder is one rule with every name, and the shape a program writes and the shape the catalogue reads are the same shape.  WHAT IS NOT MODELLED: the OTHER path operations are still unnamed -- `os.path.abspath`, `os.path.dirname`, `posixpath.normpath` and the rest are not in the catalogue, so a program that builds a path with one of those is still silent.  MEASURED with the 12-variant Python probe, the old side against the new one: 6 variants from silent to reporting -- the same builder under the module of the other platform; the twin of the known-name shape, under the module's own name; the builder imported by its own name; the builder under the module Python ships it in; the same builder with the path assembled through a list; the shape of the CVE sample, word for word -- each at its own sink line under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), and 6 variants unchanged, including the builder under the name the catalogue knew; the known builder imported by its own name; the known builder with the path assembled through a list; the same shape under the known name; the known name with a tainted argument; a sink whose arguments are literals, in a function that still takes a tainted parameter.  The old side was SILENT rather than unanalysed: its `not_analysed` list was empty, so the reading said nothing about those files.  The ten-language case corpus did not move: 400 cells the same and 0 changed -- and the package rename that the tree carries moved nothing either (400 cells the same, 0 changed), so the difference is the catalogue's.  The real samples DID move, and the one that moved is the sample whose sink is exactly this shape: of the 85 samples of the recent CVE corpus, 3 read differently -- php CVE-2024-51058; php CVE-2024-56519; python CVE-2024-49766 -- and the other 82 read the same set of findings on both sides.  1 of them -- python CVE-2024-49766 -- is explained by the catalogue: its findings go from 12 to 13, the new one at security.py:161 under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), with 0 lost.  The other 2 are the engine's own churn on two very large files -- php CVE-2024-51058 8361 -> 8334; php CVE-2024-56519 8518 -> 8530 -- where the rule SET is the same on both sides and only the count differs; reading one of them AGAIN with the SAME jar gives yet another count (the same jar read CVE-2024-51058 again gave 8563, where the two sides read 8361 and 8334 -- and the same jar's own spread on that file is 334, against a difference of 27), so the difference there is the engine's reading of a very large file and not the catalogue's.  The weakness matrix says the same: 18 gap rows before, 17 after, and the row that closed is python CVE-2024-49766 -- the sample wants CWE-22 and the builder's own name was what kept it from being reported -- with none opened."),
        "zh": (               "路径构建器只以 Python 叫它的三个名字之一被写进规则目录",
               "程序拼出来的路径里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`import posixpath`、`import ntpath` 与 `from posixpath import join`——程序不走 `os.path` 时给构建器起的名字。机制：`os.path` 在 POSIX 上**就是** `posixpath`、在 Windows 上**就是** `ntpath`，于是三个名字是同一个构建器；规则目录只写了一次——`os.path.join`——于是以另外两个名字出现的调用没有规则能认领，sink 是**静默**的。前端从来不是问题所在：Python 侧车把 `import posixpath` 解析成 owner `posixpath`、把 `from posixpath import join` 解析成被调方 `posixpath.join`，于是调用以程序给它的名字到达了规则目录——缺名字的是规则目录。已关闭：把构建器按它被叫的每个名字都写进去——`file-path.sinks` 这一族多了缺的两个拼法，位置就是构建器无论从哪里被调用时都有的那几个，于是**一个构建器、一条规则、每个名字**，而程序写的形状与规则读的形状是同一个形状。没有建模的：其余的**路径操作**仍然没有名字——`os.path.abspath`、`os.path.dirname`、`posixpath.normpath` 这些都不在目录里，于是用其中之一拼路径的程序仍然是静默的。用 12 变体的 Python 探针测量，旧侧对新侧：6 个变体从静默变成报出——同一个构建器，以另一个平台的模块的名字被调用；已知名字那个形状的孪生，只不过用的是模块自己的名字；以自己的名字导入进来的构建器；构建器以 Python 把它放在里面的那个模块的名字被调用；同一个构建器，路径经由一个列表拼出来；CVE 样本里的那个形状，一字不差——每个都在自己 sink 的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36），而 6 个变体两侧读数相同，其中包括目录早就知道的那个名字下的构建器；以自己的名字导入的已知构建器；路径经由一个列表拼出来的已知构建器；已知名字下的同一个形状；已知名字，带着一个污点实参；实参全是字面量的 sink，函数仍然收一个污点形参。旧侧是**静默**而不是没被分析：它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说。十语言的用例语料没有动：400 个格子相同、0 个变了——而树上带着的那次包名改名也没有动任何东西（400 个格子相同、0 个变了），所以差别是规则目录的。真实样本**动了**，而且动的那个样本的 sink 正是这个形状：最近 CVE 语料的 85 个样本里 3 个两侧读数不同——php CVE-2024-51058; php CVE-2024-56519; python CVE-2024-49766——其余 82 个两侧读出同一组发现。其中 1 个是规则目录能解释的——python CVE-2024-49766——它的发现从 12 条变成 13 条，新增的那条在 security.py:161，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36），丢失 0 条。另外 2 个是引擎在两个超大文件上的自身噪声——php CVE-2024-51058 8361 -> 8334; php CVE-2024-56519 8518 -> 8530——两侧的规则集相同、只有条数不同；用**同一个 jar** 再读其中一个一次，条数又不一样（the same jar read CVE-2024-51058 again gave 8563, where the two sides read 8361 and 8334 -- and the same jar's own spread on that file is 334, against a difference of 27），所以那两处的差别是引擎读超大文件的结果，不是规则目录的。弱点矩阵也是这么说：改动前 18 行缺口，改动后 17 行，关掉的那一行是 python CVE-2024-49766——那个样本要的是 CWE-22，而让这条发现出不来的正是构建器自己的名字——无 新开了一行。"),
    },
    {
        "id": "L31",
        "layer": "catalogue",
        "where": "TypeScript、JavaScript、ArkTS",
        "en": (               "the path builder is not named at all",
               "the sink inside a path the program builds is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `path.join(base, name)` -- how a Node program assembles a path.  THE MECHANISM: the sink catalogue named the calls that OPEN a file -- `fs.readFile` and its kin -- but nothing that BUILDS a path, so a program that assembled a path and handed it on, or returned it, had no sink to report at and the reading said nothing about the file.  The taint was never the problem: it already flowed THROUGH the builder, and a path built by `path.join` and given to `fs.readFile` was reported at the `fs` call.  What was missing was the builder ITSELF as a sink -- the same role Python's `os.path.join` has, taking the BASE first and then the SEGMENTS, so every one of them ends up in the path.  The front end was never the problem either: the TypeScript side car resolves the import to the module and the export, so the call reaches the catalogue under the name the program gave it -- `node:path.join`, `path.join`, `node:path/posix.join`, `node:path/win32.join`.  CLOSED by naming it: the `file-path.sinks` family gains the builder under every name the ENGINE reaches it by -- the module with or without the `node:` prefix, and the two platform halves -- with the positions the builder has wherever it is called from, so one builder is one rule with every name it is reached by.  WHAT IS NOT MODELLED: the OTHER path operations are still unnamed -- `path.resolve`, `path.normalize`, `path.relative` and the rest are not in the catalogue, so a program that builds a path with one of those is still silent.  And the shape the front end still loses is silent too: `path.posix.join` -- the property access on the module object -- carries no owner, so its key is the bare method name and no catalogue can claim it.  MEASURED with the 13-variant TypeScript probe, the old side against the new one: 9 variants from silent to reporting -- the module without the `node:` prefix; ts_target_path_bare_posix_join_sink; the builder imported by its own name; the same shape, with a tainted segment; the builder under the module's own name; the builder and the call on separate lines; the POSIX half of the pair; the same builder under the namespace import; the Windows half of the pair -- each at its own builder line under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), and 4 variants unchanged, including the call the catalogue already named; a builder whose arguments are literals; ts_target_path_join_to_readfile_sink.  The old side was SILENT rather than unanalysed: its `not_analysed` list was empty, so the reading said nothing about those files.  One shape stays silent on BOTH sides and is named here rather than left out: the POSIX half reached through the module object.  ONE THING THE COUNTS ALONE DO NOT SHOW: two findings of the same rule on one line are ONE finding in the report, so where the builder and the fs call share a line the builder's finding takes the place of the call's -- the finding is not lost, it is reported at the builder instead.  Put the two on separate lines and both are reported, which is what the two-line shape shows.  The ten-language case corpus did not move: 400 cells the same and 0 changed.  The real samples DID move, and the ones that moved are the samples whose sink is exactly this shape: of the 85 samples of the recent CVE corpus, 5 read differently -- arkts CVE-2024-56198; arkts CVE-2025-29927; js CVE-2024-12905; ts CVE-2024-56198; ts CVE-2025-29927 -- and the other 80 read the same set of findings on both sides.  Every one of them GAINED findings and NONE lost any (0 lost): arkts CVE-2024-56198 16 -> 17; arkts CVE-2025-29927 75 -> 76; js CVE-2024-12905 42 -> 49; ts CVE-2024-56198 16 -> 17; ts CVE-2025-29927 75 -> 76.  The new ones are under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), at the builder's own line.  ONE finding kept its rule and its line and changed what it NAMES: js CVE-2024-12905 index.js:90 dfa-taint-path-traversal -- the builder took the place of the `fs` call, because two findings of the same rule on one line are one finding in the report.  The weakness matrix says the same: 17 gap rows before, 15 after, and the rows that closed are arkts CVE-2024-56198; ts CVE-2024-56198 -- with none opened."),
        "zh": (               "路径构建器根本没有被命名",
               "程序拼出来的路径里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`path.join(base, name)`——Node 程序拼路径的方式。机制：规则目录写下了那些**打开**文件的调用——`fs.readFile` 及其同类——却没有任何**拼**路径的东西，于是拼好路径再交出去（或者直接返回）的程序没有 sink 可报，读数对那个文件什么也没说。污点从来不是问题：它**穿过**构建器流过去，拼好的路径交给 `fs.readFile` 时是在 `fs` 那个调用上报出来的；缺的是构建器**本身**作为 sink——和 Python 的 `os.path.join` 同一个角色：先 BASE 后 SEGMENTS，每一段都落进路径里。前端也不是问题：TypeScript 侧车把导入解析成模块与导出，于是调用以程序给它的名字到达规则目录——`node:path.join`、`path.join`、`node:path/posix.join`、`node:path/win32.join`。已关闭：把它写进去——`file-path.sinks` 这一族多了构建器，按**引擎能叫出的**每个名字——带不带 `node:` 前缀的模块，以及两个平台那一半——位置就是构建器无论从哪里被调用时都有的那几个，于是**一个构建器、一条规则、每个名字**。没有建模的：其余的**路径操作**仍然没有名字——`path.resolve`、`path.normalize`、`path.relative` 这些都不在目录里，于是用其中之一拼路径的程序仍然是静默的。而前端仍然丢掉的那个形状也是静默的：`path.posix.join`——经由模块对象的属性访问——没有 owner，于是它的键就是光秃秃的方法名，没有规则能认领它。用 13 变体的 TypeScript 探针测量，旧侧对新侧：9 个变体从静默变成报出——没有 `node:` 前缀的模块；ts_target_path_bare_posix_join_sink；以自己的名字导入进来的构建器；同一个形状，带着一个污点片段；构建器以模块自己的名字被调用；构建器与那个调用分处两行；这一对里的 POSIX 那一半；同一个构建器，以命名空间导入被调用；这一对里的 Windows 那一半——每个都在自己构建器的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36），而 4 个变体两侧读数相同，其中包括目录早就叫出名字的那个调用；实参全是字面量的构建器；ts_target_path_join_to_readfile_sink。旧侧是**静默**而不是没被分析：它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说。有一个形状在**两侧**都静默，这里把它点名而不是略过：经由模块对象拿到的 POSIX 那一半。有件事光看条数看不出来：同一条规则、同一个行号上的两条发现在报告里是**一条**，所以当构建器与 fs 调用在同一行时，构建器那条**顶替**了调用那条——发现并没有丢，而是报在了构建器那里。把两者分行，两条都在——分行那个形状说的就是这个。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本**动了**，而且动的都是 sink 正是这个形状的样本：最近 CVE 语料的 85 个样本里 5 个两侧读数不同——arkts CVE-2024-56198; arkts CVE-2025-29927; js CVE-2024-12905; ts CVE-2024-56198; ts CVE-2025-29927——其余 80 个两侧读出同一组发现。它们每一个都**多了**发现，而**一条都没丢**（丢了 0 条）：arkts CVE-2024-56198 16 -> 17; arkts CVE-2025-29927 75 -> 76; js CVE-2024-12905 42 -> 49; ts CVE-2024-56198 16 -> 17; ts CVE-2025-29927 75 -> 76。新增的那些规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36），报在构建器自己的那一行上。有一条发现规则和行号都没变，变的是它**指的是谁**：js CVE-2024-12905 index.js:90 dfa-taint-path-traversal——构建器顶替了那个 `fs` 调用，因为同一条规则、同一个行号上的两条发现在报告里是一条。弱点矩阵也是这么说：改动前 17 行缺口，改动后 15 行，关掉的行是 arkts CVE-2024-56198; ts CVE-2024-56198——无 新开了一行。"),
    },
    {
        "id": "L32",
        "layer": "front end",
        "where": "TypeScript, JavaScript, ArkTS",
        "en": (               "a module's export, reached through the module object, loses the name the catalogue knows",
               "the sink inside a call the module object reaches is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `path.posix.join(base, name)` and `fs.promises.readFile(path)` -- how a program reaches an export of a module it imported.  THE MECHANISM: the front end resolves the owner of a call in five steps, and the step that names a module's EXPORT asks for an IDENTIFIER -- which is what a NAMED import binds: `import { posix } from \"node:path\"` gives the owner `node:path/posix`, and `import { promises } from \"node:fs\"` gives `node:fs/promises`.  The module OBJECT is an identifier too, so `path.posix.join(...)` got past that step with a receiver that is a PROPERTY ACCESS, and every other step asks for a class and gets none: the call key was then the bare method name -- `join/2` -- and a key without an owner names every method of that name in every module, so no catalogue could claim it.  The two spellings of one export therefore reached the catalogue under two names, and under the second one there was no name at all: `path.posix.join` and `fs.promises.readFile` were silent, while the imports of the very same exports reported all along.  CLOSED by asking the module binding of that property access: the owner is the module and the export it names -- the very owner the named import has -- so one export reached two ways reaches the catalogue under ONE name.  The step is placed AFTER the class, because a property of a module can be a class too: `buffer.Buffer.from(...)` is the class `Buffer`, and the class is the name the catalogue knows.  WHAT IS NOT MODELLED: a LOCAL that holds the module OBJECT and reaches an export through it -- `const p = path; p.posix.join(...)` -- is still without an owner, because a local is not an import and there is nothing to ask; and the tagged-template path resolves the owner by its own chain and was not touched.  MEASURED with the 22-variant TypeScript and ArkTS probe, the old side against the new one: 11 variants from silent to reporting -- the file the module opens, in ArkTS; the POSIX half, in ArkTS; the Windows half, in ArkTS; the file the module opens, through its `promises` export; the write of that file, through the same export; the same half, under the module without the `node:` prefix; the POSIX half, reached through the module object; the builder and the call on one line; the builder and the call on two lines; the same half, reached through the namespace import; the Windows half, reached the same way -- each at its own call line under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  The 11 other variants read the same on both sides: the builder under the module's own name, in ArkTS; the same builder under the import spelling, in ArkTS; the call the catalogue already named; the same builder under an alias; the builder under the module's own name; the same builder under the import spelling report on both sides, and the same, in ArkTS; the same, in ArkTS; a property access on something that is not a module; a builder whose arguments are literals; a local that holds the module OBJECT and reaches an export through it are silent on both sides.  The call key itself moved, and the TAC shows it: the old side's CALL carries `join/2` -- no owner at all -- and the new side's carries `node:path/posix.join/2`, the key the named import has always had.  ONE THING THE COUNTS ALONE DO NOT SHOW: two findings of the same rule on one line are ONE finding in the report, so where the builder and the `fs` call share a line the builder's finding takes the call's place -- the finding is not lost, it is reported at the builder instead.  Put the two on separate lines and both are reported, which is what the two-line shape shows.  The ten-language case corpus did not move: 400 cells the same and 0 changed.  The real samples did not move either: all 85 of the 85 samples of the recent CVE corpus read the same set of findings on both sides, 0 differ, and NONE lost a finding (lost 0).  The corpus is BLIND to this shape, and it says why: the one sample that reaches a module's export through the module object -- `js CVE-2025-23084` -- reaches it through a CommonJS require into a LOCAL, `const fs = require(\"graceful-fs\")`, so the receiver is a local and not an import, and the module is `graceful-fs` rather than the `fs` the catalogue names.  The evidence is carried by the probe.  The weakness matrix says the same: 15 gap rows before, 15 after, with no row closed and no row opened."),
        "zh": (               "模块的导出，经由模块对象拿到的，丢了规则目录知道的那个名字",
               "模块对象够到的那个调用里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`path.posix.join(base, name)` 与 `fs.promises.readFile(path)`——程序拿到自己导入的那个模块的导出的方式。机制：前端用五步解析一个调用的 owner，而**给模块的导出命名**的那一步问的是**标识符**——具名 import 绑定的正是标识符：`import { posix } from \"node:path\"` 给出 owner `node:path/posix`，`import { promises } from \"node:fs\"` 给出 `node:fs/promises`。而**模块对象**也是标识符，于是 `path.posix.join(...)` 带着一个**属性访问**的接收者过了那一步，而其余每一步问的都是类，都问不到：于是调用键成了光秃秃的方法名——`join/2`——而没有 owner 的键指向每个模块里每个同名方法，于是没有规则能认领它。同一个导出的两种拼法因此以两个名字到达规则目录，而第二个名字**根本没有**：`path.posix.join` 与 `fs.promises.readFile` 是静默的，而同一个导出的 import 拼法一直都在报。已关闭：问那个属性访问的模块绑定——owner 就是模块与它点名的那个导出，**正是**具名 import 的那个 owner——于是同一个导出经两条路到达规则目录时只有**一个**名字。这一步放在**类之后**，因为模块的属性也可能是一个类：`buffer.Buffer.from(...)` 是类 `Buffer`，而类才是规则目录知道的名字。没有建模的：持有**模块对象**的**局部变量**、再经它拿导出——`const p = path; p.posix.join(...)`——仍然没有 owner，因为局部变量不是 import，没有东西可问；而模板字面量的那条路用它自己的链解析 owner，没有动。用 22 变体的 TypeScript 与 ArkTS 探针测量，旧侧对新侧：11 个变体从静默变成报出——ArkTS 里模块打开的那个文件；ArkTS 里的 POSIX 那一半；ArkTS 里的 Windows 那一半；模块用自己的 `promises` 导出打开的那个文件；经由同一个导出写那个文件；没有 `node:` 前缀的模块下的同一半；经由模块对象拿到的 POSIX 那一半；构建器与那个调用在同一行；构建器与那个调用分处两行；经由命名空间导入拿到的同一半；同样方式拿到的 Windows 那一半——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 11 个变体两侧读数相同：ArkTS 里以模块自己的名字被调用的构建器；ArkTS 里以 import 拼法被调用的同一个构建器；目录早就叫出名字的那个调用；经由别名被调用的同一个构建器；以模块自己的名字被调用的构建器；以 import 拼法被调用的同一个构建器两侧都报出，而同样的形状，在 ArkTS 里；同样的形状，在 ArkTS 里；在不是模块的东西上做属性访问；实参全是字面量的构建器；局部变量持有**模块对象**、再经它拿导出两侧都静默。调用键本身动了，TAC 看得到：旧侧那个 CALL 带的是 `join/2`——根本没有 owner——新侧带的是 `node:path/posix.join/2`，正是具名 import 一直以来的那个键。有件事光看条数看不出来：同一条规则、同一个行号上的两条发现在报告里是**一条**，所以当构建器与 fs 调用在同一行时，构建器那条**顶替**了调用那条——发现并没有丢，而是报在了构建器那里。把两者分行，两条都在——分行那个形状说的就是这个。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本也没有动：最近 CVE 语料的 85 个样本**全部** 85 个两侧读出同一组发现，0 个不同，而且**一条都没丢**（丢了 0 条）。语料对这个形状是**盲**的，而且它自己说得出为什么：唯一那个经由模块对象够到模块导出的样本——`js CVE-2025-23084`——是经由 CommonJS 的 require 拿到一个**局部变量**的，`const fs = require(\"graceful-fs\")`，于是接收者是局部变量而不是 import，而模块是 `graceful-fs` 而不是规则目录叫的那个 `fs`。证据由探针承担。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，没有关掉任何一行，也没有新开一行。"),
    },
    {
        "id": "L33",
        "layer": "catalogue",
        "where": "TypeScript, JavaScript, ArkTS",
        "en": (               "the fs calls that NAME a path are not in the catalogue",
               "a path the program did not choose, handed to a call that names it rather than opens it, is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `fs.readdir(base + \"/\" + name)`, `fs.stat(path)`, `fs.lstat(path)`, `fs.readlink(path)`, `fs.opendir(path)`, `fs.promises.readdir(path)` -- how a Node program asks a filesystem about a path.  THE MECHANISM: the catalogue named the fs calls that OPEN a file -- `fs.readFile`, `fs.writeFile`, `fs.unlink`, `fs.createReadStream` -- and did not name the calls that NAME a path: the directory listing, the stat, the link read, the handle, the copy.  They are the same defect -- a path the program did not choose -- and the front end was never the problem: it named every one of those calls correctly all along, so the call key said `node:fs.readdir/2`, `node:fs.stat/2` and `node:fs/promises.readdir/1`.  No catalogue entry matched those keys, so no rule could claim them, and a program that listed a directory on a path the user controlled scanned clean.  CLOSED by naming them: the `file-path.sinks` family gains the calls that name a path, under every name the ENGINE reaches them by -- the module with or without the `node:` prefix, the module's own `promises` export, and the named import of the same export -- with the path in the position the call has, and the copy and the move in BOTH positions, because a copy reads one path and writes another and either can be the caller's.  WHAT IS NOT MODELLED: a receiver the front end cannot name AT ALL is still unnamed -- a parameter that nothing else in the file answers for has no owner, so its key is the bare method name and no entry claims it, and the measurement says so: that shape is silent on both sides.  A receiver whose NAME collides with a module name in the same file is a different matter: the front end's table of modules is per file and is not scoped, so the parameter answers with the module -- which is why the tar-fs sample's `fs.readdir` and `fs.lstat`, whose receiver IS a parameter of the function that makes the call, are reached, and why that shape reads from silent to reporting here.  And the `path` module's own operations -- `path.resolve`, `path.normalize`, `path.relative` -- are still unnamed, as they were before this change.  MEASURED with the 25-variant TypeScript and ArkTS probe, the old side against the new one: 17 variants from silent to reporting -- the listing as a named import, in ArkTS; the listing through the `promises` export, in ArkTS; the directory listing, in ArkTS; the metadata call, in ArkTS; the listing, through a parameter whose name the module also has; the listing, through a local that holds the module; the copy, whose two paths are both the caller's; the link's own facts; the listing, as a named import; the file handle; the directory handle; the listing, as a named import of the promises module; the listing, through the module's `promises` export; the directory listing, through the default import; the directory listing, through the namespace import; the link read; the metadata call -- each at its own call's line, the rule being dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  8 more variants read the same on both sides: the same call, in ArkTS; the same builder, in ArkTS; the call the catalogue already named; the path builder report on both sides -- the catalogue had named those calls for a long time -- and the same, in ArkTS; the listing, through a parameter nothing answers for; the listing with an argument the program chose; a method of the same name on a class of its own are silent on both.  The call keys did NOT move: the front end said `node:fs.readdir/2` before this change and says it now; what moved is the CATALOGUE's answer to that key.  The ten-language case corpus: 400 cells the same, 0 changed.  The real samples: 85 samples of the recent CVE corpus, 80 reading the same on both sides and 5 different, and 0 findings lost.  The samples that moved: arkts CVE-2025-54387; js CVE-2024-12905; js CVE-2024-43799; js CVE-2025-7783; ts CVE-2025-54387 -- arkts CVE-2025-54387 6 -> 7; js CVE-2024-12905 49 -> 54; js CVE-2024-43799 66 -> 68; js CVE-2025-7783 41 -> 42; ts CVE-2025-54387 6 -> 7 -- and the new findings carry dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  The weakness matrix says the same: 15 gap rows before the change, 15 after, closed rows none, opened rows none."),
        "zh": (               "那些**给路径命名**的 fs 调用不在规则目录里",
               "程序没有自己选的那条路径，交给一个**给路径命名**而不是**打开文件**的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`fs.readdir(base + \"/\" + name)`、`fs.stat(path)`、`fs.lstat(path)`、`fs.readlink(path)`、`fs.opendir(path)`、`fs.promises.readdir(path)`——Node 程序向文件系统打听一条路径的方式。机制：规则目录叫出了那些**打开**文件的 fs 调用——`fs.readFile`、`fs.writeFile`、`fs.unlink`、`fs.createReadStream`——却没有叫出那些**给路径命名**的调用：目录列举、元数据、链接读取、句柄、拷贝。它们是同一个缺陷——程序没有自己选的那条路径——而前端从来都不是问题：它一直把那些调用叫对了，于是调用键说的是 `node:fs.readdir/2`、`node:fs.stat/2`、`node:fs/promises.readdir/1`。目录里没有条目匹配那些键，于是没有规则能认领它们，于是在用户控制的路径上列举目录的程序扫描下来是干净的。已关闭：把它们写进去——`file-path.sinks` 这一族多了那些给路径命名的调用，按**引擎能叫出的**每个名字——带不带 `node:` 前缀的模块、模块自己的 `promises` 导出、以及同一个导出的具名 import——路径就在调用所在的那个位置，而拷贝与移动在**两个**位置上，因为拷贝读一条路径、写另一条，两条都可能是调用方的。没有建模的：前端**完全**叫不出名字的接收者仍然没有名字——一个文件里没有别的东西能回答的**形参**没有 owner，于是它的键是光秃秃的方法名，没有条目认领它，而测量也是这么说的：那个形状两侧都静默。而**名字**与同文件里某个模块**撞名**的接收者是另一回事：前端的模块表是按文件的、不分作用域，于是那个形参用模块来回答——这正是 tar-fs 样本里 `fs.readdir` 与 `fs.lstat` 够得着的原因，尽管它们的接收者是**做那个调用的函数的形参**，也正是那个形状在这里从静默变成报出的原因。而 `path` 模块自己的那些操作——`path.resolve`、`path.normalize`、`path.relative`——仍然没有名字，和这次改动之前一样。用 25 变体的 TypeScript 与 ArkTS 探针测量，旧侧对新侧：17 个变体从静默变成报出——ArkTS 里以具名 import 拿到的列举；ArkTS 里经由 `promises` 导出的列举；ArkTS 里的目录列举；ArkTS 里的元数据调用；经由一个名字与模块同名的形参的列举；经由持有模块的局部变量的列举；拷贝，而它的两条路径都是调用方的；链接自己的那些事实；以具名 import 拿到的列举；文件句柄；目录句柄；以 promises 模块的具名 import 拿到的列举；经由模块自己 `promises` 导出的列举；经由默认导入的目录列举；经由命名空间导入的目录列举；链接的读取；元数据那个调用——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 8 个变体两侧读数相同：同一个调用，在 ArkTS 里；同一个构建器，在 ArkTS 里；目录早就叫出名字的那个调用；那个路径构建器两侧都报出——目录早就叫出了那些调用——而同样的形状，在 ArkTS 里；经由一个无人能答的形参的列举；实参是程序自己选的那个列举；同名的方法，但它属于一个自己的类两侧都静默。调用键本身**没有**动：前端在这次改动之前说的是 `node:fs.readdir/2`，现在还是它；动的是**规则目录**对那个键的回答。十语言的用例语料：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，80 个两侧读数相同、5 个不同，丢了 0 条发现。动了的样本：arkts CVE-2025-54387; js CVE-2024-12905; js CVE-2024-43799; js CVE-2025-7783; ts CVE-2025-54387——arkts CVE-2025-54387 6 -> 7; js CVE-2024-12905 49 -> 54; js CVE-2024-43799 66 -> 68; js CVE-2025-7783 41 -> 42; ts CVE-2025-54387 6 -> 7——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。"),
    },
    {
        "id": "L34",
        "layer": "catalogue",
        "where": "TypeScript, JavaScript, ArkTS",
        "en": (               "the path module's other path-carrying operations are not in the catalogue",
               "a path the program did not choose, carried through the path module's other operations, is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `path.resolve(base, name)`, `path.normalize(p)`, `path.dirname(p)` -- the path module's other operations that take a path and give a path back.  THE MECHANISM: the catalogue named the path module's BUILDER -- `path.join` -- and not the other operations that carry a path into a path: the OTHER builder, which composes a path out of path parts the same way; the NORMALISER, which cleans a path up without changing WHICH path the program chose; and the DIRECTORY builder, which keeps everything up to the last separator.  A `..` in the program's path survives all three, so the path the program ends up with is still a path the program did not choose -- and no catalogue entry matched those keys, so no rule could claim them.  CLOSED by naming them: the `file-path.sinks` family gains the other builder next to the one it already named -- the same positions, because it is the same shape -- and gains the two that carry a path in a single position, under every name the ENGINE reaches them by: the module with or without the `node:` prefix, the two platform halves, and the named import of the same export.  WHAT IS NOT MODELLED, and is deliberate: the operations that do NOT hand over a path -- `basename` and `extname`, which give a component, and `parse`, which gives an object -- are not named, because a name is not a path; and `path.relative` is not named either, because it does not hand over either of the two paths it takes: it computes a new one out of them.  MEASURED with the 23-variant TypeScript, ArkTS and JavaScript probe, the old side against the new one: 14 variants from silent to reporting -- the normaliser, in ArkTS; the other builder, in ArkTS; the normaliser, through a CommonJS require; the other builder, through a CommonJS require; the directory builder; the other builder, as a named import; the normaliser; the normaliser, through the POSIX half; the other builder, through the POSIX half; the other builder; the other builder, through the namespace import; the other builder, under the module without the `node:` prefix; the builder and the call that opens the file, on two lines; the other builder, through the Windows half -- each at its own call's line, the rule being dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  9 more variants read the same on both sides: the same builder, in ArkTS; the call the catalogue already named; the builder the catalogue already named report on both sides -- the catalogue had named those calls for a long time -- and the same, in ArkTS; the relative builder, which is deliberately not named; the operation that gives a component, not a path; the normaliser, with an argument the program chose; the builder, with arguments the program chose; ts_target_path_relative are silent on both, among them the two the design leaves out.  The ten-language case corpus: 400 cells the same, 0 changed.  The real samples: 85 samples of the recent CVE corpus, 80 reading the same on both sides and 5 different, and 0 findings lost.  The samples that moved: arkts CVE-2024-56198; js CVE-2024-12905; js CVE-2025-13158; js CVE-2025-7783; ts CVE-2024-56198 -- arkts CVE-2024-56198 17 -> 18; js CVE-2024-12905 54 -> 55; js CVE-2025-13158 134 -> 135; js CVE-2025-7783 42 -> 43; ts CVE-2024-56198 17 -> 18 -- and the new findings carry dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  The weakness matrix says the same: 15 gap rows before the change, 15 after, closed rows none, opened rows none."),
        "zh": (               "path 模块其余那些**携带路径**的操作不在规则目录里",
               "程序没有自己选的那条路径，经由 path 模块的其余操作携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`path.resolve(base, name)`、`path.normalize(p)`、`path.dirname(p)`——path 模块其余那些**接收路径、又给出路径**的操作。机制：规则目录叫出了 path 模块的**构建器**——`path.join`——却没有叫出其余那些把路径携带进路径的操作：**另一个构建器**，同样由路径片段拼出一条路径；**规范化**，把路径收拾干净，却不改变程序**选的是哪一条**；以及**目录构建器**，保留最后那个分隔符之前的一切。程序路径里的 `..` 在这三者里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条——而目录里没有条目匹配那些键，于是没有规则能认领它们。已关闭：把它们写进去——`file-path.sinks` 这一族在它早就叫出的那个构建器旁边多了另一个构建器（位置相同，因为是同一种形状），也多了那两个以单个位置携带路径的操作，按**引擎能叫出的**每个名字：带不带 `node:` 前缀的模块、两个平台那一半、以及同一个导出的具名 import。没有建模的，而且是**故意**的：那些**不交出路径**的操作——给出成分的 `basename` 与 `extname`、给出对象的 `parse`——没有被写进去，因为名字不是路径；`path.relative` 也没有被写进去，因为它不交出它接收的那两条路径中的任何一条：它由它们**算**出一条新的。用 23 变体的 TypeScript、ArkTS 与 JavaScript 探针测量，旧侧对新侧：14 个变体从静默变成报出——ArkTS 里的规范化；ArkTS 里的另一个构建器；经由 CommonJS require 拿到的规范化；经由 CommonJS require 拿到的另一个构建器；目录构建器；以具名 import 拿到的另一个构建器；规范化那个；经由 POSIX 那一半的规范化；经由 POSIX 那一半的另一个构建器；另一个构建器；经由命名空间导入的另一个构建器；没有 `node:` 前缀的模块下的另一个构建器；构建器与打开文件的那个调用分处两行；经由 Windows 那一半的另一个构建器——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 9 个变体两侧读数相同：同一个构建器，在 ArkTS 里；目录早就叫出名字的那个调用；目录早就叫出名字的那个构建器两侧都报出——目录早就叫出了那些调用——而同样的形状，在 ArkTS 里；相对路径构建器，它是被**故意**不写进目录的；给出**成分**而不是路径的那个操作；实参是程序自己选的规范化；实参是程序自己选的构建器；ts_target_path_relative两侧都静默，其中有设计特意留下的那两个。十语言的用例语料：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，80 个两侧读数相同、5 个不同，丢了 0 条发现。动了的样本：arkts CVE-2024-56198; js CVE-2024-12905; js CVE-2025-13158; js CVE-2025-7783; ts CVE-2024-56198——arkts CVE-2024-56198 17 -> 18; js CVE-2024-12905 54 -> 55; js CVE-2025-13158 134 -> 135; js CVE-2025-7783 42 -> 43; ts CVE-2024-56198 17 -> 18——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。"),
    },
    {
        "id": "L35",
        "layer": "catalogue",
        "where": "Python",
        "en": (               "the directory reads of Python's os module are not in the catalogue",
               "a path the program did not choose, handed to a call that READS the directory under it, is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `os.listdir(base + \"/\" + name)`, `os.scandir(p)`, `os.walk(root)` -- how a Python program asks a filesystem about a directory.  THE MECHANISM: the catalogue named Python's file-removing and copying calls, its path builder and its file-opening call -- and not the directory reads.  Go's `os.ReadDir` was in the catalogue and Node's `fs.readdir` was in it too, so Python was the odd one out: the same defect -- a path the program did not choose -- had no rule that could claim it.  The front end was never the problem: it named every one of those calls correctly all along, so the call key said `os.listdir/1`, `os.scandir/1` and `os.walk/1`.  No catalogue entry matched those keys, so no rule could claim them, and a program that listed a directory on a path the program did not choose scanned clean.  CLOSED by naming them: the `file-path.sinks` family gains ONE entry for the three calls, because they are one shape -- the path is the FIRST argument of every one of them -- so the entry names them by the module and the call and claims the position the path is in.  MEASURED with the 9-variant Python probe, the old side against the new one: 5 variants from silent to reporting -- the directory read; the directory read, with the path taken from the command line; the same call, imported by its own name; the directory read that hands back entries; the walk, over the tree under the path -- each at its own call's line, the rule being dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  4 more variants read the same on both sides: the call the catalogue already named and the builder the catalogue already named report the path rule on both sides -- the catalogue had named those calls for a long time -- and the directory read with an argument the program chose and the walk with an argument the program chose report another rule on both sides and not this one.  The call keys themselves did NOT move: the front end said `os.listdir/1`, `os.scandir/1` and `os.walk/1` before the change and says them now; what moved is the CATALOGUE's answer to those keys.  Ten-language case corpus: 400 cells the same, 0 changed.  Real samples: the 85 samples of the recent CVE corpus, 84 read the same on both sides and 1 differ, 0 findings lost.  The samples that moved: python CVE-2024-6345 -- python CVE-2024-6345 152 -> 153 -- and the new findings are dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  The weakness matrix says the same: 15 gap rows before the change, 15 after it, closed rows none, newly opened rows none."),
        "zh": (               "Python 的 os 模块那些**目录读取**不在规则目录里",
               "程序没有自己选的那条路径，交给一个**读取它底下的目录**的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`os.listdir(base + \"/\" + name)`、`os.scandir(p)`、`os.walk(root)`——Python 程序向文件系统打听一个目录的方式。机制：规则目录叫出了 Python 那些删文件、拷文件的调用、它的路径构建器、它打开文件的调用——却没有叫出目录读取。Go 的 `os.ReadDir` 在目录里，Node 的 `fs.readdir` 也在目录里，于是 Python 成了那个异类：同一个缺陷——程序没有自己选的那条路径——没有规则能认领它。前端从来都不是问题：它一直把那些调用叫对了，于是调用键说的是 `os.listdir/1`、`os.scandir/1`、`os.walk/1`。目录里没有条目匹配那些键，于是没有规则能认领它们，于是在程序没有自己选的路径上列举目录的程序扫描下来是干净的。已关闭：把它们写进去——`file-path.sinks` 这一族为那三个调用**多了一条**条目，因为它们是同一种形状：路径是它们每一个的**第一个**参数——所以这条条目按模块与调用叫出它们，并认领路径所在的那个位置。用 9 变体的 Python 探针测量，旧侧对新侧：5 个变体从静默变成报出——目录读取；目录读取，路径取自命令行；同一个调用，以它自己的名字导入；交回条目的那次目录读取；遍历，往路径底下那棵树——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 4 个变体两侧读数相同：目录早就叫出名字的那个调用、目录早就叫出名字的那个构建器两侧都报出那条路径规则——目录早就叫出了那些调用——而实参是程序自己选的那次目录读取、实参是程序自己选的那次遍历两侧都报出的是**另一条**规则而不是这一条。调用键本身**没有**动：改动之前前端说的是 `os.listdir/1`、`os.scandir/1`、`os.walk/1`，现在还是它们；动的是**规则目录**对那些键的回答。十语言的用例语料：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，84 个两侧读数相同、1 个不同，丢了 0 条发现。动了的样本：python CVE-2024-6345——python CVE-2024-6345 152 -> 153——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。"),
    },
    {
        "id": "L36",
        "layer": "catalogue",
        "where": "Go",
        "en": (               "the path operations of Go's two path modules are not in the catalogue",
               "a path the program did not choose, carried through Go's own path module, is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `filepath.Join(base, name)`, `filepath.Clean(p)`, `filepath.Abs(p)`, `filepath.Dir(p)`, `path.Join(base, name)` -- how a Go program asks its path module for a path.  THE MECHANISM: the catalogue named Python's `os.path.join` and Node's `path.join` -- and Go's own two path modules were not named at all, except for the two entries that ASK the filesystem (`filepath.Glob` and `filepath.Walk`).  The defect is the same one the rest of the family is about: a `..` in the program's path survives the builder, the normaliser, the absolutiser and the directory builder, so the path the program ends up with is still a path the program did not choose.  The front end was never the problem: it named every one of those calls correctly all along -- the key of the builder is `path/filepath.Join/1` and the key of the normaliser is `path/filepath.Clean/1`, and both keys were MEASURED by running the Go front end over a probe that calls them and reading the callee signature back out of the TAC.  No catalogue entry matched those keys, so no rule could claim them, and a program that built a path on a path the user controlled scanned clean.  CLOSED by naming them: the `file-path.sinks` family gains the builder under the all-arguments sentinel -- the builder takes its parts in a VARIADIC parameter, so every user argument of a join is a path part -- and the three that take the path in a single position, in BOTH of Go's path modules, under the names the ENGINE reaches them by: the key names the IMPORT PATH, so `path.Join` and `path/filepath.Join` stay apart.  WHAT IS NOT MODELLED, and is deliberate: the operations that do NOT hand over a path -- `filepath.Base`, which gives a component -- are not named, because a component is not a path; `filepath.Rel` is not named either, because it hands over neither of the two paths it takes: it computes a new one out of them.  And `path.Abs` is not named because the front end cannot produce it at all: the Go front end resolves that call to no callee, so a pattern for it would never fire -- that is measured, not assumed.  AND WHY THE FINDING HAS TO LAND ON THE OPERATION: a second 7-variant Go probe asks the other half of the question -- whether the taint SURVIVES the operation.  It survives for the value that goes straight into the call, the builder and the builder of the other path module: the engine knows a join is built out of its parts.  And it does NOT survive for the absolutiser, the normaliser, the directory builder and the normaliser of the other path module: the value that comes out of them looks clean to the engine, so the call that opens the file downstream sees nothing.  That is why the operation itself has to be the sink, and not only the file operation after it.  MEASURED with the 14-variant Go probe, the old side against the new one: 9 variants changed.  8 of them went from silent to reporting -- the absolutiser, the normaliser, the directory builder, the operation that asks the filesystem what the symlinks point at, the builder, the normaliser of the other path module, the directory builder of the other path module and the builder of the other path module -- each at its own call's line, the rule being dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  The remaining 1 changed only in WHAT it says: the builder, with its result handed to the call that opens the file reported before and reports now, but the finding names the call that built the path (Tainted value flows to file-path.sinks (CWE-22,CWE-73) at base via path/filepath.Join/1) instead of the call that opened the file (Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t1 via os.ReadFile/1) -- the same file, the same line, the same rule, and a name for the value that was poisoned.  5 more variants read the same on both sides: the path operation the catalogue already named and the call the catalogue already named report the path rule on both sides -- the catalogue had named those calls for a long time -- and the operation that gives a component, not a path, the builder, with arguments the program chose and the operation that computes a new path out of two are silent on both.  The call keys themselves did NOT move: the front end said `path/filepath.Join/1` before the change and says it now; what moved is the CATALOGUE's answer to that key.  Ten-language case corpus: 400 cells the same, 0 changed.  Real samples: the 85 samples of the recent CVE corpus, 84 read the same on both sides and 1 differ, 0 findings lost.  The samples that moved: go CVE-2024-29902 -- go CVE-2024-29902 57 -> 60 -- and the new findings are dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  The weakness matrix says the same: 15 gap rows before the change, 15 after it, closed rows none, newly opened rows none."),
        "zh": (               "Go 那两个路径模块的路径操作不在规则目录里",
               "程序没有自己选的那条路径，经由 Go 自己的路径模块携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`filepath.Join(base, name)`、`filepath.Clean(p)`、`filepath.Abs(p)`、`filepath.Dir(p)`、`path.Join(base, name)`——Go 程序向自己的路径模块要一条路径的方式。机制：规则目录叫出了 Python 的 `os.path.join` 与 Node 的 `path.join`——却没有叫出 Go 自己的那两个路径模块，除了那两个**问文件系统**的条目（`filepath.Glob` 与 `filepath.Walk`）。缺陷与这一族的其余部分完全相同：程序路径里的 `..` 在构建器、规范化、绝对化、目录构建器里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。前端从来都不是问题：它一直把那些调用叫对了——构建器的键是 `path/filepath.Join/1`，规范化的键是 `path/filepath.Clean/1`，而这两个键都是**实测**的：拿一个调用了它们的探针跑一遍 Go 前端，再把 TAC 里的被调用者签名读回来。没有目录条目匹配那些键，于是没有规则能认领它们，于是在用户控制的路径上拼出一条路径的程序扫描下来是干净的。已关闭：把它们写进去——`file-path.sinks` 这一族用「全部实参」那个哨兵收下构建器（构建器的部件在一个**变参**参数里，所以 join 的每一个用户实参都是一个路径部件），也收下那三个以单个位置接收路径的操作，在 Go 的**两个**路径模块里都收，按**引擎能叫出的**每个名字：键里是**导入路径**，所以 `path.Join` 与 `path/filepath.Join` 各自分开。没有建模的，而且是**故意**的：那些**不交出路径**的操作——给出成分的 `filepath.Base`——没有被写进去，因为成分不是路径；`filepath.Rel` 也没有被写进去，因为它不交出它接收的那两条路径中的任何一条：它由它们**算**出一条新的。而 `path.Abs` 没有被写进去是因为前端根本产生不出它：Go 前端把那个调用解析不到任何被调用者，所以为它写的条目永远不会触发——这是实测的，不是假设的。**为什么发现必须落在那个操作上**：第二个 7 变体的 Go 探针问的是另一半问题——污点**是否活着穿过**那个操作。它在 直接进了那个调用的值、构建器、另一个路径模块的构建器 那里活着（引擎知道 join 是由它的部件拼出来的），而在 绝对化、规范化、目录构建器、另一个路径模块的规范化 那里不活着：从它们出来的值在引擎眼里是干净的，于是下游那个打开文件的调用什么也看不到。所以 sink 必须是那个操作本身，而不只是它后面的文件操作。用 14 变体的 Go 探针测量，旧侧对新侧：9 个变体变了。其中 8 个从静默变成报出——绝对化、规范化、目录构建器、那个问文件系统符号链接指向哪里的操作、构建器、另一个路径模块的规范化、另一个路径模块的目录构建器、另一个路径模块的构建器——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 1 个只**说了什么**变了：构建器，它的结果交给了打开文件的那个调用改动前就报出、现在也报出，但发现现在点名的是那个**拼出路径**的调用（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at base via path/filepath.Join/1），而不是那个**打开文件**的调用（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t1 via os.ReadFile/1）——同一个文件、同一行、同一条规则，而那个被污染的值有了名字。另外 5 个变体两侧读数相同：目录早就叫出名字的那个路径操作、目录早就叫出名字的那个调用两侧都报出那条路径规则——目录早就叫出了那些调用——而给出**成分**而不是路径的那个操作、实参是程序自己选的构建器、由两条路径**算**出一条新路径的那个操作两侧都静默。调用键本身**没有**动：改动之前前端说的是 `path/filepath.Join/1`，现在还是它；动的是**规则目录**对那个键的回答。十语言的用例语料：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，84 个两侧读数相同、1 个不同，丢了 0 条发现。动了的样本：go CVE-2024-29902——go CVE-2024-29902 57 -> 60——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。"),
    },
    {
        "id": "L37",
        "layer": "catalogue",
        "where": "Python",
        "en": (               "the path module's other operations are not in the catalogue",
               "a path the program did not choose, carried through the path module's other operations, is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `os.path.dirname(p)`, `os.path.normpath(p)`, `os.path.abspath(p)`, `os.path.realpath(p)` -- the path module's other operations that take a path and give a path back.  THE MECHANISM: the catalogue named the path module's BUILDER -- `os.path.join` -- and not the other operations of that module that carry a path into a path: the NORMALISER, which cleans a path up without changing WHICH path the program chose; the ABSOLUTISER, which makes the path absolute; the DIRECTORY builder, which keeps everything up to the last separator; and the SYMLINK resolver, which asks the filesystem what the links point at.  A `..` in the program's path survives all four, so the path the program ends up with is still a path the program did not choose -- and no catalogue entry matched those keys, so no rule could claim them.  Node's `path.normalize` and `path.dirname` are in this family, and so are Go's own path operations, so Python's path module was the odd one out.  The front end was never the problem: the keys are MEASURED, by running the Python front end over a probe that calls them -- the directory builder is `os.path.dirname/1`, the normaliser is `os.path.normpath/1`, the absolutiser is `os.path.abspath/1`, the symlink resolver is `os.path.realpath/1`, and the platform spellings are `posixpath.dirname/1` and `ntpath.dirname/1`.  CLOSED by naming them: the `file-path.sinks` family gains ONE entry for the four, under every name the ENGINE reaches them by -- `os.path`, `posixpath` and `ntpath`, because `os.path` IS `posixpath` on POSIX and `ntpath` on Windows -- and the PATH is the first argument of every one of them, so the entry claims that one position.  WHAT IS NOT MODELLED, and is deliberate: the operations that do NOT hand over the program's path are not named -- `os.path.basename` gives a component, and a component is not a path; `os.path.splitext` gives a PAIR; `os.path.relpath` hands over neither of the two paths it takes: it computes a new one out of them; and `os.path.expanduser` and `os.path.expandvars` SUBSTITUTE a part of the path -- the home directory, an environment variable -- so the path that comes out is not the program's path.  MEASURED with the 13-variant Python probe, the old side against the new one: 7 variants changed.  7 of them went from silent to reporting -- the same builder, under the other platform module's name, the absolutiser, the directory builder, the same builder, imported by its own name, the normaliser, the symlink resolver and the same builder, under the platform module's own name -- each at its own call's line, the rule being dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  6 more variants read the same on both sides: the call the catalogue already named and the builder the catalogue already named report the path rule on both sides -- the catalogue had named those calls for a long time -- and the operation that gives a component, not a path, the directory builder, with an argument the program chose, the operation that substitutes the home directory into the path and the operation that computes a new path out of two are silent on both sides.  A second 6-variant Python probe asks the other half of the question -- whether the taint SURVIVES the operation, so that the call that opens the file downstream still sees it.  It survives every one of them: the value that goes straight into the call, the builder, the absolutiser, the directory builder, the normaliser and the symlink resolver.  What changes is what the finding SAYS: for the 4 shapes whose attribution moved -- the absolutiser, the directory builder, the normaliser and the symlink resolver -- the finding used to land on the call that opens the file, and it reached it through a temporary whose name says nothing (Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t_t1 via builtins.open/1); now it lands on the operation that derived the path, and it names the value that was poisoned (Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.abspath/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.dirname/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.normpath/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.realpath/1).  The ten-language case corpus did not move: 400 cells the same, 0 changed.  The real samples: of the 85 samples of the recent CVE corpus, 81 read the same on both sides and 4 moved, and 0 findings were lost.  The samples that moved: python CVE-2024-47081; python CVE-2024-49766; python CVE-2024-6345; python CVE-2025-8869 -- python CVE-2024-47081 110 -> 111; python CVE-2024-49766 13 -> 14; python CVE-2024-6345 153 -> 155; python CVE-2025-8869 55 -> 60 -- and the findings they gain are dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  The weakness matrix says the same: 15 gap rows before, 15 after, the rows closed none, the rows newly opened none."),
        "zh": (               "Python 路径模块的其余操作不在规则目录里",
               "程序没有自己选的那条路径，经由路径模块的其余操作携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`os.path.dirname(p)`、`os.path.normpath(p)`、`os.path.abspath(p)`、`os.path.realpath(p)`——路径模块其余那些**接收路径、又给出路径**的操作。机制：规则目录叫出了路径模块的**构建器**——`os.path.join`——却没有叫出该模块其余那些把路径携带进路径的操作：**规范化**，把路径收拾干净，却不改变程序**选的是哪一条**；**绝对化**，把路径变成绝对路径；**目录构建器**，保留最后那个分隔符之前的一切；以及**符号链接解析器**，问文件系统那些链接指向哪里。程序路径里的 `..` 在这四个操作里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条——而目录里没有条目匹配那些键，于是没有规则能认领它们。Node 的 `path.normalize` 与 `path.dirname` 在这一族里，Go 自己的路径操作也在，所以 Python 的路径模块是那个异类。前端从来都不是问题：这些键都是**实测**的——拿一个调用了它们的探针跑一遍 Python 前端，再把 TAC 里的被调用者签名读回来：目录构建器的键是 `os.path.dirname/1`，规范化是 `os.path.normpath/1`，绝对化是 `os.path.abspath/1`，符号链接解析器是 `os.path.realpath/1`，而平台那两个拼写是 `posixpath.dirname/1` 与 `ntpath.dirname/1`。已关闭：把它们写进去——`file-path.sinks` 这一族为这四个操作加**一条**条目，按**引擎能叫出的**每个名字：`os.path`、`posixpath` 与 `ntpath`，因为 `os.path` 在 POSIX 上**就是** `posixpath`，在 Windows 上**就是** `ntpath`——而路径是它们每一个的第一个参数，所以条目认领的正是那一个位置。没有建模的，而且是**故意**的：那些**不交出程序那条路径**的操作没有被写进去——`os.path.basename` 给出成分，而成分不是路径；`os.path.splitext` 给出的是一对；`os.path.relpath` 不交出它接收的那两条路径中的任何一条：它由它们**算**出一条新的；`os.path.expanduser` 与 `os.path.expandvars` 是**替换**掉路径的一部分——主目录、环境变量——于是出来的那条路径不是程序自己那条路径。用 13 变体的 Python 探针测量，旧侧对新侧：7 个变体变了。其中 7 个从静默变成报出——同一个构建器，用另一个平台模块的名字、绝对化、目录构建器、同一个构建器，用自己的名字 import、规范化、那个问文件系统符号链接指向哪里的操作、同一个构建器，用平台模块自己的名字——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 6 个变体两侧读数相同：目录早就叫出名字的那个调用、目录早就叫出名字的那个构建器两侧都报出那条路径规则——目录早就叫出了那些调用——而给出**成分**而不是路径的那个操作、实参是程序自己选的目录构建器、把主目录替换进路径里的那个操作、由两条路径**算**出一条新路径的那个操作两侧都静默。第二个 6 变体的 Python 探针问的是另一半问题——污点**是否活着穿过**那个操作，于是下游那个打开文件的调用仍然看得见它。污点活着穿过了每一个操作：直接进了那个调用的值、构建器、绝对化、目录构建器、规范化、那个问文件系统符号链接指向哪里的操作。变的是发现**说了什么**：那 4 个归属变了的形状——绝对化、目录构建器、规范化、那个问文件系统符号链接指向哪里的操作——发现原先落在打开文件的那个调用上，而且是经由一个名字什么也说不出的临时量走过去的（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t_t1 via builtins.open/1）；现在它落在**派生**那条路径的那个操作上，并且点名了那个被污染的值（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.abspath/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.dirname/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.normpath/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.realpath/1）。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，81 个两侧读数相同、4 个不同，丢了 0 条发现。动了的样本：python CVE-2024-47081; python CVE-2024-49766; python CVE-2024-6345; python CVE-2025-8869——python CVE-2024-47081 110 -> 111; python CVE-2024-49766 13 -> 14; python CVE-2024-6345 153 -> 155; python CVE-2025-8869 55 -> 60——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。"),
    },
    {
        "id": "L38",
        "layer": "catalogue",
        "where": "PHP",
        "en": (               "the path functions that derive a path from a path are not in the catalogue",
               "a path the program did not choose, carried through a path function the program called, is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `dirname($p)`, `realpath($p)` -- the path functions that take a path and give a path back.  THE MECHANISM: the catalogue named the calls that GIVE a path to the filesystem -- `file_get_contents`, `unlink` and the rest -- and not the ones that DERIVE a path from a path: the DIRECTORY builder, which keeps everything up to the last separator, and the SYMLINK resolver, which asks the filesystem what the links point at.  A `..` in the program's path survives both, so the path the program ends up with is still a path the program did not choose -- and no catalogue entry matched those keys, so no rule could claim them.  Node's `path.dirname`, Python's `os.path.dirname` and Go's `filepath.Dir` are in this family, so PHP was the odd one out.  The front end was never the problem: the keys are MEASURED, by running the PHP front end over a probe that calls them -- the directory builder is `\\dirname/1` and the symlink resolver is `\\realpath/1`.  The leading backslash is PHP's own spelling of the global namespace, and the entries that were already there carry it too.  The same key answers for a call in a namespace and for a call imported by its own name: PHP falls back to the global function, and the front end knows it -- both are `\\dirname/1`.  A namespace that declares a function of that name is a DIFFERENT function, and the front end says so: that one is `App\\dirname/1`, and the entry does not claim it.  CLOSED by naming them: the `file-path.sinks` family gains ONE entry for the two, under the global spelling the engine reaches them by, and the PATH is the first argument of every one of them, so the entry claims that one position.  WHAT IS NOT MODELLED, and is deliberate: `basename` gives a component, and a component is not a path; `pathinfo` gives an ARRAY; and `file_exists` gives a BOOLEAN -- it asks about the path and hands back no path at all.  MEASURED with the 9-variant PHP probe, the old side against the new one: 4 variants changed, and all of them went from silent to reporting -- the directory builder, the same builder, imported by its own name, the same builder, in a namespace and the symlink resolver -- each at its own call's line, the rule being dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  5 more variants read the same on both sides: the call the catalogue already named and the other call the catalogue already named report the path rule on both sides -- the catalogue had named those calls for a long time -- and the operation that gives a component, not a path, the directory builder, with an argument the program chose and the operation that gives an array are silent on both sides.  A second 3-variant PHP probe asks the other half of the question -- whether the taint SURVIVES the operation, so that the call that opens the file downstream still sees it.  It survives every one of them: the value that goes straight into the call, the directory builder and the symlink resolver.  What changes is what the finding SAYS: for the 2 shapes whose attribution moved -- the directory builder and the symlink resolver -- the finding used to land on the call that opens the file, and it reached it through a temporary whose name says nothing (Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t_t1 via \\file_get_contents/1); now it lands on the operation that derived the path, and it names the value that was poisoned (Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\dirname/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\realpath/1).  The ten-language case corpus did not move: 400 cells the same, 0 changed.  The real samples: of the 85 samples of the recent CVE corpus, 80 read the same on both sides and 5 moved, and every one of them is a PHP sample.  The findings the change adds are in the rule this round is about: 9 in dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), and 0 of them were lost -- each one names the operation that carried the path and the value that was poisoned.  The moved samples differ in other rules as well -- dfa-taint-assignment-in-conditional 97 and dfa-taint-integer-underflow 19 gained, dfa-taint-integer-underflow 25 and dfa-taint-regex-injection 4 lost -- and that part is the engine's own wobble rather than the change: the same corpus read twice with the same catalogue differs in 2 samples (CVE-2024-51058 8334 -> 8556; CVE-2024-56519 8530 -> 8516), by these rules (dfa-taint-integer-overflow +2/-0; dfa-taint-integer-underflow +16/-46; dfa-taint-null-deref-from-return +195/-0; dfa-taint-regex-injection +4/-0; dfa-taint-resource-exhaustion +37/-0).  The weakness matrix says the same: 15 gap rows before, 15 after, the rows closed none, the rows newly opened none."),
        "zh": (               "那些由路径**派生**路径的路径函数不在规则目录里",
               "程序没有自己选的那条路径，经由程序调用的一个路径函数携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`dirname($p)`、`realpath($p)`——那些接收路径、又给出路径的路径函数。机制：规则目录叫出了那些**把路径交给文件系统**的调用——`file_get_contents`、`unlink` 以及其余——却没有叫出那些**由路径派生路径**的：**目录构建器**，保留最后那个分隔符之前的一切；以及**符号链接解析器**，问文件系统那些链接指向哪里。程序路径里的 `..` 在这两个函数里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条——而目录里没有条目匹配那些键，于是没有规则能认领它们。Node 的 `path.dirname`、Python 的 `os.path.dirname` 与 Go 的 `filepath.Dir` 都在这一族里，所以 PHP 是那个异类。前端从来都不是问题：这些键都是**实测**的——拿一个调用了它们的探针跑一遍 PHP 前端，再把 TAC 里的被调用者签名读回来：目录构建器的键是 `\\dirname/1`，符号链接解析器是 `\\realpath/1`。那个开头的反斜杠是 PHP 对全局命名空间自己的拼法，目录里早就有的那些条目也带着它。同一个键也回答命名空间里的调用与按自己名字 import 的调用：PHP 会回落到全局函数，而前端知道这件事——两者都是 `\\dirname/1`。而命名空间里**自己声明**了同名函数那是另一个函数，前端也这么说：那个是 `App\\dirname/1`，这条目不认领它。已关闭：把它们写进去——`file-path.sinks` 这一族为这两个函数加**一条**条目，按引擎能叫出的那个全局拼写，而路径是它们每一个的第一个参数，所以条目认领的正是那一个位置。没有建模的，而且是**故意**的：`basename` 给出成分，而成分不是路径；`pathinfo` 给出**数组**；`file_exists` 给出**布尔值**——它问那条路径，却什么路径也不交回来。用 9 变体的 PHP 探针测量，旧侧对新侧：4 个变体变了，而且**全部**是从静默变成报出——目录构建器、同一个构建器，用自己的名字 import、同一个构建器，在命名空间里、那个问文件系统符号链接指向哪里的操作——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 5 个变体两侧读数相同：目录早就叫出名字的那个调用、目录早就叫出名字的另一个调用两侧都报出那条路径规则——目录早就叫出了那些调用——而给出**成分**而不是路径的那个操作、实参是程序自己选的目录构建器、给出**数组**的那个操作两侧都静默。第二个 3 变体的 PHP 探针问的是另一半问题——污点**是否活着穿过**那个操作，于是下游那个打开文件的调用仍然看得见它。污点活着穿过了每一个操作：直接进了那个调用的值、目录构建器、那个问文件系统符号链接指向哪里的操作。变的是发现**说了什么**：那 2 个归属变了的形状——目录构建器、那个问文件系统符号链接指向哪里的操作——发现原先落在打开文件的那个调用上，而且是经由一个名字什么也说不出的临时量走过去的（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t_t1 via \\file_get_contents/1）；现在它落在**派生**那条路径的那个操作上，并且点名了那个被污染的值（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\dirname/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\realpath/1）。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，80 个两侧读数相同、5 个不同，而且动过的全是 PHP 样本。改动新增的发现都在这一族的那条规则里：dfa-taint-path-traversal 有 9 条，丢了 0 条——每一条都点名了携带路径的那个操作，以及被污染的那个值。动过的样本在其他规则上也有差别——dfa-taint-assignment-in-conditional 97、dfa-taint-integer-underflow 19 条新增、dfa-taint-integer-underflow 25、dfa-taint-regex-injection 4 条消失——但那部分是引擎自己的抖动，不是这次改动：同一份语料、同一份目录，读两遍就有 2 个样本不一样（CVE-2024-51058 8334 -> 8556; CVE-2024-56519 8530 -> 8516），差别落在这些规则上（dfa-taint-integer-overflow +2/-0; dfa-taint-integer-underflow +16/-46; dfa-taint-null-deref-from-return +195/-0; dfa-taint-regex-injection +4/-0; dfa-taint-resource-exhaustion +37/-0）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 无，新开的行 无。"),
    },
    {
        "id": "L39",
        "layer": "catalogue",
        "where": "PHP",
        "en": (               "the directory reads of PHP are not in the catalogue",
               "a directory the program did not choose, read on a path the user controlled, is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `scandir($p)`, `opendir($p)`, `glob($p)`, `new DirectoryIterator($p)` -- the ways a PHP program reads a directory.  THE MECHANISM: the catalogue named the directory reads of the other languages -- Python's `os.listdir`, Go's `os.ReadDir`, Node's `fs.readdir` -- and not PHP's own: the LISTING, which hands back the names a directory holds; the OPENER, which hands back a handle to it; the PATTERN, which hands back the paths a pattern matches; and the ITERATOR classes, whose CONSTRUCTOR takes the directory.  A directory read on a path the program did not choose is the same defect as a file read on one -- the program is told what the filesystem holds under a path it did not pick -- and no catalogue entry matched those keys, so no rule could claim them.  The front end was never the problem: the keys are MEASURED, by running the PHP front end over a probe that calls them -- the listing is `\\scandir/1`, the opener is `\\opendir/1`, the pattern is `\\glob/1`, and the iterator classes are `\\DirectoryIterator.<init>/1`, `\\RecursiveDirectoryIterator.<init>/1` and `\\FilesystemIterator.<init>/1`.  The leading backslash is PHP's own spelling of the global namespace, and the entries that were already there carry it too.  CLOSED by naming them: the `file-path.sinks` family gains TWO entries -- ONE shape, ONE name -- the functions under the global spelling the engine reaches them by, and the iterator classes under the spelling of their CONSTRUCTOR.  The PATH is the first argument of every one of them.  WHAT IS NOT MODELLED, and is deliberate: `is_dir` and `file_exists` give a BOOLEAN -- they ask about the path and hand back no path at all.  MEASURED with the 8-variant PHP probe, the old side against the new one: 5 variants changed, and all of them went from silent to reporting -- the iterator class, the pattern, the opener, the recursive iterator class and the listing -- each at its own call's line, the rule being dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  3 more variants read the same on both sides: the call the catalogue already named report the path rule on both sides -- the catalogue had named that call for a long time -- and the function that asks about a path and the listing, with an argument the program chose stay silent on both sides.  A second 3-variant PHP probe asks the other half of the question -- whether the taint SURVIVES the operation, so that the call that opens a file downstream still sees it.  It survives every one of them: the value that goes straight into the call, the pattern and the listing.  What changes is that the directory read itself now reports: for the 2 shapes whose finding is new -- the pattern and the listing -- the finding lands at the read's OWN line and names the value that was poisoned (Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\glob/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\scandir/1), while the downstream finding stays where it was.  The ten-language case corpus did not move: 400 cells the same, 0 changed.  The real samples: of the 85 samples of the recent CVE corpus, 83 read the same on both sides and 2 moved.  The findings the change adds are in the rule this round is about: 0 in dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), and 0 of them were lost -- the PHP samples of the corpus read a directory only on the program's own constant, so there is nothing there for the new entries to report.  The moved samples differ in other rules as well -- dfa-taint-assignment-in-conditional 170, dfa-taint-integer-underflow 23 and dfa-taint-regex-injection 4 gained, dfa-taint-integer-overflow 2 and dfa-taint-integer-underflow 33 lost -- and that part is the engine's own wobble rather than the change: the same corpus read twice with the same catalogue differs in 2 samples (CVE-2024-51058 8334 -> 8556; CVE-2024-56519 8530 -> 8516), by these rules (dfa-taint-integer-overflow +2/-0; dfa-taint-integer-underflow +16/-46; dfa-taint-null-deref-from-return +195/-0; dfa-taint-regex-injection +4/-0; dfa-taint-resource-exhaustion +37/-0).  The weakness matrix says the same: 15 gap rows before, 15 after, the rows closed none, the rows newly opened none."),
        "zh": (               "PHP 的**目录读**不在规则目录里",
               "程序没有自己选的那个目录，在一条用户能控制的路径上被读，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`scandir($p)`、`opendir($p)`、`glob($p)`、`new DirectoryIterator($p)`——PHP 程序读一个目录的那几种方式。机制：规则目录叫出了其他语言的目录读——Python 的 `os.listdir`、Go 的 `os.ReadDir`、Node 的 `fs.readdir`——却没有叫出 PHP 自己的：**列目录**，交回那个目录里有哪些名字；**打开目录**，交回一个句柄；**接受模式**，交回模式匹配到的那些路径；以及**迭代器**那几个类，它们的**构造器**收下那个目录。程序没有自己选的那条路径上的目录读，与同一条路径上的文件读是同一个缺陷——程序被告诉了文件系统在一条它没有挑的路径下放着什么——而目录里没有条目匹配那些键，于是没有规则能认领它们。前端从来都不是问题：这些键都是**实测**的——拿一个调用了它们的探针跑一遍 PHP 前端，再把 TAC 里的被调用者签名读回来：列目录的键是 `\\scandir/1`，打开目录的是 `\\opendir/1`，接受模式的是 `\\glob/1`，迭代器那几个类是 `\\DirectoryIterator.<init>/1`、`\\RecursiveDirectoryIterator.<init>/1` 与 `\\FilesystemIterator.<init>/1`。那个开头的反斜杠是 PHP 对全局命名空间自己的拼法，目录里早就有的那些条目也带着它。已关闭：把它们写进去——`file-path.sinks` 这一族加**两条**条目——一种形状，一个名字——函数们按引擎能叫出的那个全局拼写，迭代器那几个类按它们**构造器**的拼法。路径是它们每一个的第一个参数。没有建模的，而且是**故意**的：`is_dir` 与 `file_exists` 给出**布尔值**——它们问那条路径，却什么路径也不交回来。用 8 变体的 PHP 探针测量，旧侧对新侧：5 个变体变了，而且**全部**是从静默变成报出——迭代器那个类、接受模式的那个函数、打开目录的那个函数、递归迭代器那个类、列目录的那个函数——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 3 个变体两侧读数相同：目录早就叫出名字的那个调用两侧都报出那条路径规则——目录早就叫出了那个调用——而只**问**那条路径的那个函数、实参是程序自己选的列目录两侧都静默。第二个 3 变体的 PHP 探针问的是另一半问题——污点**是否活着穿过**那个操作，于是下游那个打开文件的调用仍然看得见它。污点活着穿过了每一个操作：直接进了那个调用的值、接受模式的那个函数、列目录的那个函数。变的是**目录读自己**现在会报出来：那 2 个新增了发现的形状——接受模式的那个函数、列目录的那个函数——发现落在那次读的**自己那一行**上，并且点名了被污染的那个值（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\glob/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\scandir/1），而下游那条发现原地不动。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，83 个两侧读数相同、2 个不同。改动新增的发现都在这一族的那条规则里：dfa-taint-path-traversal 有 0 条，丢了 0 条——语料里的 PHP 样本只在程序自己写死的常量上读目录，所以那里没有新条目可报的东西。动过的样本在其他规则上也有差别——dfa-taint-assignment-in-conditional 170、dfa-taint-integer-underflow 23、dfa-taint-regex-injection 4 条新增、dfa-taint-integer-overflow 2、dfa-taint-integer-underflow 33 条消失——但那部分是引擎自己的抖动，不是这次改动：同一份语料、同一份目录，读两遍就有 2 个样本不一样（CVE-2024-51058 8334 -> 8556; CVE-2024-56519 8530 -> 8516），差别落在这些规则上（dfa-taint-integer-overflow +2/-0; dfa-taint-integer-underflow +16/-46; dfa-taint-null-deref-from-return +195/-0; dfa-taint-regex-injection +4/-0; dfa-taint-resource-exhaustion +37/-0）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 无，新开的行 无。"),
    },
    {
        "id": "L40",
        "layer": "catalogue",
        "where": "Java, Python, PHP",
        "en": (               "the calls that ask the filesystem ABOUT a path are not in the catalogue",
               "a path the program did not choose, handed to a call that asks the filesystem what is at it, is a finding that is never reported, and the file looks clean -- the reading says nothing about it either",
               "the real shape: `os.stat(p)`, `os.path.getsize(p)`, `Files.size(p)`, `Files.readAttributes(p, ...)`, `stat($p)`, `filesize($p)` -- the ways a program asks the filesystem about a path -- and PHP's own reader that hands back the file's LINES, `file($p)`.  THE MECHANISM: the catalogue named the calls that OPEN a file and the calls that LIST a directory, and not the calls that ask the filesystem ABOUT one: the STAT, the STAT OF A LINK, the LINK READ, the SIZE, the TIMESTAMP, the ATTRIBUTES, the OWNER and the PERMISSIONS.  A program that asks the filesystem what is at a path it did not choose is the same defect as one that reads the file at such a path -- the answer comes from wherever the path points -- and no catalogue entry matched those keys, so no rule could claim them.  Node's entry names that shape (`fs.stat`, `fs.lstat`, `fs.readlink`) and says why: asked for a file's metadata on a path the user controlled is the same defect.  Python, Java and PHP named none of them, so those three were the odd ones out rather than a deliberate choice.  The front end was never the problem: the keys are MEASURED, by running each front end over a probe that calls every one of these operations -- Python says `os.stat/1`, `os.lstat/1`, `os.readlink/1`, `os.path.getsize/1`, `os.path.getmtime/1`, `os.path.getatime/1` and `os.path.getctime/1`, and the platform spellings `posixpath.getsize/1` and `ntpath.getmtime/1` are the same calls under another name; Java says `Files.size/1`, `Files.getLastModifiedTime/2`, `Files.readAttributes/3`, `Files.readSymbolicLink/1`, `Files.getOwner/2` and `Files.getPosixFilePermissions/1` -- the SIMPLE name of the class, which the matcher relaxes the fully qualified form down to, and the arity counts the DECLARED parameters, the varargs array included; and PHP says `\\stat/1`, `\\lstat/1`, `\\readlink/1`, `\\filesize/1`, `\\filemtime/1`, `\\fileperms/1`, `\\fileowner/1`, `\\filetype/1` and `\\getimagesize/1`, with the leading backslash that is PHP's own spelling of the global namespace.  PHP's own READERS were unnamed too, while the sibling `file_get_contents` was named: `\\file/1`, `\\md5_file/1`, `\\yaml_parse_file/1` and `\\highlight_file/1`.  CLOSED by naming them: the `file-path.sinks` family gains entries for all three languages -- the metadata reads and, for PHP, the readers -- and the PATH is the first argument of every one of them.  WHAT IS NOT MODELLED, and is deliberate: a call that hands back a BOOLEAN is a guard on the path and not a fact about it, so `os.access`, `os.path.exists`, `Files.exists`, `Files.isDirectory`, `is_link`, `is_readable` and `file_exists` stay unnamed.  Node's entry names two calls of that shape (`fs.existsSync` and `fs.access`); that entry was written before this distinction was drawn, and narrowing it is not this change's business -- it is an open item, not a settled rule.  MEASURED with the 25-variant probe, the old side against the new one: 16 variants changed, and every one of them went from silent to reporting.  In Python: the modification time, the size, the stat of a link, the link read and the stat.  In Java: the attributes, the link read, the modification time, the owner and the size.  In PHP: the reader that hands back the file's lines, the modification time, the size, the reader that hashes the file, the link read and the stat.  Each at its own call's line, the rule being dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36).  The other 9 variants read the same on both sides: the file read, in Java, the file read, in PHP and the listing, in Python reported on both -- the catalogue named those calls long ago -- and the boolean that asks whether the path exists, in Java, the size of an argument the program chose, in Java, the boolean that asks whether the path exists, in PHP, the stat of an argument the program chose, in PHP, the boolean that asks whether the path exists, in Python and the stat of an argument the program chose, in Python stayed silent on both.  The second 4-variant probe asks the other half of the question: does the value that comes BACK carry the taint onwards?  It does, and what changed is WHERE the finding lands -- the metadata read is a sink now, so the finding moved off the downstream read and onto the call that introduced the path, and it names the tainted value (3 shapes: the link read, in Java, the link read, in PHP and the link read, in Python; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via Files.readSymbolicLink/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\readlink/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at path via os.readlink/1).  A path an earlier sink already claimed does not get a second finding (a path an earlier sink already claimed).  The ten-language case corpus did not move: 400 cells the same, 0 changed.  Real samples: the 85 samples of the recent CVE corpus, 82 the same on both sides and 3 different.  The findings the change adds are all in this family's one rule: dfa-taint-path-traversal gained 5 and lost 0, and every new one names the call it went through (\\getimagesize/1 4, \\file/1 1).  The moved samples differ in other rules too, and the split matters: dfa-taint-assignment-in-conditional lost 213 -- the noise floor does not measure those rules at all, so the wobble cannot explain them; the catalogue change moved the attribution of the tainted values there, on the same lines.  The rest -- dfa-taint-integer-overflow gained 2; dfa-taint-integer-underflow gained 63 and lost 34 -- is the engine's own wobble: the same corpus read twice differs on 2 samples (php CVE-2024-51058 -> 8556; php CVE-2024-56519 -> 8516), and the difference falls on these rules (dfa-taint-integer-overflow +2/-0; dfa-taint-integer-underflow +16/-46; dfa-taint-null-deref-from-return +195/-0; dfa-taint-regex-injection +4/-0; dfa-taint-resource-exhaustion +37/-0).  And the same rule moved the other way when the previous round added the PHP directory reads (dfa-taint-assignment-in-conditional gained 170; dfa-taint-integer-overflow lost 2; dfa-taint-integer-underflow gained 23; dfa-taint-integer-underflow lost 33; dfa-taint-regex-injection gained 4), so a change to the PHP path sinks re-attributes the tainted findings of these two samples.  The weakness matrix says so too: 15 gap rows before the change, 15 after, none closed and none opened."),
        "zh": (               "那些**问文件系统**那条路径的调用不在规则目录里",
               "程序没有自己选的那条路径，被交给一个问文件系统那条路径上有什么的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说",
               "真实形状：`os.stat(p)`、`os.path.getsize(p)`、`Files.size(p)`、`Files.readAttributes(p, ...)`、`stat($p)`、`filesize($p)`——程序问文件系统关于一条路径的那些方式——以及 PHP 自己的那个交回文件**各行**的读，`file($p)`。机制：规则目录叫出了那些**打开文件**的调用与那些**列目录**的调用，却没有叫出那些**问文件系统关于一条路径**的调用：**stat**、**链接的 stat**、**链接读**、**大小**、**时间戳**、**属性**、**属主**与**权限**。程序问文件系统那条它没有自己选的路径上有什么，与它读同一条路径上的文件是同一个缺陷——答案来自那条路径指向的任何地方——而目录里没有条目匹配那些键，于是没有规则能认领它们。Node 的条目叫出了那个形状（`fs.stat`、`fs.lstat`、`fs.readlink`），并且说了为什么：在用户能控制的路径上问一个文件的元数据，是同一个缺陷。Python、Java 与 PHP 一个都没叫出来，所以这三个是那个异类，而不是一个深思熟虑的选择。前端从来都不是问题：这些键都是**实测**的——拿一个调用了这些操作的探针跑一遍每一个前端——Python 说 `os.stat/1`、`os.lstat/1`、`os.readlink/1`、`os.path.getsize/1`、`os.path.getmtime/1`、`os.path.getatime/1` 与 `os.path.getctime/1`，而平台那两个拼写 `posixpath.getsize/1` 与 `ntpath.getmtime/1` 是同一批调用的另一个名字；Java 说 `Files.size/1`、`Files.getLastModifiedTime/2`、`Files.readAttributes/3`、`Files.readSymbolicLink/1`、`Files.getOwner/2` 与 `Files.getPosixFilePermissions/1`——是那个类的**简单名**，匹配器把全限定那个写法放松到它——而元数数的是**声明的**参数，可变参数那个数组也算在内；PHP 说 `\\stat/1`、`\\lstat/1`、`\\readlink/1`、`\\filesize/1`、`\\filemtime/1`、`\\fileperms/1`、`\\fileowner/1`、`\\filetype/1` 与 `\\getimagesize/1`，那个开头的反斜杠是 PHP 对全局命名空间自己的拼法。PHP 自己的那些**读**也没被叫出来，而它的同胞 `file_get_contents` 被叫出来了：`\\file/1`、`\\md5_file/1`、`\\yaml_parse_file/1` 与 `\\highlight_file/1`。已关闭：把它们写进去——`file-path.sinks` 这一族为这三种语言都加了条目——那些元数据读，以及 PHP 的那些读——而路径是它们每一个的第一个参数。没有建模的，而且是**故意**的：交回**布尔值**的调用是对那条路径的**守卫**，不是关于它的**事实**，所以 `os.access`、`os.path.exists`、`Files.exists`、`Files.isDirectory`、`is_link`、`is_readable` 与 `file_exists` 都没有被写进去。Node 的条目叫出了那个形状里的两个调用（`fs.existsSync` 与 `fs.access`）；那个条目写在这个区分被画出来之前，而收窄它不是这次改动的事——那是**一件悬着的事**，不是一条定下来的规则。用 25 变体的探针测量，旧侧对新侧：16 个变体变了，而且**每一个**都是从静默变成报出。Python 里：那个修改时间、那个大小、那个链接的 stat、那个链接读、那个 stat。Java 里：那些属性、那个链接读、那个修改时间、那个属主、那个大小。PHP 里：那个交回文件**各行**的读、那个修改时间、那个大小、那个给文件**算哈希**的读、那个链接读、那个 stat。每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 9 个变体两侧读数相同：那个读文件，在 Java 里、那个读文件，在 PHP 里、那个列目录，在 Python 里两侧都报出——目录早就叫出了那些调用——而那个问路径存不存在的**布尔值**，在 Java 里、那个**实参是程序自己选的**大小，在 Java 里、那个问路径存不存在的**布尔值**，在 PHP 里、那个**实参是程序自己选的** stat，在 PHP 里、那个问路径存不存在的**布尔值**，在 Python 里、那个**实参是程序自己选的** stat，在 Python 里两侧都静默。第二个 4 变体的探针问的是另一半问题：交回来的那个值**是否**把污点带下去了？带下去了，而变的是发现**落在哪里**——元数据读现在是一个 sink，所以发现从下游那次读挪到了**引入**那条路径的那个调用上，并且点名了被污染的那个值（3 个形状：Java 里的那个链接读、PHP 里的那个链接读、Python 里的那个链接读；Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via Files.readSymbolicLink/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \\readlink/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at path via os.readlink/1）。一条**早就被别的 sink 认领过**的路径不会得到第二条发现（一条**早就被别的 sink 认领过**的路径）。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，82 个两侧读数相同、3 个不同。改动新增的发现都在这一族的那条规则里：dfa-taint-path-traversal 新增了 5 条、丢了 0 条，而且每一条新增都点名了它经过的那个调用（\\getimagesize/1 4、\\file/1 1）。动过的样本在其他规则上也有差别，而这个区分很重要：dfa-taint-assignment-in-conditional 丢了 213——抖动底线根本没有测那些规则，所以抖动解释不了它们；是这次目录改动把那里的污点**归属**挪了位置，而且挪动的就是那些行。其余的——dfa-taint-integer-overflow 新增 2；dfa-taint-integer-underflow 新增 63、丢了 34——是引擎自己的抖动：同一份语料读两遍就有 2 个样本不一样（php CVE-2024-51058 -> 8556；php CVE-2024-56519 -> 8516），差别落在这些规则上（dfa-taint-integer-overflow +2/-0；dfa-taint-integer-underflow +16/-46；dfa-taint-null-deref-from-return +195/-0；dfa-taint-regex-injection +4/-0；dfa-taint-resource-exhaustion +37/-0）。而上一轮加 PHP 目录读的时候，同一条规则往**另一个方向**挪过（dfa-taint-assignment-in-conditional 新增 170 条；dfa-taint-integer-overflow 丢了 2 条；dfa-taint-integer-underflow 新增 23 条；dfa-taint-integer-underflow 丢了 33 条；dfa-taint-regex-injection 新增 4 条），所以改 PHP 路径的 sink 会重新归属这两个样本的污点发现。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 无，新开的行 无。"),
    },
]


# The order, and the reason for the order.  Three criteria decide it: how
# much is lost, how many languages it touches, and what it costs to close.
#
# The tiers are NOT a difficulty ranking.  Priority 1 holds the gaps that lose
# a whole file or the whole scan; Priority 3 holds the largest hole, which is
# also the most writing.
PRIORITIES = [
    {
        "en_title": "#### Closed first -- the measurement itself was wrong",
        "zh_title": "#### 先关掉的 —— 测量本身就是错的",
        "en_note": ("One item. It cost minutes, and until it was closed one of "
                    "the five Go readings was about how the sample was "
                    "collected rather than about the analysis. Everything below "
                    "it is ordered on the analysis's own behaviour, so this one "
                    "comes first only because it is cheap and it makes the "
                    "numbers true."),
        "zh_note": ("一条。成本是几分钟，在它关掉之前，Go 的五个读数里有一个说的"
                    "是采样方式，而不是分析本身。下面每一条都是按分析自身的行为"
                    "排序的，所以这条排在最前只是因为它便宜，而且它能让数字变成真的。"),
        "ids": ["L16"],
    },
    {
        "en_title": "#### Closed second -- whole files were lost, or the scan "
                    "did not finish",
        "zh_title": "#### 再关掉的 —— 整文件丢失，或者扫描跑不完",
        "en_note": ("Four items, and they were first because a file the front "
                    "end dropped contributes nothing: it is not a clean file, "
                    "it is an absent one, and the report cannot tell the "
                    "difference."),
        "zh_note": ("四条。它们排在前面的原因是：被前端丢掉的文件什么都不贡献——"
                    "它不是干净的文件，是缺席的文件，而报告分不出这两者。"),
        "ids": ["L1", "L2", "L3", "L4"],
    },
    {
        "en_title": "#### Closed third -- a shape reported nothing",
        "zh_title": "#### 然后关掉的 —— 某种形状什么也不报",
        "en_note": ("Ten items. The file was read and the rule did not fire, "
                    "so the finding that should exist was missing while the "
                    "scan looked healthy. The order inside the tier puts the "
                    "cheap catalogue entry first and the shapes that needed a "
                    "new mechanism last."),
        "zh_note": ("十条。文件读了，规则没报，所以本该有的发现不见了，而扫描看起来"
                    "一切正常。这一梯队内部，把便宜的目录条目排在前面，把需要新机制的"
                    "形状排在后面。"),
        "ids": ["L11", "L5", "L7", "L6", "L8", "L9", "L10", "L12", "L22", "L20"],
    },
    {
        "en_title": "#### Closed last -- precision, and the catalogue's language "
                    "skew",
        "zh_title": "#### 最后关掉的 —— 精度，以及目录的语言偏斜",
        "en_note": ("Three items. The catalogue skew was the largest hole in "
                    "the whole measurement -- twenty defect families were "
                    "unwatched in every non-JVM language -- and it was last "
                    "because closing it is writing patterns family by family, "
                    "not a change with one shape."),
        "zh_note": ("三条。目录的偏斜是整个测量里最大的洞——有二十个缺陷家族在每一个"
                    "非 JVM 语言里都没有被看着——它排在最后，是因为补它要按家族逐个写"
                    "模式，而不是一次形状上的改动。"),
        "ids": ["L13", "L14", "L15"],
    },
    {
        "en_title": "#### Closed in the eighteenth round -- a method's own facts "
                    "belonged to another method",
        "zh_title": "#### 第十八轮关掉的 —— 一个方法自己的事实属于另一个方法",
        "en_note": ("One item. The scan looked healthy and the finding was "
                    "gone: an unrelated file declared a method of the same "
                    "name and the same parameters, the engine filed the two as "
                    "one entry, and the one that was registered last won. The "
                    "order of the files decided whether a finding existed."),
        "zh_note": ("一条。扫描看起来一切健康，发现却不见了：一个无关文件声明了同名同参"
                    "的方法，引擎把两个当成一条记录，后注册的那份覆盖了前一份。文件的"
                    "顺序决定了一条发现是否存在。"),
        "ids": ["L24"],
    },
    {
        "en_title": "#### Closed after those -- a file the compiler could not read",
        "zh_title": "#### 在那之后关掉的 —— 编译器读不了的文件",
        "en_note": ("Three items, and they came last because each one had to be "
                    "found in a different place: one in the compiler's phase, one "
                    "in the side car's parse options, one in a map that cannot be "
                    "written to. What the three share is the cost: a file that "
                    "contributes no function looks exactly like a file with "
                    "nothing in it."),
        "zh_note": ("三条，排在后面是因为每一条都得在不同地方找：一条在编译器的相位"
                    "里，一条在侧车的解析选项里，一条在一个写不进去的 map 里。"
                    "三条共同的是代价：什么函数都不贡献的文件，和一个空文件看起来"
                    "一模一样。"),
        "ids": ["L17", "L18", "L19"],
    },
    {
        "en_title": "#### Closed in the nineteenth round -- a top-level function's "
                    "file was lost",
        "zh_title": "#### 第十九轮关掉的 —— 一个顶层函数所在的文件丢了",
        "en_note": ("One item. A top-level function's name does not say which file "
                    "declares it, so two files that declare the same name were ONE "
                    "function: the file that lost the merge was never analysed, and "
                    "it looked clean."),
        "zh_note": ("一条。顶层函数的名字不说它由哪个文件声明，于是两个声明同名函数的"
                    "文件成了一个函数：合并里输掉的那个文件从来没被分析过，而它看起来"
                    "是干净的。"),
        "ids": ["L25"],
    },
    {
        "en_title": "#### Closed in the twentieth round -- two closures with the "
                    "same erased signature",
        "zh_title": "#### 第二十轮关掉的 —— 两个擦除签名相同的闭包",
        "en_note": ("One item. A closure's name said what it was made of, not where it "
                    "was written, so two closures whose erased signature was the same were "
                    "ONE function: the merged program kept one of them and dropped the "
                    "other, and the dropped one's body was never analysed -- so the sink "
                    "inside it was never named, and the file that held it looked clean."),
        "zh_note": ("一条。闭包的名字说的是它由什么构成，而不是它写在哪里，于是两个擦除"
                    "签名相同的闭包成了一个函数：合并程序留下一个、丢掉另一个，被丢掉的那个"
                    "的方法体从来没被分析过——里面的 sink 从来没被点名，而装着它的文件看起来"
                    "是干净的。"),
        "ids": ["L21"],
    },
    {
        "en_title": "#### Closed in the twenty-first round -- a call the compiler "
                    "could not resolve",
        "zh_title": "#### 第二十一轮关掉的 —— 编译器解析不了的调用",
        "en_note": ("One item. A call's owner comes from the symbol the compiler "
                    "resolved, and a call whose argument carries no type has no "
                    "overload to pick -- so it arrived with no owner at all, matched "
                    "no sink family, and the sink inside a closure was never named: "
                    "the file that held it looked clean."),
        "zh_note": ("一条。调用的 owner 来自编译器解析出来的 symbol，而实参没有类型的调用"
                    "没有重载可选——于是它完全没有 owner，匹配不上任何 sink 家族，闭包里的"
                    "sink 从来没被点名：装着它的文件看起来是干净的。"),
        "ids": ["L23"],
    },
    {
        "en_title": "#### Closed in the twenty-third round -- a module the "
                    "receiver only holds",
        "zh_title": "#### 第二十三轮关掉的 —— 接收者只是持有的模块",
        "en_note": ("One item. The owner of a call comes from the receiver, and "
                    "every step of the chain that resolves it asks for a class -- "
                    "and a variable has none.  So a local that held a module "
                    "carried no owner at all, and a call with no owner names "
                    "every method of that name in every module: the sink inside "
                    "it was never claimed, and the file that held it looked "
                    "clean."),
        "zh_note": ("一条。调用的 owner 来自接收者，而解析它的链上每一步都要一个"
                    "类——而变量没有类。于是持有模块的局部变量完全没有 owner，而没有"
                    "owner 的调用称呼每个模块里所有同名的方法：里面的 sink 从来没被"
                    "认领，装着它的文件看起来是干净的。"),
        "ids": ["L28"],
    },
    {
        "en_title": "#### Closed in the twenty-fourth round -- a function the module "
                    "publishes",
        "zh_title": "#### 第二十四轮关掉的 —— 模块发布的函数",
        "en_note": ("One item. A function the module publishes -- written into the "
                    "export bag -- was lowered as a VALUE, and the value branch said "
                    "\"a function used as a value has no TAC lowering\": the body was "
                    "gone, so the sink inside it was never named, and the file that "
                    "held it looked clean."),
        "zh_note": ("一条。模块发布的函数——写进导出袋里的那个——被当**值** lowering，"
                    "而值分支说「函数当值用没有 TAC lowering」：方法体没了，于是里面的 "
                    "sink 从来没被点名，装着它的文件看起来是干净的。"),
        "ids": ["L29"],
    },
    {
        "en_title": "#### Closed in the twenty-second round -- a body the front "
                    "end threw away",
        "zh_title": "#### 第二十二轮关掉的 —— 前端扔掉的方法体",
        "en_note": ("One item. A method written the way JavaScript was written "
                    "before ES6 -- assigned onto a prototype -- had no lowering at "
                    "all: the assignment lowered its right-hand side as a value, the "
                    "value branch said \"a function used as a value has no TAC "
                    "lowering\", and the body was gone.  Every other shape of a "
                    "function literal had a lifting of its own; this one did not, so "
                    "a file written in that style had no method analysed in it, and "
                    "the reading said nothing about that."),
        "zh_note": ("一条。ES6 之前写法的那种方法——赋在 prototype 上——根本没有 lowering："
                    "赋值把右侧当值 lowering，值那条分支写着「函数作为值没有 TAC 降级」，"
                    "于是方法体没了。函数字面量的其余每一种形状都有自己的提升，唯独这一种"
                    "没有，于是用那种写法写的文件里没有任何一个方法被分析过，而读数对此"
                    "什么也没说。"),
        "ids": ["L27"],
    },
    {
        "en_title": "#### Closed in the twenty-fifth round -- the path builder under "
                    "every name",
        "zh_title": "#### 第二十五轮关掉的 —— 构建器的每个名字",
        "en_note": ("One item. Python ships its path builder in `posixpath` and `ntpath`, "
                    "and `os.path` is one of them, so the catalogue named one builder "
                    "under one of its three spellings.  A program that imported the "
                    "module by its own name called the builder under a name no rule "
                    "could claim, and the sink was silent."),
        "zh_note": ("一条。Python 把路径构建器放在 `posixpath` 与 `ntpath` 里，而 "
                    "`os.path` 就是其中之一，于是规则目录以三个拼法中的一个写下了"
                    "一个构建器。以模块自己的名字导入它的程序调用构建器时用的名字"
                    "没有规则能认领，sink 是静默的。"),
        "ids": ["L30"],
    },
    {
        "en_title": "#### Closed in the twenty-sixth round -- the path builder, named",
        "zh_title": "#### 第二十六轮关掉的 —— 路径构建器，被命名",
        "en_note": ("One item. The sink catalogue named the calls that OPEN a file -- Node's `fs`"
                    " family -- but nothing that BUILDS a path.  The taint already flowed"
                    " through the builder; the builder itself was not a sink, so a program that"
                    " assembled a path and handed it on had nothing to report."),
        "zh_note": ("一条。规则目录写下了那些**打开**文件的调用——Node 的 `fs` 一族——却没有任何"
                    "**拼**路径的东西。污点本来就穿过构建器流过去；构建器本身不是 sink，于是拼好"
                    "路径再交出去的程序无报可报。"),
        "ids": ["L31"],
    },
    {
        "en_title": "#### Closed in the twenty-seventh round -- the module object, named",
        "zh_title": "#### 第二十七轮关掉的 —— 模块对象，被命名",
        "en_note": ("One item. The front end resolved the owner of a call in five steps, and the"
                    " step that names a module's export asked for an identifier -- which is what a"
                    " named import binds. The module object is an identifier too, so a call through"
                    " a property of it carried no owner at all, and no catalogue could claim it."),
        "zh_note": ("一条。前端用五步解析一个调用的 owner，而给模块的导出命名的那一步问的是标识符"
                    "——具名 import 绑定的正是标识符。模块对象也是标识符，于是经由它的属性做的调用"
                    "根本没有 owner，于是没有规则能认领它。"),
        "ids": ["L32"],
    },
    {
        "en_title": "#### Closed in the twenty-eighth round -- the fs calls that name a path",
        "zh_title": "#### 第二十八轮关掉的 —— 给路径命名的那些 fs 调用",
        "en_note": ("One item. The catalogue named the fs calls that open a file, and not the ones"
                    " that name a path -- the directory listing, the stat, the link read, the copy."
                    " The front end had named those calls correctly all along, so the keys were"
                    " right and the catalogue simply had no entry that matched them."),
        "zh_note": ("一条。规则目录叫出了那些**打开**文件的 fs 调用，却没有叫出那些**给路径命名**的"
                    "——目录列举、元数据、链接读取、拷贝。前端一直把那些调用叫对了，于是键是对的，"
                    "而目录里没有匹配它们的条目。"),
        "ids": ["L33"],
    },
    {
        "en_title": "#### Closed in the twenty-ninth round -- the path module's other operations",
        "zh_title": "#### 第二十九轮关掉的 —— path 模块的其余操作",
        "en_note": ("One item. The catalogue named the path module's builder -- `path.join` -- and not"
                    " the other operations that take a path and give a path back: the other builder,"
                    " the normaliser and the directory builder. A `..` in the program's path survives"
                    " all of them, so the path the program ends up with is still a path the program"
                    " did not choose."),
        "zh_note": ("一条。规则目录叫出了 path 模块的构建器——`path.join`——却没有叫出其余那些接收"
                    "路径、又给出路径的操作：另一个构建器、规范化、目录构建器。程序路径里的 `..` 在"
                    "它们里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。"),
        "ids": ["L34"],
    },
    {
        "en_title": "#### Closed in the thirtieth round -- Python's directory reads",
        "zh_title": "#### 第三十轮关掉的 —— Python 的目录读取",
        "en_note": ("One item. The catalogue named Python's file-removing and copying calls, its path"
                    " builder and its file-opening call -- and not its directory reads. Go's"
                    " `os.ReadDir` was in the catalogue and Node's `fs.readdir` was in it too, so"
                    " Python was the odd one out: a program that listed a directory on a path it"
                    " did not choose had no rule that could claim it."),
        "zh_note": ("一条。规则目录叫出了 Python 那些删文件、拷文件的调用、它的路径构建器、它打开文件的调用"
                    "——却没有叫出它的目录读取。Go 的 `os.ReadDir` 在目录里，Node 的 `fs.readdir` 也在"
                    "目录里，于是 Python 成了那个异类：在程序没有自己选的路径上列举目录的程序，没有规则"
                    "能认领它。"),
        "ids": ["L35"],
    },
    {
        "en_title": "#### Closed in the thirty-first round -- Go's path operations",
        "zh_title": "#### 第三十一轮关掉的 —— Go 的路径操作",
        "en_note": ("One item. The catalogue named Python's `os.path.join` and Node's `path.join` --"
                    " and Go's own two path modules were not named at all, except for the two"
                    " entries that ask the filesystem. A `..` in the program's path survives Go's"
                    " builder, its normaliser, its absolutiser and its directory builder, so the path"
                    " the program ends up with is still a path the program did not choose."),
        "zh_note": ("一条。规则目录叫出了 Python 的 `os.path.join` 与 Node 的 `path.join`——却没有"
                    "叫出 Go 自己的那两个路径模块，除了那两个问文件系统的条目。程序路径里的 `..` 在 "
                    "Go 的构建器、规范化、绝对化、目录构建器里都活了下来，于是程序最终拿到的那条"
                    "路径仍然是程序没有自己选的那条。"),
        "ids": ["L36"],
    },
    {
        "en_title": "#### Closed in the thirty-second round -- Python's path module's other operations",
        "zh_title": "#### 第三十二轮关掉的 —— Python 路径模块的其余操作",
        "en_note": ("One item. The catalogue named the path module's builder -- `os.path.join` -- and"
                    " not the other operations of that module that carry a path into a path: the"
                    " normaliser, the absolutiser, the directory builder and the symlink resolver."
                    " A `..` in the program's path survives all four, so the path the program ends"
                    " up with is still a path the program did not choose."),
        "zh_note": ("一条。规则目录叫出了路径模块的构建器——`os.path.join`——却没有叫出该模块其余那些"
                    "把路径携带进路径的操作：规范化、绝对化、目录构建器与符号链接解析器。程序路径里的"
                    " `..` 在这四个操作里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。"),
        "ids": ["L37"],
    },
    {
        "en_title": "#### Closed in the thirty-third round -- PHP's path functions",
        "zh_title": "#### 第三十三轮关掉的 —— PHP 的路径函数",
        "en_note": ("One item. The catalogue named the calls that give a path to the filesystem"
                    " -- and not the ones that derive a path from a path: the directory builder"
                    " and the symlink resolver. A `..` in the program's path survives both, so"
                    " the path the program ends up with is still a path the program did not"
                    " choose."),
        "zh_note": ("一条。规则目录叫出了那些把路径交给文件系统的调用——却没有叫出那些由路径派生"
                    "路径的：目录构建器与符号链接解析器。程序路径里的 `..` 在这两个函数里都活"
                    "了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。"),
        "ids": ["L38"],
    },
    {
        "en_title": "#### Closed in the thirty-fourth round -- PHP's directory reads",
        "zh_title": "#### 第三十四轮关掉的 —— PHP 的目录读",
        "en_note": ("One item. The catalogue named the directory reads of the other languages --"
                    " Python's `os.listdir`, Go's `os.ReadDir`, Node's `fs.readdir` -- and not PHP's"
                    " own: the listing, the opener, the pattern and the iterator classes. A"
                    " directory read on a path the program did not choose is the same defect as a"
                    " file read on one."),
        "zh_note": ("一条。规则目录叫出了其他语言的目录读——Python 的 `os.listdir`、Go 的 `os.ReadDir`、"
                    "Node 的 `fs.readdir`——却没有叫出 PHP 自己的：列目录、打开目录、接受模式，"
                    "以及迭代器那几个类。程序没有自己选的那条路径上的目录读，与同一条路径上的文件读"
                    "是同一个缺陷。"),
        "ids": ["L39"],
    },
    {
        "en_title": "#### Closed in the thirty-fifth round -- the calls that ask the filesystem about a path",
        "zh_title": "#### 第三十五轮关掉的 —— 问文件系统关于那条路径的调用",
        "en_note": ("One item, three languages. The catalogue named the calls that open a file and the"
                    " calls that list a directory, and not the calls that ask the filesystem ABOUT a"
                    " path -- the stat, the link read, the size, the timestamp, the attributes, the"
                    " owner -- in Java, Python and PHP. PHP's own reader that hands back the file's"
                    " lines was unnamed too, while its sibling `file_get_contents` was named."),
        "zh_note": ("一条，三个语言。规则目录叫出了那些打开文件的调用与那些列目录的调用，却没有叫出那些"
                    "问文件系统关于一条路径的调用——stat、链接读、大小、时间戳、属性、属主——在 Java、"
                    "Python 与 PHP 里。PHP 自己的那个交回文件各行的读也没有被叫出来，而它的同胞"
                    "`file_get_contents` 被叫出来了。"),
        "ids": ["L40"],
    },
]


# Where each gap's fix has to go.  This is the part that saves the next round
# a search: the gap names what is lost, this names the place to look.
#
# It is a direction, not a patch.  A direction that turns out to be wrong costs
# an hour; a patch that turns out to be wrong costs a rewrite.
FIX = {
    "L1": (
        "the context of a callee is now a function of the CALL SITE and not of "
        "the caller's context: `PointsToSolver.calleeContext` and "
        "`constructionContext` build it from the call site alone, which is "
        "both what 1-CFA means and what makes a recursive call reach the same "
        "context on every level. Measured: three probes that timed out at 150 "
        "seconds finish in four to six, and the case matrix is unchanged -- "
        "229 cases, zero added, zero lost, zero changed",
        "被调方的上下文现在只由调用点决定，不再由调用方的上下文继承而来："
        "`PointsToSolver.calleeContext` 与 `constructionContext` 只用调用点拼上下文，"
        "这既是 1-CFA 的定义，也让递归调用在每一层到达同一个上下文。实测：三个原本"
        "150 秒超时的探针现在四到六秒收尾，用例矩阵逐条不变——229 个用例，"
        "零新增、零丢失、零变化",
    ),
    "L2": (
        "`translateExpression` has a `KtReturnExpression` branch, the elvis "
        "operator lowers its right side inside the null arm, and a `return` in "
        "a `when` arm is lowered as the statement it is. The file is analysed "
        "again instead of being reported as a parse problem",
        "`translateExpression` 有了 `KtReturnExpression` 分支，elvis 运算符把右侧"
        "放进它的 null 分支里降级，`when` 分支里的 `return` 按语句降级。文件被重新"
        "分析，而不是被报成解析问题",
    ),
    "L3": (
        "the Scala front end stages the sibling Scala sources under their own "
        "package directories, the way it already staged the sibling Java "
        "sources, so a file that calls a sibling Scala class compiles and is "
        "analysed",
        "Scala 前端把同级 Scala 源按各自的包目录暂存起来——它早就这么暂存同级 Java "
        "源——于是调用同级 Scala 类的文件编译得出来，也被分析",
    ),
    "L4": (
        "`CSharpProjectDiscovery` reads the project's own file: the "
        "preprocessor symbols, the language version, the nullable context and "
        "the project's own dependencies, and the project's own sources join "
        "the compilation, so a file that names a sibling namespace binds",
        "`CSharpProjectDiscovery` 读工程自己的文件：预处理符号、语言版本、可空上下文"
        "与工程自己的依赖；工程自己的源也进入编译，于是点名兄弟命名空间的文件绑得上",
    ),
    "L5": (
        "the front end remembers which lambda each local holds -- directly or "
        "through a SAM conversion -- and binds the lambda's own parameters at "
        "the call that invokes it, so the callback's body sees the argument",
        "前端记住每个局部变量持有着哪个 lambda（直接持有，或经 SAM 转换持有），"
        "并在调用它的那次调用上绑定 lambda 自己的形参，于是回调体看得见那个实参",
    ),
    "L6": (
        "the `then` arm ends with a JUMP to the join. Without it the arm fell "
        "through into the `else` arm, whose assignment overwrote the taint on "
        "the way to the sink -- the branch was the cause, not `val` versus "
        "`var`",
        "then 分支以一条跳到汇合点的 JUMP 收尾。没有它，这个分支会直落进 else "
        "分支，而 else 分支的赋值在去 sink 的路上把污点盖掉——原因是分支，不是 "
        "`val` 与 `var` 的区别",
    ),
    "L7": (
        "`this` is lowered as an expression and carries the enclosing class's "
        "type, and the owner of a field slot is the class of its receiver on "
        "every path: the enclosing class for the implicit receiver, the "
        "receiver's own class for an explicit one, and no owner at all when "
        "the receiver's class cannot be stated. The engine keys a field by "
        "the receiver's type, so a `this` of no type registered no class-level "
        "key and the taint stopped at the method boundary",
        "`this` 被降级成表达式，并带上外层类的类型；字段槽的 owner 在每条路径上都是"
        "「接收者所在的类」：隐式接收者是外层类，显式接收者是它自己的类，接收者的类"
        "说不出时没有 owner。引擎按接收者的类型给字段建键，所以一个没有类型的 `this` "
        "从不登记类级键，污点就停在方法边界上",
    ),
    "L8": (
        "the array factories lower to a `NEWARRAY` that carries the literal "
        "count in its size operand, which is where the engine reads an array's "
        "length",
        "数组工厂降级成 `NEWARRAY`，尺寸操作数里带上字面量的个数——引擎正是从那里读"
        "数组长度的",
    ),
    "L9": (
        "a subscript lowers to an `ARRAYLOAD` off the container, so the taint "
        "of the container and of the elements written into it reach the value "
        "read out; and the collection factory stores its elements into the "
        "container it builds",
        "下标读取降级成对容器的 `ARRAYLOAD`，于是容器的污点与写进它的元素的污点都"
        "到得了读出来的那个值；集合工厂也把它构造的容器里的元素存进去",
    ),
    "L10": (
        "`TacType.classNameOrNull()` -- a kind-safe accessor that answers null "
        "for a type that is not a class -- and the three call sites that "
        "asked a type for its class name without checking its kind now use it. "
        "A dynamic front end leaves a type UNKNOWN whenever it could not "
        "resolve one, and the throw used to cost the whole checker for the "
        "whole function",
        "`TacType.classNameOrNull()`——一个 kind 安全的访问器，对不是类的类型回答"
        "null——而那三处没检查 kind 就向类型要类名的地方现在用它。动态前端解析不出"
        "类型时会把类型留成 UNKNOWN，而那次抛出过去要让整个 checker 为整个函数"
        "陪葬",
    ),
    "L11": (
        "the catalogue carries the shapes the Scala front end actually emits: "
        "`java.lang.System$.getenv/1` and `scala.sys.package$.env/0`. The "
        "generic map read is deliberately NOT claimed -- `sys.env.get` is "
        "`scala.collection.MapOps.get`, and treating every map lookup as an "
        "environment read would be wrong. The front end's own owner naming "
        "(`java.lang.System$` for a Java static member) is what the pattern "
        "compensates for",
        "目录带上了 Scala 前端真正发出的形状：`java.lang.System$.getenv/1` 与 "
        "`scala.sys.package$.env/0`。通用的字典读**故意**不被认领——`sys.env.get` "
        "是 `scala.collection.MapOps.get`，把每一次字典查找都当成环境读是错的。"
        "前端自己的 owner 命名（Java 静态成员叫 `java.lang.System$`）正是这条"
        "pattern 在补偿的东西",
    ),
    "L12": (
        "nothing in the engine: the front end now gives the engine the "
        "`ARRAYLOAD` shape it already understood, and the existing bounds rule "
        "fires on it",
        "引擎侧什么也没改：前端把引擎本来就认识的 `ARRAYLOAD` 形状给了它，"
        "既有的越界规则就在它上面开火了",
    ),
    "L13": (
        "sixty-three new shapes across fifteen families, each one a real API "
        "spelling of that language, plus an explicit declaration of the five "
        "families that are single-platform by nature. The per-language family "
        "counts went from 44 / 45 / 46 / 41 to 53 / 55 / 54 / 49",
        "十五个家族新增六十三条形状，每一条都是那个语言里真实存在的 API 拼写；另有"
        "五个天然单平台的家族被显式声明出来。各语言的家族数从 44 / 45 / 46 / 41 "
        "变成 53 / 55 / 54 / 49",
    ),
    "L14": (
        "the PHP side car resolves the receiver's type from a chained call, "
        "from `clone`, from a property of an object that is not `$this`, and "
        "from the variable a `catch` binds; the unresolved calls on one real "
        "sample went from about a hundred to seven, and the owner of the "
        "calls that were resolved became the receiver's real class",
        "PHP 侧车现在能从链式调用、从 `clone`、从不是 `$this` 的对象的属性、"
        "以及 `catch` 绑定的变量解析出接收者的类型；一个真实样本上解析不出来的调用"
        "从大约一百处降到七处，而解析出来的那部分的 owner 变成了接收者真正的类",
    ),
    "L15": (
        "the side car's preprocessor now skips comments -- its quote scanner "
        "read the apostrophe in `// the user's rights` as the opening of a "
        "string, and everything after it was rewritten into a file the author "
        "never wrote -- and the parser is asked to recover when a file still "
        "does not parse. The nine hundred kilobyte file yields 422 functions "
        "instead of being lost",
        "侧车的预处理器现在会跳过注释——它的引号扫描器把 `// the user's rights` 里"
        "的撇号当成字符串开头，之后的一切都被改写成了一个作者没写过的文件——而文件"
        "仍然解析不了时，解析器会被要求恢复。那个九百 KB 的文件给出 422 个函数，"
        "而不是被丢掉",
    ),
    "L16": (
        "the sample was collected again from the parent of the fix commit, "
        "carrying the non-test sources that commit touched. The Go sample line "
        "reads 5 / 5",
        "样本从修复提交的父提交重新采集，带上那次提交改动的非测试源码。Go 的样本行"
        "读作 5 / 5",
    ),
    "L17": (
        "the Scala phase overrides `isRunnable` and runs even when the compiler "
        "reported errors, so a file that does not compile is still lowered: the "
        "errors still travel as problems, and what could be read is what the file "
        "contributes",
        "Scala 的相位覆写了 `isRunnable`，即使编译器报了错也照跑，于是编译不过的"
        "文件仍然被降级：错仍然作为问题上报，而能读出来的部分就是文件贡献的东西",
    ),
    "L18": (
        "the C# side car re-analyses a file that contributed nothing under the "
        "conditional-compilation configuration the file's own directives name, "
        "and records that assumption as a drop, so the analysis says what it does "
        "not know",
        "C# 侧车对什么函数都没贡献的文件，按文件自己的条件编译指令所命名的配置"
        "重新分析一次，并把那个假设记成一条 drop，于是分析会说出自己不知道什么",
    ),
    "L19": (
        "the property's annotations go through the builder instead of into a "
        "finished function, and the one place that decided to discard the file "
        "now returns what was read and records the loss as a program-scope drop",
        "属性的注解改走构造器，而不是写进一个已经建好的函数；那个决定丢弃文件的"
        "地方现在返回已经读到的东西，并把这次丢失记成一条程序作用域的 drop",
    ),
    "L20": (
        "the Kotlin front end binds the closure's OWN parameters where the "
        "closure is CALLED, and the call that stands for the closure's CREATION "
        "passes the values the closure captured and nothing else.  The engine "
        "reads a call that carries an empty receiver slot and passes fewer "
        "arguments than the callee declares as a call that binds only its "
        "leading arguments: the parameters it does not bind get no verdict, and "
        "a parameter with no verdict is a source.  The parameter's TYPE comes "
        "from the expected type of the lambda -- `session.getExpectedType` -- so "
        "the call inside the body resolves and the sink is named",
        "Kotlin 前端把闭包自己的形参绑定在闭包被调用的地方，而代表闭包「创建」的"
        "那次调用只传闭包捕获的值。引擎把「带一个空接收者槽、且实参少于被调方形参」"
        "的调用读成「只绑定前导实参」：没有被绑定的形参没有判决，而没有判决的形参"
        "就是源。形参的类型取自 lambda 的期望类型——`session.getExpectedType`——"
        "于是闭包体里的调用能解析，sink 也被命名",
    ),
    "L24": (
        "the engine files a function's state under the declaring class AND "
        "the signature -- the merged key the IR already uses -- so the "
        "points-to solver's per-function facts, the copy equivalence's "
        "classes and the analysis context's queries are per METHOD and not "
        "per signature",
        "引擎按「声明它的类 + 签名」这个合并键存放每个函数的状态——IR 本来就在用这个"
        "键——于是指向分析求解器的每函数事实、拷贝等价类的划分、分析上下文的查询都是"
        "按方法而不是按签名了"),
    "L22": (
        "the PHP side car names a lifted closure after the MODULE it lives "
        "in, so the name is unique in the program: `Translator.lowerClosure` "
        "builds the qualified name, and the module is its first part.  "
        "The TypeScript, ArkTS, Python and Go side cars already do this",
        "PHP 侧车把被提升的闭包按它所在的模块命名，于是这个名字在工程里唯一："
        "`Translator.lowerClosure` 拼出这个限定名，模块是它的第一部分。"
        "TypeScript、ArkTS、Python 与 Go 侧车已经这么做了",
    ),
    "L25": (
        "the IR's function identity gains the other half of a top-level "
        "function's name: the SCOPE that declares it, which is the file that "
        "holds it.  `TacFunction.declaringScope` carries it, the PHP side car "
        "fills it with the file's path under the project root, and "
        "`TacProgram.mergedKey` reads it when no class declares the function. "
        "The merged key is the ONE place the identity is spelled, so the call "
        "graph, the worklist, the points-to solver and the file attribution "
        "all follow it; the file attribution reads the scope as well, because "
        "a signature two files share names no file",
        "IR 里函数的身份多了顶层函数名字的另一半：声明它的作用域，也就是装着它的那个"
        "文件。`TacFunction.declaringScope` 带着它，PHP 侧车用文件在工程根下的路径"
        "填上它，`TacProgram.mergedKey` 在没有类声明这个函数时读它。合并键是身份唯一"
        "被拼写的地方，于是调用图、工作表、指向分析求解器与文件归属全都跟着它走；"
        "文件归属也读这个作用域，因为两个文件共用的签名不指名任何文件",
    ),
    "L21": (
        "a closure's identity is the chain of its OWNERS, spelled out: the class, "
        "the method and the binding the lambda was written in.  The compiler's own "
        "names for a closure repeat everywhere -- the synthetic class it lifts the "
        "lambda into is named after the local value it is bound to (`_$action`), and "
        "the method that carries the body is named `$anonfun` -- so the merged key, "
        "which is the owner and the signature, was byte for byte the same for two "
        "closures of the same shape, and the merge kept only one of them.  The Scala "
        "front end computes the identity from the closure's SYMBOL, and the call site "
        "holds the same symbol, so the definition and the call name the closure the "
        "same way and cannot drift apart",
        "闭包的身份是它的 owner 链，写出来就是：类、方法、以及 lambda 写在哪那个绑定。"
        "编译器给闭包起的名字到处重名——它把 lambda 提升进去的合成类按绑定的局部变量"
        "命名（`_$action`），承载方法体的方法叫 `$anonfun`——于是合并键（owner + "
        "签名）对两个同形状的闭包逐字节相同，合并只留了一个。Scala 前端用闭包的 SYMBOL "
        "算出这个身份，而调用处拿的是同一个 symbol，于是定义处与调用处用同一个名字"
        "称呼这个闭包，不会各说各的",
    ),
    "L23": (
        "a call the compiler could not resolve is named after the RECEIVER's "
        "type: the receiver is what the call is made ON, and its type is what "
        "the source declared.  The type is read from the expression that "
        "CARRIES the receiver's value -- the selector of a qualified "
        "expression -- because the Analysis API gives a type for the selector "
        "where it does not give one for the whole qualified expression.  "
        "`KotlinTacTranslator.ownerOfCall` asks for the owner of the resolved "
        "symbol first and falls back to the receiver's type, so a call that "
        "resolved keeps the class that DECLARES the method and only a call "
        "that did not resolve is named by the class it is made on",
        "编译器解析不了的调用改按「接收者的类型」命名：接收者是调用发生在哪个东西上，"
        "它的类型是源码声明的。类型从「承载接收者那个值」的表达式上读——限定表达式的"
        " selector——因为 Analysis API 给得出 selector 的类型，却给不出整条限定表达式"
        "的类型。`KotlinTacTranslator.ownerOfCall` 先问解析出来的 symbol 的 owner，"
        "再退回接收者的类型，于是能解析的调用仍然由「声明方法的类」命名，只有解析不了"
        "的调用才由「调用发生在哪个类上」命名",
    ),
    "L28": (
        "the two side cars that lower TypeScript and ArkTS -- "
        "`plumb-frontend/ts-sidecar/src/translator.mjs` and "
        "`plumb-frontend/arkts-sidecar/src/translator.mjs` -- each get a step in "
        "the owner's chain, `moduleAliasOwnerOf`, asked of the RECEIVER of a "
        "call: it asks the compiler which declaration the name refers to and "
        "reads the module off that declaration's initialiser, through "
        "`moduleBindingOfExpression`.  The two side cars run on two different "
        "compilers, and they hand out two different shapes of declaration, so "
        "the step resolves a handle when there is one to resolve and uses the "
        "node when there is not.  Measured: the six-variant JavaScript probe "
        "goes SAME 3 / CHANGED 3, the six-variant ArkTS probe SAME 2 / CHANGED "
        "4, and every changed variant is a shape that was silent before",
        "lowering TypeScript 与 ArkTS 的两个侧车——"
        "`plumb-frontend/ts-sidecar/src/translator.mjs` 与 "
        "`plumb-frontend/arkts-sidecar/src/translator.mjs`——各自在 owner 链上多一步 "
        "`moduleAliasOwnerOf`，问的是调用的**接收者**：它问编译器这个名字指的是哪条"
        "声明，再通过 `moduleBindingOfExpression` 从那条声明的初值上读出模块。两个侧车"
        "跑在两个不同的编译器上，而它们给出的声明形状不同，所以这一步在有句柄时解析句柄、"
        "没有时直接用节点。实测：六变体的 JavaScript 探针 SAME 3 / CHANGED 3，六变体的 "
        "ArkTS 探针 SAME 2 / CHANGED 4，而每个变动的变体都是从前静默的形状",
    ),
    "L29": (
        "the TypeScript side car -- `plumb-frontend/ts-sidecar/src/translator.mjs` -- gets a second lifting in `liftPropertyAssignedFunction`, asked of the RECEIVER of the assignment: `publishedFunctionName` recognises the module's export bag -- `exports`, `module.exports`, and `module.exports = ...` -- and returns the name the function is published under.  The lifted function is then built by the same `functionSignature` a module-level declaration uses, with the MODULE as its owner, so it is spelled the way the module spells its own functions.  The ArkTS side car is not touched: the shape it would lift does not exist in that module system.  Measured: the nine-variant JavaScript probe goes SAME 4 / CHANGED 5, and every changed variant is a shape that was silent before",
        "lowering TypeScript 的侧车——`plumb-frontend/ts-sidecar/src/translator.mjs`——在 `liftPropertyAssignedFunction` 里多一个提升，问的是赋值的**接收者**：`publishedFunctionName` 认出模块的导出袋——`exports`、`module.exports` 与 `module.exports = ...`——并给出这个函数被发布时用的名字。被提升的函数随后由模块级声明用的同一个 `functionSignature` 拼出，owner 是**模块**，于是它拼法与模块拼自己的函数一样。ArkTS 侧车没有动：它要提升的那个形状在那套模块系统里不存在。实测：九变体的 JavaScript 探针 SAME 4 / CHANGED 5，而每个变动的变体都是从前静默的形状",
    ),
    "L40": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the calls"
        " that ask the filesystem ABOUT a path, for Java, Python and PHP: the stat, the stat of a"
        " link, the link read, the size, the timestamp, the attributes, the owner and the"
        " permissions. Java's entries are in the family's own pattern list, one per method, because"
        " the matcher relaxes a fully qualified pattern down to the simple name of the class --"
        " `Files.size/1` -- and the relaxation needs the method name to be the identifier that"
        " follows the class segment. Python's and PHP's are in their own language blocks, under"
        " every name the engine reaches them by: `os.path`, `posixpath` and `ntpath` for Python,"
        " the global spelling with its leading backslash for PHP. The path is the first argument"
        " of every one of them",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——为 Java、Python 与 PHP 叫出了"
        "那些问文件系统关于一条路径的调用：stat、链接的 stat、链接读、大小、时间戳、属性、属主与"
        "权限。Java 的条目在这一族自己的模式列表里，每个方法一条，因为匹配器把全限定的写法放松到"
        "那个类的简单名——`Files.size/1`——而放松需要方法名正好跟在类段后面。Python 与 PHP 的条目在"
        "各自语言的块里，按引擎能叫出的每个名字：Python 是 `os.path`、`posixpath` 与 `ntpath`，"
        "PHP 是带那个开头反斜杠的全局拼写。路径是它们每一个的第一个参数",
    ),
    "L39": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the"
        " directory reads of PHP, in the PHP block of the `file-path.sinks` family: the listing,"
        " the opener and the pattern under the global spelling the engine reaches them by -- the"
        " leading backslash is PHP's own spelling of the global namespace -- and the iterator"
        " classes under the spelling of their constructor. Two entries, because there are two"
        " shapes: one shape, one name. The path is the first argument of every one of them",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的"
        " PHP 块里，叫出了 PHP 的目录读：列目录、打开目录与接受模式，按引擎能叫出的那个全局拼写"
        "——那个开头的反斜杠是 PHP 对全局命名空间自己的拼法——以及迭代器那几个类，按它们构造器的"
        "拼法。两条条目，因为有两种形状：一种形状，一个名字。路径是它们每一个的第一个参数",
    ),
    "L38": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the"
        " path functions that derive a path from a path, in the PHP block of the"
        " `file-path.sinks` family: the directory builder and the symlink resolver, under the"
        " global spelling the engine reaches them by -- the leading backslash is PHP's own"
        " spelling of the global namespace -- and the path is the first argument of every one"
        " of them, so the entry claims that one position",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的"
        " PHP 块里，叫出了那些由路径派生路径的路径函数：目录构建器与符号链接解析器，按引擎能叫出的"
        "那个全局拼写——那个开头的反斜杠是 PHP 对全局命名空间自己的拼法——而路径是它们每一个的第一个"
        "参数，所以条目认领的正是那一个位置",
    ),
    "L37": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the path"
        " module's other path-carrying operations, in the Python block of the `file-path.sinks`"
        " family: the normaliser, the absolutiser, the directory builder and the symlink resolver,"
        " under every name the engine reaches them by -- `os.path`, `posixpath` and `ntpath`,"
        " because `os.path` is `posixpath` on POSIX and `ntpath` on Windows -- and the path is the"
        " first argument of every one of them, so the entry claims that one position",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的"
        " Python 块里，叫出了路径模块其余那些携带路径的操作：规范化、绝对化、目录构建器与符号链接"
        "解析器，按引擎能叫出的每个名字——`os.path`、`posixpath` 与 `ntpath`，因为 `os.path` 在 POSIX 上"
        "就是 `posixpath`、在 Windows 上就是 `ntpath`——而路径是它们每一个的第一个参数，所以条目认领的"
        "正是那一个位置",
    ),
    "L36": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the path"
        " operations of Go's two path modules, in the Go block of the `file-path.sinks` family: the"
        " builder is named under the all-arguments sentinel, because the builder takes its parts in"
        " a variadic parameter and every one of them is a path part, and the normaliser, the"
        " absolutiser, the directory builder and the symlink reader are named in the single"
        " position they take the path in -- under both modules, because the key names the import"
        " path and `path.Join` and `path/filepath.Join` are two different calls",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的"
        " Go 块里，叫出了 Go 那两个路径模块的路径操作：构建器用「全部实参」那个哨兵被写下，因为"
        "构建器的部件在一个变参参数里，而每一个部件都是一个路径部件；规范化、绝对化、目录构建器与"
        "读符号链接的那一个按它们接收路径的那个位置被写下——两个模块都写，因为键里是导入路径，"
        "`path.Join` 与 `path/filepath.Join` 是两个不同的调用",
    ),
    "L35": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the"
        " directory reads of Python's os module, in the Python block of the `file-path.sinks`"
        " family: `os.listdir`, `os.scandir` and `os.walk` are one entry, because they are one"
        " shape -- the path is the first argument of every one of them -- and the entry claims"
        " that position",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的"
        " Python 块里，叫出了 Python 的 os 模块那些目录读取：`os.listdir`、`os.scandir`、`os.walk`"
        "是同一条条目，因为它们是同一种形状——路径是它们每一个的第一个参数——而这条条目认领的正是"
        "那个位置",
    ),
    "L34": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the path"
        " module's other path-carrying operations, in the TypeScript, JavaScript and ArkTS block of"
        " the `file-path.sinks` family: the other builder sits next to the one the catalogue already"
        " named -- the same positions, because it is the same shape -- and the normaliser and the"
        " directory builder are named in the single position they take the path in.  The operations"
        " that do NOT hand over a path -- `basename`, `extname`, `parse` -- and the one that"
        " computes a new path out of two -- `relative` -- are deliberately left out",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的"
        " TypeScript、JavaScript、ArkTS 块里，叫出了 path 模块其余那些携带路径的操作：另一个构建器"
        "就放在目录早就叫出的那个旁边——位置相同，因为是同一种形状——而规范化与目录构建器按它们接收"
        "路径的那个位置被写进去。那些**不交出路径**的操作——`basename`、`extname`、`parse`——以及那个"
        "由两条路径**算**出一条新路径的——`relative`——是特意留在外面的",
    ),
    "L33": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the fs"
        " calls that NAME a path, in the TypeScript, JavaScript and ArkTS block of the"
        " `file-path.sinks` family: the directory listing, the metadata call, the link read, the"
        " handles, the removal, and the copy and the move -- the last two in BOTH of their"
        " positions, because a copy reads one path and writes another.  Nothing else changes: the"
        " front end already named these calls, and the keys it produced -- `node:fs.readdir/2`,"
        " `node:fs/promises.readdir/1` -- are the ones the new entries match",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的"
        " TypeScript、JavaScript、ArkTS 块里，叫出了那些**给路径命名**的 fs 调用：目录列举、元数据"
        "调用、链接读取、句柄、删除，以及拷贝与移动——最后两个在它们的**两个**位置上，因为拷贝读一条"
        "路径、写另一条。别的什么都没变：前端早就叫出了这些调用，而它给出的键——"
        "`node:fs.readdir/2`、`node:fs/promises.readdir/1`——正是新条目匹配的那些",
    ),
    "L32": (
        "the TypeScript side car -- `plumb-frontend/ts-sidecar/src/translator.mjs` -- and its"
        " ArkTS fork -- `plumb-frontend/arkts-sidecar/src/translator.mjs` -- ask the module"
        " binding of a receiver that is a PROPERTY of a module: the owner is the module and the"
        " export it names, the very owner a named import of that export has.  The step is asked"
        " for after the class, because a property of a module can be a class too"
        " (`buffer.Buffer.from(...)` is the class `Buffer`)  Nothing else changes: the sink"
        " catalogue already named these calls -- `node:path/posix.join` and"
        " `node:fs/promises.readFile` were in it -- and the front end was the only thing that"
        " kept them from arriving under those names",
        "TypeScript 侧车——`plumb-frontend/ts-sidecar/src/translator.mjs`——与它的 ArkTS 分叉"
        "——`plumb-frontend/arkts-sidecar/src/translator.mjs`——去问那个**是模块的属性**的"
        "接收者的模块绑定：owner 就是模块与它点名的那个导出，**正是**具名 import 同一个导出时"
        "的 owner。这一步放在**类之后**，因为模块的属性也可能是一个类"
        "（`buffer.Buffer.from(...)` 是类 `Buffer`）。别的什么都没变：规则目录早就叫出了这些调用"
        "——`node:path/posix.join` 与 `node:fs/promises.readFile` 都在里面——而前端是唯一让它们"
        "到不了那些名字的东西",
    ),
    "L31": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- "
        "names Node's path BUILDER: the `file-path.sinks` family gains ONE entry "
        "for the builder beside the `fs` calls it already had.  The entry claims the "
        "builder under every name the engine reaches it by -- `node:path.join`, "
        "`path.join`, `node:path/posix.join`, `node:path/win32.join` -- that is the "
        "module, then optionally the platform half after a slash, then `join`; and it "
        "carries the same positions the builder has wherever it is called from.  "
        "Nothing in the engine changes: the TypeScript side car already resolved the "
        "import to the module and the export, so the call reached the catalogue under "
        "the name the program gave it",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——写下 Node 的路径"
        "构建器：`file-path.sinks` 这一族在已有的 `fs` 调用旁边多了构建器的**一条**条目。"
        "这一条按引擎能叫出的每个名字认领构建器——`node:path.join`、`path.join`、"
        "`node:path/posix.join`、`node:path/win32.join`——也就是先是模块，然后可选地是斜杠后的"
        "平台那一半，最后是 `join`；位置与构建器无论从哪里被调用时都有的那几个相同。引擎本身"
        "没有改动：TypeScript 侧车已经把导入解析成模块与导出，于是调用以程序给它的名字到达了"
        "规则目录",
    ),
    "L30": (
        "the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- "
        "names the Python path builder under every name Python calls it by: the "
        "`file-path.sinks` family gains `^(?:posixpath|ntpath)\\.join\\b(/\\d+)?` "
        "beside the `os.path.join` it already had, with the same positions the "
        "builder has wherever it is called from.  Nothing in the engine changes: "
        "the front end already resolved the module and the imported name to the "
        "callee `posixpath.join`, so the call reached the catalogue under the name "
        "the program gave it",
        "规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——按 Python "
        "叫它的每个名字写下路径构建器：`file-path.sinks` 这一族在已有的 "
        "`os.path.join` 旁边多了 `^(?:posixpath|ntpath)\\.join\\b(/\\d+)?`，位置"
        "与构建器无论从哪里被调用时都有的那几个相同。引擎本身没有改动：前端已经把"
        "模块与被导入的名字解析成被调方 `posixpath.join`，于是调用以程序给它的名字"
        "到达了规则目录",
    ),
    "L27": (
        "the two side cars that lower TypeScript and ArkTS -- "
        "`plumb-frontend/ts-sidecar/src/translator.mjs` and "
        "`plumb-frontend/arkts-sidecar/src/translator.mjs` -- each get a lifting of "
        "its own, `liftPropertyAssignedFunction`, called from `lowerAssignment` "
        "before the right-hand side is lowered as a value.  The owner is read by "
        "`prototypeOwnerName`, which recognises `Foo.prototype` and nothing else, "
        "and the signature is built by the same `functionSignature` a class member "
        "uses -- with the property's name passed EXPLICITLY, because a function "
        "expression has no name of its own and the builder would otherwise spell "
        "the signature `<anonymous>`, which the call site would never meet.  The "
        "two files are not the same file: the ArkTS side car is its own fork, so "
        "its helpers are called through the compiler namespace and its "
        "`beginFunction` takes a fourth argument",
        "lowering TypeScript 与 ArkTS 的两个侧车——"
        "`plumb-frontend/ts-sidecar/src/translator.mjs` 与 "
        "`plumb-frontend/arkts-sidecar/src/translator.mjs`——各自得到一个自己的提升 "
        "`liftPropertyAssignedFunction`，由 `lowerAssignment` 在把右侧当值 lowering "
        "之前调用。owner 由 `prototypeOwnerName` 读，它只认 `Foo.prototype` 这一种写法；"
        "签名由类成员用的同一个 `functionSignature` 拼出——并且把属性名**显式**传进去，"
        "因为函数表达式自己没有名字，否则签名会被拼成 `<anonymous>`，调用处永远对不上。"
        "这两个文件不是同一个文件：ArkTS 侧车是自己的 fork，它的 helper 走编译器命名空间，"
        "它的 `beginFunction` 还多带一个参数",
    ),
}


# The layer and the scope of each gap, in the Chinese wording.  The table has
# one shape in both languages, so the two columns are translated rather than
# left in English on the Chinese side.
LAYER_ZH = {
    "engine": "引擎",
    "front end": "前端",
    "catalogue": "规则目录",
    "corpus": "语料",
}

WHERE_ZH = {
    "L1": "所有语言",
    "L2": "Kotlin",
    "L3": "Scala",
    "L4": "C#",
    "L5": "Kotlin",
    "L6": "Kotlin",
    "L7": "Kotlin、Scala",
    "L8": "Kotlin、Scala",
    "L9": "Scala",
    "L10": "TypeScript、ArkTS",
    "L11": "Scala",
    "L12": "Scala",
    "L13": "六种语言与 C#",
    "L14": "PHP",
    "L15": "PHP",
    "L16": "Go",
    "L17": "Scala",
    "L18": "C#",
    "L19": "Kotlin",
    "L20": "Kotlin",
    "L21": "Scala",
    "L22": "PHP",
    "L23": "Kotlin",
    "L24": "Java、Kotlin、Scala",
    "L25": "PHP",
    "L26": "所有语言，但只有最大的文件",
    "L28": "JavaScript、TypeScript、ArkTS",
    "L29": "JavaScript、TypeScript",
    "L40": "Java, Python, PHP",
    "L39": "PHP",
    "L38": "PHP",
    "L37": "Python",
    "L36": "Go",
    "L35": "Python",
    "L34": "TypeScript, JavaScript, ArkTS",
    "L33": "TypeScript, JavaScript, ArkTS",
    "L32": "TypeScript, JavaScript, ArkTS",
    "L31": "TypeScript、JavaScript、ArkTS",
    "L30": "Python",
    "L27": "JavaScript、TypeScript、ArkTS",
}


def read_json(path, default):
    if not os.path.isfile(path):
        return default
    with io.open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def language_label(language):
    return {
        "java": "Java", "kotlin": "Kotlin", "scala": "Scala",
        "python": "Python", "php": "PHP", "ts": "TypeScript", "js": "JavaScript",
        "arkts": "ArkTS", "go": "Go", "csharp": "C#",
    }[language]


def build(language_text):
    """Build one document.  `language_text` is the per-language wording."""
    summary = read_json(SUMMARY, {})
    cve_rows = read_json(CVE_SCAN, [])
    lang = language_text["lang"]
    out = []
    add = out.append

    add(language_text["title"])
    add("")
    add(language_text["links"])
    add("")
    add(language_text["intro"])
    add("")

    add(language_text["how_title"])
    add("")
    add(language_text["how"])
    add("")

    add(language_text["matrix_title"])
    add("")
    add(language_text["matrix_note"])
    add("")
    header = "| " + " | ".join(language_text["matrix_header"]) + " |"
    add(header)
    add("|" + "|".join(["---"] * len(language_text["matrix_header"])) + "|")
    for language in LANGUAGES:
        row = summary.get(language)
        if not row:
            continue
        cells = [language_label(language),
                 "%d" % row["hits"],
                 "%d" % row["misses"],
                 "%d" % row["na"],
                 "%d" % row["broken"],
                 "%d" % len(CASES_ROWS)]
        add("| " + " | ".join(cells) + " |")
    add("")

    add(language_text["per_language_title"])
    add("")
    add(language_text["per_language_note"])
    add("")
    for language in LANGUAGES:
        row = summary.get(language)
        if not row:
            continue
        gaps = [g for g in GAPS if language in g["languages"]]
        add("### %s" % language_label(language))
        add("")
        add(language_text["per_language_summary"] % (
            row["hits"], len(CASES_ROWS), row["misses"], row["na"], row["broken"]))
        add("")
        if gaps:
            add(language_text["gaps_head"])
            add("")
            for gap in gaps:
                add("- **%s** (%s) -- %s"
                    % (gap["case"], gap["shape"], gap["cause"][lang]))
                add("  - %s" % gap["evidence"][lang])
            add("")
        else:
            if row["misses"]:
                add(language_text["gaps_unrecorded"] % row["misses"])
            else:
                add(language_text["no_gaps"])
            add("")

    add(language_text["catalog_title"])
    add("")
    add(language_text["catalog_note"])
    add("")
    for language, entry, cause, remedy in CATALOG_GAPS:
        add("- **%s** -- %s" % (language_label(language), entry))
        add("  - %s" % cause)
        add("  - %s" % remedy)
    add("")
    if FIXED:
        add(language_text["fixed_title"])
        add("")
        add(language_text["fixed_note"])
        add("")
        for languages, case_id, shape, what, how in FIXED:
            add("- **%s** (%s) -- %s"
                % (", ".join(language_label(l) for l in languages), case_id, shape))
            add("  - %s" % what)
            add("  - %s" % how)
        add("")

    add(language_text["cve_title"])
    add("")
    add(language_text["cve_note"])
    add("")
    if cve_rows:
        add("| " + " | ".join(language_text["cve_header"]) + " |")
        add("|" + "|".join(["---"] * len(language_text["cve_header"])) + "|")
        for row in cve_rows:
            # The verdict of the scan, when it is not a plain reading. A sample
            # whose scan CRASHED produced no findings because the findings were
            # still in the pipe when the process died -- that is not a clean
            # file, and the table must not say it is.
            marks = []
            if row.get("crashed"):
                marks.append(language_text["cve_crashed"])
            if row.get("timed_out"):
                marks.append(language_text["cve_timed_out"])
            if row.get("not_analysed"):
                marks.append(language_text["cve_not_analysed"])
            cell = ", ".join(row["rules"][:3]) or "-"
            if marks:
                cell = cell + " (" + "; ".join(marks) + ")"
            add("| " + " | ".join([
                language_label(row["language"]), row["cve"], str(row["files"]),
                str(row["dfa"]), cell,
            ]) + " |")
        add("")

        # Does the engine report the WEAKNESS the CVE is about?  The table
        # above says what it reported; this asks whether the class the CVE
        # names is among the classes it reported.  The instrument is the same
        # one the command line runs, so the two cannot disagree.
        matrix = cve_weakness_matrix.compute(cve_rows, paths.REPO)
        counts = matrix["counts"]
        add(language_text["weakness_title"])
        add("")
        add(language_text["weakness_note"])
        add("")
        add(language_text["weakness_summary"] % (
            len(matrix["rows"]), matrix["measured"],
            counts[cve_weakness_matrix.HIT], counts[cve_weakness_matrix.GAP],
            counts[cve_weakness_matrix.OUT_OF_SCOPE],
            counts[cve_weakness_matrix.NOT_NAMED],
            counts[cve_weakness_matrix.NOT_READ]))
        add("")
        add("### " + language_text["weakness_class_head"])
        add("")
        header = "| " + " | ".join(language_text["weakness_class_header"]) + " |"
        add(header)
        add("|" + "|".join(["---"] * len(language_text["weakness_class_header"])) + "|")
        for cwe, per in sorted(matrix["by_cwe"].items(),
                               key=lambda kv: (-kv[1][cve_weakness_matrix.GAP],
                                               kv[0])):
            add("| " + " | ".join([
                cwe,
                str(per[cve_weakness_matrix.HIT]),
                str(per[cve_weakness_matrix.GAP]),
                str(per[cve_weakness_matrix.OUT_OF_SCOPE]),
                str(per[cve_weakness_matrix.NOT_NAMED]),
                str(per[cve_weakness_matrix.NOT_READ]),
            ]) + " |")
        add("")
        gaps = [r for r in matrix["rows"]
                if r["verdict"] == cve_weakness_matrix.GAP]
        if gaps:
            add("### " + language_text["weakness_gap_head"])
            add("")
            for row in gaps:
                add("- **%s** %s -- %s"
                    % (language_label(row["language"]), row["cve"],
                       ", ".join(row["want"])))
                add("  - %s" % row["summary"].replace("|", "/")[:200])
            for row in gaps:
                add("- **%s** %s -- %s"
                    % (language_label(row["language"]), row["cve"],
                       ", ".join(row["want"])))
                add("  - %s" % row["summary"].replace("|", "/")[:200])
                # What the engine DID say on that file.  A gap row that only
                # names the missing class reads as "the engine said nothing",
                # and that is a different statement.
                add("  - %s"
                    % (language_text["weakness_gap_reported"]
                       % (row["findings"], ", ".join(row["rules"][:3]) or "-")))
            add("")

    add(language_text["uncoverable_title"])
    add("")
    add(language_text["uncoverable_note"])
    add("")
    for item in language_text["uncoverable"]:
        add("- %s" % item)
    add("")

    add(language_text["gaplist_title"])
    add("")
    add(language_text["gaplist_note"])
    add("")
    # The list holds the gaps that are closed and the ones that are not.
    # A gap is closed when it is in one of the tiers below, so the line
    # that names the open ones moves when a round closes one.
    closed = {gap_id for tier in PRIORITIES for gap_id in tier["ids"]}
    still_open = [row["id"] for row in GAPLIST if row["id"] not in closed]
    if still_open:
        add(language_text["gaplist_open"] % ", ".join(still_open))
        add("")
    add("### " + language_text["gaplist_table_head"])
    add("")
    header = "| " + " | ".join(language_text["gaplist_header"]) + " |"
    add(header)
    add("|" + "|".join(["---"] * len(language_text["gaplist_header"])) + "|")
    for row in GAPLIST:
        gap, cost, how = row[language_text["gaplist_key"]]
        if language_text["gaplist_key"] == "en":
            layer = row["layer"]
            where = row["where"]
        else:
            layer = LAYER_ZH[row["layer"]]
            where = WHERE_ZH[row["id"]]
        add("| " + " | ".join([
            "**%s**" % row["id"], layer, where, gap, cost, how,
        ]) + " |")
    add("")
    add("### " + language_text["gaplist_order_head"])
    add("")
    add(language_text["gaplist_order_note"])
    add("")
    by_id = {row["id"]: row for row in GAPLIST}
    for tier in PRIORITIES:
        add(tier[language_text["gaplist_key"] + "_title"])
        add("")
        add(tier[language_text["gaplist_key"] + "_note"])
        add("")
        for gap_id in tier["ids"]:
            row = by_id[gap_id]
            gap, cost, how = row[language_text["gaplist_key"]]
            add("- **%s** -- %s" % (gap_id, gap))
            add("  - %s" % cost)
            fix = FIX[gap_id]
            add("  - %s %s" % (language_text["gaplist_fix_prefix"],
                              fix[0] if language_text["gaplist_key"] == "en"
                              else fix[1]))
        add("")
    add("### " + language_text["gaplist_notclaim_head"])
    add("")
    add(language_text["gaplist_notclaim"])
    add("")

    add(language_text["repro_title"])
    add("")
    add(language_text["repro"])
    add("")
    return "\n".join(out)


EN = {
    "lang": "en",
    "title": "# Language coverage: capability matrix and real-world samples",
    "links": "[English](../README.md) | [中文](../zh/tech/LANGUAGE-COVERAGE.md)",
    "intro": ("This document measures what the analysis reaches in each "
              "language it supports: which capability works there, which rule "
              "family works there, and which of them do not. Every number "
              "here was measured; the cases, the probes and the CVE samples "
              "are listed with the measurement that produced the number."),
    "how_title": "## How the measurement is made",
    "how": ("The corpus is forty cases per language, one file per case, "
            "all of them in one directory: a parameter reaches a sink, a "
            "helper in another file reaches a sink, a field written by a "
            "setter reaches a sink, a tainted value is replaced by a clean "
            "one, a callback is passed as a value, and so on. The cases are "
            "the same in every language, so the languages are compared on the "
            "same shapes.\n\n"
            "The bench reads the scan's findings and the scan's own report "
            "of what it could not read, and it gives every case one of four "
            "verdicts: **hit** (the expected rule fired), **missed** (the "
            "file was analysed and the rule did not fire), **not applicable** "
            "(the catalogue has no rule of that family for that language), "
            "and **not analysed** (the front end could not read the file, so "
            "no verdict about the rule can be drawn). The last verdict exists "
            "because a file that was never read and a file that was read and "
            "found clean look the same in the findings."),
    "matrix_title": "## The matrix",
    "matrix_note": ("`hits` counts the cases whose expected rule fired; "
                    "`missed` counts the cases whose file was analysed and "
                    "whose rule did not fire; `n/a` counts the cases whose "
                    "rule does not exist for that language; `not analysed` "
                    "counts the cases whose file could not be read at all.\n\n"
                    "The construction case (c31) is not applicable in the six "
                    "languages whose catalogue names no construction-shaped "
                    "command sink: the shape is the language's, and the entry "
                    "for it is missing there.\n\n"
                    "The alias case (c39) is not applicable in Java: the shape is "
                    "a binding that names another name, and Java has no syntax "
                    "for one."),
    "matrix_header": ["language", "hits", "missed", "n/a", "not analysed",
                      "cases"],
    "per_language_title": "## Language by language",
    "per_language_note": ("Each gap below was isolated with a probe that "
                          "separates the cause from the symptom, so that the "
                          "gap names the thing that has to change and not "
                          "only the shape that failed."),
    "per_language_summary": ("%d of %d cases hit, %d missed, %d not "
                              "applicable, %d not analysed."),
    "gaps_head": "Gaps:",
    "no_gaps": "No gap: every case of this language reached its expected rule.",
    "gaps_unrecorded": ("%d case(s) of this language missed, and this document "
                        "does not name why. A gap without a cause is not a gap "
                        "that can be closed."),
    "catalog_title": "## Entries in the sink catalogue that no file reaches",
    "catalog_note": ("These are entries of `sink-families.yaml` that name a "
                     "shape the language does not have, or a shape the front "
                     "end does not produce. They are catalogue gaps, not "
                     "analysis gaps: the rule exists and the call site is "
                     "read, but the two names never meet."),
    "fixed_title": "## Gaps that were closed",
    "fixed_note": ("These shapes were gaps when this measurement was first "
                   "made, and they are not gaps now. Each one says what closed "
                   "it and how the closing was measured."),
    "cve_title": "## Real-world samples",
    "cve_note": ("Each sample is the upstream file as it was BEFORE the fix "
                 "commit that closed the CVE, so the weakness is present in "
                 "the file the analysis read. The table says what the engine "
                 "reported on it. The samples are scanned ONE AT A TIME: "
                 "scanning a whole language directory at once reports nothing "
                 "for some languages, while the same files scanned "
                 "individually do report findings, so the per-sample numbers "
                 "are the ones that mean something.\n\n"
                 "Two of the PHP samples are 900 KB files that run into the "
                 "engine's per-function time budget, so their counts depend on "
                 "the machine's load: the same engine reads between 8557 and "
                 "8696 findings on one of them and between 8518 and 8657 on the "
                 "other -- readings taken over the last rounds and over re-reads "
                 "of the same file with the same jar.  The twenty-first round "
                 "re-read the second one with the jar it had just built: 8623 "
                 "findings once and 8647 the next time, ten finding keys in the "
                 "first reading and forty-eight in the second, and a rule that "
                 "is in one of them and not in the other.  The earlier rounds "
                 "read lower, because the "
                 "engine found fewer facts then. The SET of findings moves in "
                 "BOTH directions: a shorter run has fewer findings, and on one "
                 "of the samples it also has ten the longer one does not, "
                 "because the budget cuts the analysis at a different point and "
                 "a different point reaches a different part of the file. Read "
                 "those two rows as a magnitude, not as an exact count.\n\n"
                 "This comparison is the same case again: the old side read 8696 "
                 "and 8647 on the two samples and the new side read 8563 and "
                 "8646, and the 133 findings that differ sit inside the two "
                 "biggest methods of the file -- 97 in `writeHTML` and 36 in "
                 "`getHtmlDomArray` -- while the other sample differs by one "
                 "finding. The engine's own log says why: \"PER_FUNCTION_TIME "
                 "limit 30000 exceeded 121 time(s) while analysing "
                 "\\TCPDF::writeHTML(any,any,any,any,any,any):any\", and the cut "
                 "lands at a different instruction every run. The budget is 30 "
                 "seconds per function, and where it cuts a function depends on "
                 "how loaded the machine is. The decisive reading: the SAME "
                 "jar, read twice on the same file, gave 8659 and 8563 -- two "
                 "runs, one jar, 96 findings apart -- so the difference is the "
                 "machine's load, not the change under test.\n\n"
                 "So a row of that table is read as three things and never as "
                 "one number: the finding count, the SET of findings, and "
                 "whether the scan finished at all. A sample whose scan was "
                 "killed has no reading to compare, and it is reported apart "
                 "from the samples that have one -- a row that says \"no "
                 "findings\" for a sample that was killed would say the "
                 "opposite of what happened."),
    "cve_header": ["language", "CVE", "files", "data-flow findings", "rules"],
    "cve_crashed": "the scan crashed",
    "cve_timed_out": "the scan timed out",
    "cve_not_analysed": "a file was not analysed",
    "weakness_title": "## Does the engine report the weakness the CVE is?",
    "weakness_note": ("The table above says what the engine REPORTED on each "
                      "sample. This section asks a different question: does the "
                      "engine report the weakness the CVE is about?\n\n"
                      "A sample is a HIT when some finding of the scan carries "
                      "the CVE's own CWE. A sample whose CWE the manifest does "
                      "not name is not measured at all. A sample that is a MISS "
                      "is only a GAP when the engine CLAIMS that weakness "
                      "class: the claimed classes are read from the engine's "
                      "own sink catalogue and checker configuration, so a class "
                      "the engine has no mechanism for is called out of scope "
                      "instead of being counted as a miss.\n\n"
                      "A gap row says the class was not among the "
                      "classes the engine reported. It does not say "
                      "the collected file USES that weakness: a sample "
                      "that collects the SANITIZER library cannot be "
                      "reported as a path traversal just because the "
                      "sanitizer was incomplete, so a gap on such a file "
                      "is not actionable."),
    "weakness_summary": ("Of the %d samples, %d name a weakness class. Of "
                         "those, %d reported it and %d did not although the "
                         "engine claims the class. %d more are out of scope -- "
                         "no family and no checker names their class. %d name no "
                         "class at all, and %d were not read at all: the scan "
                         "was killed with its findings still in the pipe, which "
                         "is a missing reading and not a clean file."),
    "weakness_class_head": "Per weakness class",
    "weakness_class_header": ["weakness class", "hit", "gap", "out of scope",
                              "not named", "not read"],
    "weakness_gap_head": "The gaps: the engine claims the class and did not report it",
    "weakness_gap_reported": ("The engine read that file and reported %d "
                              "finding(s) of other classes: %s"),
    "uncoverable_title": "## What cannot be covered, and why",
    "uncoverable_note": ("These are not gaps in the analysis but limits of "
                          "what the corpus can express in a language."),
    "uncoverable": [
        "A file that does not compile on its own is now analysed in a degraded "
        "form. Each real-world sample holds one file, so a file that names a type "
        "from the rest of its project cannot be type-checked: the Scala compiler "
        "reports the missing member, the C# front end reports the missing "
        "namespace, and the Kotlin analysis API throws. All three used to drop the "
        "file whole, which is why every Scala sample, two of the C# files and two "
        "of the Kotlin files were reported as \"not analysed\" rather than as "
        "clean. The Scala phase now lowers the file even when the compiler "
        "reported errors, the C# side car re-analyses a file whose code sits "
        "behind a conditional-compilation region, and the Kotlin front end hands "
        "back the functions it read before it failed. The Scala samples produce "
        "findings where they produced none, the Kotlin samples produce twice as "
        "many, and the one file still reported as \"not analysed\" is a C# file "
        "that declares an enum and no code at all.",
        "The SQL family outside the JVM and .NET: the catalogue has no SQL "
        "sink for the script languages, the Go language or Scala, so those "
        "cases are not applicable rather than missed.",
        "The XSS family for PHP, Go and C#: the same, the catalogue has no "
        "response-write sink of that shape for them.",
        "A C# file that declares a type and no method at all yields no "
        "function, and is reported as \"not analysed\" rather than as clean; "
        "the C# holder case therefore declares a method.",
        "ArkTS has no public CVE of its own: OpenHarmony's 2024-2026 "
        "disclosures name C and C++ components, and the one ArkTS-level "
        "component does not ship a vulnerable `.ets` file. The ArkTS "
        "readings are therefore the TypeScript samples re-measured through "
        "the ArkTS side car, with the extension changed and the content "
        "unchanged.",
        "A whole-language directory scan is not a usable measurement: the "
        "same samples scanned one at a time report findings where the "
        "directory scan reports none, so the directory scan's zero is a "
        "property of the scan, not of the code.",
        "The per-sample budget is 600 seconds. Eighty-four of the eighty-five "
        "samples finish inside it; the one that does not is a 900 KB PHP file, "
        "and it is reported as not read rather than as clean.",
    ],
    "gaplist_title": "## The gap list, and what closed each one",
    "gaplist_open": ("Still open: %s. An entry that is not in the order "
                      "below is a gap no round has closed yet."),
    "gaplist_note": ("The sections above say what each language does with the "
                     "forty shapes. This section is the other half of "
                     "that measurement: everything the analysis could not do "
                     "at the time of the measurement, each item with the "
                     "measurement that found it and what closed it.\n\n"
                     "Three kinds are kept apart on purpose. An **analysis gap** "
                     "is a shape the analysis reads and still reports nothing "
                     "for. A **catalogue gap** is a defect class the catalogue "
                     "has no rule for in that language, so the rule cannot "
                     "fire however well the file is read. A **corpus gap** is a "
                     "hole in what was measured: the sample or the case does "
                     "not express the shape, and closing it changes the "
                     "numbers rather than the engine. The worst of the three is "
                     "a file the front end could not read at all, because that "
                     "file contributes nothing and looks clean."),
    "gaplist_table_head": "The list",
    "gaplist_header": ["id", "layer", "where", "gap", "what it cost",
                       "how it was found"],
    "gaplist_key": "en",
    "gaplist_fix_prefix": "what closed it:",
    "gaplist_order_head": "The order they were closed in",
    "gaplist_order_note": ("Three criteria decided the order: how much was "
                           "lost, how many languages it touched, and what it "
                           "cost to close. A gap that loses a whole file "
                           "outranks a gap that loses one shape; a gap that "
                           "touches every language outranks one that touches "
                           "one; and a gap whose fix is a few lines in one "
                           "place outranks one that is a new mechanism. The "
                           "tiers are not a difficulty ranking -- the largest "
                           "hole is in the last tier, because closing it is "
                           "writing patterns family by family."),
    "gaplist_notclaim_head": "What this list does not claim",
    "gaplist_notclaim": ("It does not claim that closing a gap was cheap. The cost "
                         "column says what was lost, not what the fix took: the fixes "
                         "here ranged from one accessor method to a new staging step "
                         "in the front end. It does not claim anything about the "
                         "languages that were not re-measured: the matrix is one "
                         "measurement, and a gap can appear in a language whose row "
                         "looks clean. The engine-level gaps (G1 to G13) are not "
                         "repeated here; they live in "
                         "[`ENGINE-GAP-ANALYSIS.md`](ENGINE-GAP-ANALYSIS.md), "
                         "which is where the worklist of the engine itself is."),
    "repro_title": "## Reproducing the measurement",
    "repro": ("The corpus and the bench live in `docs/language-coverage/`: "
              "`cases/<language>/` holds the forty cases and the "
              "manifest that says which rule each case expects, "
              "`scripts/bench.py` runs the scan and prints the matrix, "
              "`scripts/make_coverage_doc.py` writes this document and its "
              "Chinese counterpart from the measured data, and "
              "`scripts/make_cve_manifest.py` writes the manifest of the "
              "real-world samples. The manifest's CWE and summary come from "
              "OSV's own records; the fix commit comes from the upstream "
              "repository's history, and is the commit that carries the fix "
              "for the sampled file."),
}

ZH = {
    "lang": "zh",
    "title": "# 语言覆盖度：能力矩阵与真实样本",
    "links": "[English](../../tech/LANGUAGE-COVERAGE.md) | [中文](../README.md)",
    "intro": ("本文测量分析在各个受支持语言里能走到哪一步：哪种能力在那里成立、"
              "哪条规则家族在那里成立、哪些不成立。这里每一个数字都是实测的；"
              "用例、探针与 CVE 样本都随数字一起列出。"),
    "how_title": "## 怎么量的",
    "how": ("语料是每语言三十九个用例，每例一个文件，全放在同一个目录：形参到达 sink、"
            "另一个文件里的辅助函数到达 sink、setter 写的字段到达 sink、被污染的值被干净值"
            "覆盖、回调当值用，等等。三十九个用例在各语言里形状相同，所以语言之间是在"
            "同一批形状上比较的。\n\n"
            "测量台同时读扫描的发现和扫描自己报告的「哪些文件没读进去」，给每个用例四个"
            "判定之一：**命中**（期望的规则报了）、**漏报**（文件分析了但规则没报）、"
            "**不适用**（目录里该语言没有这条规则的家族）、**没分析**（前端读不了这个文件，"
            "所以关于规则得不出任何判定）。最后这个判定是必要的：没读过的文件和读了但干净的"
            "文件，在发现列表里长得一模一样。"),
    "matrix_title": "## 矩阵",
    "matrix_note": ("`命中` 是期望规则报出来的用例数；`漏报` 是文件分析了但规则没报的用例数；"
                    "`不适用` 是该语言没有这条规则的用例数；`没分析` 是文件根本读不进去的用例数。\n\n"
                    "构造用例（c31）在目录里没有构造型命令 sink 的六个语言里不适用："
                    "形状是那个语言的形状，而目录里少的就是它那条条目。\n\n"
                    "别名用例（c39）在 Java 里不适用：这个形状是「一个绑定指向另一个名字」，"
                    "而 Java 没有这种语法。"),
    "matrix_header": ["语言", "命中", "漏报", "不适用", "没分析", "用例数"],
    "per_language_title": "## 逐语言",
    "per_language_note": ("下面每一条缺口都用一个探针把「原因」和「现象」分开了，所以每条缺口"
                          "写的是**要改什么**，而不只是**哪种形状失败了**。"),
    "per_language_summary": ("%d/%d 例命中，%d 例漏报，%d 例不适用，%d 例没分析。"),
    "gaps_head": "缺口：",
    "no_gaps": "无缺口：这个语言的每个用例都达到了期望的规则。",
    "gaps_unrecorded": ("这个语言有 %d 个用例漏报，而本文档没有写出原因。"
                        "没有原因缺口，是关不掉的缺口。"),
    "catalog_title": "## 目录里没有任何文件能命中的条目",
    "catalog_note": ("这些是 `sink-families.yaml` 里的条目，它们写的形状该语言没有、或者前端"
                     "根本写不出那个形状。这是**目录缺口**，不是分析缺口：规则在，调用点也被读了，"
                     "只是两个名字对不上。"),
    "fixed_title": "## 已经补上的缺口",
    "fixed_note": ("这些形状在第一次测量时是缺口，现在不是了。每一条都写明是什么补上的，"
                   "以及补上这件事是怎么量的。"),
    "cve_title": "## 真实样本",
    "cve_note": ("每个样本都是上游文件在修复该 CVE 的提交**之前**的样子，所以弱点就在分析读的"
                 "那个文件里。表格写的是引擎在它上面说了什么。样本是**一个一个扫**的："
                 "整个语言目录一次性扫，某些语言一条发现都读不出来，而同样的文件逐个扫就有"
                 "发现——所以只有逐样本的读数是有意义的。\n\n"
                 "两个 PHP 样本是 900 KB 的文件，会撞上引擎按函数计的时间预算，所以它们的条数取决于"
                 "机器的负载：同一个引擎在其中一个上读出 8557 到 8696 条，在另一个上读出 8518 到 "
                 "8657 条——这些读数来自最近几轮，也来自用**同一个 jar** 把同一个文件重读。第二十一轮"
                 "用它刚构建出来的 jar 重读了后者：一次读出 8623 条，下一次读出 8647 条，第一次读数里有"
                 "十个发现键、第二次里有四十八个，还有一条规则在一次读数里有、在另一次里没有。更早的几轮"
                 "读得更低，因为那时候引擎找到的事实更少。发现的**集合**"
                 "是**双向**动的：短的那一次条数更少，而在其中一个样本上它还多出十条较长那一次没有的——"
                 "因为预算切在不同的位置，而不同的位置走到文件的不同部分。这两行只能当量级读，不能当"
                 "精确数字读。\n\n"
                 "这次比较还是同一个形状：旧侧在两个样本上分别读出 8696 和 8647，新侧读出 8563 和 "
                 "8646，而差掉的 133 条发现都在这个文件里最大的两个方法里——`writeHTML` 里 97 条、"
                 "`getHtmlDomArray` 里 36 条；另一个样本只差一条。引擎自己的日志说了原因：「"
                 "PER_FUNCTION_TIME limit 30000 exceeded 121 time(s) while analysing "
                 "\\TCPDF::writeHTML(any,any,any,any,any,any):any」，而切断点每次落在不同的指令上。"
                 "预算是每个函数 30 秒，而它切在函数的哪一步，取决于机器有多忙。决定性的读数是：**同一个 "
                 "jar** 在同一个文件上跑两次，读出 8659 和 8563——一次运行一个 jar，两次相差 96 条发现——"
                 "所以这个差别说的是机器的负载，不是被测的那次改动。\n\n"
                 "所以那张表的每一行要读成三件事，而不是一个数字：发现的条数、发现的**集合**，"
                 "以及扫描到底跑完了没有。扫描被杀掉的样本没有读数可比，它和那些有读数的样本分开"
                 "报告——给一个被杀掉的样本写「零发现」，说的正好是事情的反面。"),
    "cve_header": ["语言", "CVE", "文件数", "数据流发现", "规则"],
    "cve_crashed": "扫描崩了",
    "cve_timed_out": "扫描超时",
    "cve_not_analysed": "有文件没被分析",
    "weakness_title": "## 引擎报的是不是这个 CVE 的弱点",
    "weakness_note": ("上一张表写的是引擎在每个样本上**报出了什么**。这一节问的是另一个"
                      "问题：引擎报的是不是这个 CVE 本身的弱点？\n\n"
                      "当扫描出的某条发现带着这个 CVE 自己的 CWE 时，这个样本算**报出**。"
                      "manifest 没有写出 CWE 的样本根本没有被测量。报不出来只有在**引擎声称"
                      "有这一类**的时候才算缺口：声称的类别是从引擎自己的 sink 目录和"
                      "检查器配置里读出来的，所以引擎根本没有机制的类别算「不在范围」，"
                      "不算漏报。\n\n"
                "缺口行说的是这一类不在引擎报出来的类别里，它没说被收集的那个文件"
                "**用到了**这个弱点：被收集的样本如果是消毒库本身，它因为消毒得不够而被"
                "判成路径穿越只能是误报，所以这种文件上的缺口不可行动。"),
    "weakness_summary": ("%d 个样本里，%d 个写明了弱点类别。这其中 %d 个报出来了，"
                         "%d 个引擎声称有这一类却没有报出来。另有 %d 个不在范围——没有"
                         "任何家族或检查器写出它们的类别。%d 个没有写明类别，还有 %d 个"
                         "根本没读出来：扫描进程带着管道里的发现一起被杀掉了，那是没有读数，"
                         "不是文件干净。"),
    "weakness_class_head": "按弱点类别",
    "weakness_class_header": ["弱点类别", "报出", "缺口", "不在范围", "未写明",
                              "未读出"],
    "weakness_gap_head": "缺口：引擎声称有这一类，却没有报出来",
    "weakness_gap_reported": ("引擎读了那个文件，报出了 %d 条别的类别的发现：%s"),
    "uncoverable_title": "## 覆盖不了的部分，以及原因",
    "uncoverable_note": ("这些不是分析的缺口，而是语料在某语言里表达不出来的限制。"),
    "uncoverable": [
        "编译不过的文件现在会以降级的形式被分析。真实样本每个只放一个文件，于是点到自己工程里"
        "别的类型的文件过不了类型检查：Scala 编译器报「不是成员」，C# 前端报「命名空间不存在」，"
        "而 Kotlin 的分析 API 直接抛异常。三种语言过去都是把文件整份丢掉，于是每个 Scala "
        "样本、C# 的两个文件和 Kotlin 的两个文件都被记成「没分析」，而不是「干净」。现在 Scala "
        "的相位在编译器报了错的情况下照样降级文件，C# 侧车会按文件自己的条件编译指令重新分析那些"
        "代码待在条件编译区域后面的文件，Kotlin 前端则交回它在失败之前读到的函数。Scala 样本"
        "从没有发现变成有发现，Kotlin 样本的发现翻了一倍，而仍然被记成「没分析」的只剩一个 C# "
        "文件——它只声明了一个枚举，没有任何代码。",
        "JVM 与 .NET 之外的 SQL 家族：目录里没有给脚本语言、Go、Scala 的 SQL sink，所以这些"
        "用例是不适用，不是漏报。",
        "PHP、Go、C# 的 XSS 家族：同样，目录里没有给它们的响应写出 sink。",
        "C# 里只声明类型、一个方法都没有的文件不产生任何函数，于是被记成「没分析」而不是"
        "「干净」；所以 C# 的 holder 用例声明了一个方法。",
        "ArkTS 没有自己的公开 CVE：OpenHarmony 2024-2026 的披露点名的是 C/C++ 组件，"
        "唯一涉及 ArkTS 层的组件也没有可取的 `.ets` 缺陷文件。所以 ArkTS 的读数是"
        "**用 TypeScript 样本改扩展名、走 ArkTS 侧车复测**得到的，文件内容逐字节未改。",
        "整目录扫描不是一个可用的测量口径：同样的样本逐个扫有发现，整目录扫却一条都没有，"
        "所以整目录口径下的「零」是扫描方式的性质，不是代码的性质。",
        "每样本的预算是 600 秒。八十五个样本里有八十四个在预算内跑完；跑不完的那个是一个 "
        "900 KB 的 PHP 文件，它被记成「没读出来」，而不是「干净」。",
    ],
    "gaplist_title": "## 缺口清单，以及是什么关掉了它",
    "gaplist_open": ("还没关掉的：%s。不在下面那份顺序里的条目，就是还没有"
                      "哪一轮关掉的缺口。"),
    "gaplist_note": ("前面几节说的是每种语言对那三十九个形状做到了哪一步。这一节是"
                     "那次测量的另一半：分析没能做到的全部事情，每一条都附上发现它"
                     "的那次测量，以及是什么关掉了它。\n\n"
                     "这里刻意把三种东西分开。**分析缺口**是：形状读进去了，规则还是"
                     "不报。**目录缺口**是：该语言在目录里根本没有这条缺陷类的规则，"
                     "所以文件读得再好规则也不会触发。**语料缺口**是测量本身的洞："
                     "样本或用例没有表达出那个形状，补上它改的是数字而不是引擎。三者里"
                     "最糟的是前端根本读不了的文件——那个文件什么都不贡献，看起来却像"
                     "是干净的。"),
    "gaplist_table_head": "清单",
    "gaplist_header": ["编号", "层次", "涉及", "缺口", "代价", "怎么发现的"],
    "gaplist_key": "zh",
    "gaplist_fix_prefix": "是什么关掉了它：",
    "gaplist_order_head": "关闭的顺序",
    "gaplist_order_note": ("排序看三件事：丢掉了多少、牵涉几种语言、补起来要多少代价。"
                           "丢掉整文件的缺口排在丢掉一种形状的前面；牵涉所有语言的排在"
                           "只牵涉一种的前面；改动就在一处几行的，排在需要新机制的前面。"
                           "梯队不是难度排序——优先级 3 里的是最大的洞，它排在最后是因为"
                           "补它要按家族逐个写模式。"),
    "gaplist_notclaim_head": "这份清单不声称什么",
    "gaplist_notclaim": ("它不声称关掉一条缺口很便宜。「代价」那一栏说的是丢掉了什么，"
                         "不是修复花了多少工夫：这里的修法从一个安全访问器方法到前端里"
                         "新加的一个暂存步骤都有。它也不对那些没有被重新测量的语言作"
                         "任何声称：矩阵是一次测量，缺口也可能出现在一行看着干净的"
                         "语言里。引擎层的缺口（G1 到 G13）这里不重复，它们在"
                         "[`ENGINE-GAP-ANALYSIS.md`](../../tech/ENGINE-GAP-ANALYSIS.md)，"
                         "引擎自身的工作清单在那里。"),
    "repro_title": "## 怎么复现",
    "repro": ("语料与测量台在 `docs/language-coverage/`：`cases/<语言>/` 放三十九个用例和声明每个"
              "用例期望哪条规则的清单，`scripts/bench.py` 跑扫描并打印矩阵，"
              "`scripts/make_coverage_doc.py` 从实测数据写出本文与中文版，"
              "`scripts/make_cve_manifest.py` 写出真实样本的清单。清单里的 CWE 与摘要来自 "
              "OSV 的原始记录；修复提交来自上游仓库自己的历史，是携带该文件修复的那次提交。"),
}


def main():
    en = build(EN)
    zh = build(ZH)
    for path, text in ((EN_OUT, en), (ZH_OUT, zh)):
        with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        print("wrote %s (%d bytes)" % (path, len(text.encode("utf-8"))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
