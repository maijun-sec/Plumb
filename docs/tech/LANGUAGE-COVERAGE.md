# Language coverage: capability matrix and real-world samples

[English](../README.md) | [中文](../zh/tech/LANGUAGE-COVERAGE.md)

This document measures what the analysis reaches in each language it supports: which capability works there, which rule family works there, and which of them do not. Every number here was measured; the cases, the probes and the CVE samples are listed with the measurement that produced the number.

## How the measurement is made

The corpus is forty cases per language, one file per case, all of them in one directory: a parameter reaches a sink, a helper in another file reaches a sink, a field written by a setter reaches a sink, a tainted value is replaced by a clean one, a callback is passed as a value, and so on. The cases are the same in every language, so the languages are compared on the same shapes.

The bench reads the scan's findings and the scan's own report of what it could not read, and it gives every case one of four verdicts: **hit** (the expected rule fired), **missed** (the file was analysed and the rule did not fire), **not applicable** (the catalogue has no rule of that family for that language), and **not analysed** (the front end could not read the file, so no verdict about the rule can be drawn). The last verdict exists because a file that was never read and a file that was read and found clean look the same in the findings.

## The matrix

`hits` counts the cases whose expected rule fired; `missed` counts the cases whose file was analysed and whose rule did not fire; `n/a` counts the cases whose rule does not exist for that language; `not analysed` counts the cases whose file could not be read at all.

The construction case (c31) is not applicable in the six languages whose catalogue names no construction-shaped command sink: the shape is the language's, and the entry for it is missing there.

The alias case (c39) is not applicable in Java: the shape is a binding that names another name, and Java has no syntax for one.

| language | hits | missed | n/a | not analysed | cases |
|---|---|---|---|---|---|
| Java | 39 | 0 | 1 | 0 | 40 |
| Kotlin | 40 | 0 | 0 | 0 | 40 |
| Scala | 40 | 0 | 0 | 0 | 40 |
| Python | 39 | 0 | 1 | 0 | 40 |
| PHP | 39 | 0 | 1 | 0 | 40 |
| TypeScript | 39 | 0 | 1 | 0 | 40 |
| JavaScript | 39 | 0 | 1 | 0 | 40 |
| ArkTS | 39 | 0 | 1 | 0 | 40 |
| Go | 39 | 0 | 1 | 0 | 40 |
| C# | 40 | 0 | 0 | 0 | 40 |

## Language by language

Each gap below was isolated with a probe that separates the cause from the symptom, so that the gap names the thing that has to change and not only the shape that failed.

### Java

39 of 40 cases hit, 0 missed, 1 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### Kotlin

40 of 40 cases hit, 0 missed, 0 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### Scala

40 of 40 cases hit, 0 missed, 0 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### Python

39 of 40 cases hit, 0 missed, 1 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### PHP

39 of 40 cases hit, 0 missed, 1 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### TypeScript

39 of 40 cases hit, 0 missed, 1 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### JavaScript

39 of 40 cases hit, 0 missed, 1 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### ArkTS

39 of 40 cases hit, 0 missed, 1 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### Go

39 of 40 cases hit, 0 missed, 1 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

### C#

40 of 40 cases hit, 0 missed, 0 not applicable, 0 not analysed.

No gap: every case of this language reached its expected rule.

## Entries in the sink catalogue that no file reaches

These are entries of `sink-families.yaml` that name a shape the language does not have, or a shape the front end does not produce. They are catalogue gaps, not analysis gaps: the rule exists and the call site is read, but the two names never meet.

- **Scala** -- `^scala\.sys\.package$$anon$$\d+\.getenv`
  - Scala 3's `scala.sys` package object has `env()` and no `getenv`; the entry names the Scala 2 shape, so no Scala 3 file reaches it
  - the environment source has to be read some other way
- **Scala** -- `^scala\.sys\.process\.ProcessBuilder\.(<init>|apply)`
  - in Scala 3 `ProcessBuilder` is a TRAIT with no companion `apply`, so `ProcessBuilder(cmd)` and `new ProcessBuilder(cmd)` do not compile
  - the entry names a Scala 2 shape
- **Scala** -- MISSING: `scala\.sys\.process\.ProcessImplicits\.stringToProcess`
  - this is the entry Scala 3 needs: `stringToProcess(cmd)` is the way a Scala 3 program builds a process
  - add the entry with `arg_index: 0`
- **Kotlin** -- `^kotlin\.process\.ProcessKt\.ProcessBuilder` and `^kotlin\.text\.StringsKt\.startProcess`
  - no Kotlin standard library provides those symbols: the `kotlin.process` package is in NONE of them -- not in 1.5, not in 1.8, not in 2.3 -- and no version of `kotlin.text.StringsKt` has a `startProcess`
  - the entries name a shape no Kotlin program can have, so they are a promise the catalogue cannot keep

## Gaps that were closed

These shapes were gaps when this measurement was first made, and they are not gaps now. Each one says what closed it and how the closing was measured.

- **Scala** (c13) -- the value is tainted inside a loop and used after the loop
  - a field holds the value of the LAST write to it, and two writes in two functions have to be ordered to say which one that is: the clean write in the method that declared the variable no longer shadows the class-level answer when that method calls the writer AFTER the clean write
  - the twenty-five case corpus of the ten languages: scala's c13 went from no finding to `dfa-taint-command-injection`, and the other two hundred and forty-nine cells came out the same
- **Java** (c25) -- a callback writes a field of its object; the caller sends it to the sink
  - the lambda's body is given a `this` of the enclosing class, and the lambda's call hands the enclosing instance over as the receiver, so the write inside the callback and the read outside it name one field
  - the twenty-five case corpus of the ten languages: java's c25 went from no finding to `dfa-taint-command-injection`, and the other two hundred and forty-nine cells came out the same
- **Scala** (c25) -- a callback writes a field of its object; the caller sends it to the sink
  - the class a closure belongs to is found by walking the owner chain up to the class the closure was written in: a closure's owner is the METHOD it was written in, so the one-level answer was "no class" and the closure's `this` had no type at all
  - the twenty-five case corpus of the ten languages: scala's c25 went from no finding to a finding, and the other two hundred and forty-nine cells came out the same
- **TypeScript, JavaScript** (c25) -- a callback writes a field of its object; the caller sends it to the sink
  - an ARROW function takes its `this` from the scope around it, so the lifted closure keeps the enclosing class; a function expression does not, and keeps the unknown type
  - the OLD side car and the NEW one over the whole corpus: c25 went from no finding to `dfa-taint-command-injection` in both languages, and the other twenty-four cases came out the same
- **C#** (c25) -- a callback writes a field of its object; the caller sends it to the sink
  - an implicit field READ is a field read of the enclosing object -- the same one the write is -- and not a read of a variable that happens to have the field's name
  - the twenty-five case corpus of the ten languages: csharp's c25 went from no finding to `dfa-taint-command-injection`, and the other two hundred and forty-nine cells came out the same
- **TypeScript, JavaScript, ArkTS** (c21) -- a callback passed as a value carries the taint into the sink
  - the callback's body is lifted into a function of its own, and the values it captures travel in a closure object that is passed as the argument
  - the OLD side car and the NEW one were run over the whole corpus: the twenty-two other cases came out the same, and c21 went from no finding to `dfa-taint-command-injection`
- **Kotlin** (c03, c11, c18, c21) -- the shapes the Kotlin front end used to drop
  - the front end lowers the return in expression position, the elvis operator, the `when`, the parameter of a lambda, the join of the branches of an `if`, the owner of a field and the length of an array
  - the Kotlin corpus: 24 of 24 cases reach their expected rule, against 20 of 24 before, and no case is left unanalysed
- **Scala** (c03, c04, c05, c07, c08, c11, c14, c17, c18) -- the shapes the Scala front end used to drop
  - the front end stages the sibling sources of the package, names the class of a receiver the same way everywhere, lowers the elements of a collection and the length of an array, and reads the environment the way Scala 3 spells it
  - the Scala corpus: 23 of 24 cases reach their expected rule, against 14 of 24 before, and no case is left unanalysed
- **Java, Kotlin, TypeScript, JavaScript, ArkTS, Go, C#** (c28) -- one function stores the tainted value in a global; another reads it
  - a global or static variable is a FIELD of the scope that owns it: the write is a field store and the read is a field load, and the owner's name and type are the same in every function that names it. The engine reads the owner's identity from its TYPE, so the owner is a variable typed with the class -- and the owner's NAME has to look like a class name, because that is how the engine tells a class reference from an ordinary object. Each language needed its own spelling of the scope that owns the variable: the file's class in Kotlin, the module's scope in TypeScript, the package's scope in Go, the type's own name in C#
  - the thirty case corpus of the ten languages: c28 went from no finding to `dfa-taint-command-injection` in seven languages, and the other two hundred and ninety-two cells came out the same
- **Kotlin** (c29) -- the tainted value is concatenated into the command string
  - a parenthesised expression is the expression inside the brackets: it was reported as an unsupported construct and produced no instruction at all, so the operand became a null constant and the value the brackets held was gone
  - the thirty case corpus of the ten languages: kotlin's c29 went from no finding to `dfa-taint-command-injection`, and the other two hundred and ninety-two cells came out the same
- **Kotlin** (c26) -- the tainted value is put in a container and read back out of it
  - the Kotlin standard library is MERGED into the packaged archive, so it is not on the classpath as a jar of its own and the session cannot resolve it. The library is taken OUT of the archive that carries it, together with the module metadata that says which packages it declares -- the session learns what a library provides from that metadata, so a copy of the classes alone is a library it can see and cannot read
  - the thirty case corpus of the ten languages: kotlin's c26 went from no finding to `dfa-taint-command-injection`, and the other two hundred and ninety-nine cells came out the same
- **Scala, Go, C#** (c30) -- the tainted value is written to a field of a field
  - a location inside an object is named by the PATH THAT REACHES IT: the base object's own path, then the field. The receiver of a field access is usually the result of ANOTHER field read, and whether that value has an object identity depends on whether anything ever WROTE the field -- and in these three languages the write happens where the engine cannot see it: the value is a struct field rather than a reference, the constructor's initialiser runs without the object, and the side car does not lower the constructor at all. So the intermediate field had no identity, the location had no name, and the write and the read landed in two different slots. The base path does not need that identity: it says WHICH object holds the field, and that is what the location is. The object's own path still wins when the solver knows it -- one location must have ONE name, or a program that names it two ways loses the match it just gained
  - the thirty case corpus of the ten languages: scala's, go's and csharp's c30 went from no finding to `dfa-taint-command-injection`, and the other two hundred and ninety-seven cells came out the same
- **TypeScript, JavaScript, ArkTS** (c15) -- the tainted value reaches the SQL sink
  - a NAME ends at a boundary.  The catalogue's bare `exec` entry had none, so it claimed every call whose name BEGAN with it -- `execute` and `executeQuery` among them -- and a database call was reported as a command injection (CWE-78) instead of the SQL injection it is.  The word boundary gives the entry back its own name, and the SQL family names the database calls that say what they are: `executeQuery` and `executeUpdate`, whose SQL is the first argument.  The bare `execute` is still not named: it says what the call does and not what the statement is
  - the thirty case corpus of the ten languages: the three c15 cells went from `dfa-taint-command-injection` to `dfa-taint-sql-injection`, and the other two hundred and ninety-seven cells came out the same
- **C#** (c15) -- the tainted value reaches the SQL sink
  - a type the compiler could not bind is named by the archive that FORWARDS it: the shared framework's `System.Data` assembly carries a type forward for every type of the `System.Data.SqlClient` package, so the owner of the call is `System.Data.SqlClient.SqlCommand` and not the bare `SqlCommand`.  Without the namespace no catalogue pattern could match the call at all -- the call was real and the catalogue could not see it.  The same naming also hands the resource-leak rule the type it asks for, which is why the cell now reports the leak of a command that is never disposed
  - the thirty case corpus of the ten languages: csharp's c15 went from no finding to `dfa-taint-sql-injection`, and the other two hundred and ninety-nine cells came out the same
- **Kotlin** (c31) -- the tainted value is the argument of a construction, and the construction is the command sink
  - a construction is a call, and the catalogue matches a call by the name the call gives the callee.  Every callee key spells a construction `owner.<init>/arity` -- that is the IR's own convention, and the Java, Scala, C# and Python front ends all follow it.  The Kotlin front end wrote the CLASS's own name instead, and it had no owner to write: a construction of `java.lang.ProcessBuilder` was named `ProcessBuilder/1`.  No catalogue pattern names that shape, so no constructor pattern could match it, and a Kotlin program that built a file, a process or a socket was reported as clean code.  The construction is named `owner.<init>/arity` now, with the owner taken from the resolved symbol, then from the constructed type, then from the callee's own name -- the name the constructor's own declaration is published under, so the call reaches the constructor's body
  - the thirty-one case corpus of the ten languages: kotlin's c31 went from no finding to `dfa-taint-command-injection`, and the other three hundred and eight cells came out the same
- **Scala** (c31) -- the tainted value is the argument of a construction, and the construction is the command sink
  - Scala 3 sees a Java varargs parameter as a SEQUENCE, and the compiler hands the sequence over as one argument.  The construction took the sequence as it came and could not lower it, so it kept NO arguments: `new ProcessBuilder(cmd)` became `new ProcessBuilder()`.  The construction was there and the tainted value was not, so every rule that reads a construction's arguments saw nothing.  The sequence is unpacked the way every other call unpacks it -- the same helper the array literals and the collection factories use
  - the thirty-one case corpus of the ten languages: scala's c31 went from no finding to `dfa-taint-command-injection`, and the other three hundred and eight cells came out the same
- **C#** (c33) -- the tainted value reaches the log sink
  - C# had no log sink the engine could name.  Every log entry the catalogue has for C# names a type that lives in a PACKAGE -- NLog, log4net, SubSonic, System.Diagnostics.EventLog -- and the C# side car reads the shared framework rather than the packages, so none of those calls resolve and none of those entries match: the catalogue promised a C# log sink and the engine had none.  The console is in the shared framework, and it is the log a C# program writes without a logging framework -- the same role Console.log has in TypeScript -- so the console is the C# log sink now
  - the thirty-two case corpus of the ten languages: csharp's c33 went from no finding to `dfa-taint-log-injection`, and the other three hundred and nineteen cells came out the same
- **Kotlin** (c34) -- the tainted value reaches the format-string sink
  - a top-level function belongs to no class, so the owner was lost and the call named itself `format` with no owner at all -- and a catalogue pattern is anchored to a qualified name, so the call matched no pattern in the file.  A function that comes from a LIBRARY is owned by the PACKAGE that declares it, which is `kotlin.text` for the standard library's `format`, and that is the name the catalogue states
  - the thirty-three case corpus of the ten languages: kotlin's c34 went from no finding to `dfa-taint-format-string`, and the other three hundred and twenty-seven cells came out the same
- **Scala** (c34) -- the tainted value reaches the format-string sink
  - a member of an object is declared in the object's MODULE CLASS, and the compiler names that class with a dollar sign: `java.lang.String$`.  The catalogue anchors on the source, which says `java.lang.String`, so the trailing dollar is dropped from the owner of a callee signature -- and the Java entry then serves Scala, so one entry names the same call in both languages instead of two
  - the thirty-three case corpus of the ten languages: scala's c34 went from no finding to `dfa-taint-format-string`, and the other three hundred and twenty-seven cells came out the same
- **C#** (c34) -- the tainted value reaches the format-string sink
  - the C# front end names the call `System.String.Format`, and the catalogue had no entry for it: the format-string family named only Java's call, and the family did not cover C# at all
  - the thirty-three case corpus of the ten languages: csharp's c34 went from no finding to `dfa-taint-format-string`, and the other three hundred and twenty-seven cells came out the same
- **Python, PHP, Go, C#** (c15, c16) -- the cell was declared NOT APPLICABLE to the language, and the engine answered it all along
  - a cell that answers is not a cell that does not apply.  The corpus declared a cell out of scope when the catalogue had no entry for the case's own callee -- and the catalogue has had those entries for a long time, so the engine has been answering the cells while the matrix said they did not apply.  The Python response-write case wrote to the standard output, which the catalogue rightly calls a LOG sink and not a response, and it now writes to a Django response instead
  - the thirty case corpus of the ten languages: the seven cells went from not applicable to `dfa-taint-sql-injection` / `dfa-taint-xss-injection` on BOTH sides of the comparison, so this is the matrix catching up with the engine and not the engine gaining something
- **Kotlin** (c35) -- the tainted value reaches the regex sink
  - the pattern of a Kotlin regex is the string the call is made on: `toRegex()` is an EXTENSION function, so the source passes it no argument at all.  The catalogue's Kotlin entry claimed argument 0 -- the first user argument -- and a call that passes no user argument has none, so the position pointed past the end of the argument list and the sink was structurally unreachable: the rule was registered, and the coverage report claimed the CWE was handled.  The TAC keeps the receiver in the first slot and the user arguments after it, so the position that holds the pattern is the receiver
  - the thirty-four case corpus of the ten languages: kotlin's c35 went from no finding to `dfa-taint-regex-injection`, and the other three hundred and thirty-nine cells came out the same.  The five Kotlin CVE samples hold no regex at all, so the CVE reading cannot move on this shape and did not: the shape this round fixed is not in the corpus
- **Kotlin** (c36) -- the tainted value reaches the file-path sink
  - the Kotlin file API is called ON the file: `readText()` and `readBytes()` are extension functions, so the source passes them no argument at all, and the file -- the path the caller chose -- is the RECEIVER.  The catalogue claimed argument 0, -- the first user argument -- and a call that passes no user argument has none: the position pointed past the end of the argument list, so the sink was structurally unreachable.  The rule was registered, and the coverage report claimed the CWE was handled.  The TAC keeps the receiver in the first slot of a CALL and the user arguments after it, so the position that holds the file is the receiver -- the same sentinel the catalogue already uses for the sinks whose weakness is the object the call is made on
  - the thirty-five case corpus of the ten languages: kotlin's c36 went from no finding to `dfa-taint-path-traversal`, and the other three hundred and forty-nine cells came out the same.  The other nine languages already had a reachable path sink -- their APIs take the path as an argument -- so their cells did not move: the capability was there, the matrix just had not measured it
- **Kotlin** (c37) -- the tainted value reaches the console
  - the Kotlin console is a TOP-LEVEL function: `println(message)` is called on nothing at all, so the message is the first USER argument and the call has no receiver.  The TAC keeps the receiver in the first slot of a CALL, and the engine binds a callee's formal parameter i to args[i+1] -- so the user arguments have to start at args[1].  Every other front end keeps a slot at args[0] for that to hold: the receiver for an instance call, a constant naming the type or the owner for a static one.  The Kotlin front end did not: a call with no receiver put its first user argument there.  The catalogue's position for the console therefore named the wrong argument -- the first was out of reach, and the second was read as the first -- and the console sink of Kotlin was structurally unreachable, while the rule was registered and the coverage report claimed the CWE was handled.  The slot now holds the OWNER: the class the call is declared in, or the package a top-level function is declared in, which is what the other front ends write there, and null when the call names no owner
  - the thirty-six case corpus of the ten languages: kotlin's c37 went from no finding to `dfa-taint-privacy-violation`, and the other three hundred and fifty-nine cells came out the same.  The other nine languages already had a reachable console sink, so their cells did not move: the capability was there, the matrix just had not measured it
- **Java, Kotlin, Scala, C#, TypeScript, JavaScript, ArkTS, Go** (c38) -- the value a regular expression captures carries the taint of the text
  - a regular expression that is run against text produces a MATCH, and the match HOLDS the text: what the capture groups read out of it are pieces of that text.  The catalogue had no rule for either hop -- the text did not reach the match, and the match did not reach the group -- so the taint stopped at the call, and a program that parsed an untrusted request with a regular expression looked like a program that never used the request.  Two catalogue families say it now: the matcher carries the text's taint to the match, and the match carries its taint to the capture group.  The argument that holds the text differs per language -- the JVM's `matcher` takes it first, Python's `re.search` takes the PATTERN first -- so the family holds one bucket per language.  The C# `Regex.Match` rule also moves: it sat behind a rule that named the PATTERN, and the first rule that matches is the one that counts, so the rule that named the text was dead
  - the thirty-seven case corpus of the ten languages: java's, kotlin's, scala's, csharp's, ts's, js's, arkts's and go's c38 went from no finding to `dfa-taint-command-injection`, and the other three hundred and sixty-two cells came out the same.  Python's and PHP's cells did not move: their capture already reached the sink through the engine's conservative "a call it cannot interpret may carry taint" fallback, so the capability was there and the matrix had not measured it
- **TypeScript, JavaScript, ArkTS** (c39) -- the tainted value reaches the sink through a binding that names another name
  - an import binds a local name to something of a module, and the name it is bound to is not always the name the catalogue knows.  A namespace import binds it to the MODULE, and the owner of such a call has always been the module.  A NAMED import binds it to an EXPORT -- `import { promises as fsp } from "fs"` binds `fsp` to the export `promises` -- and an export has no CLASS, so every step that asks for a class came back empty and the call was left with NO owner.  A call with no owner names every method of that name in every module, so no catalogue rule could claim it: a program that read a file under a directory the caller chose looked like a program that reads no file at all.  The owner of such a call is now the module and the export it names -- `fs/promises` -- which is the spelling the catalogue already uses for the promise API, so the aliased call reaches the SAME rule the direct import reaches, under the SAME callee key.  The binding is asked for LAST, after the class: a named import can bind a class too, and then the class is the name a catalogue matches
  - the thirty-eight case corpus of the ten languages: ts's, js's and arkts's c39 went from no finding to `dfa-taint-path-traversal`, and the other three hundred and seventy-seven cells came out the same.  The six languages whose catalogue already reached the shape -- kotlin, scala, csharp, python, php and go -- did not move: the capability was there, the matrix just had not measured it.  The real-world samples did not move either, and the reading says why: the alias shape occurs in twelve places of the twenty-eight script-language samples, but every sample that uses it is stopped by another shape -- the parameter of a NESTED function is not a taint source, and the IPX sample's tainted segment is the parameter of the closure its factory returns
- **PHP** (c21) -- a callback passed as a value carries the taint into the sink
  - the PHP side car named a lifted closure after the class it was in, after the namespace, or after the word "global", and never after the FILE it lives in: the counter that names the closures counts the closures of ONE file.  The function table is keyed by the signature, and the key of a function without an enclosing class is its signature alone -- so two files that each have a closure of the same shape named the same function, the later one took the earlier one's place, and the earlier file's closure BODY was gone from the program, with no drop and nothing to say so.  The sink inside it was a sink nobody saw, and the file that held it looked clean.  The name now carries the module, which is what tells the two apart -- the rule the TypeScript, ArkTS, Python and Go side cars already follow
  - the thirty-nine case corpus of the ten languages: php's c21 went from no finding to `dfa-taint-command-injection`, and the other three hundred and eighty-nine cells came out the same.  The probe set measured the shape directly: two files with one closure each, where the FIRST file went silent and the second reported -- and the same two files through the TypeScript side car kept both.  The real-world samples did not move: the thirteen PHP samples of the CVEs of the last two years, the same jar and the same 600 second budget, read 17553 findings before the change and 17541 after it, and the one sample that moved is the nine hundred kilobyte file moving the way it always moves -- the same rules at other lines, which is the time budget and not the analysis
- **TypeScript, JavaScript, ArkTS** (c40) -- the tainted value is the parameter of a closure the program returns
  - a function literal in a RETURN position was not lowered at all.  The side cars lower a function literal in three positions -- bound to a variable, passed as a call argument, and called at once -- and a returned literal was in none of them, so it fell through to the generic branch: "a function used as a value has no TAC lowering".  The value became unknown and the BODY was not lowered, so every sink inside it was a sink nobody saw -- and a closure the program returns is the shape a framework calls: its parameter IS the request.  The returned literal is now lifted into a function of its own, with the convention the other two positions use: the values it captures are its leading parameters.  The VALUE the caller receives stays unknown -- the TAC has no closure value -- and the drop says so
  - the thirty-nine case corpus of the ten languages: ts's, js's and arkts's c40 went from no finding to `dfa-taint-command-injection`, and the other three hundred and eighty-seven cells came out the same.  The six languages whose catalogue already reached the shape -- java, scala, python, php, go and csharp -- did not move: the capability was there, the matrix just had not measured it.  Kotlin did not move either, and the reading says why: its front end lifts a lambda that is bound to a variable and one that is passed as an argument, but not one that is RETURNED.  The real-world samples moved: the twenty-eight script language samples of the CVEs of the last two years went from 1938 findings to 1970, and the IPX sample (CVE-2025-54387) went from one finding to six -- among them the path traversal its own CVE is, at the line that reads the file.  The weakness matrix moved with it: 85 samples, 40 measured, 20 hit (was 18), 20 gap (was 22), and the CWE-22 class from 3 hits and 8 gaps to 5 hits and 6 gaps
- **Kotlin** (c40) -- the tainted value is the parameter of a closure the program returns
  - a closure the program RETURNS was lowered into a function of its own, but two things kept the closure's own parameter from being a source.  The first was the call that stands for the closure's CREATION: it passed a null placeholder for the closure's own parameters, and the engine read the placeholder as a value it could prove clean -- so every call site of that parameter "passed something clean", the parameter was not a source, and the sink inside the closure was never reached.  The call now passes the values the closure CAPTURED and nothing else: the closure's own parameters are bound where the closure is CALLED, and a parameter nobody binds is a source.  The second was the parameter's TYPE: a lambda's parameter usually carries no type of its own, and without the type the call inside the body does not resolve, so the sink was not even NAMED.  The type now comes from the EXPECTED type of the lambda -- the function type it is returned as
  - the thirty-nine case corpus of the ten languages: kotlin's c40 went from no finding to `dfa-taint-command-injection`, and the other three hundred and eighty-nine cells came out the same.  A thirteen-variant probe set measured the shape directly: the returned closure with an inferred and with a declared parameter type both went from silent to reported, and the guards -- a closure CALLED with a literal, a closure that captures a clean value -- stayed silent.  A second probe set asked what the engine's new rule does to the calls that pass FEWER arguments than the callee declares -- a default parameter, a varargs call, an overload set, a null argument: all six came out the same on both sides.  The real-world samples did not move: the five Kotlin samples of the CVEs of the last two years read 126 findings before the change and 126 after it, with the same rules in each sample -- the shape this round fixed is not in them.  The NEIGHBOURING shape was open then and is closed now: a lambda bound to a local variable, whose parameter type the compiler has to infer -- that is L23, closed in the twenty-first round
- **Python, Kotlin, Scala** (c41) -- the tainted value is formatted into the command string
  - three mechanisms, one per language, because the three languages lose the taint in three different places.  PYTHON: the side car lowers a `%` format into a string CONCATENATION whose right operand is the TUPLE of the format arguments, and the taint was on the tuple's ELEMENT.  The engine looked at the two operands themselves, and both were clean, so the result was clean.  The engine now asks a container operand for the taint of its elements when the operand itself carries none -- and only for a concatenation, because a comparison produces a boolean and carrying a container's taint there would be a claim the program does not make.  KOTLIN: the callee is `kotlin.text.format`, and the semantics table named the JVM class name (`kotlin.text.StringsKt.format`) that no Kotlin program calls, so the call was unknown and the taint stopped there; the table now carries the name the front end writes.  SCALA: a call to a Java method with variable arguments puts the trailing arguments in a sequence, and the front end translated that sequence as an expression, which produced nothing -- so the arguments were DROPPED and the call reached the sink with one argument instead of two.  The front end now unpacks the sequence into the separate arguments the Java and Kotlin front ends already produce.  The call's arity follows: it is the number of arguments the SOURCE passed, which is the convention the Java front end already used for a call with variable arguments
  - the forty case corpus of the ten languages: python's, kotlin's and scala's c41 went from no finding to `dfa-taint-command-injection`, and the other three hundred and ninety-seven cells came out the same -- cell by cell, not in total.  Two probe sets measured the shape directly: twelve Python variants (the `%` format with one value, with two, with a list, with a variable, and the `os.system` call) went from silent to reported on the five that format a value, and the seven that do not format stayed silent; the same twelve shapes in the ten languages went from silent to reported in kotlin and scala, which are exactly the two languages that dropped the value, while java -- which already reported the shape -- did not move: the capability was there, the matrix just had not measured it.  Scala's cell also gained the denial-of-service finding the Java variant already had, because the call now reaches the same `String.format` the Java one reaches.  One snapshot of the old behaviour was updated with it: the front end's own test read the arity of a call with variable arguments the old way -- one argument, because the sequence was dropped -- and it now reads the number of arguments the source passed.  Reverting the front end alone turns that test red, which is what says the change is what the reading depends on.  The Kotlin form that takes the format string as the RECEIVER -- `"ls %s".format(value)` -- is still misread: the format-string rule reads the callee's first argument, and in that form the first argument is the value, so the rule reports CWE-134 on the value.  The two forms share one callee name and the catalogue cannot tell them apart; the corpus and the pins use the static form.  The CVE samples of the last two years are the third measurement: ten of the eighty-five samples moved.  Nine of them are strict SUPERSETS -- nothing the old side reported is gone.  The tenth (the tcpdf sample of CVE-2024-51058) reaches the per-function time budget on BOTH sides, so its reading is a truncation tail rather than a verdict; re-measured under identical conditions the new side reads the same twice (8559 findings) and is a strict superset of the old side (8124) -- 435 more, none lost.  The setuptools sample of CVE-2024-6345 gained four command injections, at the line the CVE names (`package_index.py:888`, the `os.system("git clone --quiet %s %s" % (url, filename))`) and three more.  The python, php, TypeScript and ArkTS samples gained findings of rules that were already there -- an unchecked array index, an integer overflow, a header injection, a path traversal, an SSRF -- because the taint now crosses a container.  Six languages did not move at all.  The weakness matrix did not move either, and that is a taxonomy fact rather than a missing finding: the CVE is filed under CWE-94 (code injection), the command family claims CWE-78 and CWE-77, and the matrix compares the names literally

## Real-world samples

Each sample is the upstream file as it was BEFORE the fix commit that closed the CVE, so the weakness is present in the file the analysis read. The table says what the engine reported on it. The samples are scanned ONE AT A TIME: scanning a whole language directory at once reports nothing for some languages, while the same files scanned individually do report findings, so the per-sample numbers are the ones that mean something.

Two of the PHP samples are 900 KB files that run into the engine's per-function time budget, so their counts depend on the machine's load: the same engine reads between 8557 and 8696 findings on one of them and between 8518 and 8657 on the other -- readings taken over the last rounds and over re-reads of the same file with the same jar.  The twenty-first round re-read the second one with the jar it had just built: 8623 findings once and 8647 the next time, ten finding keys in the first reading and forty-eight in the second, and a rule that is in one of them and not in the other.  The earlier rounds read lower, because the engine found fewer facts then. The SET of findings moves in BOTH directions: a shorter run has fewer findings, and on one of the samples it also has ten the longer one does not, because the budget cuts the analysis at a different point and a different point reaches a different part of the file. Read those two rows as a magnitude, not as an exact count.

This comparison is the same case again: the old side read 8696 and 8647 on the two samples and the new side read 8563 and 8646, and the 133 findings that differ sit inside the two biggest methods of the file -- 97 in `writeHTML` and 36 in `getHtmlDomArray` -- while the other sample differs by one finding. The engine's own log says why: "PER_FUNCTION_TIME limit 30000 exceeded 121 time(s) while analysing \TCPDF::writeHTML(any,any,any,any,any,any):any", and the cut lands at a different instruction every run. The budget is 30 seconds per function, and where it cuts a function depends on how loaded the machine is. The decisive reading: the SAME jar, read twice on the same file, gave 8659 and 8563 -- two runs, one jar, 96 findings apart -- so the difference is the machine's load, not the change under test.

So a row of that table is read as three things and never as one number: the finding count, the SET of findings, and whether the scan finished at all. A sample whose scan was killed has no reading to compare, and it is reported apart from the samples that have one -- a row that says "no findings" for a sample that was killed would say the opposite of what happened.

| language | CVE | files | data-flow findings | rules |
|---|---|---|---|---|
| ArkTS | CVE-2024-46982 | 1 | 375 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| ArkTS | CVE-2024-50336 | 1 | 8 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| ArkTS | CVE-2024-56198 | 1 | 17 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-path-traversal |
| ArkTS | CVE-2025-13437 | 1 | 28 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-data-leak |
| ArkTS | CVE-2025-29927 | 2 | 76 | dfa-taint-assignment-in-conditional, dfa-taint-header-injection, dfa-taint-null-deref-from-return |
| ArkTS | CVE-2025-49223 | 2 | 118 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| ArkTS | CVE-2025-54387 | 1 | 6 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-path-traversal |
| ArkTS | CVE-2025-66456 | 1 | 97 | dfa-boundary-array-out-of-bounds, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| ArkTS | CVE-2025-69874 | 1 | 5 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-resource-exhaustion |
| C# | CVE-2024-0057 | 6 | 47 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| C# | CVE-2024-29857 | 1 | 173 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| C# | CVE-2024-32035 | 8 | 163 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| C# | CVE-2024-32655 | 3 | 167 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| C# | CVE-2024-41131 | 1 | 63 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-taint-integer-overflow |
| C# | CVE-2024-45302 | 2 | 4 | dfa-controlflow-uncaught-throw |
| C# | CVE-2024-48510 | 1 | 36 | dfa-boundary-array-out-of-bounds, dfa-controlflow-uncaught-throw, dfa-taint-format-string |
| Go | CVE-2024-24786 | 3 | 133 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Go | CVE-2024-29902 | 10 | 57 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Go | CVE-2024-45337 | 2 | 39 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Go | CVE-2025-22869 | 2 | 62 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Go | CVE-2025-58058 | 2 | 11 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| Java | CVE-2024-12798 | 2 | 6 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-security-literal-sourced-generic |
| Java | CVE-2024-12801 | 1 | 15 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-security-literal-sourced-generic |
| Java | CVE-2024-25710 | 1 | 87 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Java | CVE-2024-26308 | 1 | 19 | dfa-style-numeric-conversion, dfa-taint-null-deref-from-return, dfa-taint-resource-exhaustion |
| Java | CVE-2024-34750 | 2 | 434 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Java | CVE-2024-47554 | 1 | 47 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw |
| Java | CVE-2024-52316 | 1 | 94 | dfa-controlflow-uncaught-throw, dfa-security-literal-sourced-generic, dfa-style-empty-catch-block |
| Java | CVE-2025-24813 | 1 | 431 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Java | CVE-2025-52520 | 1 | 288 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Java | CVE-2025-55039 | 1 | 14 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| JavaScript | CVE-2024-12905 | 1 | 49 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2024-21538 | 1 | 3 | dfa-taint-null-deref-from-return |
| JavaScript | CVE-2024-37890 | 2 | 132 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| JavaScript | CVE-2024-43799 | 1 | 64 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| JavaScript | CVE-2024-45590 | 1 | 10 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2025-13158 | 4 | 134 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2025-23084 | 1 | 181 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| JavaScript | CVE-2025-27152 | 1 | 7 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2025-7783 | 1 | 41 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-integer-overflow |
| JavaScript | CVE-2026-107723 | 1 | 15 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Kotlin | CVE-2024-49580 | 1 | 22 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| Kotlin | CVE-2025-29904 | 1 | 45 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Kotlin | CVE-2026-108714 | 2 | 5 | dfa-boundary-integer-overflow, dfa-taint-null-deref-from-return, dfa-taint-unused-private-field |
| Kotlin | CVE-2026-129482 | 1 | 47 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Kotlin | CVE-2026-68762 | 1 | 7 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-unused-private-field |
| PHP | CVE-2024-22640 | 1 | 45 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2024-32877 | 1 | 28 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2024-45411 | 1 | 149 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| PHP | CVE-2024-4990 | 1 | 64 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| PHP | CVE-2024-50345 | 1 | 141 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2024-51058 | 1 | 0 | - (the scan timed out) |
| PHP | CVE-2024-51754 | 2 | 22 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-unchecked-array-index |
| PHP | CVE-2024-56519 | 1 | 0 | - (the scan timed out) |
| PHP | CVE-2025-24374 | 1 | 0 | - |
| PHP | CVE-2025-24530 | 1 | 13 | dfa-boundary-array-out-of-bounds, dfa-taint-unchecked-array-index |
| PHP | CVE-2025-27515 | 1 | 58 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-format-string |
| PHP | CVE-2025-64500 | 1 | 143 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2026-108082 | 1 | 28 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-34064 | 1 | 101 | dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Python | CVE-2024-34069 | 2 | 63 | dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Python | CVE-2024-42005 | 1 | 479 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| Python | CVE-2024-45230 | 1 | 52 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-47081 | 1 | 110 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw |
| Python | CVE-2024-49766 | 1 | 13 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Python | CVE-2024-56326 | 1 | 17 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-6345 | 1 | 152 | dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| Python | CVE-2024-8309 | 2 | 31 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Python | CVE-2025-53643 | 2 | 196 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw |
| Python | CVE-2025-54121 | 1 | 60 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2025-8869 | 1 | 53 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| Scala | CVE-2025-66518 | 1 | 29 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-resource-injection |
| Scala | CVE-2026-23904 | 1 | 9 | dfa-taint-null-deref-from-return, dfa-taint-resource-injection, dfa-taint-uncontrolled-recursion |
| Scala | CVE-2026-46682 | 1 | 9 | dfa-taint-null-deref-from-return, dfa-taint-unused-private-field |
| Scala | CVE-2026-52680 | 1 | 32 | dfa-taint-null-deref-from-return, dfa-taint-path-traversal, dfa-taint-uncontrolled-recursion |
| Scala | CVE-2026-62391 | 2 | 99 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-null-dereference |
| TypeScript | CVE-2024-46982 | 1 | 375 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| TypeScript | CVE-2024-50336 | 1 | 8 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| TypeScript | CVE-2024-56198 | 1 | 17 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-path-traversal |
| TypeScript | CVE-2025-13437 | 1 | 27 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-data-leak |
| TypeScript | CVE-2025-29927 | 2 | 76 | dfa-taint-assignment-in-conditional, dfa-taint-header-injection, dfa-taint-null-deref-from-return |
| TypeScript | CVE-2025-49223 | 2 | 118 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| TypeScript | CVE-2025-54387 | 1 | 6 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-path-traversal |
| TypeScript | CVE-2025-66456 | 1 | 104 | dfa-boundary-array-out-of-bounds, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| TypeScript | CVE-2025-69874 | 1 | 5 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-resource-exhaustion |

## Does the engine report the weakness the CVE is?

The table above says what the engine REPORTED on each sample. This section asks a different question: does the engine report the weakness the CVE is about?

A sample is a HIT when some finding of the scan carries the CVE's own CWE. A sample whose CWE the manifest does not name is not measured at all. A sample that is a MISS is only a GAP when the engine CLAIMS that weakness class: the claimed classes are read from the engine's own sink catalogue and checker configuration, so a class the engine has no mechanism for is called out of scope instead of being counted as a miss.

A gap row says the class was not among the classes the engine reported. It does not say the collected file USES that weakness: a sample that collects the SANITIZER library cannot be reported as a path traversal just because the sanitizer was incomplete, so a gap on such a file is not actionable.

Of the 85 samples, 39 name a weakness class. Of those, 24 reported it and 15 did not although the engine claims the class. 29 more are out of scope -- no family and no checker names their class. 15 name no class at all, and 2 were not read at all: the scan was killed with its findings still in the pipe, which is a missing reading and not a clean file.

### Per weakness class

| weakness class | hit | gap | out of scope | not named | not read |
|---|---|---|---|---|---|
| CWE-79 | 0 | 4 | 0 | 0 | 1 |
| CWE-1333 | 1 | 2 | 0 | 0 | 0 |
| CWE-22 | 9 | 2 | 0 | 0 | 0 |
| CWE-326 | 0 | 1 | 0 | 0 | 0 |
| CWE-347 | 0 | 1 | 0 | 0 | 0 |
| CWE-522 | 0 | 1 | 0 | 0 | 0 |
| CWE-601 | 0 | 1 | 0 | 0 | 0 |
| CWE-74 | 0 | 1 | 1 | 0 | 0 |
| CWE-89 | 1 | 1 | 0 | 0 | 0 |
| CWE-918 | 0 | 1 | 0 | 0 | 0 |
| CWE-93 | 0 | 1 | 0 | 0 | 0 |
| CWE-94 | 0 | 1 | 0 | 0 | 0 |
| CWE-120 | 1 | 0 | 0 | 0 | 0 |
| CWE-1287 | 0 | 0 | 1 | 0 | 0 |
| CWE-1321 | 0 | 0 | 2 | 0 | 0 |
| CWE-155 | 0 | 0 | 1 | 0 | 0 |
| CWE-190 | 2 | 0 | 0 | 0 | 0 |
| CWE-27 | 1 | 0 | 1 | 0 | 0 |
| CWE-285 | 0 | 0 | 2 | 0 | 0 |
| CWE-330 | 1 | 0 | 0 | 0 | 0 |
| CWE-345 | 0 | 0 | 1 | 0 | 0 |
| CWE-352 | 0 | 0 | 1 | 0 | 0 |
| CWE-391 | 0 | 0 | 1 | 0 | 0 |
| CWE-400 | 5 | 0 | 0 | 0 | 0 |
| CWE-401 | 0 | 0 | 1 | 0 | 0 |
| CWE-405 | 0 | 0 | 1 | 0 | 0 |
| CWE-444 | 0 | 0 | 1 | 0 | 0 |
| CWE-470 | 1 | 0 | 0 | 0 | 0 |
| CWE-476 | 1 | 0 | 0 | 0 | 0 |
| CWE-552 | 0 | 0 | 0 | 0 | 1 |
| CWE-59 | 1 | 0 | 1 | 0 | 0 |
| CWE-639 | 2 | 0 | 0 | 0 | 0 |
| CWE-647 | 0 | 0 | 1 | 0 | 0 |
| CWE-668 | 0 | 0 | 1 | 0 | 0 |
| CWE-693 | 0 | 0 | 2 | 0 | 0 |
| CWE-706 | 0 | 0 | 2 | 0 | 0 |
| CWE-73 | 1 | 0 | 0 | 0 | 0 |
| CWE-755 | 1 | 0 | 0 | 0 | 0 |
| CWE-770 | 0 | 0 | 3 | 0 | 0 |
| CWE-787 | 0 | 0 | 1 | 0 | 0 |
| CWE-789 | 1 | 0 | 0 | 0 | 0 |
| CWE-835 | 0 | 0 | 2 | 0 | 0 |
| CWE-863 | 0 | 0 | 1 | 0 | 0 |
| CWE-923 | 0 | 0 | 1 | 0 | 0 |

### The gaps: the engine claims the class and did not report it

- **ArkTS** CVE-2024-50336 -- CWE-22
  - matrix-js-sdk has insufficient MXC URI validation which allows client-side path traversal
- **C#** CVE-2024-45302 -- CWE-93
  - RestSharp: CRLF injection via RestRequest.AddHeader lets an attacker inject request headers
- **Java** CVE-2025-55039 -- CWE-326, CWE-347
  - Apache Spark, Apache Spark: RPC encryption defaults to unauthenticated AES-CTR mode, enabling man-in-the-middle ciphertext modification attacks
- **JavaScript** CVE-2024-21538 -- CWE-1333
  - Versions of the package cross-spawn before 6.0.6, from 7.0.0 and before 7.0.5 are vulnerable to Regular Expression Denial of Service (ReDoS) due to improper input sanitization. An attacker can increas
- **JavaScript** CVE-2024-43799 -- CWE-79
  - send vulnerable to template injection that can lead to XSS
- **JavaScript** CVE-2025-27152 -- CWE-918
  - Possible SSRF and Credential Leakage via Absolute URL in axios Requests
- **PHP** CVE-2024-22640 -- CWE-1333
  - TCPDF vulnerable to Regular Expression Denial of Service
- **PHP** CVE-2024-32877 -- CWE-79
  - Reflected Cross-site Scripting in yiisoft/yii2 Debug mode
- **PHP** CVE-2024-50345 -- CWE-601
  - Symfony vulnerable to open redirect via browser-sanitized URLs
- **PHP** CVE-2025-24530 -- CWE-79
  - phpMyAdmin XSS when checking tables
- **Python** CVE-2024-34064 -- CWE-79
  - Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
- **Python** CVE-2024-47081 -- CWE-522
  - Requests vulnerable to .netrc credentials leak via malicious URLs
- **Python** CVE-2024-6345 -- CWE-94
  - setuptools vulnerable to Command Injection via package URL
- **Python** CVE-2024-8309 -- CWE-74, CWE-89
  - Langchain SQL Injection vulnerability
- **TypeScript** CVE-2024-50336 -- CWE-22
  - matrix-js-sdk has insufficient MXC URI validation which allows client-side path traversal
- **ArkTS** CVE-2024-50336 -- CWE-22
  - matrix-js-sdk has insufficient MXC URI validation which allows client-side path traversal
  - The engine read that file and reported 8 finding(s) of other classes: dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return
- **C#** CVE-2024-45302 -- CWE-93
  - RestSharp: CRLF injection via RestRequest.AddHeader lets an attacker inject request headers
  - The engine read that file and reported 4 finding(s) of other classes: dfa-controlflow-uncaught-throw
- **Java** CVE-2025-55039 -- CWE-326, CWE-347
  - Apache Spark, Apache Spark: RPC encryption defaults to unauthenticated AES-CTR mode, enabling man-in-the-middle ciphertext modification attacks
  - The engine read that file and reported 330 finding(s) of other classes: dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **JavaScript** CVE-2024-21538 -- CWE-1333
  - Versions of the package cross-spawn before 6.0.6, from 7.0.0 and before 7.0.5 are vulnerable to Regular Expression Denial of Service (ReDoS) due to improper input sanitization. An attacker can increas
  - The engine read that file and reported 3 finding(s) of other classes: dfa-taint-null-deref-from-return
- **JavaScript** CVE-2024-43799 -- CWE-79
  - send vulnerable to template injection that can lead to XSS
  - The engine read that file and reported 66 finding(s) of other classes: dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw
- **JavaScript** CVE-2025-27152 -- CWE-918
  - Possible SSRF and Credential Leakage via Absolute URL in axios Requests
  - The engine read that file and reported 7 finding(s) of other classes: dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return
- **PHP** CVE-2024-22640 -- CWE-1333
  - TCPDF vulnerable to Regular Expression Denial of Service
  - The engine read that file and reported 45 finding(s) of other classes: dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **PHP** CVE-2024-32877 -- CWE-79
  - Reflected Cross-site Scripting in yiisoft/yii2 Debug mode
  - The engine read that file and reported 28 finding(s) of other classes: dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **PHP** CVE-2024-50345 -- CWE-601
  - Symfony vulnerable to open redirect via browser-sanitized URLs
  - The engine read that file and reported 141 finding(s) of other classes: dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **PHP** CVE-2025-24530 -- CWE-79
  - phpMyAdmin XSS when checking tables
  - The engine read that file and reported 13 finding(s) of other classes: dfa-boundary-array-out-of-bounds, dfa-taint-unchecked-array-index
- **Python** CVE-2024-34064 -- CWE-79
  - Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
  - The engine read that file and reported 101 finding(s) of other classes: dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **Python** CVE-2024-47081 -- CWE-522
  - Requests vulnerable to .netrc credentials leak via malicious URLs
  - The engine read that file and reported 110 finding(s) of other classes: dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw
- **Python** CVE-2024-6345 -- CWE-94
  - setuptools vulnerable to Command Injection via package URL
  - The engine read that file and reported 152 finding(s) of other classes: dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw
- **Python** CVE-2024-8309 -- CWE-74, CWE-89
  - Langchain SQL Injection vulnerability
  - The engine read that file and reported 31 finding(s) of other classes: dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return
- **TypeScript** CVE-2024-50336 -- CWE-22
  - matrix-js-sdk has insufficient MXC URI validation which allows client-side path traversal
  - The engine read that file and reported 8 finding(s) of other classes: dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return

## What cannot be covered, and why

These are not gaps in the analysis but limits of what the corpus can express in a language.

- A file that does not compile on its own is now analysed in a degraded form. Each real-world sample holds one file, so a file that names a type from the rest of its project cannot be type-checked: the Scala compiler reports the missing member, the C# front end reports the missing namespace, and the Kotlin analysis API throws. All three used to drop the file whole, which is why every Scala sample, two of the C# files and two of the Kotlin files were reported as "not analysed" rather than as clean. The Scala phase now lowers the file even when the compiler reported errors, the C# side car re-analyses a file whose code sits behind a conditional-compilation region, and the Kotlin front end hands back the functions it read before it failed. The Scala samples produce findings where they produced none, the Kotlin samples produce twice as many, and the one file still reported as "not analysed" is a C# file that declares an enum and no code at all.
- The SQL family outside the JVM and .NET: the catalogue has no SQL sink for the script languages, the Go language or Scala, so those cases are not applicable rather than missed.
- The XSS family for PHP, Go and C#: the same, the catalogue has no response-write sink of that shape for them.
- A C# file that declares a type and no method at all yields no function, and is reported as "not analysed" rather than as clean; the C# holder case therefore declares a method.
- ArkTS has no public CVE of its own: OpenHarmony's 2024-2026 disclosures name C and C++ components, and the one ArkTS-level component does not ship a vulnerable `.ets` file. The ArkTS readings are therefore the TypeScript samples re-measured through the ArkTS side car, with the extension changed and the content unchanged.
- A whole-language directory scan is not a usable measurement: the same samples scanned one at a time report findings where the directory scan reports none, so the directory scan's zero is a property of the scan, not of the code.
- The per-sample budget is 600 seconds. Eighty-four of the eighty-five samples finish inside it; the one that does not is a 900 KB PHP file, and it is reported as not read rather than as clean.

## The gap list, and what closed each one

The sections above say what each language does with the forty shapes. This section is the other half of that measurement: everything the analysis could not do at the time of the measurement, each item with the measurement that found it and what closed it.

Three kinds are kept apart on purpose. An **analysis gap** is a shape the analysis reads and still reports nothing for. A **catalogue gap** is a defect class the catalogue has no rule for in that language, so the rule cannot fire however well the file is read. A **corpus gap** is a hole in what was measured: the sample or the case does not express the shape, and closing it changes the numbers rather than the engine. The worst of the three is a file the front end could not read at all, because that file contributes nothing and looks clean.

Still open: L26. An entry that is not in the order below is a gap no round has closed yet.

### The list

| id | layer | where | gap | what it cost | how it was found |
|---|---|---|---|---|---|
| **L1** | engine | every language | the points-to solver's container facts grew without bound | the scan never finished, or died with `OutOfMemoryError` | a thread dump of a stuck scan, and fourteen probes that narrowed the trigger down to a recursive function that allocates an array and writes into an object at a dynamic key: with the array branch alone it finished in under ten seconds, with the dynamic-key write alone it finished in under ten seconds, and with both it did not finish at all |
| **L2** | front end | Kotlin | a `return` in expression position made the front end drop the file | the file was not analysed at all, so it contributed nothing | a twenty-four line probe, and a real sample whose only file is dropped for this reason |
| **L3** | front end | Scala | a sibling Scala file was not compiled together with the file being analysed | the file did not compile, so it was not analysed: every Scala sample and both cross-file cases were lost | the five Scala samples and the two cross-file cases |
| **L4** | front end | C# | the project's compilation inputs were not captured | a file that names a sibling namespace was not analysed | a real sample, and the engine's own warning about the reference assemblies, the preprocessor symbols, the language version and the nullable context |
| **L5** | front end | Kotlin | a lambda's own parameters were not bound where it is called | a callback passed as a value reported nothing | the case and three probes; TypeScript and ArkTS already have this shape, so the recipe exists |
| **L6** | front end | Kotlin | a `val` declared first and assigned in a branch lost the taint | the branch shape reported nothing | the case, and a probe that uses a `var` and does fire |
| **L7** | front end | Kotlin, Scala | a property of the enclosing class, written in one method and read in another, did not carry the taint | the setter/reader pair reported nothing | the two cases and four probes: the same method fires, a local object fires, the pair across two methods does not |
| **L8** | front end | Kotlin, Scala | the length of an array literal was not recorded | the constant out-of-bounds rule reported nothing | the two cases and two probes: neither `intArrayOf(1,2,3)` nor `arrayOf(1,2,3)` carried a length |
| **L9** | front end | Scala | the taint of a collection did not reach the element read out of it | the list-element and map-value shapes reported nothing | the two cases and a probe: `items(0)` of a tainted list reached no sink |
| **L10** | engine | TypeScript, ArkTS | a checker aborted on a call whose receiver type was unknown | the whole check was skipped for that function, silently | a real sample: the engine logs the exception and the file reports nothing; the same sample through the ArkTS side car reports nothing either |
| **L11** | catalogue | Scala | the environment taint source had no shape a Scala file reaches | three domain cases had no taint to carry, so the branch itself was never tested | the three cases and two probes: neither `System.getenv` nor `sys.env.get` was a source |
| **L12** | engine | Scala | the array bounds rule did not fire on Scala's array access | the tainted-index shape reported nothing | the case and a probe: a tainted index into an array produced no finding of any kind |
| **L13** | catalogue | seven languages | the sink catalogue was JVM-shaped | twenty defect families were not watched in ANY of the seven non-JVM languages, and C# missed twenty-nine of the seventy | a count of the `languages:` lists in the catalogue: the JVM trio got sixty-six of the seventy families, the others got forty-four to forty-six, and C# got forty-one |
| **L14** | front end | PHP | the receiver's type could not be resolved, so the callee's owner fell back to the class the code is in | calls were attributed to the wrong owner, and the file was reported as degraded | two real samples: each of them logs the degradation for several call sites |
| **L15** | front end | PHP | the PHP side car could not parse a nine hundred kilobyte file | the file was not analysed | two real samples: the side car reports a syntax error inside the file |
| **L16** | corpus | Go | one sample was collected without a source file | the reading was about the collection, not about the analysis | an inventory of the sample directories: the sample holds a `go.mod` and no `.go` file |
| **L17** | front end | Scala | the compiler's type checker reported an error, and the phase that lowers the file does not run when there are errors | the file contributed no function at all, and the scan reported it as not analysed | a probe on a file with six type errors: zero functions before, forty-eight after |
| **L18** | front end | C# | the file's code sits behind a conditional-compilation region, and the project's preprocessor symbols are unknown, so the region is never compiled | the file contributed no function, and the scan reported it as not analysed -- although the compiler reported no error at all | a real sample: `Signature.cs` is entirely inside `#if IS_SIGNING_SUPPORTED`, and an inactive region is not a mistake, so nothing says the file was not read |
| **L19** | front end | Kotlin | the front end put a property's annotations into a map it is not allowed to write to, and the exception that raised took the whole file with it | the file contributed no function, and the scan reported it as not analysed | a real sample and the exception's stack: the accessor builder writes into an unmodifiable map, and the catch-all threw away everything it had read |
| **L20** | front end | Kotlin | a closure the program RETURNS was lowered, but its own parameter was proved clean by the call that creates it, and the sink inside it was not even named | the closure's own parameter was not a taint source, so the tainted value never started | the case and the ten-language probe set: the same shape is reported in java, scala, csharp, python, php, go, TypeScript, JavaScript and ArkTS.  The probe set said WHERE it was lost, and it was two things at once: the call that stands for the closure's creation passed a null placeholder for the closure's own parameters -- which the engine read as a value it could prove clean -- and the parameter's type was unknown, so the call inside the body did not resolve and the sink was never named |
| **L21** | front end | Scala | two lambdas with the same erased signature in one project | the later one took the earlier one's place, and the earlier file lost the finding its sink had produced | the corpus found it: adding the c40 case -- a second lambda whose type is `String => Unit` -- made the c21 case's command-injection finding disappear.  The same file with the type `String => java.io.File` left c21 alone, so the type is what decides it, and the case now declares the type the sink really has.  The eight-variant probe set measured the shape: the old side lost the first closure's own finding in every variant where two closures share an erased signature -- two files with one closure each, the same shape with both closures bound to the same name, two closures in ONE file, and two objects with a closure each in one file -- while the four controls (one closure, a pair whose result types differ, a pair whose parameter types differ, and a helper called by two callers) were untouched.  The file is not what decides it: two closures in one file collide exactly the way two files do.  The merged key is the owner and the signature, and the compiler names the synthetic class it lifts a closure into after the local value the closure is bound to (`_$action`) and the method that carries the body `$anonfun`, so two closures of the same shape had byte for byte the same merged key: the merge kept one and dropped the other, and the dropped closure's body was never analysed, so the sink inside it was never named.  CLOSED by giving a closure the identity spelled out from its chain of OWNERS -- the class, the method and the binding it was written in -- with the front end computing it from the closure's symbol, so the definition and the call site name the closure the same way and cannot drift apart.  Measured with the eight-variant Scala probe, the old side against the new one: the four colliding variants went from the first closure's finding missing to both closures reporting (`a.scala:4 dfa-taint-command-injection`, CWE-78, with its `dfa-taint-null-deref-from-return` beside it), the four controls stayed byte for byte the same, and no variant lost a finding |
| **L22** | front end | PHP | two closures of the same shape in two files took each other's place | the earlier file lost the finding its sink had produced, and nothing said that the file was clean rather than empty | the corpus found it: adding the c40 case -- a closure the program RETURNS -- made the c21 case's command-injection finding disappear.  A probe set measured what decides it: two files with one closure each, and the FIRST file went silent while the second reported.  It is not the anonymity -- binding the closure to a variable changes nothing -- and not the variable's name: two closures bound to variables with different names collide the same way.  What decides it is the signature, and the signature did not carry the file |
| **L23** | front end | Kotlin | a lambda bound to a LOCAL VARIABLE has no type for its own parameters | the parameter's type is unknown, so the call that takes it does not resolve, the sink inside the body is not even named, and the callback reports nothing at all | the thirteen-variant probe set: the same lambda with its parameter's type spelled out is reported, and the one that leaves the type to the compiler is silent.  The EXPECTED type cannot help here, and that is what makes it a different shape: a local variable's type is inferred FROM the lambda, so no context says what the parameter is.  WHAT THE TAC SHOWED: the call inside the body was named `exec/1` -- no owner at all -- while the same program with the parameter's type spelled out was named `java.lang.Runtime.exec/1`.  The owner of a call comes from the RESOLVED symbol, and a call with no owner matches no sink family: the families are anchored to a qualified name, so the sink inside the closure was never named and the file looked clean.  CLOSED by naming a call the compiler could not resolve after the RECEIVER's type: the receiver is what the call is made ON, its type is what the source declared, and it is the one thing that is still there when the call itself is not resolved.  The type is read from the expression that CARRIES the receiver's value -- the selector of a qualified expression -- because the Analysis API gives a type for the selector where it does not give one for the whole qualified expression.  WHAT IT COSTS: the receiver's type is the class the call is made ON, not the class the method is DECLARED in; a family anchored to the declaring class is then missed -- a missing finding, which is recoverable -- rather than matched against the wrong one.  MEASURED with the ten-variant Kotlin probe, the old side against the new one: the four variants whose closure reaches the sink with a value the analysis cannot prove clean went from silent to reporting (`Probe.kt:4 dfa-taint-command-injection`, CWE-78) -- the closure called with a tainted argument, the one called with it twice, the one called with it once and with a literal once, and the one nobody calls, whose own parameter is the trust boundary -- while the six controls stayed byte for byte the same (a closure called with a literal, a closure whose sink reads a clean local, the SAM conversion, the spelled-out parameter with and without a caller, and the returned closure).  No variant lost a finding.  The case corpus of the ten languages did not move -- all four hundred cells came out the same -- because the shape is not in it: a lambda bound to a local variable is not one of the cases, and the two Kotlin closure cases (the SAM conversion and the returned closure) already named their sink.  The real-world samples: of the eighty-five samples of the CVEs of the last two years, eighty-three read the same set of findings before the change and after it.  The two that moved are the two 900 KB PHP files, and the change cannot be the reason: the two jars differ in six class files -- every one of them a Kotlin one -- and in nothing else, and a PHP scan does not load them.  What moves those two is the engine's own per-function time budget, and a re-read of the same sample with the same jar proves it: the SAME jar, the SAME command line and the SAME file read differently twice.  The tcpdf sample of CVE-2024-56519 read 8623 findings once and 8647 the next time.  Ten of the finding keys are in the first reading and not in the second; forty-eight are in the second and not in the first -- four of one rule and ten of another -- and a rule that exists in one reading and does not exist in the other at all.  The engine's own log says why: the per-function time budget was exceeded twenty-nine times while analysing one function of that file, and the scan ended with 'the analysis was not complete'.  A reading that cuts its own work short is a magnitude and not an exact count, so those two rows are read as one.  That is L26 |
| **L24** | engine | Java, Kotlin, Scala | two methods of the same name and the same parameters, in different classes, share ONE analysis | a finding that was there is gone as soon as an unrelated file declares a method of the same name, and the scan does not say why | the Java corpus, where the cases are files of one directory: with the new case's method named `run` the nested-field case (c30) lost its `dfa-taint-command-injection` finding, and naming it `runC41` gave the finding back.  The engine's own log says the two runs differ by that one finding and by nothing else -- the same functions, the same call sites, the same entry points.  The TAC says why: a Java method's signature is `run():void` and the class that declares it is the ENCLOSING class, so the engine's per-signature tables hold one entry for all of them and the last one registered wins.  The corpus was 52 functions and 25 distinct signatures; the other nine languages of the corpus spell the name themselves and measured zero collisions.  CLOSED by filing the state under the declaring class and the signature together -- the merged key the IR already uses -- so the two methods keep their own facts.  What is still filed by the bare signature is the state that CROSSES a call: the engine merges a method's summary into the cache under `fn.signature()`, and the call graph's function node IS the signature.  A three-variant probe over that channel found no lost finding, so no gap is claimed for it |
| **L25** | engine | PHP | two TOP-LEVEL functions with the same QUALIFIED name in two files are ONE function, and the other file's body is never analysed | a sink in the dropped function is a finding that is never reported, and the dropped file looks analysed and clean -- the scan does not even name it as a file it could not read | the merge keeps one function per merged key, and the merged key carries the DECLARING CLASS -- a top-level function has none, so its key is the bare signature and the two files collide.  The twelve-variant probe over four languages says which languages lose the finding and which do not: PHP's pair reports it in the SECOND file only, and a same-named collider takes it away from both.  Python's and TypeScript's pairs report it in both files, because their side cars put the MODULE in a top-level function's name.  Go is not claimed: the probe put both files in ONE package, and Go does not allow a package to declare the same function twice -- that input does not compile, so nothing is said about it.  A four-variant PHP probe narrows the shape further: two files whose functions are in DIFFERENT namespaces are two functions and both report, so the collision needs the same qualified name.  PHP forbids that in one namespace -- except behind a function_exists() guard, which it accepts: two files in one namespace that each declare the function behind that guard are valid PHP, and there the first file's finding is gone while the second file's is reported.  CLOSED by giving a top-level function the SCOPE that declares it -- the file that holds it -- as the other half of its identity: the merged key is the scope and the signature, so two files that declare `run()` are two functions, both bodies are analysed, and each file names its own finding.  The call site still spells the callee by PHP's own qualified name, so a call into a global function of another file still reaches that body.  Measured with the eight-variant PHP probe, the old side against the new one: `php_pair` went from one file's finding to both files', `php_cond_pair` -- the two guarded declarations -- went from one file's finding to both, `php_mix` went from NO finding at all to the one file that carries it, and the five controls (`php_global_call`, `php_global_call_same`, `php_ns_pair`, `php_method_pair` and `php_two_callers`) are unchanged |
| **L26** | engine | every language, but only the largest files | a huge function's analysis is cut by a WALL-CLOCK budget, so the same file read twice gives two different readings | the findings the cut removes are simply absent from the second reading, and nothing in the reading says the analysis was incomplete -- a reading that is half a reading looks exactly like a whole one | the real samples: the two 900 KB PHP files of the CVEs of the last two years.  The engine's own log says 'PER_FUNCTION_TIME limit 30000 exceeded 121 time(s) while analysing \TCPDF::writeHTML(any,any,any,any,any,any):any' and 'the analysis was not complete', and the cut lands at a different instruction every run -- 4992, 5313, 3459 -- so the number of findings a big file produces depends on how loaded the machine is.  Measured: the SAME jar on the SAME file, twice, gave 8659 and 8563 findings, and the 96 that differ are one rule in one contiguous line range; the old jar's reading and the new jar's second reading are the same set of findings, so the jar is not what decides it.  The scan's own flags stayed clean in all five runs -- not crashed, not timed out, nothing not analysed, nothing degraded -- so the reading says nothing about being cut short.  The engine even claims in its log that the analysis 'runs on one thread and the scan reports the same findings every time', which a wall-clock budget makes false.  The same reading was taken of the OTHER 900 KB sample, the tcpdf file of CVE-2024-56519, with the jar the twenty-first round built: 8623 findings in one reading and 8647 in the next, with ten finding keys in the first reading and forty-eight in the second -- four of one rule and ten of another -- and one rule that exists in one reading and does not exist in the other.  The log of that run says 'PER_FUNCTION_TIME limit 30000 exceeded 29 time(s) while analysing \TCPDF::writeHTML(any,any,any,any,any,any):any' and 'the analysis was not complete' |
| **L27** | front end | JavaScript, TypeScript, ArkTS | a method assigned onto a PROTOTYPE has no TAC lowering at all, so its body is never analysed | the sink inside the method is a finding that is never reported, and the file looks clean -- the scan does not even say that a body was dropped | the real sample: the `lib/form_data.js` of CVE-2025-7783 holds nineteen functions and eighteen of them are written this way; the scan found ONE finding, from the one function written as a declaration.  The CVE's own weakness class (CWE-330, a predictable generator) is not reported at all -- the rule knows `math.random` and the side car names `Math` a global owner, so the callee key would be `Math.random/0` -- but the CALL is never emitted, because the body is gone.  And the sample's `degraded` list is EMPTY, so the reading looks complete while eighteen of the nineteen functions were dropped.  THE MECHANISM: the side car lowers the right-hand side of an assignment as a VALUE, and the value branch says "a function used as a value has no TAC lowering".  A function literal reaches the TAC as a function of its own in every other shape it takes -- a variable's initialiser, a callback argument, an immediately invoked function, a returned closure -- and an assignment to a property had no case at all.  CLOSED by lifting the literal into a function of its own: the owner is the class the prototype names (`Foo`), the name is the property (`bar`), and the signature is spelled the way a method declared inside the class body is spelled, so the definition and the call site name the method the same way -- one shape, one name.  The name is passed EXPLICITLY, because a function EXPRESSION has no name of its own and the builder would fall back to the `<anonymous>` placeholder.  The property's own value is a function and the TAC has no function values, so the assignment writes an unknown value.  NOT MODELLED: `obj.method = function () {}` -- an instance property -- has no class the front end can name, so its body stays unread.  MEASURED with the nine-variant JavaScript probe, the old side against the new one: the five prototype shapes all went from SILENT to reporting -- and the old side was silent rather than "not analysed", its `not_analysed` list empty, so the reading said nothing about those files at all -- while the four controls (the same bodies written as a class method and as a plain function) stayed byte for byte the same.  The two targets now report what their twins have always reported: the tainted method and its arrow form report the command injection (`Probe.js:4 dfa-taint-command-injection`, CWE-78) and the generator reports the predictable random (`Probe.js:6 dfa-value-predictable-random`, CWE-330).  The two guards report only the null-deref rule that EVERY readable body in the set carries -- the method whose sink reads a literal reports no command injection, and the generator that uses a secure random reports no predictable random.  No variant lost a finding.  The ArkTS side car is its own fork, so it was measured on its own, with a five-variant probe written the way ArkTS writes it: the same two targets went from SILENT to reporting -- the tainted method reports the command injection (`Probe.ets:6 dfa-taint-command-injection`, CWE-78) and the generator reports the predictable random (`Probe.ets:6 dfa-value-predictable-random`, CWE-330) -- the guard whose sink reads a literal stayed at zero findings, and the two class-method controls read the same on both sides (SAME 3 / CHANGED 2).  THE CASE CORPUS OF THE TEN LANGUAGES DID NOT MOVE: all four hundred cells came out the same and the two bench files are byte for byte the same -- because the shape is not in it.  None of the JavaScript, TypeScript or ArkTS cases assigns a function onto a prototype, so the corpus cannot say anything about the change; the probe carries the evidence.  THE REAL-WORLD SAMPLES: of the eighty-five samples of the CVEs of the last two years, eighty-one read the same set of findings before the change and after it, and the four that moved are the two JavaScript samples that write their methods the prototype way and the two 900 KB PHP files.  The two JavaScript ones are the point.  `CVE-2025-7783` -- the sample whose OWN weakness class is a predictable generator -- went from ONE finding to FORTY-ONE, and the CWE-330 the old side never reported is now reported at `form_data.js:350`: the `Math.random()` inside `FormData.prototype._generateBoundary`.  The other one, `CVE-2024-43799`, went from twenty-one findings to sixty-six, and among the rules that appeared is a path traversal (CWE-22).  Both are strict supersets: not one finding the old side reported is missing from the new one.  The two PHP files move because of the wall-clock budget (L26) and not because of this change: the patch touches the TypeScript and ArkTS side cars and nothing else, and a PHP scan loads neither. |
| **L28** | front end | JavaScript, TypeScript, ArkTS | a LOCAL variable that HOLDS a MODULE loses the module's name at the call, so the call carries no owner and no catalogue rule can claim it | the sink inside such a call is a finding that is never reported, and the file looks clean -- the reading says nothing about it either | the real shape: `const alias = fs;` and then `alias.readFileSync(path)`, and the worldlier one: `const xfs = opts.fs || fs;` -- the module is one branch of a union, so the local holds it only sometimes.  THE MECHANISM: the owner of a call is resolved by a chain, and every step of it asks for a CLASS -- the receiver's type, the primitive wrapper, the declared type -- and a variable has no class, so every one of them came back empty.  The chain had no step for "the receiver holds a MODULE", and a module is not a class either, so the call ended with NO owner at all: a call with no owner names every method of that name in every module, so no catalogue rule could claim it.  The value never reached the TAC either -- a copy of a module object is not a value the TAC can hold -- so the declaration produced no instruction and the binding existed only in the source.  CLOSED by asking the compiler which declaration the name refers to, and reading the module off that declaration's initialiser: the scope, the shadowing and the order all come from the compiler, so the answer does not depend on where the call is written.  The owner is then the MODULE's name, the same key the direct spelling carries -- one shape, one name.  A NAMED import is deliberately not one of them: it binds an export, and an export may be a class -- `import { File } from "./file"`.  ONE COMPILER, TWO SHAPES: the TypeScript side car runs on a compiler that hands out a HANDLE for a declaration -- it knows the file and the index -- and the node that carries the initialiser is what the handle resolves to; the ArkTS fork runs on one that hands out the node itself.  Asking the handle for the initialiser answers "nothing", so the local looked like it held no value at all and the call carried no owner: the first attempt at this fix changed nothing, and the reason was the shape of the declaration, not the shape of the alias.  The step therefore resolves the handle when there is one to resolve and uses the node when there is not.  NOT MODELLED: a local that holds a NAMED import (`const f = fsp;`) is still ownerless, and a module reached through an object's property (`opts.fs.readFileSync`) is ownerless too.  MEASURED with the six-variant JavaScript probe, the old side against the new one: the three alias shapes went from SILENT to reporting -- `Probe.js:5 dfa-taint-path-traversal`, CWE-22 -- while the three controls (the module named directly through an ES import, through a require, and the destructured require) read the same on both sides (SAME 3 / CHANGED 3).  The old side was silent rather than "not analysed": its `not_analysed` list was empty, so the reading said nothing about those files at all.  The ArkTS side car is its own fork, so it was measured on its own, with a six-variant probe written the way ArkTS writes it: the four alias shapes -- the local that holds the module, the local declared inside the function, the local that holds it through a union, and the local that holds an EXPORT of the module -- went from SILENT to reporting (`Probe.ets:6 dfa-taint-path-traversal`, CWE-22), and the two controls (the module named directly and the named import) read the same on both sides (SAME 2 / CHANGED 4).  THE CASE CORPUS OF THE TEN LANGUAGES DID NOT MOVE: all four hundred cells came out the same, and the two bench files are byte for byte the same (SHA-256 50B27289F36BD7D6552A5FB343C364D3671D8639331CC00E32C17C971C9B463C) -- because the shape is not in it.  The one local that holds something in the JavaScript, TypeScript and ArkTS cases is `holder = new Box()`, and an object is not a module, so the step leaves that call without an owner, as it must.  THE REAL-WORLD SAMPLES DID NOT MOVE EITHER: of the eighty-five samples of the CVEs of the last two years, the twenty-eight that load a patched side car read the same set of findings before the change and after it -- down to the message text -- and the fifty-seven that load neither side car cannot move by construction.  The weakness matrix reads the same on both sides: nineteen gap rows, row for row.  THE CORPUS DOES HOLD THE SHAPE: thirty-two files of the three languages bind a local to a module and then call on that local -- the real-world `const xfs = opts.fs || fs;` of the tar-fs sample among them -- and the step fires in exactly ONE of them: in `CVE-2025-23084/lib/Server.js` it names `chokidar.watch/2` and `selfsigned.generate/2`, where the committed side car left `watch/2` and `generate/2` with no owner.  Neither module has a rule in the catalogue, so no finding follows -- the corpus is BLIND to this shape rather than contrary to it, and the probe carries the evidence.  The tar-fs sample is the clearest case of WHY: its `xfs.createWriteStream(name)` is inside `exports.extract = function extract (...) {...}`, a function expression assigned to a property, and THAT shape has no TAC lowering at all -- the side car produced no function for it, so the sink was never named and an owner would not have helped. |
| **L29** | front end | JavaScript, TypeScript | a function the module PUBLISHES has no TAC lowering, so its body is never analysed | the sink inside a published function is a finding that is never reported, and the file looks clean -- the reading says nothing about it either | the real shape: `exports.run = function () {...}` and `module.exports = function () {...}` -- how a CommonJS module publishes a function.  THE MECHANISM: an assignment lowers its right-hand side as a VALUE, and the value branch says "a function used as a value has no TAC lowering", so the body is gone.  The shapes that reach the TAC as a function of their own -- a variable's initialiser, a callback argument, an immediately invoked function, a returned closure -- were the only ones, and an assignment to a property was not among them: a file that publishes its functions that way had none of them analysed, and the reading said nothing about that either.  CLOSED by lifting it: a function written into the export bag becomes a function of the MODULE, and the export bag IS the module -- `exports` and `module.exports` are two spellings of one bag -- so the lifted function carries the module's name and the exported name, the same spelling a module-level declaration gets, and the two spellings of one function cannot drift apart.  The module's own VALUE is named by the function itself: `module.exports = function createDecoder() {...}` publishes the module, and the only name the source gives that function is the name the function expression carries.  WHAT IS NOT MODELLED: a property of an object the front end cannot name -- a local, an instance -- has no owner, so its body stays unread; and a name the module declares for ITSELF is not the bag, so a file that declares `exports` as a variable of its own publishes nothing through it.  THE ARKTS SIDE CAR IS NOT TOUCHED: its module system is ESM, where a published function is a DECLARATION (`export function run() {}`), and that shape already reaches the TAC as a function of its own; the CommonJS export bag has no counterpart there.  MEASURED with the nine-variant JavaScript probe, the old side against the new one: the five publishing shapes -- the named function expression, the anonymous one, the arrow function, the `module.exports` bag, and the module's own value -- went from SILENT to reporting (`Probe.js:4 dfa-taint-path-traversal`, CWE-22), while the four controls read the same on both sides (SAME 4 / CHANGED 5): the module-level declaration and the prototype method still report, a sink that reads a literal reports nothing, and the property of a local object stays unread.  The old side was silent rather than "not analysed": its `not_analysed` list was empty, so the reading said nothing about those files at all.  THE CASE CORPUS OF THE TEN LANGUAGES DID NOT MOVE: all four hundred cells came out the same, and the two bench files are byte for byte the same (SHA-256 50B27289F36BD7D6552A5FB343C364D3671D8639331CC00E32C17C971C9B463C) -- because the shape is not in it: none of the JavaScript, TypeScript or ArkTS cases publishes a function through the export bag.  THE REAL-WORLD SAMPLES DID MOVE, and the sample that moved is the one this shape was hiding in: of the eighty-five samples of the CVEs of the last two years, the nineteen that load the patched side car were re-read, and exactly one of them changed -- `CVE-2024-12905`, the tar-fs sample, whose findings went from ten to forty-two: all ten still there, thirty-two new ones.  Five of the new ones are the path traversal the CVE is (CWE-22) -- the file read at line 90, the two unlinks at 218 and 225, the read stream at 230, and the write stream at 240, `xfs.createWriteStream(name)`, the sink the advisory names.  The eighteen other samples read the same set of findings before the change and after it, and the sixty-six that load neither side car cannot move by construction.  THE WEAKNESS MATRIX SAYS THE SAME: nineteen gap rows before, eighteen after, the row that closed being this one -- `js CVE-2024-12905`, which wanted CWE-22 -- and no row opened.  (The other half of that row's weakness, CWE-59, is not a class the engine claims at all -- the catalogue, the checker configuration and the CWE mapping name no such class -- so this row's gap rests on CWE-22 alone.  The matrix gives a sample ONE verdict and counts that verdict under every class the sample wants, so the CWE-59 row moves with the sample: it had no gap of its own to close.) |
| **L30** | catalogue | Python | the path builder is named under one of the three names Python calls it by | the sink inside a path the program builds is a finding that is never reported, and the file looks clean -- the reading says nothing about it either | the real shape: `import posixpath`, `import ntpath` and `from posixpath import join` -- how a program names the builder when it does not go through `os.path`.  THE MECHANISM: `os.path` IS `posixpath` on POSIX and `ntpath` on Windows, so the three are one builder under three spellings; the sink catalogue named it once, as `os.path.join`, and a call under either of the other two names matched no rule, so the sink was silent.  The front end was never the problem: the Python side car resolves `import posixpath` to the owner `posixpath` and `from posixpath import join` to the callee `posixpath.join`, so the call reached the catalogue under the name the program gave it -- the catalogue is what was missing a name.  CLOSED by naming the builder under every name it is called by: the `file-path.sinks` family gains the two missing spellings with the positions the builder has wherever it is called from, so one builder is one rule with every name, and the shape a program writes and the shape the catalogue reads are the same shape.  WHAT IS NOT MODELLED: the OTHER path operations are still unnamed -- `os.path.abspath`, `os.path.dirname`, `posixpath.normpath` and the rest are not in the catalogue, so a program that builds a path with one of those is still silent.  MEASURED with the 12-variant Python probe, the old side against the new one: 6 variants from silent to reporting -- the same builder under the module of the other platform; the twin of the known-name shape, under the module's own name; the builder imported by its own name; the builder under the module Python ships it in; the same builder with the path assembled through a list; the shape of the CVE sample, word for word -- each at its own sink line under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), and 6 variants unchanged, including the builder under the name the catalogue knew; the known builder imported by its own name; the known builder with the path assembled through a list; the same shape under the known name; the known name with a tainted argument; a sink whose arguments are literals, in a function that still takes a tainted parameter.  The old side was SILENT rather than unanalysed: its `not_analysed` list was empty, so the reading said nothing about those files.  The ten-language case corpus did not move: 400 cells the same and 0 changed -- and the package rename that the tree carries moved nothing either (400 cells the same, 0 changed), so the difference is the catalogue's.  The real samples DID move, and the one that moved is the sample whose sink is exactly this shape: of the 85 samples of the recent CVE corpus, 3 read differently -- php CVE-2024-51058; php CVE-2024-56519; python CVE-2024-49766 -- and the other 82 read the same set of findings on both sides.  1 of them -- python CVE-2024-49766 -- is explained by the catalogue: its findings go from 12 to 13, the new one at security.py:161 under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), with 0 lost.  The other 2 are the engine's own churn on two very large files -- php CVE-2024-51058 8361 -> 8334; php CVE-2024-56519 8518 -> 8530 -- where the rule SET is the same on both sides and only the count differs; reading one of them AGAIN with the SAME jar gives yet another count (the same jar read CVE-2024-51058 again gave 8563, where the two sides read 8361 and 8334 -- and the same jar's own spread on that file is 334, against a difference of 27), so the difference there is the engine's reading of a very large file and not the catalogue's.  The weakness matrix says the same: 18 gap rows before, 17 after, and the row that closed is python CVE-2024-49766 -- the sample wants CWE-22 and the builder's own name was what kept it from being reported -- with none opened. |
| **L31** | catalogue | TypeScript、JavaScript、ArkTS | the path builder is not named at all | the sink inside a path the program builds is a finding that is never reported, and the file looks clean -- the reading says nothing about it either | the real shape: `path.join(base, name)` -- how a Node program assembles a path.  THE MECHANISM: the sink catalogue named the calls that OPEN a file -- `fs.readFile` and its kin -- but nothing that BUILDS a path, so a program that assembled a path and handed it on, or returned it, had no sink to report at and the reading said nothing about the file.  The taint was never the problem: it already flowed THROUGH the builder, and a path built by `path.join` and given to `fs.readFile` was reported at the `fs` call.  What was missing was the builder ITSELF as a sink -- the same role Python's `os.path.join` has, taking the BASE first and then the SEGMENTS, so every one of them ends up in the path.  The front end was never the problem either: the TypeScript side car resolves the import to the module and the export, so the call reaches the catalogue under the name the program gave it -- `node:path.join`, `path.join`, `node:path/posix.join`, `node:path/win32.join`.  CLOSED by naming it: the `file-path.sinks` family gains the builder under every name the ENGINE reaches it by -- the module with or without the `node:` prefix, and the two platform halves -- with the positions the builder has wherever it is called from, so one builder is one rule with every name it is reached by.  WHAT IS NOT MODELLED: the OTHER path operations are still unnamed -- `path.resolve`, `path.normalize`, `path.relative` and the rest are not in the catalogue, so a program that builds a path with one of those is still silent.  And the shape the front end still loses is silent too: `path.posix.join` -- the property access on the module object -- carries no owner, so its key is the bare method name and no catalogue can claim it.  MEASURED with the 13-variant TypeScript probe, the old side against the new one: 9 variants from silent to reporting -- the module without the `node:` prefix; ts_target_path_bare_posix_join_sink; the builder imported by its own name; the same shape, with a tainted segment; the builder under the module's own name; the builder and the call on separate lines; the POSIX half of the pair; the same builder under the namespace import; the Windows half of the pair -- each at its own builder line under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), and 4 variants unchanged, including the call the catalogue already named; a builder whose arguments are literals; ts_target_path_join_to_readfile_sink.  The old side was SILENT rather than unanalysed: its `not_analysed` list was empty, so the reading said nothing about those files.  One shape stays silent on BOTH sides and is named here rather than left out: the POSIX half reached through the module object.  ONE THING THE COUNTS ALONE DO NOT SHOW: two findings of the same rule on one line are ONE finding in the report, so where the builder and the fs call share a line the builder's finding takes the place of the call's -- the finding is not lost, it is reported at the builder instead.  Put the two on separate lines and both are reported, which is what the two-line shape shows.  The ten-language case corpus did not move: 400 cells the same and 0 changed.  The real samples DID move, and the ones that moved are the samples whose sink is exactly this shape: of the 85 samples of the recent CVE corpus, 5 read differently -- arkts CVE-2024-56198; arkts CVE-2025-29927; js CVE-2024-12905; ts CVE-2024-56198; ts CVE-2025-29927 -- and the other 80 read the same set of findings on both sides.  Every one of them GAINED findings and NONE lost any (0 lost): arkts CVE-2024-56198 16 -> 17; arkts CVE-2025-29927 75 -> 76; js CVE-2024-12905 42 -> 49; ts CVE-2024-56198 16 -> 17; ts CVE-2025-29927 75 -> 76.  The new ones are under the rule dfa-taint-path-traversal (CWE-22, CWE-23, CWE-36), at the builder's own line.  ONE finding kept its rule and its line and changed what it NAMES: js CVE-2024-12905 index.js:90 dfa-taint-path-traversal -- the builder took the place of the `fs` call, because two findings of the same rule on one line are one finding in the report.  The weakness matrix says the same: 17 gap rows before, 15 after, and the rows that closed are arkts CVE-2024-56198; ts CVE-2024-56198 -- with none opened. |

### The order they were closed in

Three criteria decided the order: how much was lost, how many languages it touched, and what it cost to close. A gap that loses a whole file outranks a gap that loses one shape; a gap that touches every language outranks one that touches one; and a gap whose fix is a few lines in one place outranks one that is a new mechanism. The tiers are not a difficulty ranking -- the largest hole is in the last tier, because closing it is writing patterns family by family.

#### Closed first -- the measurement itself was wrong

One item. It cost minutes, and until it was closed one of the five Go readings was about how the sample was collected rather than about the analysis. Everything below it is ordered on the analysis's own behaviour, so this one comes first only because it is cheap and it makes the numbers true.

- **L16** -- one sample was collected without a source file
  - the reading was about the collection, not about the analysis
  - what closed it: the sample was collected again from the parent of the fix commit, carrying the non-test sources that commit touched. The Go sample line reads 5 / 5

#### Closed second -- whole files were lost, or the scan did not finish

Four items, and they were first because a file the front end dropped contributes nothing: it is not a clean file, it is an absent one, and the report cannot tell the difference.

- **L1** -- the points-to solver's container facts grew without bound
  - the scan never finished, or died with `OutOfMemoryError`
  - what closed it: the context of a callee is now a function of the CALL SITE and not of the caller's context: `PointsToSolver.calleeContext` and `constructionContext` build it from the call site alone, which is both what 1-CFA means and what makes a recursive call reach the same context on every level. Measured: three probes that timed out at 150 seconds finish in four to six, and the case matrix is unchanged -- 229 cases, zero added, zero lost, zero changed
- **L2** -- a `return` in expression position made the front end drop the file
  - the file was not analysed at all, so it contributed nothing
  - what closed it: `translateExpression` has a `KtReturnExpression` branch, the elvis operator lowers its right side inside the null arm, and a `return` in a `when` arm is lowered as the statement it is. The file is analysed again instead of being reported as a parse problem
- **L3** -- a sibling Scala file was not compiled together with the file being analysed
  - the file did not compile, so it was not analysed: every Scala sample and both cross-file cases were lost
  - what closed it: the Scala front end stages the sibling Scala sources under their own package directories, the way it already staged the sibling Java sources, so a file that calls a sibling Scala class compiles and is analysed
- **L4** -- the project's compilation inputs were not captured
  - a file that names a sibling namespace was not analysed
  - what closed it: `CSharpProjectDiscovery` reads the project's own file: the preprocessor symbols, the language version, the nullable context and the project's own dependencies, and the project's own sources join the compilation, so a file that names a sibling namespace binds

#### Closed third -- a shape reported nothing

Ten items. The file was read and the rule did not fire, so the finding that should exist was missing while the scan looked healthy. The order inside the tier puts the cheap catalogue entry first and the shapes that needed a new mechanism last.

- **L11** -- the environment taint source had no shape a Scala file reaches
  - three domain cases had no taint to carry, so the branch itself was never tested
  - what closed it: the catalogue carries the shapes the Scala front end actually emits: `java.lang.System$.getenv/1` and `scala.sys.package$.env/0`. The generic map read is deliberately NOT claimed -- `sys.env.get` is `scala.collection.MapOps.get`, and treating every map lookup as an environment read would be wrong. The front end's own owner naming (`java.lang.System$` for a Java static member) is what the pattern compensates for
- **L5** -- a lambda's own parameters were not bound where it is called
  - a callback passed as a value reported nothing
  - what closed it: the front end remembers which lambda each local holds -- directly or through a SAM conversion -- and binds the lambda's own parameters at the call that invokes it, so the callback's body sees the argument
- **L7** -- a property of the enclosing class, written in one method and read in another, did not carry the taint
  - the setter/reader pair reported nothing
  - what closed it: `this` is lowered as an expression and carries the enclosing class's type, and the owner of a field slot is the class of its receiver on every path: the enclosing class for the implicit receiver, the receiver's own class for an explicit one, and no owner at all when the receiver's class cannot be stated. The engine keys a field by the receiver's type, so a `this` of no type registered no class-level key and the taint stopped at the method boundary
- **L6** -- a `val` declared first and assigned in a branch lost the taint
  - the branch shape reported nothing
  - what closed it: the `then` arm ends with a JUMP to the join. Without it the arm fell through into the `else` arm, whose assignment overwrote the taint on the way to the sink -- the branch was the cause, not `val` versus `var`
- **L8** -- the length of an array literal was not recorded
  - the constant out-of-bounds rule reported nothing
  - what closed it: the array factories lower to a `NEWARRAY` that carries the literal count in its size operand, which is where the engine reads an array's length
- **L9** -- the taint of a collection did not reach the element read out of it
  - the list-element and map-value shapes reported nothing
  - what closed it: a subscript lowers to an `ARRAYLOAD` off the container, so the taint of the container and of the elements written into it reach the value read out; and the collection factory stores its elements into the container it builds
- **L10** -- a checker aborted on a call whose receiver type was unknown
  - the whole check was skipped for that function, silently
  - what closed it: `TacType.classNameOrNull()` -- a kind-safe accessor that answers null for a type that is not a class -- and the three call sites that asked a type for its class name without checking its kind now use it. A dynamic front end leaves a type UNKNOWN whenever it could not resolve one, and the throw used to cost the whole checker for the whole function
- **L12** -- the array bounds rule did not fire on Scala's array access
  - the tainted-index shape reported nothing
  - what closed it: nothing in the engine: the front end now gives the engine the `ARRAYLOAD` shape it already understood, and the existing bounds rule fires on it
- **L22** -- two closures of the same shape in two files took each other's place
  - the earlier file lost the finding its sink had produced, and nothing said that the file was clean rather than empty
  - what closed it: the PHP side car names a lifted closure after the MODULE it lives in, so the name is unique in the program: `Translator.lowerClosure` builds the qualified name, and the module is its first part.  The TypeScript, ArkTS, Python and Go side cars already do this
- **L20** -- a closure the program RETURNS was lowered, but its own parameter was proved clean by the call that creates it, and the sink inside it was not even named
  - the closure's own parameter was not a taint source, so the tainted value never started
  - what closed it: the Kotlin front end binds the closure's OWN parameters where the closure is CALLED, and the call that stands for the closure's CREATION passes the values the closure captured and nothing else.  The engine reads a call that carries an empty receiver slot and passes fewer arguments than the callee declares as a call that binds only its leading arguments: the parameters it does not bind get no verdict, and a parameter with no verdict is a source.  The parameter's TYPE comes from the expected type of the lambda -- `session.getExpectedType` -- so the call inside the body resolves and the sink is named

#### Closed last -- precision, and the catalogue's language skew

Three items. The catalogue skew was the largest hole in the whole measurement -- twenty defect families were unwatched in every non-JVM language -- and it was last because closing it is writing patterns family by family, not a change with one shape.

- **L13** -- the sink catalogue was JVM-shaped
  - twenty defect families were not watched in ANY of the seven non-JVM languages, and C# missed twenty-nine of the seventy
  - what closed it: sixty-three new shapes across fifteen families, each one a real API spelling of that language, plus an explicit declaration of the five families that are single-platform by nature. The per-language family counts went from 44 / 45 / 46 / 41 to 53 / 55 / 54 / 49
- **L14** -- the receiver's type could not be resolved, so the callee's owner fell back to the class the code is in
  - calls were attributed to the wrong owner, and the file was reported as degraded
  - what closed it: the PHP side car resolves the receiver's type from a chained call, from `clone`, from a property of an object that is not `$this`, and from the variable a `catch` binds; the unresolved calls on one real sample went from about a hundred to seven, and the owner of the calls that were resolved became the receiver's real class
- **L15** -- the PHP side car could not parse a nine hundred kilobyte file
  - the file was not analysed
  - what closed it: the side car's preprocessor now skips comments -- its quote scanner read the apostrophe in `// the user's rights` as the opening of a string, and everything after it was rewritten into a file the author never wrote -- and the parser is asked to recover when a file still does not parse. The nine hundred kilobyte file yields 422 functions instead of being lost

#### Closed in the eighteenth round -- a method's own facts belonged to another method

One item. The scan looked healthy and the finding was gone: an unrelated file declared a method of the same name and the same parameters, the engine filed the two as one entry, and the one that was registered last won. The order of the files decided whether a finding existed.

- **L24** -- two methods of the same name and the same parameters, in different classes, share ONE analysis
  - a finding that was there is gone as soon as an unrelated file declares a method of the same name, and the scan does not say why
  - what closed it: the engine files a function's state under the declaring class AND the signature -- the merged key the IR already uses -- so the points-to solver's per-function facts, the copy equivalence's classes and the analysis context's queries are per METHOD and not per signature

#### Closed after those -- a file the compiler could not read

Three items, and they came last because each one had to be found in a different place: one in the compiler's phase, one in the side car's parse options, one in a map that cannot be written to. What the three share is the cost: a file that contributes no function looks exactly like a file with nothing in it.

- **L17** -- the compiler's type checker reported an error, and the phase that lowers the file does not run when there are errors
  - the file contributed no function at all, and the scan reported it as not analysed
  - what closed it: the Scala phase overrides `isRunnable` and runs even when the compiler reported errors, so a file that does not compile is still lowered: the errors still travel as problems, and what could be read is what the file contributes
- **L18** -- the file's code sits behind a conditional-compilation region, and the project's preprocessor symbols are unknown, so the region is never compiled
  - the file contributed no function, and the scan reported it as not analysed -- although the compiler reported no error at all
  - what closed it: the C# side car re-analyses a file that contributed nothing under the conditional-compilation configuration the file's own directives name, and records that assumption as a drop, so the analysis says what it does not know
- **L19** -- the front end put a property's annotations into a map it is not allowed to write to, and the exception that raised took the whole file with it
  - the file contributed no function, and the scan reported it as not analysed
  - what closed it: the property's annotations go through the builder instead of into a finished function, and the one place that decided to discard the file now returns what was read and records the loss as a program-scope drop

#### Closed in the nineteenth round -- a top-level function's file was lost

One item. A top-level function's name does not say which file declares it, so two files that declare the same name were ONE function: the file that lost the merge was never analysed, and it looked clean.

- **L25** -- two TOP-LEVEL functions with the same QUALIFIED name in two files are ONE function, and the other file's body is never analysed
  - a sink in the dropped function is a finding that is never reported, and the dropped file looks analysed and clean -- the scan does not even name it as a file it could not read
  - what closed it: the IR's function identity gains the other half of a top-level function's name: the SCOPE that declares it, which is the file that holds it.  `TacFunction.declaringScope` carries it, the PHP side car fills it with the file's path under the project root, and `TacProgram.mergedKey` reads it when no class declares the function. The merged key is the ONE place the identity is spelled, so the call graph, the worklist, the points-to solver and the file attribution all follow it; the file attribution reads the scope as well, because a signature two files share names no file

#### Closed in the twentieth round -- two closures with the same erased signature

One item. A closure's name said what it was made of, not where it was written, so two closures whose erased signature was the same were ONE function: the merged program kept one of them and dropped the other, and the dropped one's body was never analysed -- so the sink inside it was never named, and the file that held it looked clean.

- **L21** -- two lambdas with the same erased signature in one project
  - the later one took the earlier one's place, and the earlier file lost the finding its sink had produced
  - what closed it: a closure's identity is the chain of its OWNERS, spelled out: the class, the method and the binding the lambda was written in.  The compiler's own names for a closure repeat everywhere -- the synthetic class it lifts the lambda into is named after the local value it is bound to (`_$action`), and the method that carries the body is named `$anonfun` -- so the merged key, which is the owner and the signature, was byte for byte the same for two closures of the same shape, and the merge kept only one of them.  The Scala front end computes the identity from the closure's SYMBOL, and the call site holds the same symbol, so the definition and the call name the closure the same way and cannot drift apart

#### Closed in the twenty-first round -- a call the compiler could not resolve

One item. A call's owner comes from the symbol the compiler resolved, and a call whose argument carries no type has no overload to pick -- so it arrived with no owner at all, matched no sink family, and the sink inside a closure was never named: the file that held it looked clean.

- **L23** -- a lambda bound to a LOCAL VARIABLE has no type for its own parameters
  - the parameter's type is unknown, so the call that takes it does not resolve, the sink inside the body is not even named, and the callback reports nothing at all
  - what closed it: a call the compiler could not resolve is named after the RECEIVER's type: the receiver is what the call is made ON, and its type is what the source declared.  The type is read from the expression that CARRIES the receiver's value -- the selector of a qualified expression -- because the Analysis API gives a type for the selector where it does not give one for the whole qualified expression.  `KotlinTacTranslator.ownerOfCall` asks for the owner of the resolved symbol first and falls back to the receiver's type, so a call that resolved keeps the class that DECLARES the method and only a call that did not resolve is named by the class it is made on

#### Closed in the twenty-third round -- a module the receiver only holds

One item. The owner of a call comes from the receiver, and every step of the chain that resolves it asks for a class -- and a variable has none.  So a local that held a module carried no owner at all, and a call with no owner names every method of that name in every module: the sink inside it was never claimed, and the file that held it looked clean.

- **L28** -- a LOCAL variable that HOLDS a MODULE loses the module's name at the call, so the call carries no owner and no catalogue rule can claim it
  - the sink inside such a call is a finding that is never reported, and the file looks clean -- the reading says nothing about it either
  - what closed it: the two side cars that lower TypeScript and ArkTS -- `plumb-frontend/ts-sidecar/src/translator.mjs` and `plumb-frontend/arkts-sidecar/src/translator.mjs` -- each get a step in the owner's chain, `moduleAliasOwnerOf`, asked of the RECEIVER of a call: it asks the compiler which declaration the name refers to and reads the module off that declaration's initialiser, through `moduleBindingOfExpression`.  The two side cars run on two different compilers, and they hand out two different shapes of declaration, so the step resolves a handle when there is one to resolve and uses the node when there is not.  Measured: the six-variant JavaScript probe goes SAME 3 / CHANGED 3, the six-variant ArkTS probe SAME 2 / CHANGED 4, and every changed variant is a shape that was silent before

#### Closed in the twenty-fourth round -- a function the module publishes

One item. A function the module publishes -- written into the export bag -- was lowered as a VALUE, and the value branch said "a function used as a value has no TAC lowering": the body was gone, so the sink inside it was never named, and the file that held it looked clean.

- **L29** -- a function the module PUBLISHES has no TAC lowering, so its body is never analysed
  - the sink inside a published function is a finding that is never reported, and the file looks clean -- the reading says nothing about it either
  - what closed it: the TypeScript side car -- `plumb-frontend/ts-sidecar/src/translator.mjs` -- gets a second lifting in `liftPropertyAssignedFunction`, asked of the RECEIVER of the assignment: `publishedFunctionName` recognises the module's export bag -- `exports`, `module.exports`, and `module.exports = ...` -- and returns the name the function is published under.  The lifted function is then built by the same `functionSignature` a module-level declaration uses, with the MODULE as its owner, so it is spelled the way the module spells its own functions.  The ArkTS side car is not touched: the shape it would lift does not exist in that module system.  Measured: the nine-variant JavaScript probe goes SAME 4 / CHANGED 5, and every changed variant is a shape that was silent before

#### Closed in the twenty-second round -- a body the front end threw away

One item. A method written the way JavaScript was written before ES6 -- assigned onto a prototype -- had no lowering at all: the assignment lowered its right-hand side as a value, the value branch said "a function used as a value has no TAC lowering", and the body was gone.  Every other shape of a function literal had a lifting of its own; this one did not, so a file written in that style had no method analysed in it, and the reading said nothing about that.

- **L27** -- a method assigned onto a PROTOTYPE has no TAC lowering at all, so its body is never analysed
  - the sink inside the method is a finding that is never reported, and the file looks clean -- the scan does not even say that a body was dropped
  - what closed it: the two side cars that lower TypeScript and ArkTS -- `plumb-frontend/ts-sidecar/src/translator.mjs` and `plumb-frontend/arkts-sidecar/src/translator.mjs` -- each get a lifting of its own, `liftPropertyAssignedFunction`, called from `lowerAssignment` before the right-hand side is lowered as a value.  The owner is read by `prototypeOwnerName`, which recognises `Foo.prototype` and nothing else, and the signature is built by the same `functionSignature` a class member uses -- with the property's name passed EXPLICITLY, because a function expression has no name of its own and the builder would otherwise spell the signature `<anonymous>`, which the call site would never meet.  The two files are not the same file: the ArkTS side car is its own fork, so its helpers are called through the compiler namespace and its `beginFunction` takes a fourth argument

#### Closed in the twenty-fifth round -- the path builder under every name

One item. Python ships its path builder in `posixpath` and `ntpath`, and `os.path` is one of them, so the catalogue named one builder under one of its three spellings.  A program that imported the module by its own name called the builder under a name no rule could claim, and the sink was silent.

- **L30** -- the path builder is named under one of the three names Python calls it by
  - the sink inside a path the program builds is a finding that is never reported, and the file looks clean -- the reading says nothing about it either
  - what closed it: the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names the Python path builder under every name Python calls it by: the `file-path.sinks` family gains `^(?:posixpath|ntpath)\.join\b(/\d+)?` beside the `os.path.join` it already had, with the same positions the builder has wherever it is called from.  Nothing in the engine changes: the front end already resolved the module and the imported name to the callee `posixpath.join`, so the call reached the catalogue under the name the program gave it

#### Closed in the twenty-sixth round -- the path builder, named

One item. The sink catalogue named the calls that OPEN a file -- Node's `fs` family -- but nothing that BUILDS a path.  The taint already flowed through the builder; the builder itself was not a sink, so a program that assembled a path and handed it on had nothing to report.

- **L31** -- the path builder is not named at all
  - the sink inside a path the program builds is a finding that is never reported, and the file looks clean -- the reading says nothing about it either
  - what closed it: the sink catalogue -- `plumb-dfa/src/main/resources/sink-families.yaml` -- names Node's path BUILDER: the `file-path.sinks` family gains ONE entry for the builder beside the `fs` calls it already had.  The entry claims the builder under every name the engine reaches it by -- `node:path.join`, `path.join`, `node:path/posix.join`, `node:path/win32.join` -- that is the module, then optionally the platform half after a slash, then `join`; and it carries the same positions the builder has wherever it is called from.  Nothing in the engine changes: the TypeScript side car already resolved the import to the module and the export, so the call reached the catalogue under the name the program gave it

### What this list does not claim

It does not claim that closing a gap was cheap. The cost column says what was lost, not what the fix took: the fixes here ranged from one accessor method to a new staging step in the front end. It does not claim anything about the languages that were not re-measured: the matrix is one measurement, and a gap can appear in a language whose row looks clean. The engine-level gaps (G1 to G13) are not repeated here; they live in [`ENGINE-GAP-ANALYSIS.md`](ENGINE-GAP-ANALYSIS.md), which is where the worklist of the engine itself is.

## Reproducing the measurement

The corpus and the bench live in `language-coverage/`: `cases/<language>/` holds the forty cases and the manifest that says which rule each case expects, `scripts/bench.py` runs the scan and prints the matrix, `scripts/make_coverage_doc.py` writes this document and its Chinese counterpart from the measured data, and `scripts/make_cve_manifest.py` writes the manifest of the real-world samples. The manifest's CWE and summary come from OSV's own records; the fix commit comes from the upstream repository's history, and is the commit that carries the fix for the sampled file.
