# 语言覆盖度：能力矩阵与真实样本

[English](../../tech/LANGUAGE-COVERAGE.md) | [中文](../README.md)

本文测量分析在各个受支持语言里能走到哪一步：哪种能力在那里成立、哪条规则家族在那里成立、哪些不成立。这里每一个数字都是实测的；用例、探针与 CVE 样本都随数字一起列出。

## 怎么量的

语料是每语言三十九个用例，每例一个文件，全放在同一个目录：形参到达 sink、另一个文件里的辅助函数到达 sink、setter 写的字段到达 sink、被污染的值被干净值覆盖、回调当值用，等等。三十九个用例在各语言里形状相同，所以语言之间是在同一批形状上比较的。

测量台同时读扫描的发现和扫描自己报告的「哪些文件没读进去」，给每个用例四个判定之一：**命中**（期望的规则报了）、**漏报**（文件分析了但规则没报）、**不适用**（目录里该语言没有这条规则的家族）、**没分析**（前端读不了这个文件，所以关于规则得不出任何判定）。最后这个判定是必要的：没读过的文件和读了但干净的文件，在发现列表里长得一模一样。

## 矩阵

`命中` 是期望规则报出来的用例数；`漏报` 是文件分析了但规则没报的用例数；`不适用` 是该语言没有这条规则的用例数；`没分析` 是文件根本读不进去的用例数。

构造用例（c31）在目录里没有构造型命令 sink 的六个语言里不适用：形状是那个语言的形状，而目录里少的就是它那条条目。

别名用例（c39）在 Java 里不适用：这个形状是「一个绑定指向另一个名字」，而 Java 没有这种语法。

| 语言 | 命中 | 漏报 | 不适用 | 没分析 | 用例数 |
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

## 逐语言

下面每一条缺口都用一个探针把「原因」和「现象」分开了，所以每条缺口写的是**要改什么**，而不只是**哪种形状失败了**。

### Java

39/40 例命中，0 例漏报，1 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### Kotlin

40/40 例命中，0 例漏报，0 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### Scala

40/40 例命中，0 例漏报，0 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### Python

39/40 例命中，0 例漏报，1 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### PHP

39/40 例命中，0 例漏报，1 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### TypeScript

39/40 例命中，0 例漏报，1 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### JavaScript

39/40 例命中，0 例漏报，1 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### ArkTS

39/40 例命中，0 例漏报，1 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### Go

39/40 例命中，0 例漏报，1 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### C#

40/40 例命中，0 例漏报，0 例不适用，0 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

## 目录里没有任何文件能命中的条目

这些是 `sink-families.yaml` 里的条目，它们写的形状该语言没有、或者前端根本写不出那个形状。这是**目录缺口**，不是分析缺口：规则在，调用点也被读了，只是两个名字对不上。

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

## 已经补上的缺口

这些形状在第一次测量时是缺口，现在不是了。每一条都写明是什么补上的，以及补上这件事是怎么量的。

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

## 真实样本

每个样本都是上游文件在修复该 CVE 的提交**之前**的样子，所以弱点就在分析读的那个文件里。表格写的是引擎在它上面说了什么。样本是**一个一个扫**的：整个语言目录一次性扫，某些语言一条发现都读不出来，而同样的文件逐个扫就有发现——所以只有逐样本的读数是有意义的。

两个 PHP 样本是 900 KB 的文件，会撞上引擎按函数计的时间预算，所以它们的条数取决于机器的负载：同一个引擎在其中一个上读出 8557 到 8696 条，在另一个上读出 8518 到 8657 条——这些读数来自最近几轮，也来自用**同一个 jar** 把同一个文件重读。第二十一轮用它刚构建出来的 jar 重读了后者：一次读出 8623 条，下一次读出 8647 条，第一次读数里有十个发现键、第二次里有四十八个，还有一条规则在一次读数里有、在另一次里没有。更早的几轮读得更低，因为那时候引擎找到的事实更少。发现的**集合**是**双向**动的：短的那一次条数更少，而在其中一个样本上它还多出十条较长那一次没有的——因为预算切在不同的位置，而不同的位置走到文件的不同部分。这两行只能当量级读，不能当精确数字读。

这次比较还是同一个形状：旧侧在两个样本上分别读出 8696 和 8647，新侧读出 8563 和 8646，而差掉的 133 条发现都在这个文件里最大的两个方法里——`writeHTML` 里 97 条、`getHtmlDomArray` 里 36 条；另一个样本只差一条。引擎自己的日志说了原因：「PER_FUNCTION_TIME limit 30000 exceeded 121 time(s) while analysing \TCPDF::writeHTML(any,any,any,any,any,any):any」，而切断点每次落在不同的指令上。预算是每个函数 30 秒，而它切在函数的哪一步，取决于机器有多忙。决定性的读数是：**同一个 jar** 在同一个文件上跑两次，读出 8659 和 8563——一次运行一个 jar，两次相差 96 条发现——所以这个差别说的是机器的负载，不是被测的那次改动。

所以那张表的每一行要读成三件事，而不是一个数字：发现的条数、发现的**集合**，以及扫描到底跑完了没有。扫描被杀掉的样本没有读数可比，它和那些有读数的样本分开报告——给一个被杀掉的样本写「零发现」，说的正好是事情的反面。

| 语言 | CVE | 文件数 | 数据流发现 | 规则 |
|---|---|---|---|---|
| ArkTS | CVE-2024-46982 | 1 | 375 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| ArkTS | CVE-2024-50336 | 1 | 8 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| ArkTS | CVE-2024-56198 | 1 | 18 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-path-traversal |
| ArkTS | CVE-2025-13437 | 1 | 28 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-data-leak |
| ArkTS | CVE-2025-29927 | 2 | 76 | dfa-taint-assignment-in-conditional, dfa-taint-header-injection, dfa-taint-null-deref-from-return |
| ArkTS | CVE-2025-49223 | 2 | 118 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| ArkTS | CVE-2025-54387 | 1 | 7 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-path-traversal |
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
| Go | CVE-2024-29902 | 10 | 60 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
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
| JavaScript | CVE-2024-12905 | 1 | 55 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2024-21538 | 1 | 3 | dfa-taint-null-deref-from-return |
| JavaScript | CVE-2024-37890 | 2 | 132 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| JavaScript | CVE-2024-43799 | 1 | 66 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| JavaScript | CVE-2024-45590 | 1 | 10 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2025-13158 | 4 | 135 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2025-23084 | 1 | 181 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| JavaScript | CVE-2025-27152 | 1 | 7 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2025-7783 | 1 | 43 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-integer-overflow |
| JavaScript | CVE-2026-107723 | 1 | 15 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Kotlin | CVE-2024-49580 | 1 | 22 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| Kotlin | CVE-2025-29904 | 1 | 45 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Kotlin | CVE-2026-108714 | 2 | 5 | dfa-boundary-integer-overflow, dfa-taint-null-deref-from-return, dfa-taint-unused-private-field |
| Kotlin | CVE-2026-129482 | 1 | 47 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Kotlin | CVE-2026-68762 | 1 | 7 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-unused-private-field |
| PHP | CVE-2024-22640 | 1 | 45 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2024-32877 | 1 | 30 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2024-45411 | 1 | 149 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| PHP | CVE-2024-4990 | 1 | 64 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| PHP | CVE-2024-50345 | 1 | 143 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2024-51058 | 1 | 8569 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| PHP | CVE-2024-51754 | 2 | 22 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-unchecked-array-index |
| PHP | CVE-2024-56519 | 1 | 8550 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| PHP | CVE-2025-24374 | 1 | 0 | - |
| PHP | CVE-2025-24530 | 1 | 13 | dfa-boundary-array-out-of-bounds, dfa-taint-unchecked-array-index |
| PHP | CVE-2025-27515 | 1 | 58 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-format-string |
| PHP | CVE-2025-64500 | 1 | 145 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2026-108082 | 1 | 28 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-34064 | 1 | 101 | dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Python | CVE-2024-34069 | 2 | 63 | dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Python | CVE-2024-42005 | 1 | 479 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| Python | CVE-2024-45230 | 1 | 52 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-47081 | 1 | 111 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw |
| Python | CVE-2024-49766 | 1 | 14 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Python | CVE-2024-56326 | 1 | 17 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-6345 | 1 | 155 | dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| Python | CVE-2024-8309 | 2 | 31 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Python | CVE-2025-53643 | 2 | 196 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw |
| Python | CVE-2025-54121 | 1 | 60 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2025-8869 | 1 | 58 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| Scala | CVE-2025-66518 | 1 | 29 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-resource-injection |
| Scala | CVE-2026-23904 | 1 | 9 | dfa-taint-null-deref-from-return, dfa-taint-resource-injection, dfa-taint-uncontrolled-recursion |
| Scala | CVE-2026-46682 | 1 | 9 | dfa-taint-null-deref-from-return, dfa-taint-unused-private-field |
| Scala | CVE-2026-52680 | 1 | 32 | dfa-taint-null-deref-from-return, dfa-taint-path-traversal, dfa-taint-uncontrolled-recursion |
| Scala | CVE-2026-62391 | 2 | 99 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-null-dereference |
| TypeScript | CVE-2024-46982 | 1 | 375 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| TypeScript | CVE-2024-50336 | 1 | 8 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| TypeScript | CVE-2024-56198 | 1 | 18 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-path-traversal |
| TypeScript | CVE-2025-13437 | 1 | 27 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-data-leak |
| TypeScript | CVE-2025-29927 | 2 | 76 | dfa-taint-assignment-in-conditional, dfa-taint-header-injection, dfa-taint-null-deref-from-return |
| TypeScript | CVE-2025-49223 | 2 | 118 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| TypeScript | CVE-2025-54387 | 1 | 7 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-path-traversal |
| TypeScript | CVE-2025-66456 | 1 | 104 | dfa-boundary-array-out-of-bounds, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| TypeScript | CVE-2025-69874 | 1 | 5 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-resource-exhaustion |

## 引擎报的是不是这个 CVE 的弱点

上一张表写的是引擎在每个样本上**报出了什么**。这一节问的是另一个问题：引擎报的是不是这个 CVE 本身的弱点？

当扫描出的某条发现带着这个 CVE 自己的 CWE 时，这个样本算**报出**。manifest 没有写出 CWE 的样本根本没有被测量。报不出来只有在**引擎声称有这一类**的时候才算缺口：声称的类别是从引擎自己的 sink 目录和检查器配置里读出来的，所以引擎根本没有机制的类别算「不在范围」，不算漏报。

缺口行说的是这一类不在引擎报出来的类别里，它没说被收集的那个文件**用到了**这个弱点：被收集的样本如果是消毒库本身，它因为消毒得不够而被判成路径穿越只能是误报，所以这种文件上的缺口不可行动。

85 个样本里，40 个写明了弱点类别。这其中 25 个报出来了，15 个引擎声称有这一类却没有报出来。另有 30 个不在范围——没有任何家族或检查器写出它们的类别。15 个没有写明类别，还有 0 个根本没读出来：扫描进程带着管道里的发现一起被杀掉了，那是没有读数，不是文件干净。

### 按弱点类别

| 弱点类别 | 报出 | 缺口 | 不在范围 | 未写明 | 未读出 |
|---|---|---|---|---|---|
| CWE-79 | 1 | 4 | 0 | 0 | 0 |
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
| CWE-552 | 0 | 0 | 1 | 0 | 0 |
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

### 缺口：引擎声称有这一类，却没有报出来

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
  - 引擎读了那个文件，报出了 8 条别的类别的发现：dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return
- **C#** CVE-2024-45302 -- CWE-93
  - RestSharp: CRLF injection via RestRequest.AddHeader lets an attacker inject request headers
  - 引擎读了那个文件，报出了 4 条别的类别的发现：dfa-controlflow-uncaught-throw
- **Java** CVE-2025-55039 -- CWE-326, CWE-347
  - Apache Spark, Apache Spark: RPC encryption defaults to unauthenticated AES-CTR mode, enabling man-in-the-middle ciphertext modification attacks
  - 引擎读了那个文件，报出了 330 条别的类别的发现：dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **JavaScript** CVE-2024-21538 -- CWE-1333
  - Versions of the package cross-spawn before 6.0.6, from 7.0.0 and before 7.0.5 are vulnerable to Regular Expression Denial of Service (ReDoS) due to improper input sanitization. An attacker can increas
  - 引擎读了那个文件，报出了 3 条别的类别的发现：dfa-taint-null-deref-from-return
- **JavaScript** CVE-2024-43799 -- CWE-79
  - send vulnerable to template injection that can lead to XSS
  - 引擎读了那个文件，报出了 68 条别的类别的发现：dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw
- **JavaScript** CVE-2025-27152 -- CWE-918
  - Possible SSRF and Credential Leakage via Absolute URL in axios Requests
  - 引擎读了那个文件，报出了 7 条别的类别的发现：dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return
- **PHP** CVE-2024-22640 -- CWE-1333
  - TCPDF vulnerable to Regular Expression Denial of Service
  - 引擎读了那个文件，报出了 45 条别的类别的发现：dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **PHP** CVE-2024-32877 -- CWE-79
  - Reflected Cross-site Scripting in yiisoft/yii2 Debug mode
  - 引擎读了那个文件，报出了 30 条别的类别的发现：dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **PHP** CVE-2024-50345 -- CWE-601
  - Symfony vulnerable to open redirect via browser-sanitized URLs
  - 引擎读了那个文件，报出了 143 条别的类别的发现：dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **PHP** CVE-2025-24530 -- CWE-79
  - phpMyAdmin XSS when checking tables
  - 引擎读了那个文件，报出了 13 条别的类别的发现：dfa-boundary-array-out-of-bounds, dfa-taint-unchecked-array-index
- **Python** CVE-2024-34064 -- CWE-79
  - Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
  - 引擎读了那个文件，报出了 101 条别的类别的发现：dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow
- **Python** CVE-2024-47081 -- CWE-522
  - Requests vulnerable to .netrc credentials leak via malicious URLs
  - 引擎读了那个文件，报出了 111 条别的类别的发现：dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw
- **Python** CVE-2024-6345 -- CWE-94
  - setuptools vulnerable to Command Injection via package URL
  - 引擎读了那个文件，报出了 155 条别的类别的发现：dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw
- **Python** CVE-2024-8309 -- CWE-74, CWE-89
  - Langchain SQL Injection vulnerability
  - 引擎读了那个文件，报出了 31 条别的类别的发现：dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return
- **TypeScript** CVE-2024-50336 -- CWE-22
  - matrix-js-sdk has insufficient MXC URI validation which allows client-side path traversal
  - 引擎读了那个文件，报出了 8 条别的类别的发现：dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return

## 覆盖不了的部分，以及原因

这些不是分析的缺口，而是语料在某语言里表达不出来的限制。

- 编译不过的文件现在会以降级的形式被分析。真实样本每个只放一个文件，于是点到自己工程里别的类型的文件过不了类型检查：Scala 编译器报「不是成员」，C# 前端报「命名空间不存在」，而 Kotlin 的分析 API 直接抛异常。三种语言过去都是把文件整份丢掉，于是每个 Scala 样本、C# 的两个文件和 Kotlin 的两个文件都被记成「没分析」，而不是「干净」。现在 Scala 的相位在编译器报了错的情况下照样降级文件，C# 侧车会按文件自己的条件编译指令重新分析那些代码待在条件编译区域后面的文件，Kotlin 前端则交回它在失败之前读到的函数。Scala 样本从没有发现变成有发现，Kotlin 样本的发现翻了一倍，而仍然被记成「没分析」的只剩一个 C# 文件——它只声明了一个枚举，没有任何代码。
- JVM 与 .NET 之外的 SQL 家族：目录里没有给脚本语言、Go、Scala 的 SQL sink，所以这些用例是不适用，不是漏报。
- PHP、Go、C# 的 XSS 家族：同样，目录里没有给它们的响应写出 sink。
- C# 里只声明类型、一个方法都没有的文件不产生任何函数，于是被记成「没分析」而不是「干净」；所以 C# 的 holder 用例声明了一个方法。
- ArkTS 没有自己的公开 CVE：OpenHarmony 2024-2026 的披露点名的是 C/C++ 组件，唯一涉及 ArkTS 层的组件也没有可取的 `.ets` 缺陷文件。所以 ArkTS 的读数是**用 TypeScript 样本改扩展名、走 ArkTS 侧车复测**得到的，文件内容逐字节未改。
- 整目录扫描不是一个可用的测量口径：同样的样本逐个扫有发现，整目录扫却一条都没有，所以整目录口径下的「零」是扫描方式的性质，不是代码的性质。
- 每样本的预算是 600 秒。八十五个样本里有八十四个在预算内跑完；跑不完的那个是一个 900 KB 的 PHP 文件，它被记成「没读出来」，而不是「干净」。

## 缺口清单，以及是什么关掉了它

前面几节说的是每种语言对那三十九个形状做到了哪一步。这一节是那次测量的另一半：分析没能做到的全部事情，每一条都附上发现它的那次测量，以及是什么关掉了它。

这里刻意把三种东西分开。**分析缺口**是：形状读进去了，规则还是不报。**目录缺口**是：该语言在目录里根本没有这条缺陷类的规则，所以文件读得再好规则也不会触发。**语料缺口**是测量本身的洞：样本或用例没有表达出那个形状，补上它改的是数字而不是引擎。三者里最糟的是前端根本读不了的文件——那个文件什么都不贡献，看起来却像是干净的。

还没关掉的：L26。不在下面那份顺序里的条目，就是还没有哪一轮关掉的缺口。

### 清单

| 编号 | 层次 | 涉及 | 缺口 | 代价 | 怎么发现的 |
|---|---|---|---|---|---|
| **L1** | 引擎 | 所有语言 | 指向分析求解器的容器事实无界增长 | 扫描跑不完，或者死于 `OutOfMemoryError` | 一次卡住的扫描的线程栈，以及十四个探针：触发条件被收窄到「递归 + 分配数组 + 往对象的动态键写入」三者同时成立——只保留数组分支十秒内跑完，只保留动态键写入十秒内跑完，两者同时成立则跑不完 |
| **L2** | 前端 | Kotlin | 表达式位置的 `return` 让前端丢掉整个文件 | 文件根本没被分析，什么都不贡献 | 一个二十四行的探针，以及一个只有这一个文件被丢掉的真实样本 |
| **L3** | 前端 | Scala | 同级 Scala 文件没有和被分析的文件一起编译 | 文件编译不过，于是没被分析：五个 Scala 样本与两个跨文件用例全丢 | 五个 Scala 样本与两个跨文件用例 |
| **L4** | 前端 | C# | 工程的编译输入没有被捕获 | 点名兄弟命名空间的文件不被分析 | 一个真实样本，以及引擎自己关于引用程序集、预处理符号、语言版本与可空上下文的那条警告 |
| **L5** | 前端 | Kotlin | lambda 自己的形参在调用点没有绑定 | 作为值传下去的回调什么也不报 | 那个用例与三个探针；TypeScript 与 ArkTS 已经有这个形状，配方现成 |
| **L6** | 前端 | Kotlin | 先声明、在分支里赋值的 `val` 丢了污点 | 那种分支形状什么也不报 | 那个用例，以及一个用 `var` 且确实会报的探针 |
| **L7** | 前端 | Kotlin、Scala | 外层类的属性在一个方法里写、在另一个方法里读时，污点带不过去 | 那一对 setter/reader 什么也不报 | 两个用例与四个探针：同一个方法里会报，局部对象会报，跨两个方法的那一对不会 |
| **L8** | 前端 | Kotlin、Scala | 数组字面量的长度没有被记录 | 常量越界规则什么也不报 | 两个用例与两个探针：`intArrayOf(1,2,3)` 与 `arrayOf(1,2,3)` 都没有带上长度 |
| **L9** | 前端 | Scala | 集合的污点没有到得了从它里面读出的元素 | 列表元素与字典取值那两种形状什么也不报 | 两个用例与一个探针：被污染列表的 `items(0)` 到不了任何 sink |
| **L10** | 引擎 | TypeScript、ArkTS | checker 在一个接收者类型未知的调用上中止 | 那个函数的这项检查被整个跳过，而且没有别的动静 | 一个真实样本：引擎记下异常，文件什么也不报；同一个样本走 ArkTS 侧车同样什么也不报 |
| **L11** | 规则目录 | Scala | 环境变量污点源没有 Scala 文件能命中的形状 | 三个领域用例没有污点可带，于是那条分支本身从未被测到 | 三个用例与两个探针：`System.getenv` 与 `sys.env.get` 都不是源 |
| **L12** | 引擎 | Scala | 数组越界规则在 Scala 的数组访问上不触发 | 被污染下标那种形状什么也不报 | 那个用例与一个探针：被污染的下标索引进数组，一条发现都没有 |
| **L13** | 规则目录 | 六种语言与 C# | sink 目录是 JVM 形状的 | 有二十个缺陷家族在七个非 JVM 语言里一个都没有被看着，C# 更是缺了七十个里的二十九个 | 对目录里 `languages:` 列表的计数：JVM 三兄弟拿到七十个家族里的六十六个，其余拿到四十四到四十六个，C# 拿到四十一个 |
| **L14** | 前端 | PHP | 接收者的类型解析不出来，于是被调方的 owner 退化成「代码所在的类」 | 调用被归到错的 owner 上，文件被标成降级 | 两个真实样本：每一个都把这条降级记在好几个调用点上 |
| **L15** | 前端 | PHP | PHP 侧车解析不了一个九百 KB 的文件 | 那个文件不被分析 | 两个真实样本：侧车在文件内部报了一个语法错误 |
| **L16** | 语料 | Go | 有一个样本采集时没有带上源文件 | 那个读数说的是采集，不是分析 | 对样本目录的盘点：那个样本只有一个 `go.mod`，没有 `.go` 文件 |
| **L17** | 前端 | Scala | 编译器的类型检查报了错，于是负责降级这个文件的相位在有错时不运行 | 那个文件一个函数都不贡献，扫描把它报成「未分析」 | 一个带六个类型错误的文件的探针：改之前零个函数，改之后四十八个 |
| **L18** | 前端 | C# | 文件的代码整个待在条件编译区域后面，而工程的预处理符号是未知的，于是那个区域根本没有被编译 | 那个文件不贡献任何函数，扫描把它报成「未分析」——而且编译器一个错都没报 | 一个真实样本：`Signature.cs` 整个在 `#if IS_SIGNING_SUPPORTED` 里面，而没被激活的区域不算错误，所以没有任何东西说这个文件没被读 |
| **L19** | 前端 | Kotlin | 前端把属性的注解写进了一个不允许写的 map 里，抛出来的异常把整个文件一起带走了 | 那个文件不贡献任何函数，扫描把它报成「未分析」 | 一个真实样本与那个异常的栈：访问器构造器往一个不可变的 map 里写，而兜底分支把它已经读到的东西全丢了 |
| **L20** | 前端 | Kotlin | 被程序返回的闭包被降低了，但闭包自己的形参被「创建它的那次调用」判成干净，而闭包体里的 sink 连名字都没有 | 闭包自己的形参不是污点源，于是污点根本没有开始 | 那个用例与十语言探针集：同一种形状在 java、scala、csharp、python、php、go、TypeScript、JavaScript 与 ArkTS 里都报出来。探针集说清了它丢在哪里，而且是一处两件事：代表闭包「创建」的那次调用为闭包自己的形参传了一个 null 占位——引擎把它读成了可以证明干净的值——而形参的类型是未知的，于是闭包体里的调用解析不了，sink 连名字都没有 |
| **L21** | 前端 | Scala | 一个工程里两个擦除签名相同的 lambda | 后一个顶掉了前一个，前一个文件丢掉了它那个 sink 本该报出的发现 | 语料发现的：加上 c40 用例——第二个类型是 `String => Unit` 的 lambda——之后，c21 用例的 command-injection 发现消失了。同一个文件把类型写成 `String => java.io.File` 时 c21 不受影响，所以决定它的是类型；现在那个用例声明 sink 真正的类型。八个变体的探针集量出了这个形状：旧侧在每个「两个闭包共用一个擦除签名」的变体上都丢了前一个闭包自己的发现——两个文件各一个闭包、两个闭包绑到同一个名字、同一个文件里的两个闭包、同一个文件里两个对象各带一个闭包——而四个对照（单个闭包、结果类型不同的一对、形参类型不同的一对、被两个调用方调用的 helper）逐条不变。决定它的不是文件：同一个文件里的两个闭包照样撞。合并键是 owner 加签名，而编译器把闭包提升进去的合成类按闭包绑定的局部变量命名（`_$action`）、承载方法体的方法叫 `$anonfun`，于是两个同形状的闭包合并键逐字节相同：合并留了一个、丢掉另一个，被丢掉那个闭包的方法体从来没被分析过，里面的 sink 从来没被点名。已关闭：闭包的身份改按它的 owner 链拼写——类、方法、以及它写在哪那个绑定——由前端用闭包的 SYMBOL 算出，于是定义处与调用处用同一个名字称呼这个闭包，不会各说各的。八个变体的 Scala 探针，旧侧对新侧：四个碰撞的变体从前一个闭包的发现缺失变成两个闭包都报（`a.scala:4 dfa-taint-command-injection`，CWE-78，旁边还有它的 `dfa-taint-null-deref-from-return`），四个对照逐字节相同，没有一个变体丢掉发现 |
| **L22** | 前端 | PHP | 两个文件里同一种形状的两个闭包互相顶掉了 | 前一个文件丢掉了它那个 sink 本该报出的发现，而且没有任何东西说明那个文件是干净的，而不是空的 | 语料发现的：加上 c40 用例——一个被程序返回的闭包——之后，c21 用例的 command-injection 发现消失了。探针集量出了是什么决定它：两个文件各带一个闭包，前一个文件静默，后一个在报。不是匿名性——把闭包绑到变量上什么也不改变——也不是变量的名字：两个绑到不同名字的变量上的闭包照样撞。决定它的是签名，而签名里没有文件 |
| **L23** | 前端 | Kotlin | 绑到局部变量上的 lambda 没有自己的形参类型 | 形参类型是未知的，于是取它的调用解析不了，闭包体里的 sink 连名字都没有，那个回调什么也不报 | 十三变体探针集：同一个 lambda 把形参类型写出来就报出来，把类型交给编译器推断就静默。期望类型在这里帮不上忙，而这正是它是另一种形状的原因：局部变量的类型是从 lambda 推断出来的，没有哪个上下文说出形参是什么。TAC 说明了它：闭包体里的调用被写成 `exec/1`——完全没有owner——而同一个程序把形参类型写出来时被写成 `java.lang.Runtime.exec/1`。调用的 owner 来自解析出来的 SYMBOL，而没有 owner 的调用匹配不上任何 sink 家族：那些家族锚在限定名上，于是闭包里的 sink 从来没被点名，那个文件看起来是干净的。已关闭：编译器解析不了的调用改按「接收者的类型」命名——接收者是调用发生在哪个东西上，它的类型是源码声明的，而当调用本身解析不出来时，它是唯一还在的东西。类型从「承载接收者那个值」的表达式上读——限定表达式的 selector——因为 Analysis API 给得出 selector 的类型，却给不出整条限定表达式的类型。代价写在代码里：接收者的类型是调用发生在哪个类上，不是方法声明在哪个类里；于是锚在声明类上的家族会被漏掉——漏报可以恢复——而不是匹配到错的家族。用十变体的 Kotlin 探针测量，旧侧对新侧：四个「闭包带着分析证明不了干净的值到达 sink」的变体从前静默变成报出来（`Probe.kt:4 dfa-taint-command-injection`，CWE-78）——用污点实参调用的闭包、调了它两次的闭包、调了它一次又调了一次字面量的闭包，以及没人调用的闭包（它自己的形参就是信任边界）——而六个对照逐字节相同（用字面量调用的闭包、sink 读的是干净局部变量的闭包、SAM 转换、把形参类型写出来的那两个变体，以及被返回的闭包）。没有一个变体丢掉发现。十语言的用例语料没有动——四百个格子逐个相同——因为这个形状不在里面：绑到局部变量的闭包不是用例之一，而 Kotlin 的两个闭包用例（SAM 转换与被返回的闭包）本来就点名了自己的 sink。真实样本：最近两年 CVE 的八十五个样本里，八十三个在改动前后读出同一组发现。动的两个是那两个 900 KB 的 PHP 文件，而改动不可能是原因：两个 jar 只差六个 class 文件——全是 Kotlin 的——别的什么都没差，而 PHP 扫描不会加载它们。真正让那两个样本动的是引擎自己的按函数时间预算，而用同一个 jar 复跑同一个样本证明了这一点：同一个 jar、同一条命令行、同一个文件，两次读出来的东西不一样。CVE-2024-56519 那个 tcpdf 样本一次读出 8623 条，下一次读出 8647 条。十个发现键只在第一次里，四十八个只在第二次里——其中四个属于一条规则、十个属于另一条规则，还有一条规则在一次读数里存在、在另一次读数里根本不存在。引擎自己的日志写了原因：那个文件里的一个函数把按函数时间预算超了二十九次，扫描最后写着「分析没有完成」。一个把活儿提前切掉的读数只能当量级读，不能当精确数字读，于是那两行只当一条读。那就是 L26 |
| **L24** | 引擎 | Java、Kotlin、Scala | 不同类里同名同参的两个方法共用同一份分析 | 只要无关文件里出现一个同名方法，原本存在的发现就会消失，而扫描不会说明原因 | Java 语料（每个用例是同一目录下的一个文件）：新用例的方法名叫 `run` 时，嵌套字段用例（c30）的 `dfa-taint-command-injection` 发现消失；改名为 `runC41` 后发现回来。引擎自己的日志说两次运行只差这一条发现——函数相同、调用点相同、入口相同。TAC 说明了原因：Java 方法的签名是 `run():void`，声明它的类放在 ENCLOSING class 里，于是引擎按签名建的表只留一份，后注册的那份覆盖前一份。语料原本是 52 个函数、25 个不同签名；语料里另外九种语言自己带限定名，实测零碰撞。已关闭：状态改按「声明它的类 + 签名」这个合并键存放——IR 本来就在用这个键——于是两个方法各自保留自己的事实。仍然按裸签名存放的是跨调用传递的那部分状态：引擎把方法的摘要按 `fn.signature()` 并进缓存，调用图的函数节点就是那个签名。这条通道上的三个变体探针没有测到丢失的发现，所以不为此立缺口 |
| **L25** | 引擎 | PHP | 两个文件里带同样限定名的顶层函数是同一个函数，另一个文件的方法体从不被分析 | 被丢掉的那个函数里的 sink 是一条永远不报的发现，而被丢掉的文件看起来既被分析过又是干净的——扫描连「这个文件没读进来」都不说 | 合并时每个合并键只留一个函数，而合并键带的是「声明它的类」——顶层函数没有类，于是它的键就是裸签名，两个文件撞在一起。四个语言十二个变体的探针实测说清了哪些语言会丢发现、哪些不会：PHP 的成对变体只在第二个文件里报，而一个同名的碰撞者会把两个文件的发现都拿走；Python 与 TypeScript 的成对变体在两个文件里都报，因为它们的侧车把「模块」写进了顶层函数的名字。Go 不立这条：探针把两个文件放在同一个包里，而 Go 不允许一个包声明两次同一个函数——那份输入根本编译不过，所以对它不作任何断言。另一个四变体的PHP 探针把形状收得更窄：两个文件里的函数分属不同命名空间时，它们是两个函数，两个文件都报——所以碰撞的前提是同一个限定名。PHP 在一个命名空间里禁止这件事，但 function_exists() 守卫后面是允许的：同一个命名空间下的两个文件各自在守卫里声明这个函数，这是合法的 PHP，而那里第一个文件的发现不见了，只有第二个文件的报了出来。已关闭：顶层函数多带一个「声明它的作用域」——装着它的那个文件——作为身份的另一半：合并键变成「作用域 + 签名」，于是两个声明 `run()` 的文件是两个函数，两段方法体都被分析，两个文件各自点名自己的发现。调用点仍然用 PHP 自己的限定名拼写被调方，所以调用另一个文件里的全局函数仍然能到达那个函数体。八变体 PHP 探针实测（旧侧对新侧）：`php_pair` 从只有第二个文件的发现变成两个文件都有，`php_cond_pair`（两个守卫下的声明）同样从一边变成两边，`php_mix` 从一条发现都没有变成只有带 sink 的那个文件有，五个对照变体（`php_global_call`、`php_global_call_same`、`php_ns_pair`、`php_method_pair`、`php_two_callers`）逐条不变 |
| **L26** | 引擎 | 所有语言，但只有最大的文件 | 超大函数的分析被一个**墙钟**预算切断，于是同一个文件读两次给出两个不同的读数 | 被切断的那些发现在第二次读数里干脆不在了，而读数里没有任何东西说这次分析没做完——半个读数看起来和完整读数一模一样 | 真实样本：最近两年 CVE 的两个 900 KB PHP 文件。引擎自己的日志写着「PER_FUNCTION_TIME limit 30000 exceeded 121 time(s) while analysing \TCPDF::writeHTML(any,any,any,any,any,any):any」以及「the analysis was not complete」，而切断点每次落在不同的指令上——4992、5313、3459——所以一个大文件产出多少条发现，取决于机器有多忙。实测：**同一个 jar** 在**同一个文件**上跑两次，读出 8659 和 8563 条，差掉的 96 条是同一条规则落在同一段连续行上；旧 jar 的读数与新 jar 第二次读的发现集合完全相同，所以决定它的不是 jar。五次运行里扫描器自己的标志位全是干净的——没崩、没超时、没文件没被分析、没降级——读数里没有任何东西说它被切短了。引擎自己的日志甚至写着分析「在一个线程上跑，所以扫描每次报出相同的发现」，而墙钟预算让这句话不成立。同样的读数也取自另一个 900 KB 样本——CVE-2024-56519 的那个 tcpdf 文件——用的是第二十一轮构建出来的 jar：一次读出 8623 条，下一次读出 8647 条，十个发现键在第一次读数里、四十八个在第二次读数里——其中四个属于一条规则、十个属于另一条规则——还有一条规则在一次读数里存在、在另一次里不存在。那一次的日志写着「PER_FUNCTION_TIME limit 30000 exceeded 29 time(s) while analysing \TCPDF::writeHTML(any,any,any,any,any,any):any」以及「the analysis was not complete」 |
| **L27** | 前端 | JavaScript、TypeScript、ArkTS | 赋在 PROTOTYPE 上的方法根本没有 TAC 降级，于是它的方法体从不被分析 | 方法体里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——扫描连「有一个方法体被丢掉了」都不说 | 真实样本：CVE-2025-7783 的 `lib/form_data.js` 有十九个函数，其中十八个是这种写法；扫描只给出**一条**发现，来自那个写成声明的函数。该 CVE 自己的弱点类（CWE-330，可预测的生成器）根本没有被报出来——规则认得 `math.random`，侧车也把 `Math` 列为全局 owner，所以被调方键本该是 `Math.random/0`——可是那个调用从不被发出，因为方法体没了。而这个样本的 `degraded` 列表是**空的**：十九个函数里有十八个被丢掉，读数却看起来是完整的。机制：侧车把赋值的右侧当作一个**值**来 lowering，而值那条分支写着「函数作为值没有 TAC 降级」。函数字面量在它其余的每一种形状里都以一个自己的函数进入 TAC——变量的初值、回调实参、立即调用的函数、被返回的闭包——唯独「赋给一个属性」没有任何一种。已关闭：把字面量提升成一个自己的函数：owner 是prototype 指名的那个类（`Foo`），名字是那个属性（`bar`），签名的拼法与写在类体里的方法完全一样，于是定义处与调用处用同一个名字称呼这个方法——一个形状，一个名字。名字是**显式**传进去的：函数**表达式**自己没有名字，签名拼装器会退回 `<anonymous>` 这个占位名。属性自身的值是一个函数，而 TAC 没有函数值，所以这次赋值写下一个未知值。没有建模的：`obj.method = function () {}`——实例属性——前端拿不到它属于哪个类，于是它的方法体仍然不读。用九变体的 JavaScript 探针测量，旧侧对新侧：五个 prototype 形状全都从前静默变成报出——而且旧侧是**静默**而不是「没被分析」，它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说——而四个对照（同样的方法体写成类方法、写成普通函数）逐字节相同。两个靶子现在报出它们的孪生形状一直报出的东西：被污染的方法与它的箭头写法报出命令注入（`Probe.js:4 dfa-taint-command-injection`，CWE-78），生成器报出可预测随机（`Probe.js:6 dfa-value-predictable-random`，CWE-330）。两个守卫只报出集合里**每一个**可读方法体都有的那条空指针规则——sink 读字面量的那个方法不报命令注入，用加密随机数的那个生成器不报可预测随机。没有一个变体丢掉发现。ArkTS 侧车是自己的 fork，于是它用自己的五变体探针单独测——同样两个靶子从前静默变成报出：被污染的方法报出命令注入（`Probe.ets:6 dfa-taint-command-injection`，CWE-78），生成器报出可预测随机（`Probe.ets:6 dfa-value-predictable-random`，CWE-330）——sink 读字面量的那个守卫仍然是零发现，两个类方法对照在两侧逐条相同（SAME 3 / CHANGED 2）。十语言的用例语料没有动：四百个格子逐个相同，两份 bench 文件逐字节相同——因为这个形状不在里面：JavaScript、TypeScript 与 ArkTS 的用例里没有一个把函数赋在 prototype 上，所以语料对这次改动什么也说不了，证据由探针承担。真实样本：最近两年 CVE 的八十五个样本里，八十一个在改动前后读出同一组发现，动的四个是两个用 prototype 写方法的 JavaScript 样本和两个 900 KB 的 PHP 文件。两个 JavaScript 的正是要害：`CVE-2025-7783`——那个**自己**的弱点类就是可预测生成器的样本——从**一条**发现变成**四十一条**，而旧侧从未报出的 CWE-330 现在报在 `form_data.js:350`：`FormData.prototype._generateBoundary` 里的那个 `Math.random()`。另一个 `CVE-2024-43799` 从二十一条变成六十六条，新出现的规则里有路径穿越（CWE-22）。两个都是严格超集：旧侧报出的发现一条都没有少。那两个 PHP 文件会动是因为墙钟预算（L26），不是这次改动的原因：补丁只动了 TypeScript 与 ArkTS 两个侧车，别的什么都没动，而 PHP 扫描两个都不加载 |
| **L28** | 前端 | JavaScript、TypeScript、ArkTS | 持有**模块**的**局部变量**在调用处丢掉了模块的名字，于是调用没有 owner，匹配不上任何规则目录条目 | 这种调用里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`const alias = fs;` 然后 `alias.readFileSync(path)`；还有更贴近世间的那个：`const xfs = opts.fs || fs;`——模块是联合式的一个分支，所以这个局部变量只是**有时**持有它。机制：调用的 owner 由一条链解析，而链上的每一步都要一个**类**——接收者的类型、原始类型的包装类、声明的类型——而变量没有类，于是每一步都空着回来。链上没有「接收者持有**模块**」这一步，而模块也不是类，于是调用最后**完全没有** owner：没有 owner 的调用称呼每个模块里所有同名的方法，于是没有规则目录条目能认领它。那个值也没有进 TAC——模块对象的副本不是 TAC 能持有的值——所以这条声明不产生任何指令，绑定只存在于源码里。已关闭：问编译器这个名字指的是哪条声明，再从那条声明的**初值**上读出模块；作用域、遮蔽与顺序都由编译器给出，于是答案与调用写在哪里无关。owner 于是是**模块**的名字，与直接写模块名时那个键完全一样——一个形状，一个名字。**具名** import 故意不算：它绑定的是 export，而 export 可能是类——`import { File } from "./file"`。**一个编译器，两种形状**：TypeScript 侧车跑的编译器给出的声明是**句柄**——它知道文件与下标——而带着初值的那个节点是句柄解析出来的东西；ArkTS 的 fork 跑的那个直接给出节点本身。向句柄要初值，答案是「什么都没有」，于是局部变量看起来没持有任何值，调用也没有 owner：这件事的第一版修法什么也没改变，而原因是声明的形状，不是别名的形状。所以这一步在有句柄要解析时解析句柄，没有时直接用节点。没有建模的：持有**具名** import 的局部变量（`const f = fsp;`）仍然没有 owner，经由对象的属性到达的模块（`opts.fs.readFileSync`）也没有。用六变体的 JavaScript 探针测量，旧侧对新侧：三个别名形状从前**静默**变成报出——`Probe.js:5 dfa-taint-path-traversal`，CWE-22——而三个对照（ES import 直接写、require 直接写、require 解构）两侧读数相同（SAME 3 / CHANGED 3）。旧侧是**静默**而不是「没被分析」：它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说。ArkTS 侧车是自己的 fork，于是它用自己的六变体探针单独测：四个别名形状——持有模块的局部变量、函数内部声明的那个、经由联合式持有它的那个、持有模块某个 **export** 的那个——从前静默变成报出（`Probe.ets:6 dfa-taint-path-traversal`，CWE-22），两个对照（直接写模块与具名 import）两侧读数相同（SAME 2 / CHANGED 4）。十语言的用例语料没有动：四百个格子逐个相同，两份 bench 文件逐字节相同（SHA-256 50B27289F36BD7D6552A5FB343C364D3671D8639331CC00E32C17C971C9B463C）——因为这个形状不在里面。JavaScript、TypeScript 与 ArkTS 的用例里唯一一个持有东西的局部变量是 `holder = new Box()`，而对象不是模块，于是这一步照旧让那个调用没有 owner。 真实样本也没有动：最近两年 CVE 的八十五个样本里，加载了被改侧车的二十八个在改动前后读出同一组发现——连消息文本都一样——而加载不了这两个侧车的五十七个按构造就不可能动。弱点矩阵两侧也相同：十九行缺口，逐行相同。**语料里确实有这个形状**：这三个语言的三十二个文件把局部变量绑到模块上、然后在那个局部变量上调用——tar-fs 样本里那个真实的 `const xfs = opts.fs || fs;` 就在其中——而这一步在其中**恰好一个**文件里生效：`CVE-2025-23084/lib/Server.js` 里它把 `watch/2` 与 `generate/2` 命名成 `chokidar.watch/2` 与 `selfsigned.generate/2`，而旧侧那两个调用是没有 owner 的。两个模块在目录里都没有条目，于是没有发现跟着来——语料对这个形状是**盲**的而不是反着的，证据由探针承担。tar-fs 样本是最能说明**为什么**的一个：它的 `xfs.createWriteStream(name)` 在 `exports.extract = function extract (...) {...}` 里面，那是赋给属性的函数表达式，而**那种**形状根本没有 TAC lowering——侧车为它一个函数都没产出，于是那个 sink 从来没被点名，有 owner 也帮不上忙。 |
| **L29** | 前端 | JavaScript、TypeScript | 模块**发布**的函数没有 TAC lowering，于是它的方法体从来没有被分析 | 发布出去的函数里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`exports.run = function () {...}` 与 `module.exports = function () {...}`——CommonJS 模块发布函数的方式。机制：赋值把右侧当**值** lowering，而值分支说「函数当值用没有 TAC lowering」，于是方法体没了。能以自己的一份函数进 TAC 的形状——变量的初值、回调实参、立即调用的函数、返回的闭包——只有这些，而「赋给属性」不在其中：于是以那种方式发布自己函数的文件，它们一个都没有被分析，而读数对此什么也没说。已关闭：把它提升起来——写进导出袋里的函数成为**模块**的函数，而导出袋**就是**模块：`exports` 与 `module.exports` 是同一个袋的两种写法——于是被提升的函数带着模块的名字与导出的名字，与模块级声明拼法完全一样，同一个函数的两种拼法不会走偏。模块自己的**值**由函数自己命名：`module.exports = function createDecoder() {...}` 发布的是模块，而源码给这个函数的唯一名字就是函数表达式带着的那个名字。没有建模的：前端命名不了的接收者——局部变量、实例——它的属性没有 owner，于是方法体仍然不读；模块**自己**声明的名字也不是那个袋，所以把 `exports` 声明成自己变量的文件不通过它发布任何东西。ArkTS 侧车**没有**动：它的模块系统是 ESM，发布出去的函数是**声明**（`export function run() {}`），而那种形状本来就以自己的一份函数进 TAC；CommonJS 的导出袋在那里没有对应物。用九变体的 JavaScript 探针测量，旧侧对新侧：五个发布形状——具名函数表达式、匿名那个、箭头函数、`module.exports` 那个袋、模块自己的值——从前**静默**变成报出（`Probe.js:4 dfa-taint-path-traversal`，CWE-22），而四个对照两侧读数相同（SAME 4 / CHANGED 5）：模块级声明与 prototype 方法照旧报出，读常量的那个 sink 什么也不报，局部对象的属性仍然不读。旧侧是**静默**而不是「没被分析」：它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说。十语言的用例语料没有动：四百个格子逐个相同，两份 bench 文件逐字节相同（SHA-256 50B27289F36BD7D6552A5FB343C364D3671D8639331CC00E32C17C971C9B463C）——因为这个形状不在里面：JavaScript、TypeScript 与 ArkTS 的用例没有一个通过导出袋发布函数。**真实样本动了**，而且动的正是这个形状一直藏身的那一个：最近两年 CVE 的八十五个样本里，加载了被改侧车的十九个被重读，恰好**一个**变了——`CVE-2024-12905`，tar-fs 那个样本，它的发现从十条变成四十二条：十条一条不少，又多了三十二条。新增里有五条就是这个 CVE 的路径穿越（CWE-22）——90 行的文件读、218 与 225 行的两次 unlink、230 行的读流，以及 240 行的写流，`xfs.createWriteStream(name)`，公告点名的那个 sink。其余十八个样本在改动前后读出同一组发现，而加载不了这两个侧车的六十六个按构造就不可能动。弱点矩阵也是这么说：改动前十九行缺口，改动后十八行，关掉的那一行就是这个——`js CVE-2024-12905`，它要的是 CWE-22——而且没有新开一行。（那一行要的另一半弱点 CWE-59 根本不是引擎声明的类——规则目录、规则配置与 CWE 映射都没有它——所以这一行的缺口靠的是 CWE-22。弱点矩阵给一个样本一个判定，再把这个判定记到它要的每一个类别上，于是 CWE-59 那行是跟着这个样本挪的：它自己并没有一条要关掉的缺口。） |
| **L30** | 规则目录 | Python | 路径构建器只以 Python 叫它的三个名字之一被写进规则目录 | 程序拼出来的路径里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`import posixpath`、`import ntpath` 与 `from posixpath import join`——程序不走 `os.path` 时给构建器起的名字。机制：`os.path` 在 POSIX 上**就是** `posixpath`、在 Windows 上**就是** `ntpath`，于是三个名字是同一个构建器；规则目录只写了一次——`os.path.join`——于是以另外两个名字出现的调用没有规则能认领，sink 是**静默**的。前端从来不是问题所在：Python 侧车把 `import posixpath` 解析成 owner `posixpath`、把 `from posixpath import join` 解析成被调方 `posixpath.join`，于是调用以程序给它的名字到达了规则目录——缺名字的是规则目录。已关闭：把构建器按它被叫的每个名字都写进去——`file-path.sinks` 这一族多了缺的两个拼法，位置就是构建器无论从哪里被调用时都有的那几个，于是**一个构建器、一条规则、每个名字**，而程序写的形状与规则读的形状是同一个形状。没有建模的：其余的**路径操作**仍然没有名字——`os.path.abspath`、`os.path.dirname`、`posixpath.normpath` 这些都不在目录里，于是用其中之一拼路径的程序仍然是静默的。用 12 变体的 Python 探针测量，旧侧对新侧：6 个变体从静默变成报出——同一个构建器，以另一个平台的模块的名字被调用；已知名字那个形状的孪生，只不过用的是模块自己的名字；以自己的名字导入进来的构建器；构建器以 Python 把它放在里面的那个模块的名字被调用；同一个构建器，路径经由一个列表拼出来；CVE 样本里的那个形状，一字不差——每个都在自己 sink 的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36），而 6 个变体两侧读数相同，其中包括目录早就知道的那个名字下的构建器；以自己的名字导入的已知构建器；路径经由一个列表拼出来的已知构建器；已知名字下的同一个形状；已知名字，带着一个污点实参；实参全是字面量的 sink，函数仍然收一个污点形参。旧侧是**静默**而不是没被分析：它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说。十语言的用例语料没有动：400 个格子相同、0 个变了——而树上带着的那次包名改名也没有动任何东西（400 个格子相同、0 个变了），所以差别是规则目录的。真实样本**动了**，而且动的那个样本的 sink 正是这个形状：最近 CVE 语料的 85 个样本里 3 个两侧读数不同——php CVE-2024-51058; php CVE-2024-56519; python CVE-2024-49766——其余 82 个两侧读出同一组发现。其中 1 个是规则目录能解释的——python CVE-2024-49766——它的发现从 12 条变成 13 条，新增的那条在 security.py:161，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36），丢失 0 条。另外 2 个是引擎在两个超大文件上的自身噪声——php CVE-2024-51058 8361 -> 8334; php CVE-2024-56519 8518 -> 8530——两侧的规则集相同、只有条数不同；用**同一个 jar** 再读其中一个一次，条数又不一样（the same jar read CVE-2024-51058 again gave 8563, where the two sides read 8361 and 8334 -- and the same jar's own spread on that file is 334, against a difference of 27），所以那两处的差别是引擎读超大文件的结果，不是规则目录的。弱点矩阵也是这么说：改动前 18 行缺口，改动后 17 行，关掉的那一行是 python CVE-2024-49766——那个样本要的是 CWE-22，而让这条发现出不来的正是构建器自己的名字——无 新开了一行。 |
| **L31** | 规则目录 | TypeScript、JavaScript、ArkTS | 路径构建器根本没有被命名 | 程序拼出来的路径里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`path.join(base, name)`——Node 程序拼路径的方式。机制：规则目录写下了那些**打开**文件的调用——`fs.readFile` 及其同类——却没有任何**拼**路径的东西，于是拼好路径再交出去（或者直接返回）的程序没有 sink 可报，读数对那个文件什么也没说。污点从来不是问题：它**穿过**构建器流过去，拼好的路径交给 `fs.readFile` 时是在 `fs` 那个调用上报出来的；缺的是构建器**本身**作为 sink——和 Python 的 `os.path.join` 同一个角色：先 BASE 后 SEGMENTS，每一段都落进路径里。前端也不是问题：TypeScript 侧车把导入解析成模块与导出，于是调用以程序给它的名字到达规则目录——`node:path.join`、`path.join`、`node:path/posix.join`、`node:path/win32.join`。已关闭：把它写进去——`file-path.sinks` 这一族多了构建器，按**引擎能叫出的**每个名字——带不带 `node:` 前缀的模块，以及两个平台那一半——位置就是构建器无论从哪里被调用时都有的那几个，于是**一个构建器、一条规则、每个名字**。没有建模的：其余的**路径操作**仍然没有名字——`path.resolve`、`path.normalize`、`path.relative` 这些都不在目录里，于是用其中之一拼路径的程序仍然是静默的。而前端仍然丢掉的那个形状也是静默的：`path.posix.join`——经由模块对象的属性访问——没有 owner，于是它的键就是光秃秃的方法名，没有规则能认领它。用 13 变体的 TypeScript 探针测量，旧侧对新侧：9 个变体从静默变成报出——没有 `node:` 前缀的模块；ts_target_path_bare_posix_join_sink；以自己的名字导入进来的构建器；同一个形状，带着一个污点片段；构建器以模块自己的名字被调用；构建器与那个调用分处两行；这一对里的 POSIX 那一半；同一个构建器，以命名空间导入被调用；这一对里的 Windows 那一半——每个都在自己构建器的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36），而 4 个变体两侧读数相同，其中包括目录早就叫出名字的那个调用；实参全是字面量的构建器；ts_target_path_join_to_readfile_sink。旧侧是**静默**而不是没被分析：它的 `not_analysed` 列表是空的，所以读数对那些文件什么也没说。有一个形状在**两侧**都静默，这里把它点名而不是略过：经由模块对象拿到的 POSIX 那一半。有件事光看条数看不出来：同一条规则、同一个行号上的两条发现在报告里是**一条**，所以当构建器与 fs 调用在同一行时，构建器那条**顶替**了调用那条——发现并没有丢，而是报在了构建器那里。把两者分行，两条都在——分行那个形状说的就是这个。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本**动了**，而且动的都是 sink 正是这个形状的样本：最近 CVE 语料的 85 个样本里 5 个两侧读数不同——arkts CVE-2024-56198; arkts CVE-2025-29927; js CVE-2024-12905; ts CVE-2024-56198; ts CVE-2025-29927——其余 80 个两侧读出同一组发现。它们每一个都**多了**发现，而**一条都没丢**（丢了 0 条）：arkts CVE-2024-56198 16 -> 17; arkts CVE-2025-29927 75 -> 76; js CVE-2024-12905 42 -> 49; ts CVE-2024-56198 16 -> 17; ts CVE-2025-29927 75 -> 76。新增的那些规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36），报在构建器自己的那一行上。有一条发现规则和行号都没变，变的是它**指的是谁**：js CVE-2024-12905 index.js:90 dfa-taint-path-traversal——构建器顶替了那个 `fs` 调用，因为同一条规则、同一个行号上的两条发现在报告里是一条。弱点矩阵也是这么说：改动前 17 行缺口，改动后 15 行，关掉的行是 arkts CVE-2024-56198; ts CVE-2024-56198——无 新开了一行。 |
| **L32** | 前端 | TypeScript, JavaScript, ArkTS | 模块的导出，经由模块对象拿到的，丢了规则目录知道的那个名字 | 模块对象够到的那个调用里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`path.posix.join(base, name)` 与 `fs.promises.readFile(path)`——程序拿到自己导入的那个模块的导出的方式。机制：前端用五步解析一个调用的 owner，而**给模块的导出命名**的那一步问的是**标识符**——具名 import 绑定的正是标识符：`import { posix } from "node:path"` 给出 owner `node:path/posix`，`import { promises } from "node:fs"` 给出 `node:fs/promises`。而**模块对象**也是标识符，于是 `path.posix.join(...)` 带着一个**属性访问**的接收者过了那一步，而其余每一步问的都是类，都问不到：于是调用键成了光秃秃的方法名——`join/2`——而没有 owner 的键指向每个模块里每个同名方法，于是没有规则能认领它。同一个导出的两种拼法因此以两个名字到达规则目录，而第二个名字**根本没有**：`path.posix.join` 与 `fs.promises.readFile` 是静默的，而同一个导出的 import 拼法一直都在报。已关闭：问那个属性访问的模块绑定——owner 就是模块与它点名的那个导出，**正是**具名 import 的那个 owner——于是同一个导出经两条路到达规则目录时只有**一个**名字。这一步放在**类之后**，因为模块的属性也可能是一个类：`buffer.Buffer.from(...)` 是类 `Buffer`，而类才是规则目录知道的名字。没有建模的：持有**模块对象**的**局部变量**、再经它拿导出——`const p = path; p.posix.join(...)`——仍然没有 owner，因为局部变量不是 import，没有东西可问；而模板字面量的那条路用它自己的链解析 owner，没有动。用 22 变体的 TypeScript 与 ArkTS 探针测量，旧侧对新侧：11 个变体从静默变成报出——ArkTS 里模块打开的那个文件；ArkTS 里的 POSIX 那一半；ArkTS 里的 Windows 那一半；模块用自己的 `promises` 导出打开的那个文件；经由同一个导出写那个文件；没有 `node:` 前缀的模块下的同一半；经由模块对象拿到的 POSIX 那一半；构建器与那个调用在同一行；构建器与那个调用分处两行；经由命名空间导入拿到的同一半；同样方式拿到的 Windows 那一半——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 11 个变体两侧读数相同：ArkTS 里以模块自己的名字被调用的构建器；ArkTS 里以 import 拼法被调用的同一个构建器；目录早就叫出名字的那个调用；经由别名被调用的同一个构建器；以模块自己的名字被调用的构建器；以 import 拼法被调用的同一个构建器两侧都报出，而同样的形状，在 ArkTS 里；同样的形状，在 ArkTS 里；在不是模块的东西上做属性访问；实参全是字面量的构建器；局部变量持有**模块对象**、再经它拿导出两侧都静默。调用键本身动了，TAC 看得到：旧侧那个 CALL 带的是 `join/2`——根本没有 owner——新侧带的是 `node:path/posix.join/2`，正是具名 import 一直以来的那个键。有件事光看条数看不出来：同一条规则、同一个行号上的两条发现在报告里是**一条**，所以当构建器与 fs 调用在同一行时，构建器那条**顶替**了调用那条——发现并没有丢，而是报在了构建器那里。把两者分行，两条都在——分行那个形状说的就是这个。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本也没有动：最近 CVE 语料的 85 个样本**全部** 85 个两侧读出同一组发现，0 个不同，而且**一条都没丢**（丢了 0 条）。语料对这个形状是**盲**的，而且它自己说得出为什么：唯一那个经由模块对象够到模块导出的样本——`js CVE-2025-23084`——是经由 CommonJS 的 require 拿到一个**局部变量**的，`const fs = require("graceful-fs")`，于是接收者是局部变量而不是 import，而模块是 `graceful-fs` 而不是规则目录叫的那个 `fs`。证据由探针承担。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，没有关掉任何一行，也没有新开一行。 |
| **L33** | 规则目录 | TypeScript, JavaScript, ArkTS | 那些**给路径命名**的 fs 调用不在规则目录里 | 程序没有自己选的那条路径，交给一个**给路径命名**而不是**打开文件**的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`fs.readdir(base + "/" + name)`、`fs.stat(path)`、`fs.lstat(path)`、`fs.readlink(path)`、`fs.opendir(path)`、`fs.promises.readdir(path)`——Node 程序向文件系统打听一条路径的方式。机制：规则目录叫出了那些**打开**文件的 fs 调用——`fs.readFile`、`fs.writeFile`、`fs.unlink`、`fs.createReadStream`——却没有叫出那些**给路径命名**的调用：目录列举、元数据、链接读取、句柄、拷贝。它们是同一个缺陷——程序没有自己选的那条路径——而前端从来都不是问题：它一直把那些调用叫对了，于是调用键说的是 `node:fs.readdir/2`、`node:fs.stat/2`、`node:fs/promises.readdir/1`。目录里没有条目匹配那些键，于是没有规则能认领它们，于是在用户控制的路径上列举目录的程序扫描下来是干净的。已关闭：把它们写进去——`file-path.sinks` 这一族多了那些给路径命名的调用，按**引擎能叫出的**每个名字——带不带 `node:` 前缀的模块、模块自己的 `promises` 导出、以及同一个导出的具名 import——路径就在调用所在的那个位置，而拷贝与移动在**两个**位置上，因为拷贝读一条路径、写另一条，两条都可能是调用方的。没有建模的：前端**完全**叫不出名字的接收者仍然没有名字——一个文件里没有别的东西能回答的**形参**没有 owner，于是它的键是光秃秃的方法名，没有条目认领它，而测量也是这么说的：那个形状两侧都静默。而**名字**与同文件里某个模块**撞名**的接收者是另一回事：前端的模块表是按文件的、不分作用域，于是那个形参用模块来回答——这正是 tar-fs 样本里 `fs.readdir` 与 `fs.lstat` 够得着的原因，尽管它们的接收者是**做那个调用的函数的形参**，也正是那个形状在这里从静默变成报出的原因。而 `path` 模块自己的那些操作——`path.resolve`、`path.normalize`、`path.relative`——仍然没有名字，和这次改动之前一样。用 25 变体的 TypeScript 与 ArkTS 探针测量，旧侧对新侧：17 个变体从静默变成报出——ArkTS 里以具名 import 拿到的列举；ArkTS 里经由 `promises` 导出的列举；ArkTS 里的目录列举；ArkTS 里的元数据调用；经由一个名字与模块同名的形参的列举；经由持有模块的局部变量的列举；拷贝，而它的两条路径都是调用方的；链接自己的那些事实；以具名 import 拿到的列举；文件句柄；目录句柄；以 promises 模块的具名 import 拿到的列举；经由模块自己 `promises` 导出的列举；经由默认导入的目录列举；经由命名空间导入的目录列举；链接的读取；元数据那个调用——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 8 个变体两侧读数相同：同一个调用，在 ArkTS 里；同一个构建器，在 ArkTS 里；目录早就叫出名字的那个调用；那个路径构建器两侧都报出——目录早就叫出了那些调用——而同样的形状，在 ArkTS 里；经由一个无人能答的形参的列举；实参是程序自己选的那个列举；同名的方法，但它属于一个自己的类两侧都静默。调用键本身**没有**动：前端在这次改动之前说的是 `node:fs.readdir/2`，现在还是它；动的是**规则目录**对那个键的回答。十语言的用例语料：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，80 个两侧读数相同、5 个不同，丢了 0 条发现。动了的样本：arkts CVE-2025-54387; js CVE-2024-12905; js CVE-2024-43799; js CVE-2025-7783; ts CVE-2025-54387——arkts CVE-2025-54387 6 -> 7; js CVE-2024-12905 49 -> 54; js CVE-2024-43799 66 -> 68; js CVE-2025-7783 41 -> 42; ts CVE-2025-54387 6 -> 7——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。 |
| **L34** | 规则目录 | TypeScript, JavaScript, ArkTS | path 模块其余那些**携带路径**的操作不在规则目录里 | 程序没有自己选的那条路径，经由 path 模块的其余操作携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`path.resolve(base, name)`、`path.normalize(p)`、`path.dirname(p)`——path 模块其余那些**接收路径、又给出路径**的操作。机制：规则目录叫出了 path 模块的**构建器**——`path.join`——却没有叫出其余那些把路径携带进路径的操作：**另一个构建器**，同样由路径片段拼出一条路径；**规范化**，把路径收拾干净，却不改变程序**选的是哪一条**；以及**目录构建器**，保留最后那个分隔符之前的一切。程序路径里的 `..` 在这三者里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条——而目录里没有条目匹配那些键，于是没有规则能认领它们。已关闭：把它们写进去——`file-path.sinks` 这一族在它早就叫出的那个构建器旁边多了另一个构建器（位置相同，因为是同一种形状），也多了那两个以单个位置携带路径的操作，按**引擎能叫出的**每个名字：带不带 `node:` 前缀的模块、两个平台那一半、以及同一个导出的具名 import。没有建模的，而且是**故意**的：那些**不交出路径**的操作——给出成分的 `basename` 与 `extname`、给出对象的 `parse`——没有被写进去，因为名字不是路径；`path.relative` 也没有被写进去，因为它不交出它接收的那两条路径中的任何一条：它由它们**算**出一条新的。用 23 变体的 TypeScript、ArkTS 与 JavaScript 探针测量，旧侧对新侧：14 个变体从静默变成报出——ArkTS 里的规范化；ArkTS 里的另一个构建器；经由 CommonJS require 拿到的规范化；经由 CommonJS require 拿到的另一个构建器；目录构建器；以具名 import 拿到的另一个构建器；规范化那个；经由 POSIX 那一半的规范化；经由 POSIX 那一半的另一个构建器；另一个构建器；经由命名空间导入的另一个构建器；没有 `node:` 前缀的模块下的另一个构建器；构建器与打开文件的那个调用分处两行；经由 Windows 那一半的另一个构建器——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 9 个变体两侧读数相同：同一个构建器，在 ArkTS 里；目录早就叫出名字的那个调用；目录早就叫出名字的那个构建器两侧都报出——目录早就叫出了那些调用——而同样的形状，在 ArkTS 里；相对路径构建器，它是被**故意**不写进目录的；给出**成分**而不是路径的那个操作；实参是程序自己选的规范化；实参是程序自己选的构建器；ts_target_path_relative两侧都静默，其中有设计特意留下的那两个。十语言的用例语料：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，80 个两侧读数相同、5 个不同，丢了 0 条发现。动了的样本：arkts CVE-2024-56198; js CVE-2024-12905; js CVE-2025-13158; js CVE-2025-7783; ts CVE-2024-56198——arkts CVE-2024-56198 17 -> 18; js CVE-2024-12905 54 -> 55; js CVE-2025-13158 134 -> 135; js CVE-2025-7783 42 -> 43; ts CVE-2024-56198 17 -> 18——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。 |
| **L35** | 规则目录 | Python | Python 的 os 模块那些**目录读取**不在规则目录里 | 程序没有自己选的那条路径，交给一个**读取它底下的目录**的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`os.listdir(base + "/" + name)`、`os.scandir(p)`、`os.walk(root)`——Python 程序向文件系统打听一个目录的方式。机制：规则目录叫出了 Python 那些删文件、拷文件的调用、它的路径构建器、它打开文件的调用——却没有叫出目录读取。Go 的 `os.ReadDir` 在目录里，Node 的 `fs.readdir` 也在目录里，于是 Python 成了那个异类：同一个缺陷——程序没有自己选的那条路径——没有规则能认领它。前端从来都不是问题：它一直把那些调用叫对了，于是调用键说的是 `os.listdir/1`、`os.scandir/1`、`os.walk/1`。目录里没有条目匹配那些键，于是没有规则能认领它们，于是在程序没有自己选的路径上列举目录的程序扫描下来是干净的。已关闭：把它们写进去——`file-path.sinks` 这一族为那三个调用**多了一条**条目，因为它们是同一种形状：路径是它们每一个的**第一个**参数——所以这条条目按模块与调用叫出它们，并认领路径所在的那个位置。用 9 变体的 Python 探针测量，旧侧对新侧：5 个变体从静默变成报出——目录读取；目录读取，路径取自命令行；同一个调用，以它自己的名字导入；交回条目的那次目录读取；遍历，往路径底下那棵树——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 4 个变体两侧读数相同：目录早就叫出名字的那个调用、目录早就叫出名字的那个构建器两侧都报出那条路径规则——目录早就叫出了那些调用——而实参是程序自己选的那次目录读取、实参是程序自己选的那次遍历两侧都报出的是**另一条**规则而不是这一条。调用键本身**没有**动：改动之前前端说的是 `os.listdir/1`、`os.scandir/1`、`os.walk/1`，现在还是它们；动的是**规则目录**对那些键的回答。十语言的用例语料：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，84 个两侧读数相同、1 个不同，丢了 0 条发现。动了的样本：python CVE-2024-6345——python CVE-2024-6345 152 -> 153——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。 |
| **L36** | 规则目录 | Go | Go 那两个路径模块的路径操作不在规则目录里 | 程序没有自己选的那条路径，经由 Go 自己的路径模块携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`filepath.Join(base, name)`、`filepath.Clean(p)`、`filepath.Abs(p)`、`filepath.Dir(p)`、`path.Join(base, name)`——Go 程序向自己的路径模块要一条路径的方式。机制：规则目录叫出了 Python 的 `os.path.join` 与 Node 的 `path.join`——却没有叫出 Go 自己的那两个路径模块，除了那两个**问文件系统**的条目（`filepath.Glob` 与 `filepath.Walk`）。缺陷与这一族的其余部分完全相同：程序路径里的 `..` 在构建器、规范化、绝对化、目录构建器里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。前端从来都不是问题：它一直把那些调用叫对了——构建器的键是 `path/filepath.Join/1`，规范化的键是 `path/filepath.Clean/1`，而这两个键都是**实测**的：拿一个调用了它们的探针跑一遍 Go 前端，再把 TAC 里的被调用者签名读回来。没有目录条目匹配那些键，于是没有规则能认领它们，于是在用户控制的路径上拼出一条路径的程序扫描下来是干净的。已关闭：把它们写进去——`file-path.sinks` 这一族用「全部实参」那个哨兵收下构建器（构建器的部件在一个**变参**参数里，所以 join 的每一个用户实参都是一个路径部件），也收下那三个以单个位置接收路径的操作，在 Go 的**两个**路径模块里都收，按**引擎能叫出的**每个名字：键里是**导入路径**，所以 `path.Join` 与 `path/filepath.Join` 各自分开。没有建模的，而且是**故意**的：那些**不交出路径**的操作——给出成分的 `filepath.Base`——没有被写进去，因为成分不是路径；`filepath.Rel` 也没有被写进去，因为它不交出它接收的那两条路径中的任何一条：它由它们**算**出一条新的。而 `path.Abs` 没有被写进去是因为前端根本产生不出它：Go 前端把那个调用解析不到任何被调用者，所以为它写的条目永远不会触发——这是实测的，不是假设的。**为什么发现必须落在那个操作上**：第二个 7 变体的 Go 探针问的是另一半问题——污点**是否活着穿过**那个操作。它在 直接进了那个调用的值、构建器、另一个路径模块的构建器 那里活着（引擎知道 join 是由它的部件拼出来的），而在 绝对化、规范化、目录构建器、另一个路径模块的规范化 那里不活着：从它们出来的值在引擎眼里是干净的，于是下游那个打开文件的调用什么也看不到。所以 sink 必须是那个操作本身，而不只是它后面的文件操作。用 14 变体的 Go 探针测量，旧侧对新侧：9 个变体变了。其中 8 个从静默变成报出——绝对化、规范化、目录构建器、那个问文件系统符号链接指向哪里的操作、构建器、另一个路径模块的规范化、另一个路径模块的目录构建器、另一个路径模块的构建器——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 1 个只**说了什么**变了：构建器，它的结果交给了打开文件的那个调用改动前就报出、现在也报出，但发现现在点名的是那个**拼出路径**的调用（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at base via path/filepath.Join/1），而不是那个**打开文件**的调用（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t1 via os.ReadFile/1）——同一个文件、同一行、同一条规则，而那个被污染的值有了名字。另外 5 个变体两侧读数相同：目录早就叫出名字的那个路径操作、目录早就叫出名字的那个调用两侧都报出那条路径规则——目录早就叫出了那些调用——而给出**成分**而不是路径的那个操作、实参是程序自己选的构建器、由两条路径**算**出一条新路径的那个操作两侧都静默。调用键本身**没有**动：改动之前前端说的是 `path/filepath.Join/1`，现在还是它；动的是**规则目录**对那个键的回答。十语言的用例语料：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，84 个两侧读数相同、1 个不同，丢了 0 条发现。动了的样本：go CVE-2024-29902——go CVE-2024-29902 57 -> 60——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。 |
| **L37** | 规则目录 | Python | Python 路径模块的其余操作不在规则目录里 | 程序没有自己选的那条路径，经由路径模块的其余操作携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`os.path.dirname(p)`、`os.path.normpath(p)`、`os.path.abspath(p)`、`os.path.realpath(p)`——路径模块其余那些**接收路径、又给出路径**的操作。机制：规则目录叫出了路径模块的**构建器**——`os.path.join`——却没有叫出该模块其余那些把路径携带进路径的操作：**规范化**，把路径收拾干净，却不改变程序**选的是哪一条**；**绝对化**，把路径变成绝对路径；**目录构建器**，保留最后那个分隔符之前的一切；以及**符号链接解析器**，问文件系统那些链接指向哪里。程序路径里的 `..` 在这四个操作里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条——而目录里没有条目匹配那些键，于是没有规则能认领它们。Node 的 `path.normalize` 与 `path.dirname` 在这一族里，Go 自己的路径操作也在，所以 Python 的路径模块是那个异类。前端从来都不是问题：这些键都是**实测**的——拿一个调用了它们的探针跑一遍 Python 前端，再把 TAC 里的被调用者签名读回来：目录构建器的键是 `os.path.dirname/1`，规范化是 `os.path.normpath/1`，绝对化是 `os.path.abspath/1`，符号链接解析器是 `os.path.realpath/1`，而平台那两个拼写是 `posixpath.dirname/1` 与 `ntpath.dirname/1`。已关闭：把它们写进去——`file-path.sinks` 这一族为这四个操作加**一条**条目，按**引擎能叫出的**每个名字：`os.path`、`posixpath` 与 `ntpath`，因为 `os.path` 在 POSIX 上**就是** `posixpath`，在 Windows 上**就是** `ntpath`——而路径是它们每一个的第一个参数，所以条目认领的正是那一个位置。没有建模的，而且是**故意**的：那些**不交出程序那条路径**的操作没有被写进去——`os.path.basename` 给出成分，而成分不是路径；`os.path.splitext` 给出的是一对；`os.path.relpath` 不交出它接收的那两条路径中的任何一条：它由它们**算**出一条新的；`os.path.expanduser` 与 `os.path.expandvars` 是**替换**掉路径的一部分——主目录、环境变量——于是出来的那条路径不是程序自己那条路径。用 13 变体的 Python 探针测量，旧侧对新侧：7 个变体变了。其中 7 个从静默变成报出——同一个构建器，用另一个平台模块的名字、绝对化、目录构建器、同一个构建器，用自己的名字 import、规范化、那个问文件系统符号链接指向哪里的操作、同一个构建器，用平台模块自己的名字——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 6 个变体两侧读数相同：目录早就叫出名字的那个调用、目录早就叫出名字的那个构建器两侧都报出那条路径规则——目录早就叫出了那些调用——而给出**成分**而不是路径的那个操作、实参是程序自己选的目录构建器、把主目录替换进路径里的那个操作、由两条路径**算**出一条新路径的那个操作两侧都静默。第二个 6 变体的 Python 探针问的是另一半问题——污点**是否活着穿过**那个操作，于是下游那个打开文件的调用仍然看得见它。污点活着穿过了每一个操作：直接进了那个调用的值、构建器、绝对化、目录构建器、规范化、那个问文件系统符号链接指向哪里的操作。变的是发现**说了什么**：那 4 个归属变了的形状——绝对化、目录构建器、规范化、那个问文件系统符号链接指向哪里的操作——发现原先落在打开文件的那个调用上，而且是经由一个名字什么也说不出的临时量走过去的（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t_t1 via builtins.open/1）；现在它落在**派生**那条路径的那个操作上，并且点名了那个被污染的值（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.abspath/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.dirname/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.normpath/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via os.path.realpath/1）。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，81 个两侧读数相同、4 个不同，丢了 0 条发现。动了的样本：python CVE-2024-47081; python CVE-2024-49766; python CVE-2024-6345; python CVE-2025-8869——python CVE-2024-47081 110 -> 111; python CVE-2024-49766 13 -> 14; python CVE-2024-6345 153 -> 155; python CVE-2025-8869 55 -> 60——新增的那些发现是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 none，新开的行 无。 |
| **L38** | 规则目录 | PHP | 那些由路径**派生**路径的路径函数不在规则目录里 | 程序没有自己选的那条路径，经由程序调用的一个路径函数携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`dirname($p)`、`realpath($p)`——那些接收路径、又给出路径的路径函数。机制：规则目录叫出了那些**把路径交给文件系统**的调用——`file_get_contents`、`unlink` 以及其余——却没有叫出那些**由路径派生路径**的：**目录构建器**，保留最后那个分隔符之前的一切；以及**符号链接解析器**，问文件系统那些链接指向哪里。程序路径里的 `..` 在这两个函数里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条——而目录里没有条目匹配那些键，于是没有规则能认领它们。Node 的 `path.dirname`、Python 的 `os.path.dirname` 与 Go 的 `filepath.Dir` 都在这一族里，所以 PHP 是那个异类。前端从来都不是问题：这些键都是**实测**的——拿一个调用了它们的探针跑一遍 PHP 前端，再把 TAC 里的被调用者签名读回来：目录构建器的键是 `\dirname/1`，符号链接解析器是 `\realpath/1`。那个开头的反斜杠是 PHP 对全局命名空间自己的拼法，目录里早就有的那些条目也带着它。同一个键也回答命名空间里的调用与按自己名字 import 的调用：PHP 会回落到全局函数，而前端知道这件事——两者都是 `\dirname/1`。而命名空间里**自己声明**了同名函数那是另一个函数，前端也这么说：那个是 `App\dirname/1`，这条目不认领它。已关闭：把它们写进去——`file-path.sinks` 这一族为这两个函数加**一条**条目，按引擎能叫出的那个全局拼写，而路径是它们每一个的第一个参数，所以条目认领的正是那一个位置。没有建模的，而且是**故意**的：`basename` 给出成分，而成分不是路径；`pathinfo` 给出**数组**；`file_exists` 给出**布尔值**——它问那条路径，却什么路径也不交回来。用 9 变体的 PHP 探针测量，旧侧对新侧：4 个变体变了，而且**全部**是从静默变成报出——目录构建器、同一个构建器，用自己的名字 import、同一个构建器，在命名空间里、那个问文件系统符号链接指向哪里的操作——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 5 个变体两侧读数相同：目录早就叫出名字的那个调用、目录早就叫出名字的另一个调用两侧都报出那条路径规则——目录早就叫出了那些调用——而给出**成分**而不是路径的那个操作、实参是程序自己选的目录构建器、给出**数组**的那个操作两侧都静默。第二个 3 变体的 PHP 探针问的是另一半问题——污点**是否活着穿过**那个操作，于是下游那个打开文件的调用仍然看得见它。污点活着穿过了每一个操作：直接进了那个调用的值、目录构建器、那个问文件系统符号链接指向哪里的操作。变的是发现**说了什么**：那 2 个归属变了的形状——目录构建器、那个问文件系统符号链接指向哪里的操作——发现原先落在打开文件的那个调用上，而且是经由一个名字什么也说不出的临时量走过去的（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at t_t1 via \file_get_contents/1）；现在它落在**派生**那条路径的那个操作上，并且点名了那个被污染的值（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \dirname/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \realpath/1）。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，80 个两侧读数相同、5 个不同，而且动过的全是 PHP 样本。改动新增的发现都在这一族的那条规则里：dfa-taint-path-traversal 有 9 条，丢了 0 条——每一条都点名了携带路径的那个操作，以及被污染的那个值。动过的样本在其他规则上也有差别——dfa-taint-assignment-in-conditional 97、dfa-taint-integer-underflow 19 条新增、dfa-taint-integer-underflow 25、dfa-taint-regex-injection 4 条消失——但那部分是引擎自己的抖动，不是这次改动：同一份语料、同一份目录，读两遍就有 2 个样本不一样（CVE-2024-51058 8334 -> 8556; CVE-2024-56519 8530 -> 8516），差别落在这些规则上（dfa-taint-integer-overflow +2/-0; dfa-taint-integer-underflow +16/-46; dfa-taint-null-deref-from-return +195/-0; dfa-taint-regex-injection +4/-0; dfa-taint-resource-exhaustion +37/-0）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 无，新开的行 无。 |
| **L39** | 规则目录 | PHP | PHP 的**目录读**不在规则目录里 | 程序没有自己选的那个目录，在一条用户能控制的路径上被读，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`scandir($p)`、`opendir($p)`、`glob($p)`、`new DirectoryIterator($p)`——PHP 程序读一个目录的那几种方式。机制：规则目录叫出了其他语言的目录读——Python 的 `os.listdir`、Go 的 `os.ReadDir`、Node 的 `fs.readdir`——却没有叫出 PHP 自己的：**列目录**，交回那个目录里有哪些名字；**打开目录**，交回一个句柄；**接受模式**，交回模式匹配到的那些路径；以及**迭代器**那几个类，它们的**构造器**收下那个目录。程序没有自己选的那条路径上的目录读，与同一条路径上的文件读是同一个缺陷——程序被告诉了文件系统在一条它没有挑的路径下放着什么——而目录里没有条目匹配那些键，于是没有规则能认领它们。前端从来都不是问题：这些键都是**实测**的——拿一个调用了它们的探针跑一遍 PHP 前端，再把 TAC 里的被调用者签名读回来：列目录的键是 `\scandir/1`，打开目录的是 `\opendir/1`，接受模式的是 `\glob/1`，迭代器那几个类是 `\DirectoryIterator.<init>/1`、`\RecursiveDirectoryIterator.<init>/1` 与 `\FilesystemIterator.<init>/1`。那个开头的反斜杠是 PHP 对全局命名空间自己的拼法，目录里早就有的那些条目也带着它。已关闭：把它们写进去——`file-path.sinks` 这一族加**两条**条目——一种形状，一个名字——函数们按引擎能叫出的那个全局拼写，迭代器那几个类按它们**构造器**的拼法。路径是它们每一个的第一个参数。没有建模的，而且是**故意**的：`is_dir` 与 `file_exists` 给出**布尔值**——它们问那条路径，却什么路径也不交回来。用 8 变体的 PHP 探针测量，旧侧对新侧：5 个变体变了，而且**全部**是从静默变成报出——迭代器那个类、接受模式的那个函数、打开目录的那个函数、递归迭代器那个类、列目录的那个函数——每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 3 个变体两侧读数相同：目录早就叫出名字的那个调用两侧都报出那条路径规则——目录早就叫出了那个调用——而只**问**那条路径的那个函数、实参是程序自己选的列目录两侧都静默。第二个 3 变体的 PHP 探针问的是另一半问题——污点**是否活着穿过**那个操作，于是下游那个打开文件的调用仍然看得见它。污点活着穿过了每一个操作：直接进了那个调用的值、接受模式的那个函数、列目录的那个函数。变的是**目录读自己**现在会报出来：那 2 个新增了发现的形状——接受模式的那个函数、列目录的那个函数——发现落在那次读的**自己那一行**上，并且点名了被污染的那个值（Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \glob/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \scandir/1），而下游那条发现原地不动。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，83 个两侧读数相同、2 个不同。改动新增的发现都在这一族的那条规则里：dfa-taint-path-traversal 有 0 条，丢了 0 条——语料里的 PHP 样本只在程序自己写死的常量上读目录，所以那里没有新条目可报的东西。动过的样本在其他规则上也有差别——dfa-taint-assignment-in-conditional 170、dfa-taint-integer-underflow 23、dfa-taint-regex-injection 4 条新增、dfa-taint-integer-overflow 2、dfa-taint-integer-underflow 33 条消失——但那部分是引擎自己的抖动，不是这次改动：同一份语料、同一份目录，读两遍就有 2 个样本不一样（CVE-2024-51058 8334 -> 8556; CVE-2024-56519 8530 -> 8516），差别落在这些规则上（dfa-taint-integer-overflow +2/-0; dfa-taint-integer-underflow +16/-46; dfa-taint-null-deref-from-return +195/-0; dfa-taint-regex-injection +4/-0; dfa-taint-resource-exhaustion +37/-0）。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 无，新开的行 无。 |
| **L40** | 规则目录 | Java, Python, PHP | 那些**问文件系统**那条路径的调用不在规则目录里 | 程序没有自己选的那条路径，被交给一个问文件系统那条路径上有什么的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说 | 真实形状：`os.stat(p)`、`os.path.getsize(p)`、`Files.size(p)`、`Files.readAttributes(p, ...)`、`stat($p)`、`filesize($p)`——程序问文件系统关于一条路径的那些方式——以及 PHP 自己的那个交回文件**各行**的读，`file($p)`。机制：规则目录叫出了那些**打开文件**的调用与那些**列目录**的调用，却没有叫出那些**问文件系统关于一条路径**的调用：**stat**、**链接的 stat**、**链接读**、**大小**、**时间戳**、**属性**、**属主**与**权限**。程序问文件系统那条它没有自己选的路径上有什么，与它读同一条路径上的文件是同一个缺陷——答案来自那条路径指向的任何地方——而目录里没有条目匹配那些键，于是没有规则能认领它们。Node 的条目叫出了那个形状（`fs.stat`、`fs.lstat`、`fs.readlink`），并且说了为什么：在用户能控制的路径上问一个文件的元数据，是同一个缺陷。Python、Java 与 PHP 一个都没叫出来，所以这三个是那个异类，而不是一个深思熟虑的选择。前端从来都不是问题：这些键都是**实测**的——拿一个调用了这些操作的探针跑一遍每一个前端——Python 说 `os.stat/1`、`os.lstat/1`、`os.readlink/1`、`os.path.getsize/1`、`os.path.getmtime/1`、`os.path.getatime/1` 与 `os.path.getctime/1`，而平台那两个拼写 `posixpath.getsize/1` 与 `ntpath.getmtime/1` 是同一批调用的另一个名字；Java 说 `Files.size/1`、`Files.getLastModifiedTime/2`、`Files.readAttributes/3`、`Files.readSymbolicLink/1`、`Files.getOwner/2` 与 `Files.getPosixFilePermissions/1`——是那个类的**简单名**，匹配器把全限定那个写法放松到它——而元数数的是**声明的**参数，可变参数那个数组也算在内；PHP 说 `\stat/1`、`\lstat/1`、`\readlink/1`、`\filesize/1`、`\filemtime/1`、`\fileperms/1`、`\fileowner/1`、`\filetype/1` 与 `\getimagesize/1`，那个开头的反斜杠是 PHP 对全局命名空间自己的拼法。PHP 自己的那些**读**也没被叫出来，而它的同胞 `file_get_contents` 被叫出来了：`\file/1`、`\md5_file/1`、`\yaml_parse_file/1` 与 `\highlight_file/1`。已关闭：把它们写进去——`file-path.sinks` 这一族为这三种语言都加了条目——那些元数据读，以及 PHP 的那些读——而路径是它们每一个的第一个参数。没有建模的，而且是**故意**的：交回**布尔值**的调用是对那条路径的**守卫**，不是关于它的**事实**，所以 `os.access`、`os.path.exists`、`Files.exists`、`Files.isDirectory`、`is_link`、`is_readable` 与 `file_exists` 都没有被写进去。Node 的条目叫出了那个形状里的两个调用（`fs.existsSync` 与 `fs.access`）；那个条目写在这个区分被画出来之前，而收窄它不是这次改动的事——那是**一件悬着的事**，不是一条定下来的规则。用 25 变体的探针测量，旧侧对新侧：16 个变体变了，而且**每一个**都是从静默变成报出。Python 里：那个修改时间、那个大小、那个链接的 stat、那个链接读、那个 stat。Java 里：那些属性、那个链接读、那个修改时间、那个属主、那个大小。PHP 里：那个交回文件**各行**的读、那个修改时间、那个大小、那个给文件**算哈希**的读、那个链接读、那个 stat。每个都在自己调用的那一行上，规则是 dfa-taint-path-traversal（CWE-22, CWE-23, CWE-36）。另外 9 个变体两侧读数相同：那个读文件，在 Java 里、那个读文件，在 PHP 里、那个列目录，在 Python 里两侧都报出——目录早就叫出了那些调用——而那个问路径存不存在的**布尔值**，在 Java 里、那个**实参是程序自己选的**大小，在 Java 里、那个问路径存不存在的**布尔值**，在 PHP 里、那个**实参是程序自己选的** stat，在 PHP 里、那个问路径存不存在的**布尔值**，在 Python 里、那个**实参是程序自己选的** stat，在 Python 里两侧都静默。第二个 4 变体的探针问的是另一半问题：交回来的那个值**是否**把污点带下去了？带下去了，而变的是发现**落在哪里**——元数据读现在是一个 sink，所以发现从下游那次读挪到了**引入**那条路径的那个调用上，并且点名了被污染的那个值（3 个形状：Java 里的那个链接读、PHP 里的那个链接读、Python 里的那个链接读；Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via Files.readSymbolicLink/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at p via \readlink/1; Tainted value flows to file-path.sinks (CWE-22,CWE-73) at path via os.readlink/1）。一条**早就被别的 sink 认领过**的路径不会得到第二条发现（一条**早就被别的 sink 认领过**的路径）。十语言的用例语料没有动：400 个格子相同、0 个变了。真实样本：最近 CVE 语料的 85 个样本，82 个两侧读数相同、3 个不同。改动新增的发现都在这一族的那条规则里：dfa-taint-path-traversal 新增了 5 条、丢了 0 条，而且每一条新增都点名了它经过的那个调用（\getimagesize/1 4、\file/1 1）。动过的样本在其他规则上也有差别，而这个区分很重要：dfa-taint-assignment-in-conditional 丢了 213——抖动底线根本没有测那些规则，所以抖动解释不了它们；是这次目录改动把那里的污点**归属**挪了位置，而且挪动的就是那些行。其余的——dfa-taint-integer-overflow 新增 2；dfa-taint-integer-underflow 新增 63、丢了 34——是引擎自己的抖动：同一份语料读两遍就有 2 个样本不一样（php CVE-2024-51058 -> 8556；php CVE-2024-56519 -> 8516），差别落在这些规则上（dfa-taint-integer-overflow +2/-0；dfa-taint-integer-underflow +16/-46；dfa-taint-null-deref-from-return +195/-0；dfa-taint-regex-injection +4/-0；dfa-taint-resource-exhaustion +37/-0）。而上一轮加 PHP 目录读的时候，同一条规则往**另一个方向**挪过（dfa-taint-assignment-in-conditional 新增 170 条；dfa-taint-integer-overflow 丢了 2 条；dfa-taint-integer-underflow 新增 23 条；dfa-taint-integer-underflow 丢了 33 条；dfa-taint-regex-injection 新增 4 条），所以改 PHP 路径的 sink 会重新归属这两个样本的污点发现。弱点矩阵也是这么说：改动前 15 行缺口，改动后 15 行，关掉的行 无，新开的行 无。 |

### 关闭的顺序

排序看三件事：丢掉了多少、牵涉几种语言、补起来要多少代价。丢掉整文件的缺口排在丢掉一种形状的前面；牵涉所有语言的排在只牵涉一种的前面；改动就在一处几行的，排在需要新机制的前面。梯队不是难度排序——优先级 3 里的是最大的洞，它排在最后是因为补它要按家族逐个写模式。

#### 先关掉的 —— 测量本身就是错的

一条。成本是几分钟，在它关掉之前，Go 的五个读数里有一个说的是采样方式，而不是分析本身。下面每一条都是按分析自身的行为排序的，所以这条排在最前只是因为它便宜，而且它能让数字变成真的。

- **L16** -- 有一个样本采集时没有带上源文件
  - 那个读数说的是采集，不是分析
  - 是什么关掉了它： 样本从修复提交的父提交重新采集，带上那次提交改动的非测试源码。Go 的样本行读作 5 / 5

#### 再关掉的 —— 整文件丢失，或者扫描跑不完

四条。它们排在前面的原因是：被前端丢掉的文件什么都不贡献——它不是干净的文件，是缺席的文件，而报告分不出这两者。

- **L1** -- 指向分析求解器的容器事实无界增长
  - 扫描跑不完，或者死于 `OutOfMemoryError`
  - 是什么关掉了它： 被调方的上下文现在只由调用点决定，不再由调用方的上下文继承而来：`PointsToSolver.calleeContext` 与 `constructionContext` 只用调用点拼上下文，这既是 1-CFA 的定义，也让递归调用在每一层到达同一个上下文。实测：三个原本150 秒超时的探针现在四到六秒收尾，用例矩阵逐条不变——229 个用例，零新增、零丢失、零变化
- **L2** -- 表达式位置的 `return` 让前端丢掉整个文件
  - 文件根本没被分析，什么都不贡献
  - 是什么关掉了它： `translateExpression` 有了 `KtReturnExpression` 分支，elvis 运算符把右侧放进它的 null 分支里降级，`when` 分支里的 `return` 按语句降级。文件被重新分析，而不是被报成解析问题
- **L3** -- 同级 Scala 文件没有和被分析的文件一起编译
  - 文件编译不过，于是没被分析：五个 Scala 样本与两个跨文件用例全丢
  - 是什么关掉了它： Scala 前端把同级 Scala 源按各自的包目录暂存起来——它早就这么暂存同级 Java 源——于是调用同级 Scala 类的文件编译得出来，也被分析
- **L4** -- 工程的编译输入没有被捕获
  - 点名兄弟命名空间的文件不被分析
  - 是什么关掉了它： `CSharpProjectDiscovery` 读工程自己的文件：预处理符号、语言版本、可空上下文与工程自己的依赖；工程自己的源也进入编译，于是点名兄弟命名空间的文件绑得上

#### 然后关掉的 —— 某种形状什么也不报

十条。文件读了，规则没报，所以本该有的发现不见了，而扫描看起来一切正常。这一梯队内部，把便宜的目录条目排在前面，把需要新机制的形状排在后面。

- **L11** -- 环境变量污点源没有 Scala 文件能命中的形状
  - 三个领域用例没有污点可带，于是那条分支本身从未被测到
  - 是什么关掉了它： 目录带上了 Scala 前端真正发出的形状：`java.lang.System$.getenv/1` 与 `scala.sys.package$.env/0`。通用的字典读**故意**不被认领——`sys.env.get` 是 `scala.collection.MapOps.get`，把每一次字典查找都当成环境读是错的。前端自己的 owner 命名（Java 静态成员叫 `java.lang.System$`）正是这条pattern 在补偿的东西
- **L5** -- lambda 自己的形参在调用点没有绑定
  - 作为值传下去的回调什么也不报
  - 是什么关掉了它： 前端记住每个局部变量持有着哪个 lambda（直接持有，或经 SAM 转换持有），并在调用它的那次调用上绑定 lambda 自己的形参，于是回调体看得见那个实参
- **L7** -- 外层类的属性在一个方法里写、在另一个方法里读时，污点带不过去
  - 那一对 setter/reader 什么也不报
  - 是什么关掉了它： `this` 被降级成表达式，并带上外层类的类型；字段槽的 owner 在每条路径上都是「接收者所在的类」：隐式接收者是外层类，显式接收者是它自己的类，接收者的类说不出时没有 owner。引擎按接收者的类型给字段建键，所以一个没有类型的 `this` 从不登记类级键，污点就停在方法边界上
- **L6** -- 先声明、在分支里赋值的 `val` 丢了污点
  - 那种分支形状什么也不报
  - 是什么关掉了它： then 分支以一条跳到汇合点的 JUMP 收尾。没有它，这个分支会直落进 else 分支，而 else 分支的赋值在去 sink 的路上把污点盖掉——原因是分支，不是 `val` 与 `var` 的区别
- **L8** -- 数组字面量的长度没有被记录
  - 常量越界规则什么也不报
  - 是什么关掉了它： 数组工厂降级成 `NEWARRAY`，尺寸操作数里带上字面量的个数——引擎正是从那里读数组长度的
- **L9** -- 集合的污点没有到得了从它里面读出的元素
  - 列表元素与字典取值那两种形状什么也不报
  - 是什么关掉了它： 下标读取降级成对容器的 `ARRAYLOAD`，于是容器的污点与写进它的元素的污点都到得了读出来的那个值；集合工厂也把它构造的容器里的元素存进去
- **L10** -- checker 在一个接收者类型未知的调用上中止
  - 那个函数的这项检查被整个跳过，而且没有别的动静
  - 是什么关掉了它： `TacType.classNameOrNull()`——一个 kind 安全的访问器，对不是类的类型回答null——而那三处没检查 kind 就向类型要类名的地方现在用它。动态前端解析不出类型时会把类型留成 UNKNOWN，而那次抛出过去要让整个 checker 为整个函数陪葬
- **L12** -- 数组越界规则在 Scala 的数组访问上不触发
  - 被污染下标那种形状什么也不报
  - 是什么关掉了它： 引擎侧什么也没改：前端把引擎本来就认识的 `ARRAYLOAD` 形状给了它，既有的越界规则就在它上面开火了
- **L22** -- 两个文件里同一种形状的两个闭包互相顶掉了
  - 前一个文件丢掉了它那个 sink 本该报出的发现，而且没有任何东西说明那个文件是干净的，而不是空的
  - 是什么关掉了它： PHP 侧车把被提升的闭包按它所在的模块命名，于是这个名字在工程里唯一：`Translator.lowerClosure` 拼出这个限定名，模块是它的第一部分。TypeScript、ArkTS、Python 与 Go 侧车已经这么做了
- **L20** -- 被程序返回的闭包被降低了，但闭包自己的形参被「创建它的那次调用」判成干净，而闭包体里的 sink 连名字都没有
  - 闭包自己的形参不是污点源，于是污点根本没有开始
  - 是什么关掉了它： Kotlin 前端把闭包自己的形参绑定在闭包被调用的地方，而代表闭包「创建」的那次调用只传闭包捕获的值。引擎把「带一个空接收者槽、且实参少于被调方形参」的调用读成「只绑定前导实参」：没有被绑定的形参没有判决，而没有判决的形参就是源。形参的类型取自 lambda 的期望类型——`session.getExpectedType`——于是闭包体里的调用能解析，sink 也被命名

#### 最后关掉的 —— 精度，以及目录的语言偏斜

三条。目录的偏斜是整个测量里最大的洞——有二十个缺陷家族在每一个非 JVM 语言里都没有被看着——它排在最后，是因为补它要按家族逐个写模式，而不是一次形状上的改动。

- **L13** -- sink 目录是 JVM 形状的
  - 有二十个缺陷家族在七个非 JVM 语言里一个都没有被看着，C# 更是缺了七十个里的二十九个
  - 是什么关掉了它： 十五个家族新增六十三条形状，每一条都是那个语言里真实存在的 API 拼写；另有五个天然单平台的家族被显式声明出来。各语言的家族数从 44 / 45 / 46 / 41 变成 53 / 55 / 54 / 49
- **L14** -- 接收者的类型解析不出来，于是被调方的 owner 退化成「代码所在的类」
  - 调用被归到错的 owner 上，文件被标成降级
  - 是什么关掉了它： PHP 侧车现在能从链式调用、从 `clone`、从不是 `$this` 的对象的属性、以及 `catch` 绑定的变量解析出接收者的类型；一个真实样本上解析不出来的调用从大约一百处降到七处，而解析出来的那部分的 owner 变成了接收者真正的类
- **L15** -- PHP 侧车解析不了一个九百 KB 的文件
  - 那个文件不被分析
  - 是什么关掉了它： 侧车的预处理器现在会跳过注释——它的引号扫描器把 `// the user's rights` 里的撇号当成字符串开头，之后的一切都被改写成了一个作者没写过的文件——而文件仍然解析不了时，解析器会被要求恢复。那个九百 KB 的文件给出 422 个函数，而不是被丢掉

#### 第十八轮关掉的 —— 一个方法自己的事实属于另一个方法

一条。扫描看起来一切健康，发现却不见了：一个无关文件声明了同名同参的方法，引擎把两个当成一条记录，后注册的那份覆盖了前一份。文件的顺序决定了一条发现是否存在。

- **L24** -- 不同类里同名同参的两个方法共用同一份分析
  - 只要无关文件里出现一个同名方法，原本存在的发现就会消失，而扫描不会说明原因
  - 是什么关掉了它： 引擎按「声明它的类 + 签名」这个合并键存放每个函数的状态——IR 本来就在用这个键——于是指向分析求解器的每函数事实、拷贝等价类的划分、分析上下文的查询都是按方法而不是按签名了

#### 在那之后关掉的 —— 编译器读不了的文件

三条，排在后面是因为每一条都得在不同地方找：一条在编译器的相位里，一条在侧车的解析选项里，一条在一个写不进去的 map 里。三条共同的是代价：什么函数都不贡献的文件，和一个空文件看起来一模一样。

- **L17** -- 编译器的类型检查报了错，于是负责降级这个文件的相位在有错时不运行
  - 那个文件一个函数都不贡献，扫描把它报成「未分析」
  - 是什么关掉了它： Scala 的相位覆写了 `isRunnable`，即使编译器报了错也照跑，于是编译不过的文件仍然被降级：错仍然作为问题上报，而能读出来的部分就是文件贡献的东西
- **L18** -- 文件的代码整个待在条件编译区域后面，而工程的预处理符号是未知的，于是那个区域根本没有被编译
  - 那个文件不贡献任何函数，扫描把它报成「未分析」——而且编译器一个错都没报
  - 是什么关掉了它： C# 侧车对什么函数都没贡献的文件，按文件自己的条件编译指令所命名的配置重新分析一次，并把那个假设记成一条 drop，于是分析会说出自己不知道什么
- **L19** -- 前端把属性的注解写进了一个不允许写的 map 里，抛出来的异常把整个文件一起带走了
  - 那个文件不贡献任何函数，扫描把它报成「未分析」
  - 是什么关掉了它： 属性的注解改走构造器，而不是写进一个已经建好的函数；那个决定丢弃文件的地方现在返回已经读到的东西，并把这次丢失记成一条程序作用域的 drop

#### 第十九轮关掉的 —— 一个顶层函数所在的文件丢了

一条。顶层函数的名字不说它由哪个文件声明，于是两个声明同名函数的文件成了一个函数：合并里输掉的那个文件从来没被分析过，而它看起来是干净的。

- **L25** -- 两个文件里带同样限定名的顶层函数是同一个函数，另一个文件的方法体从不被分析
  - 被丢掉的那个函数里的 sink 是一条永远不报的发现，而被丢掉的文件看起来既被分析过又是干净的——扫描连「这个文件没读进来」都不说
  - 是什么关掉了它： IR 里函数的身份多了顶层函数名字的另一半：声明它的作用域，也就是装着它的那个文件。`TacFunction.declaringScope` 带着它，PHP 侧车用文件在工程根下的路径填上它，`TacProgram.mergedKey` 在没有类声明这个函数时读它。合并键是身份唯一被拼写的地方，于是调用图、工作表、指向分析求解器与文件归属全都跟着它走；文件归属也读这个作用域，因为两个文件共用的签名不指名任何文件

#### 第二十轮关掉的 —— 两个擦除签名相同的闭包

一条。闭包的名字说的是它由什么构成，而不是它写在哪里，于是两个擦除签名相同的闭包成了一个函数：合并程序留下一个、丢掉另一个，被丢掉的那个的方法体从来没被分析过——里面的 sink 从来没被点名，而装着它的文件看起来是干净的。

- **L21** -- 一个工程里两个擦除签名相同的 lambda
  - 后一个顶掉了前一个，前一个文件丢掉了它那个 sink 本该报出的发现
  - 是什么关掉了它： 闭包的身份是它的 owner 链，写出来就是：类、方法、以及 lambda 写在哪那个绑定。编译器给闭包起的名字到处重名——它把 lambda 提升进去的合成类按绑定的局部变量命名（`_$action`），承载方法体的方法叫 `$anonfun`——于是合并键（owner + 签名）对两个同形状的闭包逐字节相同，合并只留了一个。Scala 前端用闭包的 SYMBOL 算出这个身份，而调用处拿的是同一个 symbol，于是定义处与调用处用同一个名字称呼这个闭包，不会各说各的

#### 第二十一轮关掉的 —— 编译器解析不了的调用

一条。调用的 owner 来自编译器解析出来的 symbol，而实参没有类型的调用没有重载可选——于是它完全没有 owner，匹配不上任何 sink 家族，闭包里的sink 从来没被点名：装着它的文件看起来是干净的。

- **L23** -- 绑到局部变量上的 lambda 没有自己的形参类型
  - 形参类型是未知的，于是取它的调用解析不了，闭包体里的 sink 连名字都没有，那个回调什么也不报
  - 是什么关掉了它： 编译器解析不了的调用改按「接收者的类型」命名：接收者是调用发生在哪个东西上，它的类型是源码声明的。类型从「承载接收者那个值」的表达式上读——限定表达式的 selector——因为 Analysis API 给得出 selector 的类型，却给不出整条限定表达式的类型。`KotlinTacTranslator.ownerOfCall` 先问解析出来的 symbol 的 owner，再退回接收者的类型，于是能解析的调用仍然由「声明方法的类」命名，只有解析不了的调用才由「调用发生在哪个类上」命名

#### 第二十三轮关掉的 —— 接收者只是持有的模块

一条。调用的 owner 来自接收者，而解析它的链上每一步都要一个类——而变量没有类。于是持有模块的局部变量完全没有 owner，而没有owner 的调用称呼每个模块里所有同名的方法：里面的 sink 从来没被认领，装着它的文件看起来是干净的。

- **L28** -- 持有**模块**的**局部变量**在调用处丢掉了模块的名字，于是调用没有 owner，匹配不上任何规则目录条目
  - 这种调用里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： lowering TypeScript 与 ArkTS 的两个侧车——`plumb-frontend/ts-sidecar/src/translator.mjs` 与 `plumb-frontend/arkts-sidecar/src/translator.mjs`——各自在 owner 链上多一步 `moduleAliasOwnerOf`，问的是调用的**接收者**：它问编译器这个名字指的是哪条声明，再通过 `moduleBindingOfExpression` 从那条声明的初值上读出模块。两个侧车跑在两个不同的编译器上，而它们给出的声明形状不同，所以这一步在有句柄时解析句柄、没有时直接用节点。实测：六变体的 JavaScript 探针 SAME 3 / CHANGED 3，六变体的 ArkTS 探针 SAME 2 / CHANGED 4，而每个变动的变体都是从前静默的形状

#### 第二十四轮关掉的 —— 模块发布的函数

一条。模块发布的函数——写进导出袋里的那个——被当**值** lowering，而值分支说「函数当值用没有 TAC lowering」：方法体没了，于是里面的 sink 从来没被点名，装着它的文件看起来是干净的。

- **L29** -- 模块**发布**的函数没有 TAC lowering，于是它的方法体从来没有被分析
  - 发布出去的函数里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： lowering TypeScript 的侧车——`plumb-frontend/ts-sidecar/src/translator.mjs`——在 `liftPropertyAssignedFunction` 里多一个提升，问的是赋值的**接收者**：`publishedFunctionName` 认出模块的导出袋——`exports`、`module.exports` 与 `module.exports = ...`——并给出这个函数被发布时用的名字。被提升的函数随后由模块级声明用的同一个 `functionSignature` 拼出，owner 是**模块**，于是它拼法与模块拼自己的函数一样。ArkTS 侧车没有动：它要提升的那个形状在那套模块系统里不存在。实测：九变体的 JavaScript 探针 SAME 4 / CHANGED 5，而每个变动的变体都是从前静默的形状

#### 第二十二轮关掉的 —— 前端扔掉的方法体

一条。ES6 之前写法的那种方法——赋在 prototype 上——根本没有 lowering：赋值把右侧当值 lowering，值那条分支写着「函数作为值没有 TAC 降级」，于是方法体没了。函数字面量的其余每一种形状都有自己的提升，唯独这一种没有，于是用那种写法写的文件里没有任何一个方法被分析过，而读数对此什么也没说。

- **L27** -- 赋在 PROTOTYPE 上的方法根本没有 TAC 降级，于是它的方法体从不被分析
  - 方法体里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——扫描连「有一个方法体被丢掉了」都不说
  - 是什么关掉了它： lowering TypeScript 与 ArkTS 的两个侧车——`plumb-frontend/ts-sidecar/src/translator.mjs` 与 `plumb-frontend/arkts-sidecar/src/translator.mjs`——各自得到一个自己的提升 `liftPropertyAssignedFunction`，由 `lowerAssignment` 在把右侧当值 lowering 之前调用。owner 由 `prototypeOwnerName` 读，它只认 `Foo.prototype` 这一种写法；签名由类成员用的同一个 `functionSignature` 拼出——并且把属性名**显式**传进去，因为函数表达式自己没有名字，否则签名会被拼成 `<anonymous>`，调用处永远对不上。这两个文件不是同一个文件：ArkTS 侧车是自己的 fork，它的 helper 走编译器命名空间，它的 `beginFunction` 还多带一个参数

#### 第二十五轮关掉的 —— 构建器的每个名字

一条。Python 把路径构建器放在 `posixpath` 与 `ntpath` 里，而 `os.path` 就是其中之一，于是规则目录以三个拼法中的一个写下了一个构建器。以模块自己的名字导入它的程序调用构建器时用的名字没有规则能认领，sink 是静默的。

- **L30** -- 路径构建器只以 Python 叫它的三个名字之一被写进规则目录
  - 程序拼出来的路径里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——按 Python 叫它的每个名字写下路径构建器：`file-path.sinks` 这一族在已有的 `os.path.join` 旁边多了 `^(?:posixpath|ntpath)\.join\b(/\d+)?`，位置与构建器无论从哪里被调用时都有的那几个相同。引擎本身没有改动：前端已经把模块与被导入的名字解析成被调方 `posixpath.join`，于是调用以程序给它的名字到达了规则目录

#### 第二十六轮关掉的 —— 路径构建器，被命名

一条。规则目录写下了那些**打开**文件的调用——Node 的 `fs` 一族——却没有任何**拼**路径的东西。污点本来就穿过构建器流过去；构建器本身不是 sink，于是拼好路径再交出去的程序无报可报。

- **L31** -- 路径构建器根本没有被命名
  - 程序拼出来的路径里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——写下 Node 的路径构建器：`file-path.sinks` 这一族在已有的 `fs` 调用旁边多了构建器的**一条**条目。这一条按引擎能叫出的每个名字认领构建器——`node:path.join`、`path.join`、`node:path/posix.join`、`node:path/win32.join`——也就是先是模块，然后可选地是斜杠后的平台那一半，最后是 `join`；位置与构建器无论从哪里被调用时都有的那几个相同。引擎本身没有改动：TypeScript 侧车已经把导入解析成模块与导出，于是调用以程序给它的名字到达了规则目录

#### 第二十七轮关掉的 —— 模块对象，被命名

一条。前端用五步解析一个调用的 owner，而给模块的导出命名的那一步问的是标识符——具名 import 绑定的正是标识符。模块对象也是标识符，于是经由它的属性做的调用根本没有 owner，于是没有规则能认领它。

- **L32** -- 模块的导出，经由模块对象拿到的，丢了规则目录知道的那个名字
  - 模块对象够到的那个调用里的 sink 是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： TypeScript 侧车——`plumb-frontend/ts-sidecar/src/translator.mjs`——与它的 ArkTS 分叉——`plumb-frontend/arkts-sidecar/src/translator.mjs`——去问那个**是模块的属性**的接收者的模块绑定：owner 就是模块与它点名的那个导出，**正是**具名 import 同一个导出时的 owner。这一步放在**类之后**，因为模块的属性也可能是一个类（`buffer.Buffer.from(...)` 是类 `Buffer`）。别的什么都没变：规则目录早就叫出了这些调用——`node:path/posix.join` 与 `node:fs/promises.readFile` 都在里面——而前端是唯一让它们到不了那些名字的东西

#### 第二十八轮关掉的 —— 给路径命名的那些 fs 调用

一条。规则目录叫出了那些**打开**文件的 fs 调用，却没有叫出那些**给路径命名**的——目录列举、元数据、链接读取、拷贝。前端一直把那些调用叫对了，于是键是对的，而目录里没有匹配它们的条目。

- **L33** -- 那些**给路径命名**的 fs 调用不在规则目录里
  - 程序没有自己选的那条路径，交给一个**给路径命名**而不是**打开文件**的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的 TypeScript、JavaScript、ArkTS 块里，叫出了那些**给路径命名**的 fs 调用：目录列举、元数据调用、链接读取、句柄、删除，以及拷贝与移动——最后两个在它们的**两个**位置上，因为拷贝读一条路径、写另一条。别的什么都没变：前端早就叫出了这些调用，而它给出的键——`node:fs.readdir/2`、`node:fs/promises.readdir/1`——正是新条目匹配的那些

#### 第二十九轮关掉的 —— path 模块的其余操作

一条。规则目录叫出了 path 模块的构建器——`path.join`——却没有叫出其余那些接收路径、又给出路径的操作：另一个构建器、规范化、目录构建器。程序路径里的 `..` 在它们里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。

- **L34** -- path 模块其余那些**携带路径**的操作不在规则目录里
  - 程序没有自己选的那条路径，经由 path 模块的其余操作携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的 TypeScript、JavaScript、ArkTS 块里，叫出了 path 模块其余那些携带路径的操作：另一个构建器就放在目录早就叫出的那个旁边——位置相同，因为是同一种形状——而规范化与目录构建器按它们接收路径的那个位置被写进去。那些**不交出路径**的操作——`basename`、`extname`、`parse`——以及那个由两条路径**算**出一条新路径的——`relative`——是特意留在外面的

#### 第三十轮关掉的 —— Python 的目录读取

一条。规则目录叫出了 Python 那些删文件、拷文件的调用、它的路径构建器、它打开文件的调用——却没有叫出它的目录读取。Go 的 `os.ReadDir` 在目录里，Node 的 `fs.readdir` 也在目录里，于是 Python 成了那个异类：在程序没有自己选的路径上列举目录的程序，没有规则能认领它。

- **L35** -- Python 的 os 模块那些**目录读取**不在规则目录里
  - 程序没有自己选的那条路径，交给一个**读取它底下的目录**的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的 Python 块里，叫出了 Python 的 os 模块那些目录读取：`os.listdir`、`os.scandir`、`os.walk`是同一条条目，因为它们是同一种形状——路径是它们每一个的第一个参数——而这条条目认领的正是那个位置

#### 第三十一轮关掉的 —— Go 的路径操作

一条。规则目录叫出了 Python 的 `os.path.join` 与 Node 的 `path.join`——却没有叫出 Go 自己的那两个路径模块，除了那两个问文件系统的条目。程序路径里的 `..` 在 Go 的构建器、规范化、绝对化、目录构建器里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。

- **L36** -- Go 那两个路径模块的路径操作不在规则目录里
  - 程序没有自己选的那条路径，经由 Go 自己的路径模块携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的 Go 块里，叫出了 Go 那两个路径模块的路径操作：构建器用「全部实参」那个哨兵被写下，因为构建器的部件在一个变参参数里，而每一个部件都是一个路径部件；规范化、绝对化、目录构建器与读符号链接的那一个按它们接收路径的那个位置被写下——两个模块都写，因为键里是导入路径，`path.Join` 与 `path/filepath.Join` 是两个不同的调用

#### 第三十二轮关掉的 —— Python 路径模块的其余操作

一条。规则目录叫出了路径模块的构建器——`os.path.join`——却没有叫出该模块其余那些把路径携带进路径的操作：规范化、绝对化、目录构建器与符号链接解析器。程序路径里的 `..` 在这四个操作里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。

- **L37** -- Python 路径模块的其余操作不在规则目录里
  - 程序没有自己选的那条路径，经由路径模块的其余操作携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的 Python 块里，叫出了路径模块其余那些携带路径的操作：规范化、绝对化、目录构建器与符号链接解析器，按引擎能叫出的每个名字——`os.path`、`posixpath` 与 `ntpath`，因为 `os.path` 在 POSIX 上就是 `posixpath`、在 Windows 上就是 `ntpath`——而路径是它们每一个的第一个参数，所以条目认领的正是那一个位置

#### 第三十三轮关掉的 —— PHP 的路径函数

一条。规则目录叫出了那些把路径交给文件系统的调用——却没有叫出那些由路径派生路径的：目录构建器与符号链接解析器。程序路径里的 `..` 在这两个函数里都活了下来，于是程序最终拿到的那条路径仍然是程序没有自己选的那条。

- **L38** -- 那些由路径**派生**路径的路径函数不在规则目录里
  - 程序没有自己选的那条路径，经由程序调用的一个路径函数携带下去，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的 PHP 块里，叫出了那些由路径派生路径的路径函数：目录构建器与符号链接解析器，按引擎能叫出的那个全局拼写——那个开头的反斜杠是 PHP 对全局命名空间自己的拼法——而路径是它们每一个的第一个参数，所以条目认领的正是那一个位置

#### 第三十四轮关掉的 —— PHP 的目录读

一条。规则目录叫出了其他语言的目录读——Python 的 `os.listdir`、Go 的 `os.ReadDir`、Node 的 `fs.readdir`——却没有叫出 PHP 自己的：列目录、打开目录、接受模式，以及迭代器那几个类。程序没有自己选的那条路径上的目录读，与同一条路径上的文件读是同一个缺陷。

- **L39** -- PHP 的**目录读**不在规则目录里
  - 程序没有自己选的那个目录，在一条用户能控制的路径上被读，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——在 `file-path.sinks` 这一族的 PHP 块里，叫出了 PHP 的目录读：列目录、打开目录与接受模式，按引擎能叫出的那个全局拼写——那个开头的反斜杠是 PHP 对全局命名空间自己的拼法——以及迭代器那几个类，按它们构造器的拼法。两条条目，因为有两种形状：一种形状，一个名字。路径是它们每一个的第一个参数

#### 第三十五轮关掉的 —— 问文件系统关于那条路径的调用

一条，三个语言。规则目录叫出了那些打开文件的调用与那些列目录的调用，却没有叫出那些问文件系统关于一条路径的调用——stat、链接读、大小、时间戳、属性、属主——在 Java、Python 与 PHP 里。PHP 自己的那个交回文件各行的读也没有被叫出来，而它的同胞`file_get_contents` 被叫出来了。

- **L40** -- 那些**问文件系统**那条路径的调用不在规则目录里
  - 程序没有自己选的那条路径，被交给一个问文件系统那条路径上有什么的调用，是一条永远不报的发现，而那个文件看起来是干净的——读数对此什么也没说
  - 是什么关掉了它： 规则目录——`plumb-dfa/src/main/resources/sink-families.yaml`——为 Java、Python 与 PHP 叫出了那些问文件系统关于一条路径的调用：stat、链接的 stat、链接读、大小、时间戳、属性、属主与权限。Java 的条目在这一族自己的模式列表里，每个方法一条，因为匹配器把全限定的写法放松到那个类的简单名——`Files.size/1`——而放松需要方法名正好跟在类段后面。Python 与 PHP 的条目在各自语言的块里，按引擎能叫出的每个名字：Python 是 `os.path`、`posixpath` 与 `ntpath`，PHP 是带那个开头反斜杠的全局拼写。路径是它们每一个的第一个参数

### 这份清单不声称什么

它不声称关掉一条缺口很便宜。「代价」那一栏说的是丢掉了什么，不是修复花了多少工夫：这里的修法从一个安全访问器方法到前端里新加的一个暂存步骤都有。它也不对那些没有被重新测量的语言作任何声称：矩阵是一次测量，缺口也可能出现在一行看着干净的语言里。引擎层的缺口（G1 到 G13）这里不重复，它们在[`ENGINE-GAP-ANALYSIS.md`](../../tech/ENGINE-GAP-ANALYSIS.md)，引擎自身的工作清单在那里。

## 怎么复现

语料与测量台在 `docs/language-coverage/`：`cases/<语言>/` 放三十九个用例和声明每个用例期望哪条规则的清单，`scripts/bench.py` 跑扫描并打印矩阵，`scripts/make_coverage_doc.py` 从实测数据写出本文与中文版，`scripts/make_cve_manifest.py` 写出真实样本的清单。清单里的 CWE 与摘要来自 OSV 的原始记录；修复提交来自上游仓库自己的历史，是携带该文件修复的那次提交。
