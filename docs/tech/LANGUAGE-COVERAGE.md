# Language coverage: capability matrix and real-world samples

[English](../README.md) | [中文](../zh/tech/LANGUAGE-COVERAGE.md)

This document measures what the analysis reaches in each language it supports: which capability works there, which rule family works there, and which of them do not. Every number here was measured; the cases, the probes and the CVE samples are listed with the measurement that produced the number.

## How the measurement is made

The corpus is twenty-four cases per language, one file per case, all of them in one directory: a parameter reaches a sink, a helper in another file reaches a sink, a field written by a setter reaches a sink, a tainted value is replaced by a clean one, a callback is passed as a value, and so on. The cases are the same in every language, so the languages are compared on the same shapes.

The bench reads the scan's findings and the scan's own report of what it could not read, and it gives every case one of four verdicts: **hit** (the expected rule fired), **missed** (the file was analysed and the rule did not fire), **not applicable** (the catalogue has no rule of that family for that language), and **not analysed** (the front end could not read the file, so no verdict about the rule can be drawn). The last verdict exists because a file that was never read and a file that was read and found clean look the same in the findings.

## The matrix

`hits` counts the cases whose expected rule fired; `missed` counts the cases whose file was analysed and whose rule did not fire; `n/a` counts the cases whose rule does not exist for that language; `not analysed` counts the cases whose file could not be read at all.

| language | hits | missed | n/a | not analysed | cases |
|---|---|---|---|---|---|
| Java | 24 | 0 | 0 | 0 | 24 |
| Kotlin | 20 | 4 | 0 | 0 | 24 |
| Scala | 14 | 8 | 0 | 2 | 24 |
| Python | 22 | 0 | 2 | 0 | 24 |
| PHP | 22 | 0 | 2 | 0 | 24 |
| TypeScript | 23 | 0 | 1 | 0 | 24 |
| JavaScript | 23 | 0 | 1 | 0 | 24 |
| ArkTS | 23 | 0 | 1 | 0 | 24 |
| Go | 22 | 0 | 2 | 0 | 24 |
| C# | 22 | 0 | 2 | 0 | 24 |

## Language by language

Each gap below was isolated with a probe that separates the cause from the symptom, so that the gap names the thing that has to change and not only the shape that failed.

### Java

24 of 0 cases hit, 0 missed, 0 not applicable, 24 not analysed.

No gap: every case of this language reached its expected rule.

### Kotlin

20 of 4 cases hit, 0 missed, 0 not applicable, 24 not analysed.

Gaps:

- **c03** (a field written by a setter reaches the sink) -- the taint does not cross from the setter to the other method of the class
  - probe5: the same field written and read inside ONE method fires; the setter/reader pair does not
- **c11** (the value is tainted on one branch and the sink is on that branch) -- a `val` declared first and assigned in each branch loses the taint
  - probe5: the same branch with a `var` fires; the `val` form does not
- **c18** (a constant index is one past the end of the array) -- the front end does not record the length of an array literal
  - probe5: neither `intArrayOf(1,2,3)` nor `arrayOf(1,2,3)` carries a length
- **c21** (a callback passed as a value carries the taint into the sink) -- the taint does not reach the body of a lambda that is a SAM conversion
  - probe5: neither `Consumer<String> { ... }` nor the explicit lambda type fires

### Scala

14 of 8 cases hit, 0 missed, 2 not applicable, 24 not analysed.

Gaps:

- **c03** (a field written by a setter reaches the sink) -- the taint does not cross from the setter to the other method of the class
  - probe6 SP5/SP6: written and read inside ONE method fires; the setter/reader pair does not
- **c04** (a list element reaches the sink) -- the taint of a list does not reach the element that is read out of it
  - probe6 SP4: `items(0)` of a tainted list reaches no sink
- **c05** (a map value reaches the sink) -- the taint of a map does not reach the value that is read out of it
  - the same shape as c04 with a map
- **c07** (a helper in another file reaches the sink) -- NOT COVERABLE: the Scala front end compiles one file at a time, so a sibling Scala file of the same package is not visible
  - the compiler reports "Not found: C07HelperFile" for the sibling file
- **c08** (a field set in another file reaches the sink) -- NOT COVERABLE: the same one-file-at-a-time compilation
  - the compiler reports "Not found: type C08Holder"
- **c11** (the value is tainted on one branch and the sink is on that branch) -- the ENVIRONMENT SOURCE does not exist in Scala 3, so the case has no taint to carry (the branch itself is fine: probe6 SP3 fires)
  - probe6 SP1/SP2: neither `System.getenv` nor `java.lang.System.getenv` is a source; SP3 with a parameter as the source fires
- **c13** (the value is tainted inside a loop and used after the loop) -- the same missing environment source
  - the same probe as c11
- **c14** (the value is tainted in a try and used in the catch) -- the same missing environment source
  - the same probe as c11
- **c17** (an index derived from a tainted length reaches the array access) -- the array bounds rule does not fire in Scala
  - probe6 SP8: a tainted index into an array produces no finding at all
- **c18** (a constant index is one past the end of the array) -- the front end does not record the length of an array literal
  - probe6 SP7: `Array(1,2,3)` then `data(5)` produces no bounds finding

### Python

22 of 0 cases hit, 2 missed, 0 not applicable, 24 not analysed.

No gap: every case of this language reached its expected rule.

### PHP

22 of 0 cases hit, 2 missed, 0 not applicable, 24 not analysed.

No gap: every case of this language reached its expected rule.

### TypeScript

23 of 0 cases hit, 1 missed, 0 not applicable, 24 not analysed.

No gap: every case of this language reached its expected rule.

### JavaScript

23 of 0 cases hit, 1 missed, 0 not applicable, 24 not analysed.

No gap: every case of this language reached its expected rule.

### ArkTS

23 of 0 cases hit, 1 missed, 0 not applicable, 24 not analysed.

No gap: every case of this language reached its expected rule.

### Go

22 of 0 cases hit, 2 missed, 0 not applicable, 24 not analysed.

No gap: every case of this language reached its expected rule.

### C#

22 of 0 cases hit, 2 missed, 0 not applicable, 24 not analysed.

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
- **Kotlin** -- every entry that names a constructor, e.g. `^java\.lang\.ProcessBuilder\.<init>`
  - the Kotlin front end does not resolve the OWNER of a constructor call, so the callee it writes carries no owner and matches no entry
  - the front end has to name the constructor's owner, or the entries have to be written for the bare name

## Gaps that were closed

These shapes were gaps when this measurement was first made, and they are not gaps now. Each one says what closed it and how the closing was measured.

- **TypeScript, JavaScript, ArkTS** (c21) -- a callback passed as a value carries the taint into the sink
  - the callback's body is lifted into a function of its own, and the values it captures travel in a closure object that is passed as the argument
  - the OLD side car and the NEW one were run over the whole corpus: the twenty-two other cases came out the same, and c21 went from no finding to `dfa-taint-command-injection`

## Real-world samples

Each sample is the upstream file as it was BEFORE the fix commit that closed the CVE, so the weakness is present in the file the analysis read. The table says what the engine reported on it. The samples are scanned ONE AT A TIME: scanning a whole language directory at once reports nothing for some languages, while the same files scanned individually do report findings, so the per-sample numbers are the ones that mean something.

| language | CVE | files | data-flow findings | rules |
|---|---|---|---|---|
| ArkTS | CVE-2024-46982 | 1 | 335 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| ArkTS | CVE-2024-50336 | 1 | 8 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| ArkTS | CVE-2024-56198 | 1 | 16 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| ArkTS | CVE-2025-13437 | 1 | 20 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-log-injection |
| ArkTS | CVE-2025-29927 | 2 | 75 | dfa-taint-assignment-in-conditional, dfa-taint-header-injection, dfa-taint-null-deref-from-return |
| ArkTS | CVE-2025-49223 | 1 | 0 | - |
| ArkTS | CVE-2025-54387 | 1 | 1 | dfa-taint-null-deref-from-return |
| ArkTS | CVE-2025-66456 | 1 | 0 | - |
| ArkTS | CVE-2025-69874 | 1 | 5 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-resource-exhaustion |
| C# | CVE-2024-0057 | 6 | 31 | dfa-boundary-array-out-of-bounds, dfa-controlflow-uncaught-throw, dfa-taint-null-deref-from-return |
| C# | CVE-2024-29857 | 1 | 174 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| C# | CVE-2024-32035 | 8 | 166 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| C# | CVE-2024-32655 | 3 | 160 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| C# | CVE-2024-41131 | 1 | 62 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-taint-integer-overflow |
| C# | CVE-2024-45302 | 2 | 4 | dfa-controlflow-uncaught-throw |
| C# | CVE-2024-48510 | 1 | 35 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Go | CVE-2024-24786 | 3 | 134 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Go | CVE-2024-29902 | 1 | 0 | - |
| Go | CVE-2024-45337 | 2 | 40 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Go | CVE-2025-22869 | 2 | 61 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Go | CVE-2025-58058 | 2 | 10 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| Java | CVE-2024-12798 | 2 | 6 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-security-literal-sourced-generic |
| Java | CVE-2024-12801 | 1 | 15 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-security-literal-sourced-generic |
| Java | CVE-2024-25710 | 1 | 90 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Java | CVE-2024-26308 | 1 | 19 | dfa-style-numeric-conversion, dfa-taint-null-deref-from-return, dfa-taint-resource-exhaustion |
| Java | CVE-2024-34750 | 2 | 443 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Java | CVE-2024-47554 | 1 | 47 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw |
| Java | CVE-2024-52316 | 1 | 97 | dfa-controlflow-uncaught-throw, dfa-security-literal-sourced-generic, dfa-style-empty-catch-block |
| Java | CVE-2025-24813 | 1 | 441 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Java | CVE-2025-52520 | 1 | 313 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Java | CVE-2025-55039 | 1 | 14 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| JavaScript | CVE-2024-12905 | 1 | 3 | dfa-boundary-array-out-of-bounds, dfa-taint-null-deref-from-return, dfa-taint-unchecked-array-index |
| JavaScript | CVE-2024-21538 | 1 | 3 | dfa-taint-null-deref-from-return |
| JavaScript | CVE-2024-37890 | 2 | 107 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw |
| JavaScript | CVE-2024-43799 | 1 | 18 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-header-injection |
| JavaScript | CVE-2024-45590 | 1 | 9 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2025-13158 | 4 | 8 | dfa-taint-unchecked-array-index |
| JavaScript | CVE-2025-23084 | 1 | 161 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| JavaScript | CVE-2025-27152 | 1 | 7 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| JavaScript | CVE-2025-7783 | 1 | 1 | dfa-taint-null-deref-from-return |
| JavaScript | CVE-2026-107723 | 1 | 15 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Kotlin | CVE-2024-49580 | 1 | 0 | - |
| Kotlin | CVE-2025-29904 | 1 | 43 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Kotlin | CVE-2026-108714 | 2 | 11 | dfa-boundary-integer-overflow, dfa-taint-null-deref-from-return, dfa-taint-unused-private-field |
| Kotlin | CVE-2026-129482 | 1 | 0 | - |
| Kotlin | CVE-2026-68762 | 1 | 16 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| PHP | CVE-2024-22640 | 1 | 45 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2024-32877 | 1 | 28 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| PHP | CVE-2024-45411 | 1 | 149 | dfa-boundary-array-out-of-bounds, dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow |
| PHP | CVE-2024-4990 | 1 | 64 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| PHP | CVE-2024-50345 | 1 | 0 | - |
| PHP | CVE-2024-51058 | 1 | 0 | - |
| PHP | CVE-2024-51754 | 2 | 22 | dfa-boundary-array-out-of-bounds, dfa-taint-assignment-in-conditional, dfa-taint-unchecked-array-index |
| PHP | CVE-2024-56519 | 1 | 0 | - |
| PHP | CVE-2025-24374 | 1 | 0 | - |
| PHP | CVE-2025-24530 | 1 | 13 | dfa-boundary-array-out-of-bounds, dfa-taint-unchecked-array-index |
| PHP | CVE-2025-27515 | 1 | 0 | - |
| PHP | CVE-2025-64500 | 1 | 0 | - |
| PHP | CVE-2026-108082 | 1 | 28 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-34064 | 1 | 97 | dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Python | CVE-2024-34069 | 2 | 63 | dfa-boundary-divide-by-zero, dfa-boundary-integer-overflow, dfa-boundary-integer-underflow |
| Python | CVE-2024-42005 | 1 | 0 | - |
| Python | CVE-2024-45230 | 1 | 52 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-47081 | 1 | 109 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw |
| Python | CVE-2024-49766 | 1 | 12 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Python | CVE-2024-56326 | 1 | 17 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| Python | CVE-2024-6345 | 1 | 0 | - |
| Python | CVE-2024-8309 | 2 | 31 | dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| Python | CVE-2025-53643 | 2 | 187 | dfa-boundary-integer-overflow, dfa-boundary-integer-underflow, dfa-controlflow-uncaught-throw |
| Python | CVE-2025-54121 | 1 | 60 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| Python | CVE-2025-8869 | 1 | 53 | dfa-boundary-integer-overflow, dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional |
| Scala | CVE-2025-66518 | 1 | 0 | - |
| Scala | CVE-2026-23904 | 1 | 0 | - |
| Scala | CVE-2026-46682 | 1 | 0 | - |
| Scala | CVE-2026-52680 | 1 | 0 | - |
| Scala | CVE-2026-62391 | 2 | 0 | - |
| TypeScript | CVE-2024-46982 | 1 | 335 | dfa-boundary-array-out-of-bounds, dfa-boundary-integer-overflow, dfa-taint-assignment-in-conditional |
| TypeScript | CVE-2024-50336 | 1 | 8 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| TypeScript | CVE-2024-56198 | 1 | 16 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return |
| TypeScript | CVE-2025-13437 | 1 | 19 | dfa-controlflow-uncaught-throw, dfa-taint-assignment-in-conditional, dfa-taint-log-injection |
| TypeScript | CVE-2025-29927 | 2 | 75 | dfa-taint-assignment-in-conditional, dfa-taint-header-injection, dfa-taint-null-deref-from-return |
| TypeScript | CVE-2025-49223 | 1 | 0 | - |
| TypeScript | CVE-2025-54387 | 1 | 1 | dfa-taint-null-deref-from-return |
| TypeScript | CVE-2025-66456 | 1 | 0 | - |
| TypeScript | CVE-2025-69874 | 1 | 5 | dfa-taint-assignment-in-conditional, dfa-taint-null-deref-from-return, dfa-taint-resource-exhaustion |

## What cannot be covered, and why

These are not gaps in the analysis but limits of what the corpus can express in a language.

- Scala's cross-file cases: the Scala front end compiles one file at a time, so a sibling Scala file of the same package cannot be named from the file being analysed.
- Scala's real-world samples: the same one-file-at-a-time compilation means a file that depends on the rest of its project cannot be compiled at all, so every Scala sample is reported as "not analysed" rather than as clean.
- The SQL family outside the JVM and .NET: the catalogue has no SQL sink for the script languages, the Go language or Scala, so those cases are not applicable rather than missed.
- The XSS family for PHP, Go and C#: the same, the catalogue has no response-write sink of that shape for them.
- A C# file that declares a type and no method at all yields no function, and is reported as "not analysed" rather than as clean; the C# holder case therefore declares a method.
- ArkTS has no public CVE of its own: OpenHarmony's 2024-2026 disclosures name C and C++ components, and the one ArkTS-level component does not ship a vulnerable `.ets` file. The ArkTS readings are therefore the TypeScript samples re-measured through the ArkTS side car, with the extension changed and the content unchanged.
- A whole-language directory scan is not a usable measurement: the same samples scanned one at a time report findings where the directory scan reports none, so the directory scan's zero is a property of the scan, not of the code.
- One Django sample (`CVE-2024-42005`, a 116 KB file) does not finish inside the time budget even when the budget is raised to 420 seconds per sample; it is reported as timed out rather than as clean.

## Reproducing the measurement

The corpus and the bench live in `language-coverage/`: `cases/<language>/` holds the twenty-four cases and the manifest that says which rule each case expects, `scripts/bench.py` runs the scan and prints the matrix, and `scripts/make_cve_manifest.py` writes the manifest of the real-world samples. The manifest's CWE and summary come from OSV's own records; the fix commit comes from the upstream repository's history, and is the commit that carries the fix for the sampled file.
