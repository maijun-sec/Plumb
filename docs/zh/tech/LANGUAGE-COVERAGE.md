# 语言覆盖度：能力矩阵与真实样本

[English](../../tech/LANGUAGE-COVERAGE.md) | [中文](../README.md)

本文测量分析在各个受支持语言里能走到哪一步：哪种能力在那里成立、哪条规则家族在那里成立、哪些不成立。这里每一个数字都是实测的；用例、探针与 CVE 样本都随数字一起列出。

## 怎么量的

语料是每语言二十四个用例，每例一个文件，全放在同一个目录：形参到达 sink、另一个文件里的辅助函数到达 sink、setter 写的字段到达 sink、被污染的值被干净值覆盖、回调当值用，等等。二十四个用例在各语言里形状相同，所以语言之间是在同一批形状上比较的。

测量台同时读扫描的发现和扫描自己报告的「哪些文件没读进去」，给每个用例四个判定之一：**命中**（期望的规则报了）、**漏报**（文件分析了但规则没报）、**不适用**（目录里该语言没有这条规则的家族）、**没分析**（前端读不了这个文件，所以关于规则得不出任何判定）。最后这个判定是必要的：没读过的文件和读了但干净的文件，在发现列表里长得一模一样。

## 矩阵

`命中` 是期望规则报出来的用例数；`漏报` 是文件分析了但规则没报的用例数；`不适用` 是该语言没有这条规则的用例数；`没分析` 是文件根本读不进去的用例数。

| 语言 | 命中 | 漏报 | 不适用 | 没分析 | 用例数 |
|---|---|---|---|---|---|
| Java | 24 | 0 | 0 | 0 | 24 |
| Kotlin | 20 | 4 | 0 | 0 | 24 |
| Scala | 14 | 8 | 0 | 2 | 24 |
| Python | 22 | 0 | 2 | 0 | 24 |
| PHP | 22 | 0 | 2 | 0 | 24 |
| TypeScript | 22 | 1 | 1 | 0 | 24 |
| JavaScript | 22 | 1 | 1 | 0 | 24 |
| ArkTS | 22 | 1 | 1 | 0 | 24 |
| Go | 22 | 0 | 2 | 0 | 24 |
| C# | 22 | 0 | 2 | 0 | 24 |

## 逐语言

下面每一条缺口都用一个探针把「原因」和「现象」分开了，所以每条缺口写的是**要改什么**，而不只是**哪种形状失败了**。

### Java

24/0 例命中，0 例漏报，0 例不适用，24 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### Kotlin

20/4 例命中，0 例漏报，0 例不适用，24 例没分析。

缺口：

- **c03** (a field written by a setter reaches the sink) -- the taint does not cross from the setter to the other method of the class
  - probe5: the same field written and read inside ONE method fires; the setter/reader pair does not
- **c11** (the value is tainted on one branch and the sink is on that branch) -- a `val` declared first and assigned in each branch loses the taint
  - probe5: the same branch with a `var` fires; the `val` form does not
- **c18** (a constant index is one past the end of the array) -- the front end does not record the length of an array literal
  - probe5: neither `intArrayOf(1,2,3)` nor `arrayOf(1,2,3)` carries a length
- **c21** (a callback passed as a value carries the taint into the sink) -- the taint does not reach the body of a lambda that is a SAM conversion
  - probe5: neither `Consumer<String> { ... }` nor the explicit lambda type fires

### Scala

14/8 例命中，0 例漏报，2 例不适用，24 例没分析。

缺口：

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

22/0 例命中，2 例漏报，0 例不适用，24 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### PHP

22/0 例命中，2 例漏报，0 例不适用，24 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### TypeScript

22/1 例命中，1 例漏报，0 例不适用，24 例没分析。

缺口：

- **c21** (a callback passed as a value carries the taint into the sink) -- the callback's body is not in the analysis: a function passed as a value is not lowered into the program
  - the same shape is a gap in the JavaScript, the TypeScript and the ArkTS side cars alike

### JavaScript

22/1 例命中，1 例漏报，0 例不适用，24 例没分析。

缺口：

- **c21** (a callback passed as a value carries the taint into the sink) -- the same missing callback body
  - the same measurement as the TypeScript side car

### ArkTS

22/1 例命中，1 例漏报，0 例不适用，24 例没分析。

缺口：

- **c21** (a callback passed as a value carries the taint into the sink) -- the same missing callback body
  - the same measurement as the TypeScript side car

### Go

22/0 例命中，2 例漏报，0 例不适用，24 例没分析。

无缺口：这个语言的每个用例都达到了期望的规则。

### C#

22/0 例命中，2 例漏报，0 例不适用，24 例没分析。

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
- **Kotlin** -- every entry that names a constructor, e.g. `^java\.lang\.ProcessBuilder\.<init>`
  - the Kotlin front end does not resolve the OWNER of a constructor call, so the callee it writes carries no owner and matches no entry
  - the front end has to name the constructor's owner, or the entries have to be written for the bare name

## 真实样本

每个样本都是上游文件在修复该 CVE 的提交**之前**的样子，所以弱点就在分析读的那个文件里。表格写的是引擎在它上面说了什么。样本是**一个一个扫**的：整个语言目录一次性扫，某些语言一条发现都读不出来，而同样的文件逐个扫就有发现——所以只有逐样本的读数是有意义的。

| 语言 | CVE | 文件数 | 数据流发现 | 规则 |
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

## 覆盖不了的部分，以及原因

这些不是分析的缺口，而是语料在某语言里表达不出来的限制。

- Scala 的跨文件用例：Scala 前端一次只编译一个文件，所以同包的兄弟 Scala 文件在分析的那个文件里点不到名。
- Scala 的真实样本：同样因为一次只编译一个文件，依赖整个工程的文件根本编译不了，于是每个 Scala 样本都被记成「没分析」，而不是「干净」。
- JVM 与 .NET 之外的 SQL 家族：目录里没有给脚本语言、Go、Scala 的 SQL sink，所以这些用例是不适用，不是漏报。
- PHP、Go、C# 的 XSS 家族：同样，目录里没有给它们的响应写出 sink。
- C# 里只声明类型、一个方法都没有的文件不产生任何函数，于是被记成「没分析」而不是「干净」；所以 C# 的 holder 用例声明了一个方法。
- ArkTS 没有自己的公开 CVE：OpenHarmony 2024-2026 的披露点名的是 C/C++ 组件，唯一涉及 ArkTS 层的组件也没有可取的 `.ets` 缺陷文件。所以 ArkTS 的读数是**用 TypeScript 样本改扩展名、走 ArkTS 侧车复测**得到的，文件内容逐字节未改。
- 整目录扫描不是一个可用的测量口径：同样的样本逐个扫有发现，整目录扫却一条都没有，所以整目录口径下的「零」是扫描方式的性质，不是代码的性质。
- 有一个 Django 样本（`CVE-2024-42005`，116 KB 的文件）即使把每样本预算提到 420 秒也跑不完，它被记成超时，不是记成干净。

## 怎么复现

语料与测量台在 `language-coverage/`：`cases/<语言>/` 放二十四个用例和声明每个用例期望哪条规则的清单，`scripts/bench.py` 跑扫描并打印矩阵，`scripts/make_cve_manifest.py` 写出真实样本的清单。清单里的 CWE 与摘要来自 OSV 的原始记录；修复提交来自上游仓库自己的历史，是携带该文件修复的那次提交。
