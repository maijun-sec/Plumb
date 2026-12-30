# R50 —— 恒假断言（CWE-617 可达断言）

**日期：** 2026-12-30
**靶子：** 路线图 §5 的 CWE-617「可达断言」（34 个用例）。
**轮次纪律：** 自写用例 → 旧侧对照 → 模块测试与门禁 → 定向语料 A/B → 只提交自己改动。

---

## 0. 实测先纠正两件事

### 0.1 34 个用例是两个子族，不是一个形状

| 子族 | 文件 | bad 形状 | good 形状 |
| --- | --- | --- | --- |
| `false` | 17 | `assert false;` | `assert true;` |
| `length` | 17 | `assert "".length() > 0;` | `assert "cwe617".length() > 0;` |

路线图那一行写的是「`assert false`（恒真触发）」，只覆盖了一半；`length` 子族的坏侧不是字面量
`false`，而是一条**算出来恒为假**的表达式。

### 0.2 归属层在说谎：这一族「有规则」是假的

仓库里有四处数据声称 CWE-617 归 `ReachableAssertion`（见 §6 的表）。实测：

* **`ReachableAssertionChecker` 这个类在仓库里不存在。** 真实存在的只有
  `plumb-style/.../style/ReachableAssertionCheck.java`（rule id `ast-style-reachable-assertion`），
  `legacy-rule-aliases.json` 把旧 id `ReachableAssertion` 指向它。
* **而它检查的是「测试方法缺断言」，`RuleDef` 的 CWE 列表是空的** —— 与 CWE-617 无关。
* 引擎自己的规则表（`--list-rule-cwes`）里**没有任何一条规则带 CWE-617**，所以
  `check_juliet_configs.py` 一直把 `CWE617.yaml` 当成「这一族没有自己的规则」而跳过。
* 后果：`CWE617.yaml` 只启用了 `ast-error-catch-generic` 与 `dfa-taint-leak`，全族实测 **0 条**。

**归属层先校准，再谈召回**：这一族不是「有规则但漏」，是**根本没有规则**，而数据文件让它看起来有。
本轮把这条假归属一并修掉（§6）。

## 1. 为什么是 AST 规则，不是 DFA 规则

`plumb-tac` 的 `StatementTranslator.translateAssert` 只做一件事：把谓词表达式翻译出来。

```java
private void translateAssert(AssertStmt as, TacBuilder b) {
  // Emit the predicate; the dataflow engine doesn't analyze asserts.
  var c = as.getCheck();
  if (c != null) owner.exprs().translate(c, b);
  as.getMessage().ifPresent(m -> owner.exprs().translate(m, b));
}
```

* `assert false` 的谓词是字面量，不产生任何指令 ⇒ `false` 子族的 `bad()` 在 TAC 里**只剩一条
  `RETURN`**（已用 TacDump 核过）。
* `length` 子族留下 `CALL scope.length/0` + `BINOP GT`，但**没有 assert 语义、没有 BRANCH**。

也就是说，「这个断言会不会抛」这件事在 IR 里根本不存在，任何 DFA 规则都无从谈起。而
「条件是否恒为假」是一个纯局部、纯语法的性质，AST 层看得到全部信息 —— 所以这一轮写在
`plumb-style`，不写 `plumb-dfa`。**前端不建模 assert 语义**这件事本身留账（§7）。

## 2. 判据，以及每一条为什么必须这样

新规则 `ast-security-always-false-assertion`（MEDIUM，CWE-617），独立 `AstChecker`，
只看 `AssertStmt` 的条件表达式。

判据只有一条：**条件必须能被证明恒为假**。求值是三值的（TRUE / FALSE / UNKNOWN），
只有 FALSE 会报，UNKNOWN 一律沉默 ——「工具折叠不出来」不是缺陷的证据。

求值器认识的东西（刻意做小）：

| 认识 | 例子 |
| --- | --- |
| 布尔字面量 | `true` / `false` |
| `!` | `!true` → 假 |
| 六个关系运算符，两侧都是整数常量 | `1 == 2`、`3 < 2` |
| `&&` / `||`，含短路 | `false && x > 0` → 假（与 `x` 无关） |
| 整数字面量（`BigInteger`，不截断） | `0`、`-1`、`1_000` |
| 字符串字面量的 `length()` | `"".length()` → 0 |

不认识（→ UNKNOWN → 沉默）：变量、其它方法调用、浮点、强制转换、三元表达式、
`null` 比较、字段读取。

**两条实现上的选择：**

* **整数用 `BigInteger`。** 用 `long` 的话，超过 64 位的字面量会回绕，比较出来的答案
  说的是源码里没写过的值。
* **短路两侧都算。** `false && x` 为假与 `x` 无关；`x && false` 也为假（左假则整体假，
  左真则右被求值且为假）。`||` 对真同理。这不是过度推断，是短路语义本身。

**没有排除的写法（如实交代）：** `assert false;` 在真实代码里也是「这里不可达」的常见写法。
本规则会把它报出来 —— Juliet 的标签把这一形状记成缺陷，本轮按语料口径认领。

## 3. 自写用例

`AlwaysFalseAssertionCheckTest`：**15 例，7 必报 + 8 必静默**。

| 必报（7） | 必静默（8） |
| --- | --- |
| `assert false`、`assert "".length() > 0`、`assert !true`、`assert 1 == 2`、`assert false && x > 0`、`assert false : "…"`、`assert (3 < 2)` | `assert true`、`assert "cwe617".length() > 0`、`assert flag`、`assert x > 0`、`assert !false`、`assert x \|\| false`、`assert s.length() > 0`、`assert 1 == 1` |

`mvn -pl plumb-style -am test -Dtest=AlwaysFalseAssertionCheckTest`
⇒ **Tests run: 15, Failures: 0, Errors: 0, Skipped: 0**。

**旧侧对照：** 规则在父提交（R49）里不存在，同一份测试在旧侧**无法编译**；本轮的「旧侧必须红」
以「旧侧语料零发现」的形式交账（§4）。

## 4. 语料 A/B

同一份配置（`cwe113.yaml`：`rules.mode: all`、`cgStrategy: global`、`maxParallelism: 1`）、
同一 classpath；旧侧 = 父提交 `f73cf430`（R49）的 jar，新侧 = 本轮 jar。

### 4.1 CWE-617（36 文件）

| 规则 | 旧侧 | 新侧 | 落在 `bad*` | 落在 `good*` | 其它 |
| --- | --- | --- | --- | --- | --- |
| `ast-security-always-false-assertion` | 0 | **34** | 34 | 0 | 0 |

* 34 条覆盖 34 个文件（`false` 17 + `length` 17），每文件 1 条；**没有任何其它规则的条数变化**
  （按规则 id 逐个对账，位移集合恰好是这一条规则）。
* 全部发现 2 590 → 2 624（+34）。
* **家族自有配置**（`CWE617.yaml`）：**0 → 34**，34 条全部来自本轮规则。
* **旧侧在这 34 个坏断言行上并非全空** —— 17 条 `ast-style-commentsindentation` 落在 `false`
  子族的行上（报的是同一行尾部那条 `/* INCIDENTAL: CWE 571 … */` 注释的缩进），`length`
  子族的 17 个坏断言行上旧侧**零发现**。没有一条在说「这个断言会抛」。

### 4.2 对照家族

| 家族 | 文件 | 旧侧全部发现 | 新侧全部发现 | 位移的规则 | 两侧 ndjson |
| --- | --- | --- | --- | --- | --- |
| CWE-506 嵌入式恶意代码 | 118 | 12 654 | 12 654 | 无 | SHA-256 相同 `E1C98F5445C7139C…` |
| CWE-256 明文存口令 | 63 | 14 280 | 14 280 | 无 | SHA-256 相同 `7BF71C97FD562DF4…` |

本轮规则在这两个家族上各 **0** 条 —— 它们同时是「误报面」的量具：全语料只有 CWE-617 的
34 个文件里出现 `assert`，所以规则在别处不可能有发现；这两个家族（181 个文件、26 934 条发现）
两侧逐字节相同，说明它确实没有。

### 4.1 语料级的误报面

全语料（`src/testcases`）搜 `\bassert\b`：**264 处，只出现在 CWE-617 的这 34 个文件里**；
`testcasesupport`（10 个文件）里一处也没有。所以这条规则在整个 Juliet 语料里的误报面
就是这 34 个文件的好侧 —— 实测 **0** 条。

本仓自身：整棵 R50 树（3268 个 `.java` 文件，含测试源）跑这条规则，**0** 条；`src/main` 里 grep `assert` 语句 **0** 处，所以这条规则在本仓没有误报面。

## 5. 门禁

* `format.py`：1934 个源文件（1932 + 本轮 2 个新文件），就地格式化后**未被改动**，`--check` 通过。
* `gen_categories.py --check`：OK，`CheckerCategories.java` 是最新的（600 条）。
* `check_test_coverage.py`：798 个测试文件，OK（`plumb-style` 没有 surefire 允许名单，默认模式按
  `*Test` 收，所以新测试类不需要改 pom）。
* `check_doc_hygiene.py`：ok。
* `check_doc_numbers.py`：ok —— 新增一个 style checker 会动 5 个被门禁盯着的数字（checker 类总数、
  `new RuleId("ast-…")` 字面量数、`m.put(...)` 条数、`ast-security` 前缀规则数、`plumb-style/security/`
  目录文件数），全部改成实测值。
* `check_juliet_configs.py`：OK —— `CWE617.yaml` 必须启用本轮规则，否则这一族的覆盖率数字说的是
  一条从没被允许运行的规则。
* `capability_baseline.py --check`：no capability lost（`AlwaysFalseAssertionCheck` 显示为 ADDED）。
* `check_generated_documents.py`：ok —— `plumb-style` 下的源文件会触发它，所以 `gen_rules_overview.py`
  与 `gen_tool_comparison.py` 已重跑，4 个生成文档一起提交。
* **模块测试**（`mvn -pl plumb-main -am test -Dmaven.test.failure.ignore=true`，与 R49 同命令）：
  13 个模块里 **12 个与 R49 逐位相同**，只有 `plumb-style` 从 1279 变成 **1294**（+15 条本轮新用例，
  0 失败 / 0 错误 / 0 跳过）。合计 5643 → **5658** 例、失败 54 条不变、错误 0、跳过 577 不变；
  两侧失败用例**集合相同**（各 54 条，双向差集为空）。

## 6. 修掉的假归属

四处数据声称 CWE-617 归 `ReachableAssertion`，而它指向的类不存在、它的别名指向的规则与断言无关：

| 文件 | 原来 | 现在 |
| --- | --- | --- |
| `data/plumb_dfa_rule_cwe_map.csv` | `ReachableAssertion,,617,ReachableAssertionChecker,ReachableAssertionChecker.java` | 这一行删掉（DFA 侧确实没有 617 的规则） |
| `data/plumb_dfa_cwe_to_rules.json` | `"617": ["ReachableAssertion"]` | 键删掉（同上） |
| `data/plumb_cwe_to_rule.json` | `"617": ["ReachableAssertion"]` | `"617": ["ast-security-always-false-assertion"]` |
| `data/plumb_rule_to_cwe.csv` | `ReachableAssertion,617,1,DfaChecker` | `ALWAYS_FALSE_ASSERTION,617,1,AstChecker`（按 ASCII 序放在首行） |
| `data/plumb_rule_to_cwe.json` | （没有这一条） | `"ALWAYS_FALSE_ASSERTION": ["617"]` |

这些是**生成物**（`docs/juliet-coverage/scripts/` 下的 `build_rule_cwe_map.py` 与
`build_plumb_rule_cwe_map.py` 扫源码生成），本轮是**手工改的**：生成脚本里写死了主仓库的绝对路径
（`SRC = Path(r"D:\work\workspace\idea\engine\Plumb")`），在对照树里跑会读错树。重新生成是否会
把这条假归属再长出来，本轮没有验。

## 7. 没做的（明示）

* **前端不建模 assert 语义**：`translateAssert` 只发谓词表达式，没有 `BRANCH`、没有
  `throw new AssertionError()`。这意味着任何**跨函数**或**流敏感**的断言推理都做不了
  （例如「这个断言只在攻击者能走到的分支上」）。本轮没有动 IR —— 改 IR 会给所有含 assert 的
  函数加分支，属于单独一轮的事。
* **求值器刻意小**：变量、常量传播、`final` 字段、`Boolean.parseBoolean("false")`、
  浮点、强制转换都不认。`assert CONST_FALSE`（`private static final boolean`）不报。
* **`assert false` 作不可达标记**不排除（见 §2）。
* **只认 `AssertStmt`**：JUnit 的 `Assertions.assertTrue(false)`、Spring 的 `Assert.isTrue(false)`
  是同一个缺陷的另一种写法，本轮不认领。
* **没有跑全量语料**；上面只有本族与对照家族。
