# R51 —— CWE-191 v22 的缺口不是「跨文件」，是兄弟分支的赋值

**日期：** 2026-12-30　**基线：** `97f7eaa6`（R50）
**靶子：** 路线图 §6 的 CWE-191（63 条漏报，形状写作「variant 22（sink 在另一个文件）」）。
**本轮引擎零改动：** 只测量、只定位根因。修法落在另一条线正在改的文件上，见 §6。

---

## 0. 五句话

1. **路线图 §6 的 CWE-113「36 条漏报」是陈旧的。** variant 72 已被 R46 顺带覆盖：本轮实测
   36/36 对全部报出、`good*` 0 条。R46 当时只跑了 789/400/197 三个家族，113 是它自己写下的「未跑」。
2. **197/400/789 的 variant 72 也已收口**：家族自有规则覆盖 30/33、36/39、39/42，缺的 9 个
   **全是硬编码常量源**（`max_value` / `large` / `sleep_max_value`）——按污点口径本就不该报。
3. **CWE-191 v22 的缺口不是「sink 在另一个文件」。** 跨文件传参照报：把门控去掉，同一个
   `badSink(byte data)` 立刻报出；同函数变体 v01 是 92/92、0 误报。
4. **真正的成因是兄弟分支给操作数赋常量。** Juliet v22 的 `else { data = 0; }`（语料自己写的
   「防编译错误」死代码）把区间表写成 `[0,0]`；`isReachable` 的 Tier 1 把 `lo == hi` 的项变成
   **绑定** `data = 0`，于是 `((data - 1) < -128)` 变 UNSAT ⇒ 沉默。
5. **修法在 `BoundaryConstraintChecker`（区间读取要按「能到达 sink 的块」过滤），而另一条线在该
   文件上有在飞改动（+56/−1）** ⇒ 本轮不改引擎，见 §6。

---

## 1. 先把路线图的两个陈旧数字改掉

同一个 jar（R50）、同一个配置（`cwe113.yaml`，`rules.mode: all`）、同一个 classpath 与
`--source-root`，**只扫各家族自己的 variant 72 文件**（a/b 成对，语料目录结构原样保留）：

| 家族（v72） | 对 | 家族自有规则 | 覆盖 badSink | good\* 命中 | 缺的是谁 |
| --- | ---: | --- | ---: | ---: | --- |
| CWE-113 | 36 | `dfa-taint-http-response-splitting` | **36 / 36** | 0 / 171 | — |
| CWE-197 | 33 | `dfa-taint-numeric-truncation` | 30 / 33 | 0 / 99 | `int_large_to_byte`、`int_large_to_short`、`short_large` |
| CWE-400 | 39 | `dfa-taint-resource-exhaustion` | 36 / 39 | 0 / 186 | `max_value_for_loop`、`max_value_write`、`sleep_max_value` |
| CWE-789 | 42 | `dfa-taint-uncontrolled-mem-alloc` | 39 / 42 | 0 / 126 | `max_value_{ArrayList,HashMap,HashSet}` |

* CWE-113 的 48 条发现 = 24 个 header 变体各 1 条 + 12 个 `addCookie` 变体各 2 条
  （`new Cookie("lang", data)` 与 `response.addCookie(cookie)`），每个 badSink 至少一条。
* **9 个缺口全是硬编码常量源**（`data = Integer.MAX_VALUE` / `Short.MAX_VALUE + 5` /
  `count = Integer.MAX_VALUE`）。R46 已经把这个形状写进留账：污点规则说的是「可能截断**攻击者可控**
  的位」，对常量不成立；按语料标签它们记成漏报。**两个口径仍然分开报。**
* 路线图 §6 里 197/400/789 的「variant 72（33/39/42）」与 CWE-113 的「variant 72（36）」因此都是
  **R46 之前的读数**。家族总漏报数（135/87/72/36）来自全量口径，本轮没有重跑全量，**不改动**；
  只把 v72 这一子集的结论改掉。

---

## 2. CWE-191 variant 22 的现状

v22 的形状（语料头注释）：**「Control flow: Flow controlled by value of a public static variable.
Sink functions are in a separate file from sources.」**

```java
// 22a
public static boolean badPublicStatic = false;
public void bad() throws Throwable {
    byte data = -1;
    ... data = Byte.parseByte(readerBuffered.readLine().trim()); ...
    badPublicStatic = true;
    (new ..._22b()).badSink(data);
}
// 22b
public void badSink(byte data) throws Throwable {
    if (..._22a.badPublicStatic) {
        byte result = (byte)(data - 1);          // sub 变体没有内层守卫
        IO.writeLine("result: " + result);
    } else {
        data = 0;                                 // 语料自己写的「防编译错误」死代码
    }
}
```

**实测（92 对 / 184 文件，同一个 jar 与配置）：**

| 规则 | badSink 覆盖 | good\* 命中 |
| --- | ---: | ---: |
| `dfa-boundary-integer-underflow` | **23 / 92** | 23 / 636 |
| `dfa-taint-integer-underflow` | 0 / 92 | 16 / 636 |

按（数据类型 × sink 形状）拆开，缺口与类型无关、与**形状**有关：

| sink 形状 | 对数 | boundary 覆盖 | taint 覆盖 |
| --- | ---: | ---: | ---: |
| `multiply` | 23 | **23** | 0 |
| `sub` | 23 | 0 | 0 |
| `predec` | 23 | 0 | 0 |
| `postdec` | 23 | 0 | 0 |

* 好侧那 23 条**全是 `goodG2BSink`（multiply 变体）**：好源 + 同一个坏 sink，被同一条规则报出来。
* **对照 v01（同函数，无门控）**：`dfa-boundary-integer-underflow` **92 / 92**、`good*` 0 条；
  `dfa-taint-integer-underflow` 76 / 92（好侧 8 条）。**四种 sink 形状在 v01 全部覆盖。**

结论：**形状是建模了的**，v22 缺的是别的东西。

---

## 3. 六个探针，每个只动一个要素

探针全部用同一个 R50 jar 扫（`D:\work\tmp\r51\probe*`，不进仓库）。sink 一律是
`byte result = (byte)(data - 1)`，操作数是 `byte` 形参。

| 探针 | 形状 | 结果 |
| --- | --- | --- |
| 1 `Gate1` | 门控 + 跨文件形参 + sub | **沉默** |
| 1 `NoGate2` | 去掉门控，其余相同 | **报** |
| 1 `GateTrue3` | 门控，但静态字段初值就是 `true` | 沉默 |
| 1 `Local5` | v01 形状（源与 sink 同方法） | 报 |
| 2 `GateMul6` | 门控 + 内层 `if (data < 0)` + `data * 2` | **报**（语料 multiply 的形状） |
| 2 `GateSubGuard7` | 门控 + 内层 `if (data < 0)` + `data - 1` | **报** |
| 2 `GateMulNoGuard8` | 门控 + 无内层守卫 + `data * 2` | 只有 taint-overflow，boundary 沉默 |
| 2 `GateSubMin9` | 门控 + 内层 `if (data == Byte.MIN_VALUE)` | 沉默 |
| 3 `Tainted10` | 无门控，调用方传污点值 | 报 |
| 3 `Literal11` | 无门控，调用方传**字面量** `(byte) 2` | **报（误报）** |
| 3 `LocalConst12` | 无门控，调用方传**局部常量变量** `byte data = 2` | 沉默 |
| 3 `MinConst13` | 无门控，调用方传 `Byte.MIN_VALUE` | 报 |
| 4 | 外层条件换成：局部布尔（来自形参）、同类静态字段、形参布尔、另一类静态字段、方法调用 | **五种全沉默** |
| 5 `LiteralTrue19` / `NotEqual20` / `ElseBranch21` / `LoopBody23` / `TryBody24` / `TopLevel25` | `if (true)`、`if (data != 0)`、else 分支、循环体、try 体、顶层 | **全报** |
| 5 `AfterBranch22` | 先一个 `if (flag) { data = 0; }`，sink 在其后顶层 | **沉默** |
| 6 `NoElse26` / `ElseOther27` / `ElseSelf30` / `ElseMin31` | 没有 else / else 赋别的变量 / else 赋 `data = data` / else 赋 `Byte.MIN_VALUE` | **全报** |
| 6 `ElseZero28` / `ElseOne29` | else 赋 `data = 0` / `data = 1` | **沉默** |

**三条读数：**

1. **不是跨文件，也不是静态字段。** 跨文件传参照报（`NoGate2`）；外层条件是局部布尔、形参布尔、
   方法调用也一样沉默（探针 4）。
2. **沉默的判据不是「在分支里」，而是「兄弟分支给操作数赋了一个能反驳危害的常量」。**
   探针 6 是决定性的：同一个外层门控，else 赋 `0` 或 `1` ⇒ 沉默；赋别的变量、赋自身、赋
   `Byte.MIN_VALUE`、或者根本没有 else ⇒ 照报。
3. **`data == Byte.MIN_VALUE` 这个内层守卫也沉默**（探针 2 的 `GateSubMin9`）——因为
   `Byte.MIN_VALUE` 也是**另一个类的静态字段**，与门控是同一类不可解析条件。

---

## 4. 根因：区间表是路径不敏感的

`BoundaryConstraintChecker.isReachable` 的 Tier 1（`BoundaryConstraintChecker.java:2026-2083`）：

```java
Map<TacOperand.TacVar, Range> effective = withGuardsMetRanges(withCallerSeededRanges());
for (var entry : effective.entrySet()) {
  Range r = entry.getValue();
  if (!r.isBottom) {
    if (r.lo == r.hi) { bindings.put(entry.getKey().name(), r.lo); }   // 单点 ⇒ 绑定
    else { conjunction.append("(" + name + " >= " + r.lo + " && " + name + " <= " + r.hi + ")"); }
  }
}
... conjunction.append("(" + sinkPredicate + ")");
r = bridge.check(conjunction.toString(), bindings);
if (r == UNSAT) return false;      // 沉默
return true;                        // SAT / UNKNOWN ⇒ 报
```

* **形参没有区间条目时**（`NoElse26`）：既没有绑定也没有区间子句，合取式只剩 sink 谓词
  `((data - 1) < -128)` ⇒ SAT ⇒ **报**。这也和 Tier 0 的注释一致（「没有区间条目 ⇒ 保守地不反驳」）。
* **兄弟分支写进 `ranges` 的常量**（`ElseZero28`）：`data` 变成 `[0,0]` ⇒ 绑定 `data = 0` ⇒
  `(0 - 1) < -128` 为假 ⇒ UNSAT ⇒ **沉默**。
* **`data = Byte.MIN_VALUE`**（`ElseMin31`）：绑定 `data = -128` ⇒ `(-128 - 1) < -128` 为真 ⇒ SAT ⇒ 报。
* **`withCallerSeededRanges()` 只覆盖「实参是一个已知区间的变量」**：探针 3 的 `LocalConst12`
  （`byte data = 2; badSink(data)`）安静，而 `Literal11`（`badSink((byte) 2)`）**误报**——
  字面量实参没有绑到形参。**这是第二个缺陷（精度侧），本轮只记录。**

**为什么正好踩中 Juliet v22：** 语料在每个 `badSink` 的 `else` 里写了 `data = 0;`，注释是
「INCIDENTAL: CWE 561 Dead Code … ensure data is initialized before the Sink to avoid compiler
errors」。这句**死代码**在路径不敏感的区间表里成了 sink 那一支的取值。

---

## 5. 顺带发现的第二个缺陷（精度侧）

`badSink((byte) 2)` 报、`byte data = 2; badSink(data)` 不报。**语料 v22 的 `goodG2B()` 传的是局部
常量变量**，所以这个缺陷不在 v22 的好侧；但任何「调用方直接传字面量实参」的形状都会被误报。
本轮没有量化它在语料里的面（需要扫全家族），**留账**。

---

## 6. 修法，以及为什么这一轮不修

**修法（下一轮）：** sink 处读 `effective` 时，只用「定义块能到达 sink 所在块」的条目；
兄弟分支的赋值不能决定另一支 sink 的取值。`assignmentBlocks` / `blockOfIndex` /
`PARAMETER_SEED_BLOCK` 已经在基类里，判据不需要新设施。

**验收（下一轮要量的）：**

* CWE-191 v22：`dfa-boundary-integer-underflow` 的 badSink 覆盖 23 → 92；
  好侧 23 → 0（要求形参常量绑定在门控分支内也生效，否则会换成好侧误报）。
* CWE-191 v01：**零位移**（92/92 已经满了）。
* CWE-190（同一基类的溢出规则，5113 条误报）**不得新增误报**。
* 探针 1–6 的每一条判定都要钉成自写用例。

**为什么这一轮不修：** 修法落在
`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/checkers/boundary/BoundaryConstraintChecker.java`，
而主仓库的工作树上**另一条线在这个文件上有在飞改动**（+56/−1：循环计数器在循环内的区间传播、
`integerSqrt` 的 long 溢出保护；与本缺陷不重叠，但同文件）。共享工作树的纪律是只提交自己的改动：

* 用 blob 暂存我的版本 ⇒ 主工作树仍然是他们的版本，**主工作树会缺这条修复**，下一次在主树构建
  的人拿不到它；
* 把我的改动叠在他们的工作树版本上再暂存 ⇒ 等于替他们提交在飞改动。

两条都不做，所以本轮**只测量、只定位**，把根因、判据和验收写清楚。

---

## 7. 没做的（明示）

* **没有改引擎**，没有新用例，没有模块测试（本轮只改文档）。
* **没有跑全量语料**：家族总漏报数（§6 的 135/87/72/63/36）没有重算，只改了 v72 子集的结论。
* **没有量 CWE-191 其它变体**：`sub`/`predec`/`postdec` 在 v22 之外的变体（51/52/53/54/61/66/67/68/
  71/72/73/74/75/81）是否也受兄弟分支赋值影响，本轮没测——v01 是 92/92，说明至少同函数形状不受影响。
* **字面量实参不绑形参**（§5）没有量化。
* 探针与扫描产物在 `D:\work\tmp\r51\`，不在仓库里。
