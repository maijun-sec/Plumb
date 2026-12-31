# R57 —— 另一分支里的 null 检查不是这一分支解引用的护栏

**日期：** 2026-12-31　**基线：** `6809a1e7`（R56）
**靶子：** R56 留账的 CWE-690 variant 12 —— 「两个 `staticReturnsTrueOrFalse()` 门控把源与 sink
各分成两支」，bad 侧 4/8 沉默（三个 `*_trim` 形状 + `Class_StringBuilder`）。
**本轮改动：** 一个检查器（`plumb-style`）+ 一个新测试类（13 例）。派生文档未变。

---

## 0. 五句话

1. **这不是「分支太深」，是「护栏认到了另一条路径上」。** `containsNullCheck` 用
   `s.findAll(IfStmt.class)` 在整棵子树里找 null 检查，而 `if / else` 在 `allStmts` 里是**一条语句**
   —— 于是 else 分支里的 `if (data != null)` 被当成了 then 分支里 `data.trim()` 的护栏。
2. **修法：** `covers` / `encloses` 按**分支归属**判护栏。护栏只在它的 then 分支与条件里成立
   （`&&` / `||` 短路，条件里的解引用在检查之下）；else 分支是「检查失败」的路径，不算护栏。
3. **自写用例 13 条**：新侧 13/13 绿；**旧侧（R56 引擎）恰好 3 条红**，正是 3 条「应报」用例；
   4 条「必须沉默」、1 条「钉住的缺口」、5 条「不回退」两侧都绿。模块测试 `plumb-style`
   **1 396 run / 0 failures / 0 errors**（R56 是 1 383，+13 正是新测试类）。
4. **语料：** CWE-690 全族 491 个文件 **1 005 → 1 010（+5，移除 0）**，全部来自本规则
   （358 → 363），另外 3 条规则逐位不变。bad 侧覆盖 **188 → 192 / 296**；variant 12 从
   **4/8 到 8/8**；方法精度 **0.5960 → 0.6000**。
5. **good 侧一条没涨（138 → 138）**，与 R56 的 +4 不同：5 条新增的 `sink_function` 全部是 `bad()`。

---

## 1. 靶子与根因

R56 jar 扫 CWE-690 全族（491 个文件，`CWE690.yaml` 的 6 条规则，`cgStrategy: cha`），
按 `bad` 侧归属统计，variant 12 是 8 个 bad 方法覆盖 4 个。variant 12 的 `bad()` 形状：

```java
public void bad() throws Throwable {
    String data;
    if (IO.staticReturnsTrueOrFalse()) {
        data = CWE690_..._Class_Helper.getStringBad();   /* 可能返回 null */
    } else {
        data = CWE690_..._Class_Helper.getStringGood();
    }

    if (IO.staticReturnsTrueOrFalse()) {
        String stringTrimmed = data.trim();              /* 没有任何 null 检查 */
        IO.writeLine(stringTrimmed);
    } else {
        if (data != null) {                              /* 检查在另一条路径上 */
            String stringTrimmed = data.trim();
            IO.writeLine(stringTrimmed);
        }
    }
}
```

第二个 `if` 在 `allStmts` 里是**一条语句**，它的子树同时包含 then 分支的解引用和 else 分支的
`if (data != null)`。旧实现问的是「这条语句的子树里有没有 null 检查」，答「有」，于是解引用被
判成有护栏。检查与解引用**从不同时执行**。

**探针（同一个 jar 两侧各一次，6 个形状）：**

| 探针 | 形状 | R56 jar | R57 jar |
| --- | --- | --- | --- |
| `Probe12` | variant 12 原形状：then 解引用、else 有检查 | **0** | **1**（`bad()`，第 17 行） |
| `Probe12Else` | 检查开在 then、解引用在 else | **0** | **1**（`bad()`，第 12 行） |
| `Probe12After` | 检查在解引用之后 | 1 | 1（不变） |
| `Probe12Guarded` | 两个分支都先检查（`goodB2G` 形状） | 0 | 0 |
| `Probe12Enclosed` | 解引用被检查包住 | 0 | 0 |
| `Probe12Earlier` | 同路径更早一行检查 | 0 | 0 |

## 2. 修法

```java
private static boolean encloses(Node guard, Node deref) {
  if (guard instanceof IfStmt gifs) {
    return isAncestorOrSelf(gifs.getThenStmt(), deref)
        || isAncestorOrSelf(gifs.getCondition(), deref);
  }
  return isAncestorOrSelf(guard, deref);
}

private static boolean covers(Node guard, Node deref) {
  if (encloses(guard, deref)) return true;
  Node split = lowestCommonAncestor(guard, deref);
  if (split instanceof IfStmt ifs) {
    boolean guardInThen = guard == ifs || isAncestorOrSelf(ifs.getThenStmt(), guard);
    boolean derefInThen = isAncestorOrSelf(ifs.getThenStmt(), deref);
    if (guardInThen != derefInThen) return false;
  }
  return true;
}
```

* **包住（`encloses`）** —— then 分支与条件算；else 分支不算，它是检查失败的路径。
  只判「是不是祖先」不够：`if (data != null) { use } else { data.trim(); }` 里 IfStmt 是解引用的
  祖先，但那条路径上 `data` 已知为 null。
* **同一个 `if` 的两支（`covers`）** —— 护栏与解引用被同一个 `if` 分到两侧则不算护栏。
  护栏**就是**那个 `if` 时按 then 侧算（条件只在 then 侧成立）。
* **行近似原样保留** —— 不在同一个 `if` 的两侧时，仍按「更早一行」算护栏。R56 钉住的
  `guardedUseFollowedByAnUnguardedOne_staysSilent` 行为不变（两侧都绿）。
* **过程间半边同样修** —— `isParamUnsafelyDereferenced` 里的 `isEnclosedByNullCheck`
  （「祖先链上有 null 检查的 `if`」）有同一个盲区，换成 `encloses` / `covers`。
* **祖先比较用身份不用 `equals`** —— 两棵结构相同的子树是两个不同的地方。

## 3. 自写用例（13 条，`NullDerefFromReturnBranchGuardTest`）

| 组 | 条数 | 期望 | 旧侧（R56） | 新侧 |
| --- | --- | --- | --- | --- |
| 应报（opaque 门控的另一支 / 检查开在 then 而解引用在 else / 字段读 / 过程间的同一形状） | 4 | 报 | **3 红** / 1 绿 | 全绿 |
| 必须沉默（两分支都先检查 / 外层检查包住两个内层分支 / 同路径更早一行 / `requireNonNull` / 嵌套同侧） | 5 | 沉默 | 全绿 | 全绿 |
| 钉住的缺口（先护栏后无护栏仍沉默） | 1 | 沉默 | 全绿 | 全绿 |
| 不回退（过程间 variant 21 / 单方法仍报 / 检查在解引用之后仍报） | 3 | 报 | 全绿 | 全绿 |

旧侧那 3 条红**恰好是** 3 条「应报」用例。第 4 条「应报」用例（过程间形状）在旧侧是绿的 ——
它的检查写在解引用**之后**，被行过滤排除，本来就报，所以它属于「不回退」而不是「新能力」。
其余 9 条两侧都绿 —— 新侧的绿既不是「引擎本来就会报」，也不是断言太松。

## 4. 实测

### 4.1 自写用例与旧侧对照

| 量 | 旧侧（R56 引擎 + 新测试类） | 新侧（R57 引擎） |
| --- | --- | --- |
| `NullDerefFromReturnBranchGuardTest`（13 例） | **3 红 / 10 绿** | **13 绿** |
| `NullDerefFromReturnInterprocTest`（13 例） | 13 绿 | 13 绿 |
| `R1110AliasAwareNullCheckTest`（5 例） | 5 绿 | 5 绿 |
| `R790cNullDerefFromReturnCheckTest`（10 例） | 10 绿 | 10 绿 |
| `plumb-style` 模块测试 | 1 383 run / 0 failures（R56 的读数） | **1 396 run / 0 failures / 0 errors** |

### 4.2 CWE-690 家族（491 个 `.java`，排除 `antbuild`，`CWE690.yaml` 的 6 条规则）

| 量 | 旧侧 | 新侧 | 差 |
| --- | --- | --- | --- |
| 发现总数 | 1 005 | **1 010** | **+5** |
| `ast-security-null-deref-from-return-ast` | 358 | **363** | +5 |
| `dfa-taint-null-dereference` | 410 | 410 | 0 |
| `ast-security-unchecked-return` | 72 | 72 | 0 |
| `ast-style-null-deref-from-return` | 165 | 165 | 0 |
| 移除的发现 | — | — | **0** |
| bad 侧覆盖（任一规则） | 188 / 296 | **192 / 296** | +4 |
| variant 12 | 4 / 8 | **8 / 8** | +4 |
| variant 21 / 41 | 8 / 8 | 8 / 8 | 0 |
| 方法精度（全规则，(文件, 方法) 去重） | 0.5960 | **0.6000** | +0.0040 |
| 方法精度（全规则，按条数） | 0.5724 | 0.5760 | +0.0036 |
| 本规则 bad / good 条数 | 219 / 138 | **224 / 138** | +5 / **0** |
| 本规则方法精度（按条数 / 按方法） | 0.6134 / 0.6169 | 0.6188 / 0.6222 | +0.0054 / +0.0053 |

逐条 diff：**added 5 / removed 0 / unchanged 1 005**。5 条新增全部落在 `bad()`：

| 文件 | 行 | `sink_function` |
| --- | --- | --- |
| `CWE690_NULL_Deref_From_Return__Class_String_12.java` | 43 | `bad():void` |
| `CWE690_NULL_Deref_From_Return__Class_StringBuilder_12.java` | 43 | `bad():void` |
| `CWE690_NULL_Deref_From_Return__Properties_getProperty_trim_12.java` | 78 | `bad():void` |
| `CWE690_NULL_Deref_From_Return__System_getProperty_trim_12.java` | 45 | `bad():void` |
| `CWE690_NULL_Deref_From_Return__getParameter_Servlet_trim_12.java` | 45 | `bad(HttpServletRequest,HttpServletResponse):void` |

`Class_String_12` 之前已被**别的规则**覆盖（所以 variant 12 是 4/8 而不是 0/8），本轮本规则在它上面
新增 1 条；其余 4 条正是 R56 报告点名的四个沉默文件。

**移除 0 是结构性的，不是运气：** 本轮只把「原本算护栏的」判成「不算护栏」，护栏只会变少，
所以本轮**只可能新增**。实测移除 0 条，与这个论证一致。

**good 侧 +0：** 5 条新增的 `sink_function` 全部以 `bad` 开头，本规则 good 侧条数 138 → 138，
`goodG2B` / `goodG2BSink` / `goodG2B1` / `goodG2B2` 的分布逐位不变（48 / 38 / 26 / 26）。
这与 R56 不同 —— R56 把判据从「同一个方法里」扩到「隔一次调用」，good 侧的同一套行为跟着搬过去。

### 4.3 对照家族：CWE-643（在范围的 74 个文件，**只开这一条规则**）

| 量 | 旧侧 | 新侧 |
| --- | --- | --- |
| 产物 SHA-256 | `CFDFEC66…` | `CFDFEC66…`（**相同**） |
| 产物大小 | 355 148 字节 | 355 148 字节 |
| 行数 | 835 | 835 |

这一条规则单独打开时在这个家族里本来就有大量发现（355 KB ndjson），而本轮**一条都没变** ——
「另一分支里的 null 检查被当成护栏」这个形状在 CWE-643 的 74 个文件里不存在。
它只能说明「这里没动」，不能说明「别处也不会动」（见 §6）。

### 4.4 范围

* juliet 的 per-CWE 配置里，**只有 `CWE690.yaml` 启用这条规则**（配置的白名单由规则自己的 CWE 标签
  生成，规则标签是 `CWE-690`），所以 Juliet 测量面就是 CWE-690 这一族 —— 本轮整族扫完。
* 不限白名单的默认扫描会把它跑在所有代码上；本轮只量了 CWE-690 全族 + CWE-643 的 74 个文件
  （§4.3），**其余家族未测**。
* `ast-style-null-deref-from-return`（另一个检查器）与两条 DFA/其它规则**没有改动**，
  语料读数逐位不变（§4.2）。

### 4.5 旧侧可复算

R56 jar 在本轮环境重扫 CWE-690 全族：**1 005 行 / 422 945 字节，SHA-256 `69DA5829…`**，
与 R56 报告里记录的基线**逐字节相同**。所以 §4.2 的旧侧读数不是引用一个旧文件，而是本轮实跑。

### 4.6 对「提交进仓库的那份源码」的复核

与 R56 一样，格式化后重建的 jar 与格式化前的 jar **不是**逐条目相同
（`NullDerefFromReturnAstCheck.class` 的行号表随格式化位移），所以本轮也不用「字节相同」
代替重扫。用**格式化后的 jar** 重扫 CWE-690 全族：

| 复核项 | 结果 |
| --- | --- |
| CWE-690 全族（格式化后的 jar） | 与格式化前的产物**逐字节相同**（1 010 行 / 425 154 字节，SHA-256 `F459048C…`） |

也就是说 §4.2–§4.3 的读数对**提交进仓库的源码**成立。

## 5. 门禁

| 门禁 | 结果 |
| --- | --- |
| `format.py --check` | exit 0（1 940 个源文件） |
| `gen_categories.py --check` | exit 0（600 条） |
| `capability_baseline.py --check` | exit 0（no capability was lost） |
| `check_test_coverage.py` | exit 0（804 个测试文件） |
| `check_doc_hygiene.py` | exit 0 |
| `check_doc_index.py` | exit 0（71 篇文档） |
| `check_doc_numbers.py` | exit 0 |
| `check_generated_documents.py` | exit 0（本轮不碰派生文档的来源文件） |
| `check_juliet_configs.py` | exit 0（104 个 per-CWE 配置，0 个丢自己规则的配置） |

9 道全 exit 0。`format.py --check` 先失败过一次（我改的两个文件未格式化），格式化后复检通过。

## 6. 留账（明示）

* **CWE-690 的跨类变体整段仍不报**（22a / 51a / 52a / 53a / 54a / 66a / 67a / 68a / 71a / 72a / 73a /
  75a / 81a，各 8 个 bad 方法）：sink 在**另一个类**里（`(new ..._22b()).badSink(data)`、
  `baseObject.action(data)`），本规则的 `interprocUnsafeParams` 只建**同一个编译单元**的表。
  R56 留账的 108 个沉默文件本轮降到 **104**，全部是这一类。
* **行近似的代价仍被钉住**：`guardedUseFollowedByAnUnguardedOne_staysSilent` —— 先被护栏的解引用
  之后还有一个无护栏的解引用时，规则仍沉默（更早一行的 null 检查被当成护栏）。
  要改得引入支配关系判断，不在本轮。
* **两跳链条沉默**（`bad() → mid() → badSink()`），用例钉住。
* **循环与 `try` 不参与分支判据**：`covers` 只看 `if` 的两支。`while (data != null) { ... }
  data.trim();` 这类形状仍按行近似处理。
* **默认扫描下的其它家族未测**（§4.4）。
* 扫描产物与脚本在 `D:\work\tmp\r57a\`，不在仓库里。
