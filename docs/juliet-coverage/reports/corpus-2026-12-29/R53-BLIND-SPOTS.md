# R53 —— `ast-style-info-exposure-querystring`：补上 R52 留账的两处盲点

**日期：** 2026-12-30　**基线：** `af1a80b7`（R52）
**靶子：** R52 报告 §6 留账的两处盲点 —— 字面量被括号包着再绑定（`String sql = ("select ...")`）、
以及 `String.format("select ... %s", data)`。两者都用 R52 的 jar 实测确认是沉默的，语料里 0 例。
**本轮改动：** 同一个检查器（`plumb-style`）+ 一个新测试类（15 例）+ 一份派生文档重生成。

---

## 0. 五句话

1. **两处盲点的根因都是「少爬了一层」。** `boundName` 只看字面量的**直接**父节点，所以
   `String sql = ("select ...")` 找不到名字；插值的识别只有 `+` 链、绑定名后续拼接、`append(...)`，
   没有格式化调用。
2. **修法：** 绑定的名字沿 `EnclosedExpr` / `CastExpr` 向上找（`new StringBuilder(...)` 外面的括号也算）；
   格式化串认三种形状 —— `String.format(fmt, args...)`、`String.format(locale, fmt, args...)`
   （首参的名字里带 `locale` 才认，否则不动）、`"...".formatted(args...)`；格式串后面的实参就是被拼进来的值。
   格式串自己是 `+` 链时也认（先爬链再找调用）。
3. **自写用例 15 条**：新侧 15/15 绿（连同 R52 的 20 条共 35/35）；**旧侧（R52 引擎）恰好 9 条红**，
   全是「应报」的新形状；6 条「应沉默」两侧都沉默。
4. **探针：** R52 的 jar 只报对照组 `ControlConcat`；R53 的 jar 报 `ControlConcat` + `ParenBound` +
   `FormatQuery`。
5. **语料零位移**（见 §4）：这两处形状在语料里是 0 例，所以这一轮只把「引擎看不见的形状」变成
   「看得见」，不改动任何已有读数。**顺带发现一处新盲点：** `"select ...".concat(data)` 两侧都沉默（留账）。

---

## 1. 盲点一：括号 / 强转绑定

```java
// R52：只看直接父节点
Node parent = s.getParentNode().orElse(null);
if (parent instanceof VariableDeclarator decl && ...) return decl.getNameAsString();
```

`String sql = ("select ...")` 的直接父节点是 `EnclosedExpr`，于是 `boundName` 返回 null，
后面「这个名字之后被谁拼了」整段都不跑 ⇒ 沉默。R53 改成先爬括号与强转，再用**身份**比较
确认爬到的节点确实是初始化器 / 被赋的值：

```java
Node[] up = unwrapToParent(s);           // 爬 EnclosedExpr / CastExpr
return nameOfBinding(up[0], up[1]);      // initializer == node 才认
```

`new StringBuilder("select ...")` 外面包一层括号同样处理（从 `ObjectCreationExpr` 起爬）。

## 2. 盲点二：格式化串

```java
st.execute(String.format("select * from users where name='%s'", data));   // R52 沉默，R53 报
st.execute("select * from users where name='%s'".formatted(data));        // 同上
```

判据与 `+` 链一致：**格式串后面的每个实参**都要能在所在方法内证明为常量，否则照报。所以

* `String.format("select ... %s", CONST)` ⇒ 沉默；
* `String.format("select ... %s")`（没有实参）⇒ 沉默；
* `String.format("%s", "select * from users")`（字面量是**值**不是格式串）⇒ 沉默；
* `String.format(locale, "select ... %s", data)` ⇒ 只在首参的名字里带 `locale` 时才认这个重载，
  认不出就**不动**（宁可漏，不可猜）。

格式串自己是 `+` 链时（`String.format("select ... %s" + suffix, data)`）先爬链再找调用，
两边的值（链的操作数、格式串后面的实参）都要可证为常量。

## 3. 自写用例（15 条，`InfoExposureQueryStringBlindSpotTest`）

| 用例 | 形状 | 期望 | 旧侧（R52） | 新侧 |
| --- | --- | --- | --- | --- |
| `parenBoundThenConcatenated` | `String sql = ("select ...")` 后 `sql = sql + data` | 报 | 沉默 ✗ | 报 ✓ |
| `parenBoundThenPlusAssigned` | 同上，`sql += data` | 报 | 沉默 ✗ | 报 ✓ |
| `parenAssignedToAnExistingName` | `sql = ("select ...")` 后再拼 | 报 | 沉默 ✗ | 报 ✓ |
| `castBoundThenConcatenated` | `String sql = (String) ("select ...")` | 报 | 沉默 ✗ | 报 ✓ |
| `parenBoundBuilderAppend` | `StringBuilder sb = (new StringBuilder("select ..."))` + `sb.append(data)` | 报 | 沉默 ✗ | 报 ✓ |
| `formatWithANonConstantArgument` | `String.format(fmt, data)` | 报 | 沉默 ✗ | 报 ✓ |
| `formatWithALocaleOverload` | `String.format(Locale.ROOT, fmt, data)` | 报 | 沉默 ✗ | 报 ✓ |
| `formattedOnTheLiteral` | `"select ... %s".formatted(data)` | 报 | 沉默 ✗ | 报 ✓ |
| `formatOnAChainedLiteral` | `String.format("select ... %s" + 7, data)` | 报 | 沉默 ✗ | 报 ✓ |
| `parenBoundWithConstantsOnly` | 括号绑定 + 只拼方法内常量 | 沉默 | 沉默 ✓ | 沉默 ✓ |
| `formatWithConstantArguments` | `String.format(fmt, 常量)` | 沉默 | 沉默 ✓ | 沉默 ✓ |
| `formattedWithConstantArguments` | `.formatted(常量)` | 沉默 | 沉默 ✓ | 沉默 ✓ |
| `formatWithNoArguments` | `String.format("select ...")` | 沉默 | 沉默 ✓ | 沉默 ✓ |
| `formatWhereTheLiteralIsNotTheFormatString` | `String.format("%s", "select ...")` | 沉默 | 沉默 ✓ | 沉默 ✓ |
| `formatOnAnUnknownReceiverStaysSilent` | `fmt.format("select ... %s", data)`（`fmt` 不是 `String`） | 沉默 | 沉默 ✓ | 沉默 ✓ |

最后一类是**钉住留账**：接收者不是 `String` 的 `format`（`Formatter`、`MessageFormat`、调用方自己的
辅助方法）规则认不出来，就保持沉默 —— 宁可漏，不可猜。

## 4. 实测

### 4.1 自写用例与旧侧对照

| 量 | 旧侧（R52 引擎 + 新测试类） | 新侧（R53 引擎） |
| --- | --- | --- |
| `InfoExposureQueryStringBlindSpotTest`（15 例） | **9 红 / 6 绿** | **15 绿** |
| `InfoExposureQueryStringPrecisionTest`（R52 的 20 例） | 20 绿 | 20 绿 |
| `plumb-style` 模块测试 | 1 314 run / 0 failures（R52 的读数） | **1 329 run / 0 failures / 0 errors** |

旧侧那 9 条红**恰好是**上表里 9 条「应报」的用例（`parenBoundThenConcatenated`、
`parenBoundThenPlusAssigned`、`parenAssignedToAnExistingName`、`castBoundThenConcatenated`、
`parenBoundBuilderAppend`、`formatWithANonConstantArgument`、`formatWithALocaleOverload`、
`formattedOnTheLiteral`、`formatOnAChainedLiteral`），6 条「应沉默」两侧都沉默 ——
也就是说新侧的绿不是「引擎本来就会报」，也不是「断言太松」。

模块测试的 +15 正好是新测试类（`module-style.log` 里两个类分别 15 / 20，全模块 1 329）。

### 4.2 探针（R52 jar vs R53 jar，同一份探针源码）

| 探针 | R52 jar | R53 jar |
| --- | --- | --- |
| `ControlConcat`（对照组：R52 已能报的形状） | 报 | 报 |
| `ParenBound`（括号绑定） | 沉默 | 报 |
| `FormatQuery`（`String.format`） | 沉默 | 报 |
| `ConcatCall`（`"select ...".concat(data)`） | 沉默 | 沉默（新盲点，留账） |

### 4.3 语料：CWE-89 全族 19 批

19 个批次（扁平拷贝的 **3 662 个文件**）用 R53 的 jar 重扫，逐批与 R52 的产物比 SHA-256：

```
batches: 19 identical, 0 different, 0 missing
all-new.ndjson identical: True
  lines 3420 -> 3420
```

合并产物 `all-new.ndjson` 也是逐字节相同（1 976 072 字节，**3 420 行** = R52 的 3 420 条发现）。
也就是说这一轮在语料上**零位移** —— 原因见 §4.5：这两处形状在语料里是 0 例。

### 4.4 对照家族

**单规则口径**（`rules.mode: whitelist` 只开 `ast-style-info-exposure-querystring`，`cgStrategy: cha`）：

| 家族 | R52 旧侧（同一配置） | R52 新侧 | R53 新侧 |
| --- | --- | --- | --- |
| CWE-566 | 89 条（56 813 字节） | 0 条 | **0 条** |
| CWE-259 | 89 条（48 391 字节） | 0 条 | **0 条** |
| CWE-643 | 90 条（48 959 字节） | 0 条 | **0 条** |

> **口径说明（避免把「零发现」读成「没跑起来」）：** whitelist 只过滤**写进输出**的发现，
> DFA 引擎照旧跑完并在 DEBUG 日志里打出它自己的发现（例如 CWE-566 的日志里有 506 条 DFA 发现）。
> 所以「ndjson 为 0 字节」在这里是「启用的那条规则零发现」，判据是三条同时成立：
> `EXITCODE=0`、`analysis coverage written to …coverage.json`、以及**同一配置下旧侧写出了非零字节**。

**全规则口径**（`allrules.yaml`，`rules.mode: all`，不设 `cgStrategy` / `maxParallelism`）：

| 家族 | R52 jar | R53 jar |
| --- | --- | --- |
| CWE-566 | 4 576 541 字节 / 9 363 行 | **4 576 541 字节 / 9 363 行，SHA-256 相同（`66E5FACA…`）** |

也就是说 R53 的改动没有扰动这个家族里其余 113 条规则的任何一条发现。

### 4.5 普查（四个家族全部 `.java`，排除 `antbuild` 残片）

| 形状 | CWE-89 | CWE-566 | CWE-259 | CWE-643 |
| --- | --- | --- | --- | --- |
| 字面量上调 `concat` / `replace*` / `formatted` | 0 | 0 | 0 | 0 |
| `String.format` | 0 | 0 | 0 | 0 |
| 字面量经括号 / 强转绑定 | 0 | 0 | 0 | 0 |
| 查询形状的行数（旧侧发现数） | 8 970 | 89 | 89 | 90 |

这解释了 §4.3 的零位移：**本轮修的是语料里不存在的形状**。语料只能证明「没有回退」，
不能证明「修好了」—— 后者由 §4.1 的旧侧对照承担。

### 4.6 对「提交进仓库的那份源码」的复核

门禁 `format.py --check` 抓到本轮两个 Java 文件未格式化。格式化之后，派生文档重新生成
（**SHA-256 不变**），测试与门禁全部重跑，并用**由格式化后的源码构建的 jar** 复核了两处测量：

| 复核项 | 结果 |
| --- | --- |
| `plumb-style` 模块测试（格式化后的源码） | **1 329 run / 0 failures / 0 errors** |
| 旧侧（R52 引擎）+ 提交的那份测试文件 | 15 run / **9 failures**（仍是那 9 条应报用例） |
| 探针（格式化后的 jar） | 与格式化前的 R53 探针**逐字节相同**（3 条：`ControlConcat` / `ParenBound` / `FormatQuery`），与 R52 探针不同 |
| CWE-89 b01（格式化后的 jar） | 与 R52 / R53 的 b01 **逐字节相同**（104 676 字节 / 188 行） |

也就是说 §4.1–§4.5 的读数对**提交进仓库的源码**成立，而不是对某个中间产物成立。

## 5. 派生文档

本轮改了检查器的类 javadoc ⇒ `docs/plumb-style-rules.md` 重生成（7 增 2 删，全部是本规则的说明文字）；
`gen_rules_index.py` 重跑后**逐字节不变**（索引里没有这段 javadoc）。

## 6. 没做的（明示）

* **没有改判据的保守方向**：仍然只有「拼进来的值在所在方法内不可证为常量」才报。
* **没有修新发现的盲点**：`"select ...".concat(data)`（以及 `literal.replace(...)` 这类「在字面量上调方法
  造出查询」的形状）两侧都沉默；语料里 0 例，留账。
* **没有重跑全量语料**：本轮只量了 CWE-89 家族与三个对照家族；路线图的精度轨数字一个都没改。
* 扫描产物与脚本在 `D:\work\tmp\r53\`，不在仓库里。
