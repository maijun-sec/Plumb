# R52 —— `ast-style-info-exposure-querystring`：只报「拼进了不可证为常量的值」的查询

**日期：** 2026-12-30　**基线：** `199f098b`（R51）
**靶子：** 路线图「精度轨」的第一行 —— 这条规则 TP 2 465 / FP 6 505、精度 0.275，占全语料误报的 29.5 %。
**本轮改动：** 一个检查器（`plumb-style`）+ 一个新测试类（20 例）+ 两份派生文档重生成。

---

## 0. 五句话

1. **旧判据只看字面量。** 任何以 `select ` / `from ` / `insert ` / `update ` / `delete ` / `merge `
   开头的字符串字面量都报 —— 不看有没有拼接、不看拼进来的是不是常量、不看是不是
   `prepareStatement("... where name=?")`。类注释声称「且外层上下文是 controller 端点」，代码里没有这一步。
2. **新判据是两问。** ① 有没有值被拼进这条查询（字面量在 `+` 链里，或它绑定的名字之后被
   `+` / `+=` / `append(...)` 拼了别的东西）；② 拼进来的每个值能不能在**所在方法内**被证明是常量
   （局部变量、每次赋值都是字面量或字面量拼接，可经一层纯 `String` 调用如 `split` / `trim`）。
   任一值不可证（形参、字段、调用结果、方法内没有赋值）就照报。
3. **自写用例 20 条**：新侧 20/20 绿；**旧侧恰好 8 条红**，全是「应沉默」的 SQL 形状。
   11 条「应报」形状两侧都报 —— 新判据没有丢任何应报形状；第 20 条不是 SQL 形状，两侧都沉默。
4. **CWE-89 家族 A/B**：发现 8 970 → 3 420，精度 0.2748 → **0.6491**，**新增 (文件, 方法) 0 条**。
   bad 侧掉的 245 条发现里**拼接 0 条** —— 185 条是 `prepareStatement(...)` 无占位符的静态查询，
   60 条是带 `?` 的参数化查询；丢失全部发现的 95 个 bad\* 方法也全在这一类（坏**源**方法，
   注入 sink 在 `badSink` 里，仍在报）。
5. **顺带发现一处门禁漏洞：** HEAD 上的 `docs/plumb-style-rules.md` / `-index.md` 是陈旧的
   （写 587 条，引擎 588 条 —— R50 新增的 `ast-security-always-false-assertion` 没进这两份文档），
   因为 `check_generated_documents.py` 只覆盖 `gen_rules_overview` / `gen_tool_comparison`，
   而 `gen_rules_doc.py` / `gen_rules_index.py` 没有 `--check` 模式。本轮重生成把这一条补上了。

---

## 1. 旧判据与它为什么误报

```java
// 旧实现（全部逻辑）
String low = v.toLowerCase();
boolean sql = low.startsWith("select ") || low.startsWith("from ") || ... ;
if (!sql) return;
ctx.report(...);          // 到此为止
```

三种形状**完全没有用户输入**，却各报一条：

* **完整静态查询**：`stmt.execute("select * from users where name='admin'")`
* **参数化查询**：`conn.prepareStatement("select * from users where name=?")`（`?` 由 `setString` 传）
* **拼的是方法内常量**：`String data = "foo"; stmt.execute("select ... '" + data + "'")`

在 Juliet CWE-89 里这三者正好就是好侧：每个用例的 `goodG2B()`（好源 + 同一个坏 sink）与
`goodB2G()`（坏源 + 好 sink，即参数化）。所以这一族里**每 1 条真阳性配 2–3 条误报**：
本轮家族实测旧侧是 2 465 / 6 505（精度 0.2748），与路线图的全量读数逐位相同（见 §4.2）。

## 2. 新判据

```java
// ① 有没有值被拼进这条查询？
Expression chain = concatChainOf(s);            // 字面量所在的最外层 '+' 链
if (chain == null) {                            // 不在 '+' 链里：看它绑定的名字之后被谁拼了
  String bound = boundName(s);                  //   String sql = "select ..." / sql = "select ..."
  ... 之后在作用域里找：含该名字直接读的 '+' 链、该名字的 '+='、该名字的 append(...)
}
// ② 拼进来的每个值能不能在所在方法内证明是常量？
for (Expression operand : operandsOf(e))
  if (!isProvablyConstant(operand, method, 0, new HashSet<>(), null)) -> 报
```

「可证为常量」的判据（全部**只认方法内的局部变量**）：

* 名字必须是方法内声明的局部变量（**形参、字段一律不可证**）；
* 它在方法内的**每一次**赋值（声明初始化 + `AssignExpr`）都必须可证为常量；
* 可证为常量的表达式：字面量（串 / 文本块 / 字符 / 整数 / 长 / 浮点 / 布尔 / null）、字面量的 `+` 拼接、
  括号与强转、数组元素（看数组的出处，不看下标）；
* 允许**一层**纯 `String` 调用（`split` `trim` `strip` `substring` `toLowerCase` `toUpperCase`
  `replace` `replaceAll` `replaceFirst` `concat` `toString` `intern` `repeat`），
  接收者可证为常量且实参全部可证；深度上限 2；
* **自累加**（`sql = sql + X` / `sql = sql.trim()`）里对自身的读取按「已被要求为常量」处理
  —— 因为它的其它赋值也必须可证；两个**不同**名字之间的环仍然判为不可证；
* 数组元素被写（`names[0] = other`）⇒ 不可证。

**保守方向：** 任何不可证的形状（形参、字段、无赋值、调用结果、条件表达式、对象创建……）都**照报**，
所以这一轮只可能把发现变成沉默，不会新增误报。

## 3. 语料 A/B 的口径

* **只跑原理上会动的那条规则**：配置 `rules.mode: whitelist` 只启用
  `ast-style-info-exposure-querystring`。已实测确认这个白名单**只过滤 ndjson 输出**（引擎照样跑全部规则、
  日志里能看到 `dfa-taint-*` / `plumb.cwe.396` 等发现），所以两侧 ndjson 里只有这一条规则
  —— CWE-259 对照的 ndjson 实测只有 `ast-style-info-exposure-querystring` 一种 `rule_id`。
  「其它规则没变」不是靠这个白名单证明的，而是靠 §4.3 的 CWE-566 **全规则**对照。
* **调用图换成 `cha`**：整个家族目录（3 682 个文件）用 `cgStrategy: global` 会在解析阶段 OOM（2 g 堆）；
  已实测 40 个文件上 `global` 与 `cha` 的 ndjson **逐字节相同**（115 行，SHA-256 相同）—— 本规则是纯 AST 的、不读调用图。
* **分批**：家族按文件名排序后每 200 个文件一批（19 批 = 18 × 200 + 62），每批一个 JVM，两侧并行。
  **实际输入 3 662 个文件**，家族目录里共 3 682 个 `.java`，排除 20 个：
  14 个 `antbuild/.../Main.java` / `ServletMain.java` 残片（解析失败，两侧都不产生发现），
  以及 6 个**同名**的 `Main.java` / `ServletMain.java`（s01/s02/s03/s04 各一对，扁平批次拷贝只能留一份）。
  已逐个核对这 20 个文件：既没有 `bad*` / `good*` 方法，也没有任何以 `select ` / `from ` / `insert ` /
  `update ` / `delete ` / `merge ` 开头的字符串字面量，所以两侧都不可能从它们得到发现
  —— 旧侧实测 2 465 / 6 505 与路线图全量读数逐位相同（§4.2）也印证了这一点。
* **归属**：先按方法名（`bad*` / `good*`），方法名不是这两类时按文件名后缀
  （variant 81 把 sink 放在 `action` 方法里，靠 `..._bad.java` / `..._goodG2B.java` 区分）。
* **旧侧** = R50 的 jar（引擎与 HEAD `199f098b` 逐位相同，R51 只改文档）；**新侧** = 本轮 r53wt 打包的 jar。
* **精度口径**：`bad / (bad + good)`，按发现条数算；`other` 一类在两侧都是 0 条。

## 4. 实测

### 4.1 CWE-89 家族（实际输入 3 662 个文件，两侧同一个配置与 classpath）

| 侧 | 发现 | bad\* | good\* | 方法 bad\* | 方法 good\* | 精度 bad/(bad+good) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 旧（R50 jar） | 8 970 | 2 465 | 6 505 | 2 315 | 6 225 | 0.2748 |
| 新（本轮 jar） | 3 420 | **2 220** | **1 200** | 2 220 | 1 200 | **0.6491** |

* **新增 (文件, 方法) = 0；丢失 5 120**（bad\* 95、good\* 5 025）。
* **bad 侧掉的 245 条发现里，拼接 0 条**：185 条是 `prepareStatement(...)` 无占位符的静态查询
  （`"select name from users where id=0"`，`database_*` 变体用来读数据的那条），
  60 条是带 `?` 的参数化查询（如 `"update users set hitcount=hitcount+1 where name=?"`）。
  **没有一条注入 sink 被静默。**
* **95 个丢失全部发现的 bad\* 方法**：它们的发现全在上面那 245 条里 —— 这些方法里唯一的 SQL 就是
  那条静态/参数化查询（坏**源**方法，sink 在 `badSink` 里，仍在报）。
* **好侧还剩的 1 200 条** = 20 个 variant × 60 条（21 / 22b / 31 / 41 / 42 / 45 / 51b / 52c / 53d /
  54e / 61a / 66b / 67b / 68b / 71b / 72b / 73b / 74b / 75b / 81），方法名
  `goodG2BSink` 960 / `goodG2B` 180 / `action` 60：**好源不在 sink 方法里**，
  AST 单方法判据看不见另一个方法里的 `data = "foo"`，照报。

### 4.2 与路线图数字的关系

旧侧 bad **2 465** / good **6 505** 与路线图「精度轨」表里这条规则的全量 TP / FP **逐位相同**
（TP + FP = 8 970 = 本轮旧侧家族总发现；精度 0.2748 ≈ 表里的 0.275）。评分器
`docs/juliet-coverage/scripts/eval_findings_cwe_matched.py` 只计「规则的 CWE 与用例目录的 CWE 匹配」的发现
（skip #6），并且跳过 `Main.java` / `ServletMain.java`（skip #3）—— 所以这条规则**计入精度轨的语料面**
就是 CWE-89 家族，本轮的家族级测量即全量口径；本轮批次里丢掉的 6 个同名 `Main.java` / `ServletMain.java`
按评分器本来也不计。**但这条规则不是只在 CWE-89 里响**：旧侧在 CWE-566 / CWE-259 / CWE-643 里
还各有 89 / 89 / 90 条发现（§4.3），它们因 CWE 不匹配而不进这条规则的 TP / FP。
表里的数字是旧判据的读数，**本轮没有改写**。

### 4.3 对照家族（确认只动了这一条规则）

* **CWE-566（家族 64 个 `.java`，其中 2 个 `antbuild` 残片解析失败；配置 `allrules.yaml` =
  `rules.mode: all`，不设 `cgStrategy` / `maxParallelism`）**：总发现 9 452 / 114 条规则 →
  9 363 / 113 条规则；**只有本规则动了**（89 → 0），其余 113 条逐条相同。那 89 条全是同一行
  `dBConnection.prepareStatement("select * from invoices where uid=?")` —— 完全参数化。
* **噪声底（同一 jar、同一配置再跑一遍）**：9 452 / 114 条规则、**0 条规则位移**，两个 ndjson 的
  SHA-256 相同（`BC0EB4ED…`）。CWE-89 家族抽查两个批次重跑（b01 = 506 条、b19 = 139 条），
  也**逐字节相同**。
* **早先那次「配置不在磁盘上」的全规则扫描**：用同一个 jar 与本轮这份配置复算，9 452 / 114 条规则、
  **0 条位移** —— 两份配置等价，本轮把配置写进了 `D:\work\tmp\r52\allrules.yaml` 以便复算。
* **CWE-259（184 个 `.java`，2 个 `antbuild` 残片；单规则配置 `querystring-cha.yaml`）**：89 → **0**。
  89 条全是无占位符的静态 `prepareStatement`（例如 `connection.prepareStatement("select * from test_table")`）；
  方法分布 `bad` 22 / `badSink` 14 / `goodG2B` 7 / `goodG2B1` 15 / `goodG2B2` 15 / `goodG2BSink` 14 / `action` 2。
* **CWE-643（736 个 `.java`，2 个 `antbuild` 残片；同一份单规则配置）**：90 → **0**（37 个文件）。
  90 条全是 `connection.prepareStatement("select name from users where id=0")`；
  方法分布 `bad` 35 / `goodB2G` 21 / `goodB2G1` 15 / `goodB2G2` 15 / `badSource` 2 / `goodB2GSource` 2。
* 这两个家族的 ndjson 里**只有** `ast-style-info-exposure-querystring` 一种 `rule_id`
  （白名单只过滤输出，日志里其它规则照跑）。

### 4.4 口径与已知不确定性

* 归属用**引擎自己给的 `sink_function`**（`bad():void` / `goodG2BSink(String):void` / `action(String):void`），
  不再自己解析源码。variant 81 的 sink 在 `action` 方法里，按文件名后缀（`_bad.java` / `_goodG2B.java`）归属。
* 两侧同一个 jar 家族、同一个配置、同一个 classpath 与 `--source-root`；分批与调用图口径见 §3。
* 「拼接 0 条」是按被丢弃发现所在源码行的形状统计的（`prepareStatement` + `?` / `prepareStatement` 无 `?` /
  含 `+` 的行 / 其它），而不是按规则名推断。
* **确定性**：噪声底只在 CWE-566 全族与 CWE-89 的两个批次上量过（都是逐字节相同）；
  CWE-89 全族两侧各跑一遍，**没有整族重跑**。

## 5. 派生文档与门禁漏洞

* 本轮改了检查器的类 javadoc ⇒ `docs/plumb-style-rules.md` 必须重生成；`gen_rules_index.py`
  顺带重生成 `docs/plumb-style-rules-index.md`。**这两份文档在 HEAD 上本来就是陈旧的**：
  在未改引擎的树（`D:\work\tmp\r52wt`，基线 `199f098b`）上跑 `gen_rules_doc.py`，
  会把 587 改成 588 并补上 `ast-security-always-false-assertion`（R50 的规则）。
* 原因：`scripts/check_generated_documents.py` 的 `GENERATORS` 只有
  `gen_rules_overview` 与 `gen_tool_comparison`，而 `gen_rules_doc.py` / `gen_rules_index.py`
  **没有 `--check` 模式**（连 `argparse` 都没有），所以既进不了这个门禁，也没有别的门禁比对它们。
* **本轮没有改门禁**（那要给两个生成器加 `--check`、再同步 `mutate_generated_documents.py`，
  是一次独立改动）；这里只把漏洞和它的代价写清楚。已验证：暂存索引上
  `check_generated_documents.py` 通过（它只看它覆盖的那四个文档）。

## 6. 没做的（明示）

* **没有重跑全量语料**：路线图「精度轨」表里这条规则的 TP 2 465 / FP 6 505 是 R52 之前的
  全量读数，本轮**没有改写**；本轮只量了 CWE-89 家族与 §4 的对照家族。
* **两处盲点没有修**（语料里 0 例；已用同一个新 jar 实测确认它们沉默）：
  字面量被括号包着再绑定（`String sql = ("select ...")`）、以及
  `String.format("select ... %s", data)`。要修就得改判据并重跑量具，所以留到下一轮。
* **没有改其它规则**；没有跑 `plumb-dfa` / `plumb-main` 的模块测试（本轮只动 `plumb-style`）。
* 扫描产物与脚本在 `D:\work\tmp\r52\`，不在仓库里。
