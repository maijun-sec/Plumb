# R55 —— `ast-security-cleartext-socket-usage`：同类内一跳（双向）的召回扩展

**日期：** 2026-12-31　**基线：** `6f835e66`（R54）
**靶子：** R54 留账的 `send` 缺口 —— 37 个 `bad()` 方法里仍有 19 个沉默，其中一类是
「socket 构造在 `badSink(String data)` 里、敏感数据在 `bad()` 里」（R54 的规则只看**包围方法**）。
**本轮改动：** 同一个检查器（`plumb-style`）+ 一个新测试类（16 例）+ 派生文档 7 行（类 javadoc）。

---

## 0. 五句话

1. **缺口的形状是「同一个类里隔了一次调用」。** `bad()` 拿着口令调 `badSink(data)`，`new Socket(...)`
   在 `badSink` 里；或者反过来，`bad()` 里 `new Socket(...)`，口令从 `badSource()` 拿。
   R54 的判据只看构造所在的**那一个方法**，这两种形状一个都够不着。
2. **修法：** 包围方法没有敏感文本时，在**同一个类**里再走**一跳、双向** —— 找「调用它的方法」或
   「它调用的方法」，其中有敏感文本就算命中。只认**无限定名调用**与 `this.` 调用
   （`other.sink(data)` 是另一个对象，不算）；只走**一跳**（两跳链条保持沉默）。
   离 socket 越远，「这个 socket 载的是敏感数据」的证据越弱，所以不多走。
3. **自写用例 16 条**：新侧 16/16 绿；**旧侧（R54 引擎）恰好 5 条红**，正是 5 条「应报」的一跳用例；
   11 条「应沉默 / 不回退」两侧都绿。模块测试 `plumb-style` **1 370 run / 0 failures / 0 errors**
   （R54 是 1 354，+16 正是新测试类）。
4. **语料：** CWE-319 家族 612 个文件 **828 → 832（+4，移除 0）**，4 条全是 `send` 的 bad 侧
   （`send_21` / `send_41` / `send_42` / `send_45`）；`send` 的 bad 侧覆盖 **18/37 → 22/37**。
   对照家族 CWE-643（在范围的 74 个文件）**100 → 118（+18，移除 0）**。
5. **两个口径都要看：** CWE-319 的 good 侧**一条没动**（468 个方法两侧相同）；CWE-643 的 good 侧
   +10 个方法 —— 它们**确实**在明文 socket 上读 `username||password`（见 §5）。

---

## 1. 缺口：同一个类里隔了一次调用

R54 之后 `send` 仍有 19/37 个 `bad()` 方法沉默，分两类：构造在**另一个文件**、构造在**另一个方法**。
后一类长这样（`send_21`）：

```java
public void bad() throws Throwable {
    PasswordAuthentication credentials = new PasswordAuthentication("user", "AP@ssw0rd".toCharArray());
    data = new String(credentials.getPassword());
    badPrivate = true;
    badSink(data );                       /* 敏感数据在这一侧 */
}

private void badSink(String data) throws Throwable {
    if (badPrivate) {
        socket = new Socket("remote_host", 1337);   /* 明文通道在这一侧 */
        writer.println(data);
    }
}
```

R54 的判据是「构造所在的包围方法里要有敏感文本」，`badSink` 里没有 ⇒ 沉默。
反向形状也有（`send_42`：`bad()` 里 `new Socket(...)`，口令由 `badSource()` 返回）。

## 2. 修法：一跳、双向、只认自己

`visit` 的判据从「包围方法有敏感文本」放宽成「包围方法**或**它一跳之内的邻居方法有敏感文本」：

* **调用方（caller）：** 同类里某个方法用无限定名或 `this.` 调了它，且那个方法有敏感文本
  ⇒ `caller bad()`；
* **被调方（callee）：** 它自己用无限定名或 `this.` 调了同类里某个方法，且那个方法有敏感文本
  ⇒ `callee badSource()`；
* **不跨类：** `other.sink(data)` / `(new ..._22b()).badSink(data)` 的 scope 不是 `this` ⇒ 不算；
* **不走两跳：** `a() → b() → c()` 里敏感文本在 `c()` ⇒ 沉默。

消息与 flow tag 带上这一跳（`-- one call away: caller bad()`），读者能看见证据落在哪里。
**原判据一个字没动** —— 包围方法自己有敏感文本时，行为与 R54 完全一致。

## 3. 自写用例（16 条，`CleartextSocketUsageCrossMethodTest`）

| 组 | 条数 | 期望 | 旧侧（R54） | 新侧 |
| --- | --- | --- | --- | --- |
| 一跳应报（caller ×3、callee ×1、监听套接字 ×1） | 5 | 报 | **5 红** | 全绿 |
| 必须沉默（被调方无敏感文本、调用方无敏感文本、scope 不是 `this`、另一个类里的同名方法、两跳、无调用关系的兄弟方法、helper 里是加密通道、全文无敏感词、helper 里是无关构造） | 9 | 沉默 | 全绿 | 全绿 |
| 不回退（包围方法自己有敏感文本仍报；调用方与包围方法都敏感时**只报一条**） | 2 | 报 / 去重 | 全绿 | 全绿 |

旧侧那 5 条红**恰好是** 5 条「应报」的一跳用例（`sinkCalledFromASensitiveMethod_fires`、
`sinkCalledThroughThis_fires`、`sinkCalledFromAMethodWithACamelToken_fires`、
`listeningSocketInASinkCalledFromASensitiveMethod_fires`、
`sensitiveSourceDeclaredWithAPasswordVariable_fires`）；
9 条「必须沉默」与 2 条「不回退」两侧都绿。连同 R54 的 29 条（25 召回 + 4 原有），新侧 **45/45**。

## 4. 实测

### 4.1 自写用例与旧侧对照

| 量 | 旧侧（R54 引擎 + 新测试类） | 新侧（R55 引擎） |
| --- | --- | --- |
| `CleartextSocketUsageCrossMethodTest`（16 例） | **5 红 / 11 绿** | **16 绿** |
| `CleartextSocketUsageRecallTest`（R54 的 25 例） | 25 绿 | 25 绿 |
| `CleartextSocketUsageCheckTest`（原有 4 例） | 4 绿 | 4 绿 |
| `plumb-style` 模块测试 | 1 354 run / 0 failures（R54 的读数） | **1 370 run / 0 failures / 0 errors** |

### 4.2 CWE-319 家族（612 个 `.java`，排除 `antbuild`，两条 AST 规则）

配置 `cwe319-ast.yaml`（`cgStrategy: cha`），R54 jar vs R55 jar：

| 量 | 旧侧 | 新侧 | 差 |
| --- | --- | --- | --- |
| 发现总数 | 828 | **832** | **+4** |
| `ast-security-cleartext-socket-usage` | 558 | **562** | +4 |
| `ast-security-insecure-communication` | 270 | 270 | 0 |
| 移除的发现 | — | — | **0** |
| bad 方法 | 351 | **355** | +4 |
| good 方法（语料标签） | 468 | 468 | **0** |
| 方法精度 bad/(bad+good) | 0.4286 | **0.4313** | +0.0027 |
| 发现精度 bad/(bad+good) | 0.4239 | **0.4267** | +0.0028 |

新增的 4 条**逐条**（归属用引擎 ndjson 的 `sink_function`）：

| 文件 | 行 | 归属方法 | 命中的一跳 |
| --- | --- | --- | --- |
| `..._send_21.java` | 59 | `badSink(String)` | `caller bad()` |
| `..._send_41.java` | 41 | `badSink(String)` | `caller bad()` |
| `..._send_42.java` | 56 | `bad` | `callee badSource()` |
| `..._send_45.java` | 46 | `badSink(String)` | `caller bad()` |

这 4 个文件里各只有**一处**调用（`badSink(data)` / `badSink()` / `badSource()`），且**都在 `bad()` 里**
（`send_21` 第 48 行、`send_41` 第 83 行、`send_42` 第 49 行、`send_45` 第 89 行），
所以归属落在 `badSink` 不会把 good 侧拉进来 —— 事实是 good 侧一条没动。

### 4.3 对照家族：CWE-643（在范围的 74 个文件，只开 socket 规则）

| 量 | 旧侧 | 新侧 | 差 |
| --- | --- | --- | --- |
| 发现 | 100（bad 36 / good 64） | **118**（bad 44 / good 74） | **+18** |
| 移除的发现 | — | — | **0** |
| bad 方法 / good 方法 | 36 / 62 | **44 / 72** | +8 / +10 |
| 方法精度 | 0.3673 | **0.3793** | +0.0120 |
| 发现精度 | 0.3600 | **0.3729** | +0.0129 |

新增 18 条 = `connect_tcp` 9 条 + `listen_tcp` 9 条；bad 侧 8 条、good 侧 10 条（全是 `goodB2G*`）。
形状是 `_21` / `_41` / `_42` / `_45` 四种变体 × 两个数据流方向。

### 4.4 范围：哪些家族可能动

R55 的判据比 R54 **宽**（R54 要求敏感文本在**包围方法**里，R55 允许在**同类一跳邻居方法**里），
所以范围必须重算，不能沿用 R54 的结论。做法与 R54 相同的普查（26 个家族 / 4 059 个含 socket 构造的文件），
但判据换成 R55 的超集 —— **文件里有 socket 构造，且整份文件里出现过敏感文本**
（不剥注释、扫全文而不是扫方法，两处都是故意的过近似）：

| 量 | 值 |
| --- | --- |
| 含 socket 构造的文件 | 4 059（26 个家族） |
| 其中「构造 + 全文有敏感文本」 | **304**（CWE-319 的 260 + CWE-643 的 44） |
| 这 304 个与 R54 的 `can-change` 集合 | **逐条相同**（`Compare-Object` 无差异） |
| 被本次扫描覆盖 | **全部 304**（CWE-319 整族 612 文件、CWE-643 在范围 74 文件） |

其余 3 755 个在范围文件**按构造不变**（没有敏感文本 ⇒ 一跳也找不到），
不含 socket 构造的家族不可能触发本规则 —— 这是**论证，不是测量**，明示在这里。

### 4.5 对「提交进仓库的那份源码」的复核

门禁 `format.py --check` 抓到本轮两个 Java 文件未格式化。格式化之后：

| 复核项 | 结果 |
| --- | --- |
| `format.py --check` | exit 0（1 938 个源文件） |
| `gen_rules_doc.py` / `gen_rules_index.py` | `docs/plumb-style-rules.md` +7 行（类 javadoc 那一段），index 逐字节不变 |
| `plumb-style` 模块测试（格式化后的源码） | **1 370 run / 0 failures / 0 errors** |
| 格式化前 jar vs 格式化后 jar | **80 958 个条目（其中 77 838 个 `.class`）逐条内容哈希相同** |

最后一行是关键：§4.2–§4.3 的读数来自**格式化前**的 jar，而格式化后重建的 jar 与它**逐条目字节相同**
（`only in A: 0 / only in B: 0 / content differs: 0`）。也就是说这些读数对**提交进仓库的源码**成立，
不需要再扫一遍 —— 这一轮用「字节相同」代替了 R53/R54 的「重扫后逐字节相同」，两者等价，前者更直接。

### 4.6 耗时

本轮**没有**性能主张，但读数要写清楚，因为 phase-1 变慢了：

**先看 612 文件那一次：它看起来慢了 2.3 倍。** R54 jar 昨天 21:26 跑 5 分 21 秒，R55 jar 今天 08:59
跑了 11 分 41 秒。但这两枪**不同日**，不能直接比。

**同日对照（74 文件的 CWE-643，每侧两枪，交替跑）：**

| 枪 | jar | phase-1 | DFA |
| --- | --- | --- | --- |
| 昨天 21:32（基线读数） | R54 | 7 230 ms | 36 805 ms |
| 今天 09:19 | R54 | 10 726 ms | 42 249 ms |
| 今天 09:24 | R54 | 10 713 ms | 45 194 ms |
| 今天 09:10（本轮读数） | R55 | 12 677 ms | 48 763 ms |
| 今天 09:23 | R55 | 9 513 ms | 40 248 ms |

三条结论，都只在这张表能支撑的范围内说：

1. **机器今天比昨天慢。** 同一份 R54 jar、同一份输入、同一份配置：phase-1 7 230 → 10 726 / 10 713 ms，
   DFA 36 805 → 42 249 / 45 194 ms。跨日的耗时比较在这一轮里**无效**。
2. **同日两枪之内，一跳没有可测的代价。** R54 的 phase-1 是 10 726 / 10 713 ms，R55 是 12 677 / 9 513 ms
   —— R55 的两个样本**跨在** R54 的两侧；DFA 同理（R54 42 249 / 45 194 ms，R55 48 763 / 40 248 ms）。
   也就是说「R55 比 R54 慢」这个说法在同日照子里**不成立**。
3. **612 文件那一次只有每侧一枪**，而它的 2.3 倍差距与第 1 条的机器漂移同量级；本轮**没有**在 612 文件上重跑
   同日对照，所以那 2.3 倍**不能**算作本轮改动的代价，也不能算作它无关 —— 记为未归因。

顺带一个确定性读数（两枪之间产物逐字节相同）：

| jar | 三次/两次产物的 SHA-256 |
| --- | --- |
| R54（昨天 21:32、今天 09:19、今天 09:24） | `87C05332…`（三次相同，与 R54 报告里的值一致） |
| R55（今天 09:10、今天 09:23） | `6592E087…`（两次相同） |

## 5. 两个口径：为什么 CWE-643 的 good 侧也涨了

按语料标签，CWE-643 的 good 方法 +10（`goodB2G*`）。看源码（`connect_tcp_21` 的 `goodB2G1Sink`）：

```java
/* assume username||password as source */
String [] tokens = data.split("||");
String username = StringEscapeUtils.escapeXml(tokens[0]);
String password = StringEscapeUtils.escapeXml(tokens[1]);
```

而 `goodB2G1()` 里 `socket = new Socket("host.example.org", 39544); data = readerBuffered.readLine();` ——
**口令对是从一条明文 socket 上读下来的**。语料把它标成 good，是因为 **CWE-643 的 sink 侧**
（XPath 拼接前先 `escapeXml`）修好了；CWE-319 说的是**传输**，而这串凭据已经明文过了一次网。

* **语料标签口径：** 方法精度 0.3673 → 0.3793（发现口径 0.3600 → 0.3729），没有变差；
* **语义口径：** 新增的 18 条里，10 条 good 侧是「明文 socket + `username||password`」，按本规则语义是真发现。

CWE-319 家族里 good 侧**一条没动**（468 个方法两侧相同），所以本轮的 good 侧增长全部落在对照家族。

## 6. 留账（明示）

* **`send` 仍有 15/37 个 `bad()` 方法沉默**（本轮 18 → 22）：**14 个**是 socket 构造在**另一个文件**
  （`_22a` 用 `(new ..._22b()).badSink(data)` 调过去 —— scope 不是 `this`，本轮刻意不认）；
  **1 个**是 `send_61a`：构造在 `bad()` 里，但敏感数据来自**另一个类**的 `(new ..._61b()).badSource()`。
  跨类 / 跨文件要靠过程间分析，本轮只做同类一跳。
* **两跳链条保持沉默**（`a() → b() → c()`，敏感文本在 `c()`）—— 判据是刻意的，不是漏做。
* **没有改包围方法判据**：包围方法自己有敏感文本时，行为与 R54 逐条相同（2 条「不回退」用例钉住，
  其中一条同时钉住「调用方与包围方法都敏感时只报一条」）。
* **612 文件上的 2.3 倍耗时差未归因**（§4.6）：那一枪每侧只有一次，而同日的 74 文件对照（每侧两枪）
  既证明机器今天比昨天慢，也证明同日内一跳没有可测代价。要给 612 文件定论得在同一天里各跑两枪。
* 扫描产物与脚本在 `D:\work\tmp\r55\`，不在仓库里。
