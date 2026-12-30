# R54 —— `ast-security-cleartext-socket-usage`：补上 CWE-319 的两处召回缺口

**日期：** 2026-12-30　**基线：** `fab237d9`（R53）
**靶子：** CWE-319 家族里两处整族沉默 —— `listen_tcp_*` 三组（`new ServerSocket(...)` 不在类型表）与
`send` 组只覆盖 2/37（敏感词正则的 `\b` 边界卡住 `PasswordAuthentication` / `getPassword()` / `credentials`）。
两者都用 R53 的 jar 实测确认。
**本轮改动：** 同一个检查器（`plumb-style`）+ 一个新测试类（25 例）。派生文档未变（见 §6）。

---

## 0. 五句话

1. **两个缺口都是「少认了一种写法」。** 类型表里没有 `ServerSocket`；敏感词正则要求两侧都是词边界，
   于是 `PasswordAuthentication`、`getPassword()`、`credentials` 一个都匹配不上。
2. **修法：** 类型表加 `ServerSocket`（`SSLServerSocket` 简单名不同，保持沉默）；敏感词在原正则之外
   **再加一条分词匹配** —— 把文本切成词、词切成 camel/数字 token，敏感词必须**从 token 起点开始、
   到 token 终点结束**（或差一个字符且那个字符是复数 `s`），且**不跨词**。所以 `PasswordAuthentication`
   与 `credentials` 进得来，`author` / `authority` / `ping` / `spinning` / `pinned` / `tokenizer` 进不来，
   `access, key` 两个词也拼不成 `accessKey`。注释在分词前先剥掉。
3. **自写用例 25 条**：新侧 25/25 绿；**旧侧（R53 引擎）恰好 9 条红**，全是「应报」的新形状；
   16 条「应沉默 / 不回退」两侧都绿。模块测试 `plumb-style` **1 354 run / 0 failures / 0 errors**
   （R53 是 1 329，+25 正是新测试类）。
4. **语料：** CWE-319 家族 612 个文件，**542 → 828 条（+286，移除 0）**，全部来自本规则；
   `listen_tcp_*` 三组从 0 到各 90 条，`send` 从 2 条到 18 条。CWE-643 的 74 个在范围文件 **50 → 100**。
5. **两个口径都要看：** 按语料标签，bad 方法 224 → 351、good 方法 312 → 468；方法精度 0.4179 → 0.4286。
   涨的 good 侧是 `listen_tcp` 的 `goodB2G()` —— 它**确实**在明文监听套接字上读口令（见 §5）。

---

## 1. 缺口一：`ServerSocket`

`listen_tcp_*` 的 `bad()` 里根本没有 `new Socket(...)`：它 `new ServerSocket(39543)`，
再 `listener.accept()` 拿连接读口令。类型表只有 `Socket` / `DatagramSocket` / `SocketAddress`，
所以三组 111 个 `bad()` 方法整族沉默。

`ServerSocket` 是同一条明文通道的另一半：口令是从 `accept()` 上明文读下来的。TLS 那一半
（`SSLServerSocket`）简单名不同，天然不匹配。

## 2. 缺口二：camel 分词

`send` 组的 `bad()` 里敏感数据长这样：

```java
PasswordAuthentication credentials = new PasswordAuthentication("user", "AP@ssw0rd".toCharArray());
data = new String(credentials.getPassword());
socket = new Socket("remote_host", 1337);
```

`\bpassword\b` 要求 `password` 两侧都不是词字符 —— `PasswordAuthentication`（后面是 `A`）、
`getPassword()`（前面是 `t`）、`credentials`（`credential` 后面是 `s`）**一个都匹配不上**。
反过来，把边界整个去掉会放进 `author`（`auth`）、`ping` / `spinning`（`pin`）、`tokenizer`（`token`）——
所以不能简单地去掉边界。

判据（`mentionsSensitive`）：原正则**不动**（`api_key` / `API-KEY` 这类仍然由它负责），
再或上一条分词匹配 ——

* 文本先剥注释（`/* … */` 与 `// …`），注释不是代码，不能决定一条发现；
* 切成**词**（字母数字的极大连续段），匹配**不跨词** ⇒ `access, key` 不是 `accessKey`；
* 词内切 camel / 数字 token（`Password|Authentication`、`SSL|Socket`、`md5|Password`）；
* 敏感词必须**起于 token 起点、止于 token 终点**，或止于终点前一个字符且该字符是 `s`（复数）。

于是：`PasswordAuthentication` ✓、`getPassword()` ✓、`credentials` ✓、`passwordHash` ✓、
`md5Password` ✓、`tokens` ✓、`secretKeySpec` ✓；`author` ✗（`auth` 后面还有 `or`）、
`authority` ✗、`ping` ✗、`pinned` ✗、`spinning` ✗（`pin` 不在 token 起点）、`tokenizer` ✗。

## 3. 自写用例（25 条，`CleartextSocketUsageRecallTest`）

| 组 | 条数 | 期望 | 旧侧（R53） | 新侧 |
| --- | --- | --- | --- | --- |
| 类型缺口（`ServerSocket`） | 2 报 + 2 沉默 | 报 / 沉默 | 2 红 | 全绿 |
| 分词缺口（camel / 复数 / 数字前缀） | 7 报 | 报 | 7 红 | 全绿 |
| 必须沉默的词（`author` / `authority` / `ping` / `spinning` / `pinned` / `tokenizer` / 两词不拼合 / 注释 / 普通数据） | 9 | 沉默 | 全绿 | 全绿 |
| 不回退（原正则已经认得的形状） | 4 报 + 1 沉默 | 报 / 沉默 | 全绿 | 全绿 |

旧侧 9 条红恰好是 9 条「应报」的新用例；9 条「必须沉默」与 5 条「不回退」两侧都绿 ——
新侧的绿既不是「引擎本来就会报」，也不是「断言太松」。

## 4. 实测

### 4.1 自写用例与旧侧对照

| 量 | 旧侧（R53 引擎 + 新测试类） | 新侧（R54 引擎） |
| --- | --- | --- |
| `CleartextSocketUsageRecallTest`（25 例） | **9 红 / 16 绿** | **25 绿** |
| `CleartextSocketUsageCheckTest`（原有 4 例） | 4 绿 | 4 绿 |
| `plumb-style` 模块测试 | 1 329 run / 0 failures（R53 的读数） | **1 354 run / 0 failures / 0 errors** |

旧侧那 9 条红**恰好是** 9 条「应报」的新用例（2 条 `ServerSocket` + 7 条分词）；
9 条「必须沉默的词」与 5 条「不回退」两侧都绿。模块测试的 +25 正好是新测试类。

### 4.2 CWE-319 家族（612 个 `.java`，排除 `antbuild`，两条 AST 规则）

配置 `cwe319-ast.yaml`（`cgStrategy: cha`），R53 jar vs R54 jar：

| 量 | 旧侧 | 新侧 | 差 |
| --- | --- | --- | --- |
| 发现总数 | 542 | **828** | **+286** |
| `ast-security-insecure-communication` | 270 | 270 | 0 |
| `ast-security-cleartext-socket-usage` | 272 | **558** | +286 |
| 移除的发现 | — | — | **0** |
| bad 方法 | 224 | **351** | +127 |
| good 方法（语料标签） | 312 | **468** | +156 |
| 方法精度 bad/(bad+good) | 0.4179 | **0.4286** | +0.0107 |
| 发现精度 bad/(bad+good) | 0.4133 | **0.4239** | +0.0106 |

新增的 286 条按形状：`listen_tcp_driverManager` 90、`listen_tcp_kerberosKey` 90、
`listen_tcp_passwordAuth` 90、`send` 16。逐形状（发现 bad/good）：

| 形状 | 旧侧 | 新侧 |
| --- | --- | --- |
| `URLConnection_*`（3 组） | 37 / 53 每组 | 37 / 53 每组（不变） |
| `connect_tcp_*`（3 组） | 37 / 53 每组 | 37 / 53 每组（不变） |
| `listen_tcp_*`（3 组） | **0 / 0** | **37 / 53 每组** |
| `send` | 2 / 0 | **18 / 0** |

### 4.3 对照家族：CWE-643（在范围的 74 个文件，只开 socket 规则）

| 量 | 旧侧 | 新侧 |
| --- | --- | --- |
| 发现 | 50（bad 18 / good 32） | **100**（bad 36 / good 64） |
| 新增 | — | **50，全部是 `listen_tcp` 形状** |
| 方法精度 | 0.3673 | 0.3673（不变） |

这个家族在语料里也带 `listen_tcp` 变体，所以类型表一改它就跟着动；**分词匹配在这个家族里
一条都没新增** —— 也就是新加的敏感词判据没有在这里制造任何意外。

### 4.4 范围：哪些家族可能动，为什么其余的不用跑

本规则只在「构造 socket 类型」的地方才可能触发，所以范围按构造调用普查（10 万个文件，字节匹配）：

* **26 个家族、4 059 个文件**含 `new Socket / DatagramSocket / SocketAddress / ServerSocket`
  （含 `new java.net.Socket(...)` 这种限定名写法），其中 2 044 个含 `ServerSocket`。
  其余家族一条 socket 构造都没有 ⇒ 本规则不可能触发 ⇒ 不动。
* 在这 4 059 个文件里，**只有 304 个可能变化**（CWE-319 的 260 + CWE-643 的 44）。
  判据是构造性的：一条新发现要么来自新类型 `ServerSocket`（需要所在方法里有敏感文本），
  要么来自分词匹配（需要 15 个敏感词之一以 token 对齐的形式出现在文本里）。
  一个文件若**整份**既没有 token 对齐的敏感词、也没有正则能命中的敏感词，它就产生不出新发现。
* 这 304 个可能变化的文件**全部**被本次扫描覆盖：CWE-319 整族 612 个文件（§4.2）、
  CWE-643 在范围的 74 个文件（§4.3）。
* 其余 3 755 个在范围文件**按构造不变**，没有扫描 —— 这是论证，不是测量，明示在这里。

### 4.5 对「提交进仓库的那份源码」的复核

门禁 `format.py --check` 抓到本轮两个 Java 文件未格式化。格式化之后：

| 复核项 | 结果 |
| --- | --- |
| `format.py --check` | exit 0（1 937 个源文件） |
| `gen_rules_doc.py` / `gen_rules_index.py` | 两份文档**逐字节不变**（git 无改动） |
| `plumb-style` 模块测试（格式化后的源码） | **1 354 run / 0 failures / 0 errors** |
| CWE-319 新侧（格式化后的 jar） | 与格式化前**逐字节相同**（828 行，SHA-256 `156D4F60…`） |
| CWE-643 新侧（格式化后的 jar） | 与格式化前**逐字节相同**（100 行，SHA-256 `87C05332…`） |

也就是说 §4.1–§4.4 的读数对**提交进仓库的源码**成立。

### 4.6 `send` 仍然沉默的 19 个 `bad()` 方法

`send` 组 37 个 `bad()` 方法里，本轮命中 18 个（原来 2 个）。剩下 19 个的形状：

* **13 个**是变体把 socket 构造拆到了**另一个文件**（`_22a` / `_51a` / `_52a` / … 的构造在 `_b` / `_base` 里）；
* **6 个**是构造在**另一个方法**里，例如 `send_21` 的 `bad()` 里只有 `PasswordAuthentication`，
  `new Socket(...)` 在 `badSink(String data)` 中。

本规则是**单方法**启发式（构造所在的包围方法里要有敏感文本），跨方法 / 跨文件要靠过程间分析 —— 留账。

## 5. 两个口径：为什么 good 侧也涨了

按语料标签，本轮 bad 方法 +127、good 方法 +156。涨的 good 侧几乎全部是 `listen_tcp_*` 的
`goodB2G()`：

```java
listener = new ServerSocket(39543);
socket = listener.accept();
password = readerBuffered.readLine();          /* 明文读下来的 */
/* FIX: Decrypt password before using in PasswordAuthentication() */
```

语料把它标成 good，是因为**sink** 侧（用之前先解密）修好了；但 CWE-319 说的是**传输**，
而口令已经明文过了一次网。按本规则的语义（同一个方法里既有明文通道又有敏感数据），
这条发现是真的 —— 所以：

* **语料标签口径：** 方法精度 0.4179 → 0.4286（发现口径 0.4133 → 0.4239），并没有变差；
* **语义口径：** 新增的 286 条里，`listen_tcp` 的 270 条都是「明文监听套接字 + 口令」。

两个口径都写进 §4，读者自己取。

## 6. 派生文档

本轮改的是**文件头注释**与**方法 javadoc**；类 javadoc（`docs/plumb-style-rules.md` 的来源）未变。
`gen_rules_doc.py` / `gen_rules_index.py` 在格式化后的源码上重跑，**两份文档逐字节不变**
（`docs/plumb-style-rules.md` 仍是 291 708 字节，git 无改动）。

## 7. 留账（明示）

* **`send` 仍有 19/37 个 `bad()` 方法沉默**（本轮 2 → 18）：13 个是变体把 socket 构造拆到了另一个文件
  （`_22a` / `_51a` / … 构造在 `_b` / `_base`），6 个是构造在 `badSink(String data)` 这类**另一个方法**里
  （`send_21` 等）。本规则是**单方法**启发式，跨方法 / 跨文件要靠过程间分析。
* **`SSLServerSocket` / `SSLSocketFactory` 之外的加密通道**（如应用层自己包 TLS）本规则一律沉默 —— 认不出就不动。
* **没有改原正则**：它认得的形状一个都没动（4 条「不回退」用例钉住）。
* 扫描产物与脚本在 `D:\work\tmp\r54\`，不在仓库里。
