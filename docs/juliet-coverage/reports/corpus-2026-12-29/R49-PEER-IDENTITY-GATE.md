# R49 —— 对端身份门控（CWE-510 陷阱门）

**日期：** 2026-12-30
**靶子：** 路线图 §5 的 CWE-510「陷阱门」（66 个用例）。
**轮次纪律：** 自写用例 → 旧侧对照 → 模块测试与门禁 → 定向语料 A/B → 只提交自己改动。

---

## 0. 实测先纠正路线图：66 其实是四个子族

路线图那一行写的是「CWE-510 陷阱门 | 66 | 用主机名判定执行特殊逻辑」。实测把 66 拆开
（66 个用例文件 + `Main` + `ServletMain` = 68 个文件）：

| 子族 | 文件 | bad 形状 | 旧侧（本族配置 `CWE510.yaml`） |
| --- | --- | --- | --- |
| `hostname_based_logic` | 17 | `socket.getInetAddress().getHostName().equals("admin.google.com")` 被分支消费 | 0 |
| `ip_based_logic` | 17 | 同上，`getHostAddress().equals("192.168.30.123")` | 0 |
| `network_connection` | 16（bad-only） | `new URL("http://123.123.123.123:80")` + `openStream()` | **16/16 已报** |
| `network_listen` | 16（bad-only） | `new ServerSocket(port)` + `accept()` | 0 |

* **端点那 16 个不占轮次**：旧侧在家族自有配置下 16/16 报出，落在 `new URL(...)` 那一行，
  规则是 `ast-security-insecure-communication`（CWE-319）——与 R48 的「文件经 socket 外传」
  同一性质：形状已被覆盖，只是归到别的 CWE。
* **监听那 16 个不认领**：任何服务器都监听；而且这一族自己的好侧就在监听
  ——`hostname_based_logic` 的 `good1()` 里同样是 `new ServerSocket(port)` + `listener.accept()`，
  一条「监听」规则会在好侧报出来。

所以这一轮真正要写规则的只有**门控那 34 个文件**。

## 1. 判据，以及每一条为什么必须这样

新规则 `dfa-controlflow-peer-identity-gate`（HIGH，CWE-510），独立 `DfaChecker`，
事实按函数保存。三半必须都在同一个函数里：

1. **值必须是对端的身份**：`getHostName()` / `getHostAddress()`，且接收者来自
   `Socket.getInetAddress()`。程序自己的名字（`InetAddress.getLocalHost()`）不是对端；
   形参或配置里来的名字不是程序选的身份。
2. **另一侧必须是程序自带的字符串字面量**（直接写出，或经一个持有字面量的局部变量）。
   跟配置里的白名单比较是普通访问控制，报出来会让每一条访问控制都中招。
3. **结果必须被分支消费**（`BRANCH`，含经 `!` 与 `&&`/`||` 传下去）。只打印、只记录、
   只存起来的比较什么都没决定。

**刻意不认领的（都用例钉住）：**

* **loopback 字面量**（`localhost` / `127.0.0.1` / `::1` / `0.0.0.0` / 空串）：
  「只服务本机」是最常见的合法主机判断，报出来会把真门控淹没。
* **前缀与序比较**（`startsWith` / `compareTo` / `switch`）与 `Objects.equals`：
  同一个门控的另一种写法，「主机名的前缀意味着什么」要单独判断。
* **servlet 写法**（`request.getRemoteAddr()` / `getRemoteHost()`）：同一个缺陷，
  但这份语料量不到，所以不认领。
* **跨函数**：事实按函数保存，比较在一处、分支在另一处不报。

**发现落在分支上，用 `TraceNode.Op.SINK_TRUST_BOUNDARY`。** 不新增枚举值：新增一个 `Op` 要动`scripts/capability-baseline.json`，而这个门控的语义（程序按对端是谁来决定信不信任）用既有的信任边界汇就能说清。

**接收者类型解析不出来时不算沉默。** `"admin.example.com".equals(host)` 这种写法里，
前端给 `equals` 的 owner 是 `scope`（字面量接收者没有声明类型），所以 owner 同时认
`String` 与 `scope`；`getInetAddress` 同理。判据由「对端身份 + 字面量 + 分支」这三半承担，
不由 owner 的拼写承担。

## 2. 自写用例

`PeerIdentityGateTest`：**15 例，6 必报 + 9 必静默**。

| 必报（6） | 必静默（9） |
| --- | --- |
| 主机名门控、IP 门控、字面量作接收者、经拷贝的身份、存进 boolean 再分支、取反的门 | 只拼进消息、只记录不分支、跟形参比较、`localhost`、`127.0.0.1`、程序自己的主机名、前缀比较、两个对端身份互比、两半分在两个函数 |

`mvn -pl plumb-dfa -am test -Dtest=PeerIdentityGateTest`
⇒ **Tests run: 15, Failures: 0, Errors: 0, Skipped: 0**。

**旧侧对照：** 规则在父提交（R48）里不存在，同一份测试在旧侧**无法编译**——本轮的「旧侧必须红」
以「旧侧语料零发现」的形式交账（见 §3）。

## 3. 语料 A/B

同一份配置（`cwe113.yaml`：`rules.mode: all`、`cgStrategy: global`、`maxParallelism: 1`）、同一 classpath；
旧侧 = 父提交 `0d51d4bd`（R48）的 jar，新侧 = 本轮 jar。

### 3.1 CWE-510（68 文件）

| 规则 | 旧侧 | 新侧 | 落在 `bad*` | 落在 `good*` | 其它 |
| --- | --- | --- | --- | --- | --- |
| `peer-identity-gate` | 0 | **34** | 34 | 0 | 0 |

* 34 条覆盖 34 个文件（hostname 17 + ip 17），每文件 1 条；**没有任何其它规则的条数变化**
  （按规则 id 逐个对账，位移集合恰好是这一条规则）。
* 全部发现 10 240 → 10 274（+34）。
* **家族自有配置**（`CWE510.yaml`）：16 → **50**——端点那 16 条一条不少、一条不多地留在原处，
  门控 34 条是新增的全部。
* **旧侧在这些行上并非全空**——这一点必须写清楚：34 条**全部**落在旧侧已经报过东西的行上，
  但那些是**附带**规则，没有一条在说「程序按对端身份决定行为」：
  `dfa-taint-null-deref-from-return` 34、`dfa-taint-null-dereference` 34、
  `ast-security-null-deref-from-return-ast` 32、`ast-design-law-of-demeter` 34、
  `ast-style-literals-first` 34，以及只在 IP 子族上的 `ast-security-hardcoded-ip` 17 /
  `ast-security-avoid-coded-ip` 17（它们报的是那个 IP 字面量本身）。

### 3.2 对照家族

同一份配置（`cwe113.yaml`：`rules.mode: all`、`cgStrategy: global`、`maxParallelism: 1`）、
同一 classpath，旧侧 = 父提交 `0d51d4bd`（R48）的 jar，新侧 = 本轮 jar。

| 家族 | 文件 | 旧侧全部发现 | 新侧全部发现 | 位移的规则 | 两侧 ndjson |
| --- | --- | --- | --- | --- | --- |
| CWE-506 嵌入式恶意代码 | 118 | 12 654 | 12 654 | 无 | SHA-256 相同 `E1C98F5445C7139C…` |
| CWE-256 明文存口令 | 63 | 14 280 | 14 280 | 无 | SHA-256 相同 `7BF71C97FD562DF4…` |
| CWE-319 明文传输 | 612 | 142 929 | 142 929 | 无 | SHA-256 相同 `18CC98B0427133B2…` |

按规则 id 逐个对账：三个家族里**没有任何一条规则的条数变化**（`rules whose count moved: none`），
本轮规则在三个家族上各 **0** 条。CWE-319 是这一轮最要紧的对照 —— 本族「端点」那 16 个文件
归的就是 CWE-319（`ast-security-insecure-communication`），这一族必须一动不动。

### 3.3 语料级的误报面

全语料扫 `getHostName` / `getHostAddress`：**98 处，只出现在 CWE-510 的这 34 个文件里**；
其中 `getHostName()/getHostAddress().equals(...)` 的形状 **34 处，每个文件 1 处，全在 `bad()`**
（好侧一律只把名字拼进消息）。所以这条规则在整个 Juliet 语料里的误报面就是这 34 个文件的好侧
——实测 **0** 条。

本仓自身也量了一遍：仓里出现这些 API 字符串的三个文件（`TaintedCheckerBase` 里的
`"getHostName"` 字面量、规则自身、用例自身）跑这条规则，**0** 条。

## 4. 门禁

* **模块测试**（`mvn -pl plumb-main -am test -Dmaven.test.failure.ignore=true`，父提交同一命令）：
  `plumb-dfa` **2034 → 2049**（+15 = 本轮新用例），失败 2 / 错误 0 / 跳过 155 两侧相同；
  `plumb-main` **621 / 52 / 0 / 31** 两侧逐位相同；其余 11 个模块逐位相同。
  两侧失败用例按 `类名.方法名` 各 54 条，**双向差集为空**。
* `format.py --check`：1932 个源文件全部已格式化（就地格式化后本轮两个新文件未被改动）。
* `check_test_coverage.py`：797 个测试文件，OK（新测试类已进 surefire 允许名单，include 带注释）。
* `check_doc_hygiene.py`：ok。
* `check_juliet_configs.py`：OK —— `docs/juliet-coverage/configs/CWE510.yaml` 必须启用本轮规则：
  这个门禁要求「CWE 自己的**每一条**规则都被配置启用」，漏一条就挂。
* `check_doc_numbers.py`：**红**，而且在父提交上就已经是红的 —— 8 个陈旧数字，每个差 4
  （`docs/tech/ARCHITECTURE.md` 与其中文版各 3 个、`docs/tech/CROSS-FUNCTION-AI-TRACE.md` 与其
  中文版各 1 个）。本轮让它再差 1 的有两个（`plumb-dfa` 的 `.java` 文件数、注册的 DFA checker 数），
  其余 6 个与本轮无关。这 8 个数字是前几轮留下的漂移，不属于本轮改动，单独一个提交处理。
* `capability_baseline.py --check`：no capability lost（`PeerIdentityGateChecker` 显示为 ADDED）。

## 5. 没做的（明示）

* **跨函数**：比较在一处、分支在另一处不报（事实按函数保存）。
* **字段与数组元素不追踪**：`this.host = …; if (this.host.equals("…"))` 不报。
* **不认领的写法**：前缀比较、序比较、`switch`、`Objects.equals`、servlet 的
  `getRemoteAddr()` / `getRemoteHost()`。
* **loopback 字面量不报**：这是有意的窄化（理由见 §1），不是漏判。
* **监听形状（16 个文件）不认领**、**端点形状（16 个文件）不新增规则**：理由见 §0。
* **事实不按基本块失效**（与上一轮三条规则一致）：门控事实一旦建立，在函数内一直有效。
  若持有门控结果的变量在另一个块里被重新赋值，而引擎的访问顺序让分支先被看到，
  规则可能多报或漏报。语料里没有这种形状（实测误报 0）。
* **没有跑全量语料**；上面只有三个家族。
