# R48 —— 程序自带的三种「能力」（CWE-506 能力型形状）

**日期：** 2026-12-30
**靶子：** 路线图 §5 的 CWE-506（118 个文件）里 R47 没做的能力型形状。本轮做其中三个：
截屏写盘（16 文件）、硬编码地址发信（16 文件）、还原文件时间戳（17 文件）= **49 个文件**。
**轮次纪律：** 自写用例 → 旧侧对照 → 模块测试与门禁 → 定向语料 A/B → 只提交自己改动。

---

## 0. 为什么这三个形状各要一条规则

R47 的实测已经说明：CWE-506 里 84 个文件**没有污点源**——它们是「程序做了某件像后门的事」，
不是「攻击者的值流到了某个汇」。能力型形状**每个都要自己的判据**，因为「什么算后门」在每个
形状里是不同的东西：

| 形状 | 文件 | 判据 | 规则 id |
| --- | --- | --- | --- |
| 截屏写盘 | 16 | `Robot.createScreenCapture` 的结果到达 `ImageIO.write` | `dfa-controlflow-screen-capture-to-disk` |
| 硬编码发信 | 16 | 消息的**所有**地址都是程序自带的字面量、**至少一个收件人**、且经 `Transport.send` 发出 | `dfa-controlflow-hardcoded-mail-send` |
| 还原时间戳 | 17 | `setLastModified` 的实参源自**同一个文件**的 `lastModified()` | `dfa-controlflow-file-timestamp-restore` |

三条都是普通 `DfaChecker`，事实按函数保存，**不是** `TaintedCheckerBase`（后者会把未绑定形参
当源，套到 CWE-506 上会在 CWE-78 语料里造出大量误报）。

## 1. 判据，以及每一条为什么必须这样

### 1.1 截屏写盘（HIGH）

* **必须两半都在**：只有截屏不写出去不是这个能力；只写出去但图像不是截屏（内存里画的、文件读进来的）
  是普通图像处理。
* **`ImageIO.write` 的 args[0] 是类名占位**（静态调用），图像在它后面；接收者/类名占位不算图像。
* 写进 `File` 与写进 `ByteArrayOutputStream` **都报**：图片都已经离开屏幕，能力是同一个。

### 1.2 硬编码发信（MEDIUM）

* **所有**地址都必须可证为程序自带的字面量，**未知只会让规则沉默**。理由很直接：一个从配置、
  数据库、请求或形参里取地址的程序是在**发信给用户配的人**，那是普通功能；只有地址写死在源码里
  才是「没人配置过这个目的地」。
* **至少一个收件人**：只有发件人的消息哪儿也不去。
* **地址操作数按位置找，不按类型找**：`addRecipient(RecipientType, Address)` 中间那个是收件人
  类型，按类型判断会把它读成地址而把每一条消息都判死。
* `InternetAddress.parse(...)` 的结果**永远不算字面量**（引擎读不回去）。
* 消息变量被**拷贝**后指向同一个对象 ⇒ 两处名字共享同一份状态（`Message copy = message;`）。

### 1.3 还原时间戳（MEDIUM）

* 实参必须**源自 `lastModified()` 的读**，把当前时间或字面量写回去是「touch」，不隐藏任何东西。
* 读与写必须是**同一个文件**：接收者沿 `MOVE` 别名追到根再比较；一个文件的读配另一个文件的写
  这条规则不认领。
* 拷贝不改变身份：`File same = file; same.setLastModified(v)` 仍然报。

### 1.4 三个形状共同的留账

* **跨函数不报**（事实按函数保存，跨函数版本要接摘要机制）。
* **字段 / 数组元素不追踪**：`this.last = shot; ImageIO.write(this.last, …)` 不报（ARRAYLOAD /
  FIELDLOAD 会把事实丢掉）。
* **收件人类型、未知对象**一律按「未知」处理 ⇒ 只让规则沉默。

## 2. 自写用例

| 测试类 | 例数 | 必报 | 必静默 |
| --- | --- | --- | --- |
| `ScreenCaptureToDiskTest` | 6 | 写文件、写流 | 只检查不写、内存里画的图像、跨函数、经字段回来 |
| `HardCodedMailSendTest` | 7 | 字面量地址、字面量先落变量、经拷贝设地址 | 地址来自形参、地址来自 `parse`、无收件人、交给别的函数 |
| `FileTimestampRestoreTest` | 6 | 同文件写回、经拷贝写回 | 写当前时间、写字面量、跨文件、跨函数 |
| **合计** | **19** | 5 | 14 |

`mvn -pl plumb-dfa -am test -Dtest=ScreenCaptureToDiskTest,HardCodedMailSendTest,FileTimestampRestoreTest`
⇒ **Tests run: 19, Failures: 0, Errors: 0, Skipped: 0**。

**旧侧对照：** 三条规则在父提交里不存在，同一份测试在旧侧**无法编译**——这一轮的「旧侧必须红」
以「旧侧语料零发现」的形式交账（见 §3）。

### 2.1 模块测试

`mvn -pl plumb-main -am test -Dmaven.test.failure.ignore=true`（带 ignore 是为了让 reactor 越过
plumb-dfa 的两条既有失败——否则 `plumb-main` 的数字至今拿不到）：

* **plumb-dfa**：Tests run: 2034, Failures: 2, Errors: 0, Skipped: 155。两条失败是父提交上就在失败的
  两条：`LanguageScopedRuleLoadingTest.csharpRunLoadsNoJvmOnlyChecker`、
  `PhpMethodNameTest.theOtherLanguagesMethodNamesAreReadExactlyAsTheyWere`；本轮 19 个新用例全过。
* **plumb-main**：Tests run: 621, Failures: 52, Errors: 0, Skipped: 31。
* **归属：在父提交 `f23b463e` 的干净 worktree 上用同一条命令整轮重跑**（不是挑几个类试）：
  * plumb-dfa 父树 **2015 / 2 / 0 / 155**——与本树**同样的两条**失败，差值 19 正是本轮的新用例；
  * plumb-main 父树 **621 / 52 / 0 / 31**——与本树**逐位相同**；
  * 两侧的失败**集合**（plumb-dfa 2 条 + plumb-main 52 条 = 54 条）按 `类名.方法名` 逐条对账：
    **两个方向的差集都为空**。

  这 52 条集中在 PHP / Go / Python 侧车驱动的用例上，日志里 sidecar 起不来
  （`node:internal/modules/package_json_reader:301`），属环境问题；其中
  `CheckerLanguageScopeTest.csharpRunBuildsNoJvmChecker` 抱怨的是 built 集合里的 ORM 三个检查器，
  与本轮三条规则无关（父树同样红）。

## 3. 语料 A/B

同一份配置（`cwe113.yaml`：`rules.mode: all`、`cgStrategy: global`、`maxParallelism: 1`）、同一 classpath；
旧侧 = 父提交 `f23b463e`（R47）的 jar，新侧 = 本轮 jar。

### 3.1 CWE-506（118 文件）

| 规则 | 旧侧 | 新侧 | 落在 `bad*` | 落在 `good*` | 其它 |
| --- | --- | --- | --- | --- | --- |
| `screen-capture-to-disk` | 0 | **16** | 16 | 0 | 0 |
| `hardcoded-mail-send` | 0 | **16** | 16 | 0 | 0 |
| `file-timestamp-restore` | 0 | **17** | 17 | 0 | 0 |
| **合计** | 0 | **49** | **49** | **0** | **0** |

* 49 条发现覆盖 49 个文件（16 + 16 + 17），每文件 1 条；**没有任何其它规则的条数变化**
  （脚本按规则 id 逐个对账，位移集合恰好是这三条规则）。
* 全部发现 12 605 → 12 654（+49）。
* **旧侧在这些行上并非全空**——这一点必须写清楚：49 条里有 33 条落在旧侧**已经报过东西**的行上，
  但那些是**附带**规则，不是能力判据：
  * 时间戳 17/17：旧侧同行有 5 条（`ast-style-math-op-literal`、`dfa-boundary-integer-overflow`、
    `dfa-boundary-integer-underflow`、`ast-naming-use-underscores-in-numeric-literals`、
    `ast-style-magic-number`）——它们报的是 `lastModified - 10000L` 这个**表达式**；
  * 截屏 16/16：旧侧同行有 2 条（`ast-style-io-resource-both`、`ast-security-high-entropy-string`）；
  * 邮件 16/16：旧侧同行**零**发现。
  也就是说：**没有一条旧发现在说「程序在做这件事」**，本轮三条规则是第一次把 CWE-506 归到这 49 个文件上。

### 3.2 对照家族

| 家族 | 文件 | 本轮三条规则 | 全部发现（旧 → 新） | 两侧产物 |
| --- | --- | --- | --- | --- |
| CWE-256 明文口令存储 | 63 | 0 → 0 | 14 280 → 14 280 | **SHA-256 相同**（`7BF71C97…C24AAE`） |
| CWE-319 明文传输 | 612 | 0 → 0 | 142 929 → 142 929 | **SHA-256 相同**（`18CC98B0…DC29EA2A`） |

两个对照家族的 `findings.ndjson` **逐字节相同**——不是「条数相同」，是没有任何一条发现被换掉。
按规则 id 逐个对账，位移集合为空。

### 3.3 语料级的误报面

全语料扫一遍这五个 API（`createScreenCapture` / `ImageIO.write` / `Transport.send` /
`setLastModified` / `.lastModified()`）出现在哪些家族：**只有 CWE-506**，
分别是 16 / 16 / 16 / 17 / 17 个文件。所以这三条规则在整个 Juliet 语料里的误报面就是这 49 个文件的
好侧——实测 **0** 条。

本仓自身也量了一遍：把仓里出现这五个 API 字符串的三个文件
（`Z3NativeLibraryCleanerTest` 的 `Files.setLastModifiedTime(...)`、`SinkFamilyReachabilityTest`
里的 `"javax.mail.Transport.send/1"` 字面量、`GoSidecarBuildTest`）用**新 jar** 扫了一遍——
733 条发现里，本轮三条规则 **0 条**。


## 4. 门禁

* `format.py --check`：1930 个源文件全部已格式化（本轮 6 个新文件已就地格式化）。
* `check_test_coverage.py`：796 个测试文件，OK（三个新测试类已进 surefire 允许名单，include 带注释）。
* `check_doc_hygiene.py`：ok。
* `check_juliet_configs.py`：OK —— `docs/juliet-coverage/configs/CWE506.yaml` 必须把三条规则都加进
  白名单：这个门禁要求「CWE 自己的**每一条**规则都被配置启用」，漏一条就挂。
* `capability_baseline.py --check`：no capability lost（三个新检查器显示为 ADDED）。

## 5. 没做的（明示）

* **跨函数**：三条规则的事实都按函数保存——截屏在一处、写盘在另一处不报；消息在一处设地址、
  另一处发送不报；时间戳读在一处、写回在另一处不报。跨函数版本要接摘要机制。
* **字段与数组元素不追踪**：`this.last = shot; ImageIO.write(this.last, …)` 不报；
  收件人数组由别处填充时按「未知」处理 ⇒ 沉默。
* **邮件的判据是有意的窄**：地址只要有一个不是可证字面量就不报。真实程序里把地址写死在源码里的
  通知功能会被报出来（MEDIUM）——这是「能力型」规则的定义，不是漏判。
* **时间戳只认同一个文件**：把 A 的时间写到 B 上不报（本规则不认领这个形状）。
* **CWE-506 剩下的缺口**：`reflection_01`（1 个文件，反射改 `final` 字段）与 `Main` /
  `ServletMain`（两个入口文件，无缺陷）。
* **文件经 socket 外传（32 个文件）不需要新规则**：旧侧 `dfa-taint-cleartext-tx` 已经 32/32 报出，
  全部落在 `bad()`（发现位置是 `BufferedWriter.write(contents)` 那一行），只是归到 CWE-319。
  路线图原定的 R49 因此取消，CWE-510 / CWE-617 顺延到 R49 / R50。
* **没有跑全量语料**；上面只有三个家族。