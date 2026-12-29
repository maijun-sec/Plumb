# R47 —— 程序自带的编码载荷被执行（CWE-506）

**日期：** 2026-12-30
**靶子：** 路线图 §5 的 CWE-506（118 个文件）。本轮只做其中「载荷解码后交给命令执行」的形状。
**轮次纪律：** 自写用例 → 旧侧必须沉默 → 模块测试与门禁 → 定向语料 A/B → 只提交自己改动。

---

## 0. 这个家族不是一条污点规则能覆盖的

CWE-506 的 118 个文件分成 7 个形状，其中只有两个带载荷：

| 形状 | 文件 | 形状 |
| --- | --- | --- |
| `base64_encoded_payload` | 17 | 字面量 → Base64 解码 → `Runtime.exec` |
| `aes_encrypted_payload` | 17 | 字面量 → 十六进制循环 → `Cipher.doFinal` → `Runtime.exec` |
| `screen_capture` | 16 | `Robot.createScreenCapture` + `ImageIO.write` |
| `email` | 16 | `Transport.send` |
| `file_transfer_listen_tcp` | 16 | 读文件 → socket 写出 |
| `file_transfer_connect_tcp` | 16 | 读文件 → socket 写出 |
| `file_properties` | 17 | `file.setLastModified(...)` |
| `reflection` / `Main` / `ServletMain` | 3 | 反射与入口 |

后五个形状**没有污点源**：它们是「能力型」模式（程序做了某件像后门的事），不是「攻击者的值流到了
某个汇」。本轮只做前两个形状，**其余 84 个文件本轮不报**，见 §5。

## 1. 判据（三条缺一不可）

1. **解码器的输入必须可证常量。** 常量是一个格：字面量是常量；只由常量算出来的变量是常量；
   形参、字段读、引擎看不进去的调用结果**不是**常量；常量与未知混在一起的结果也不是常量。
   方向是安全的——未知只会让规则沉默，不会让它报错。
2. **解码器必须是「隐藏输入」的那一类**：`decodeBase64` / `parseBase64Binary` /
   owner 含 `Base64` 的 `decode` / owner 含 `Cipher` 的 `doFinal`。
3. **解码结果必须到达一个启动进程的调用**：目录里的 `command.sinks` 家族，且方法名是
   `Runtime.exec` / `ProcessBuilder.command` / `ProcessBuilder.<init>`。
   家族里还有「把命令写进流」的条目（`OutputStream.write`），写命令不等于运行命令，**不报**。

**为什么这不是命令注入（CWE-78）：** 没有任何外部值能决定这条命令——载荷是程序自己带的。
污点规则问的是「攻击者能不能选这条命令」，这里的答案是不能；缺陷是**程序自己选了它并且把它藏起来**。

## 2. 实现

`EmbeddedPayloadExecChecker`（`checkers/controlflow`，普通 `DfaChecker`，事实按函数保存）：

* **常量格**：`MOVE` / `BINOP`（两侧都常量）/ `UNARYOP` / `NEW`（实参全常量）/ `NEWARRAY`（长度常量）/
  `ARRAYLOAD` / `ARRAYSTORE`（存入未知值会把数组的常量事实**拿走**；存入常量不会把未知数组**提升**成常量）/
  14 个只做形状变换的调用（`getBytes`、`charAt`、`length`、`digit`、`valueOf`…）——不在名单上的调用一律当作看不进去。
* **解码格**：解码器调用且实参（除接收者/类名占位外的每一个）都是常量 ⇒ 结果记为 decoded；
  decoded 经 `MOVE` / `NEW` / `BINOP` / `UNARYOP` / 形状变换调用继续传播。
* **汇**：查 `ctx.config().sinkFamilies()` 的 `command.sinks` + 进程启动判据。

**自伤与修正（记录下来是因为它就是「旧侧为什么沉默」的第一版）：** 解码输入的常量判定第一版只认
**字面量操作数**（`instanceof TacOperand.Const`），于是 `String encodedPayload = "...";` 这种先落变量的
写法通不过判定 ⇒ 34 个文件全部沉默。改成用常量格（变量也算）之后才有了下面的读数。

## 3. 测量

### 3.1 自写用例

`EmbeddedPayloadExecTest`（7 例，全绿）：2 条必须报（base64 形状、AES+十六进制循环形状），
5 条必须沉默（明文命令、解码后只打印、**解码器输入是形参**、解码后写进流、解码与执行不在同一函数）。

**旧侧对照：** 这条规则在父提交里不存在，同一份测试在旧侧**无法编译**——「旧侧必须红」在这一轮
以「旧侧语料零发现」的形式交账（见 3.2）。

### 3.2 语料 A/B

同一份配置（`cwe113.yaml`：`rules.mode: all`、`cgStrategy: global`）、同一 classpath；
旧侧 = 父提交（R45+R46）打出的 jar，新侧 = 本轮 jar。

| 家族 | 文件 | 旧侧本规则 | 新侧本规则 | 全部发现 |
| --- | --- | --- | --- | --- |
| CWE-506 | 118 | 0 | **34**（全部落在 `bad()` 方法） | 12 571 → 12 605（+34，无其它规则位移） |
| CWE-256 明文口令存储 | 63 | 0 | 0 | 14 280 → 14 280（**逐位相同**） |
| CWE-319 明文传输 | 612 | 0 | 0 | 142 929 → 142 929（**逐位相同**） |

* 34 条发现**恰好覆盖 34 个载荷文件**（17 + 17），每文件 1 条，方法归属 34/34 落在 `bad()`，
  `good*` 0 条。
* 两个对照家族都是**大量使用 Base64 解码**的家族，本规则在它们身上零发现；CWE-256 两侧发现总数
  逐位相同。
* 语料级前提（全语料扫一遍「同时含解码器与命令执行」的文件）：**只有这 34 个文件**，所以这条规则
  在语料里的误报面就是这 34 个文件的好侧——实测为 0。

**口径说明：** A/B 用的 jar 是在 `google-java-format` 重排这两个新文件**之前**打出来的；
重排只动空白，不改语义（重排后重跑 7 例仍全绿）。

## 4. 门禁

* `format.py --check`：1925 个源文件全部已格式化（本轮新增两个文件已就地格式化）。
* `check_test_coverage.py`：793 个测试文件，OK。
* `check_doc_hygiene.py`：ok。
* `check_juliet_configs.py`：OK —— `docs/juliet-coverage/configs/CWE506.yaml` 必须把本规则加进
  白名单，否则「CWE 自己的规则没被配置启用 ⇒ 覆盖数字说明不了它」这一条会挂。
* `capability_baseline.py --check`：no capability lost（新增的检查器显示为 ADDED）。

## 5. 没做的（明示）

* **其余 5 个形状**（截屏 / 邮件 / 文件传输 / 文件属性 / 反射，共 84 个文件）：能力型模式，
  每一条都要单独判据，单独一轮。
* **跨函数**：解码与执行不在同一个函数时不报——事实按函数保存，跨函数版本要接摘要机制。
* **数组元素**：`String[] cmd = { decoded }; exec(cmd);` 不报（本轮不追踪数组元素）。
* **字段里的载荷**：不追踪字段。
* **没有跑全量语料**；上面只有三个家族。
