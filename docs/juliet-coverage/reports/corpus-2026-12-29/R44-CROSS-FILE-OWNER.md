# R44 —— 点名了一个程序里没有的类

**日期：** 2026-12-29　**基线：** `a53155c7`（R43/R44 均未提交）
**靶子（执行中被重述）：** 原靶子是「跨文件调用的边接错方法」。实测后重述为
**「调用点点名了一个程序里没有的类，解析器却退回裸名索引，把边接到了另一个类的同名方法上」**。

---

## 0. 五句话

1. **R43 的结论方向是反的。** 「整库扫描比切块扫描少 6 条」不是整库丢了发现——那 6 条全部落在
   `goodG2BSink`（Juliet 的「好源→坏汇」缓解路径，源是硬编码 `"foo"`），**按语料标签就是误报**；
   整库扫描在同文件的 `badSink` 上有真阳性。**多出来的 6 条是切块侧的误报，整库更精确。**
2. **机制不是「边接错 ⇒ 摘要找不到 ⇒ 丢发现」。** 新加的 owner 审计在整库是 **0 条**错接，
   只在 c01/c02 各 3 条；而那 3 条的成因是**调用点点名的类不在程序里**（切块把 `52b` 与 `52c`
   切到了两块），owner-aware 索引查不到 ⇒ 退回裸名索引 ⇒ 边接到**另一个类**的同名方法。
3. **真正的危害是「假干净」。** `DfaEngine` 的参数干净度契约照着这条假边记判定：一个**到不了任何
   函数**的调用点，用它的字面量实参把**另一个类**的同名形参标成了「每个调用点都传干净值」，
   于是那个函数形参不再是源，**放在它 sink 上的真阳性消失**——消失在一个与该调用点毫无关系的文件里。
4. **修法：** 点名了一个程序里没有的**类型** ⇒ 这条调用到不了任何函数 ⇒ **不接边、不给任何形参判定**。
   「类型」由**接收者操作数**判定（静态调用是常量类名，实例调用是接收者的静态类型）；
   接收者类型未知时 owner 是变量名或字面量 `scope`，那不是「这个类不在这里」，**保持保守解析不变**。
   「程序里有哪些 owner」读 `enclosingClass` / `declaringScope` / `module` / **签名里点名的 owner** 四处
   —— 少了最后一处会误伤模块级语言（见 §4.3）。
5. **实测：** 整库 2 820 条**零位移**；c00/c01/c03 零位移；c02 800 → 795，**少掉的 5 条全部在
   `goodG2BSink`**（按标签全为误报）。切块并集与整库的差 **6 → 1**。

---

## 1. 两条诊断（证人）

两条都是**常驻但只在异常时发声**：正常扫描零成本。

### 1.1 调用图 owner 审计（`GlobalCallGraphBuilder`）

每个点名了 owner 的调用点，若解析到**另一个类**，打一条 WARN（上限 50 条），结束时报真实总数：

```
call site names owner CWE89_..._executeQuery_52c but the edge resolves to
  testcases.CWE89_SQL_Injection.s01.CWE89_..._executeQuery_52b
  (caller ..._52b :: badSink(String):void, callee CWE89_..._52c.badSink/1,
   candidates for the named owner null)
GlobalCallGraph owner audit: 3 call site(s) named an owner and resolved to another class
```

### 1.2 参数干净度判定审计（`DfaEngine`）

`-Dplumb.diag.paramClean=<合并键子串>` 打开；每个判定点各记一条原因，最后一轮定点后打印：

```
param-clean audit probe.Alpha :: runSink(String):void#0 -> always clean: true |
  verdicts of the last round: [CLEAN (literal argument) from probe.Beta :: go():void:5]
```

这一行就是「假干净」的**运行时证人**：`probe.Beta` 调用的是 `new Gamma().runSink("harmless")`，
而 `Gamma` **不在程序里**——`Beta` 那一行代码到不了 `Alpha`，却把 `Alpha` 的形参判成了干净。

---

## 2. 证人推翻的两件事

### 2.1 「整库丢 6 条」是反的

`D:\work\tmp\r44\removed.py` 逐条读 enclosing 方法：

| 文件:行 | enclosing 方法 |
| --- | --- |
| `connect_tcp_executeBatch_71b.java:110` | `goodG2BSink(Object dataObject)` |
| `connect_tcp_executeQuery_21.java:493` | `goodG2BSink(String data)` |
| `connect_tcp_executeQuery_22b.java:249` | `goodG2BSink(String data)` |
| `connect_tcp_executeQuery_41.java:190` | `goodG2BSink(String data)` |
| `connect_tcp_executeQuery_51b.java:105` | `goodG2BSink(String data)` |
| `connect_tcp_executeQuery_52c.java:105` | `goodG2BSink(String data)` |

`goodG2B`/`goodB2G` 是 Juliet 的缓解用例：源是硬编码字符串，**该路径上的污点发现按标签就是误报**。
整库扫描在同文件的 `badSink` 上有真阳性（`22b:41`、`21:125`、`41:48`）。

### 2.2 owner 错接的成因是「被点名的类不在程序里」

| 跑法 | 墙钟 | 发现 | owner 错接（旧侧） |
| --- | --- | --- | --- |
| library（200 文件） | 129.7 s | 2 820 | **0** |
| c00 | 39.6 s | 637 | 0 |
| c01 | 45.5 s | 753 | **3** |
| c02 | 49.2 s | 800 | **3** |
| c03 | 46.7 s | 636 | 0 |

c02 的三条全是同一个形状（`52b :: badSink` / `goodG2BSink` / `goodB2GSink` → `52c.badSink/1` →
解析到 `52b`），而 **`..._executeQuery_52c.java` 在 c03，不在 c02**：

```
c00: 52b + 52c
c01: 52b + 52c
c02: 52b        ← 52c 不在
c03: 52c        ← 52b 不在
```

`CallGraphBuilder.ownerCandidatesFor` 的三级查找（原样 owner → 简单名 owner → 模块类拼写）全部
miss 之后返回 `null`；`GlobalCallGraphBuilder.resolveByNamedOwner` 拿到 `null` 就**继续往下走**
`r48ResolveCalleeSigCore`，那一路按**裸名**查——裸名索引不认类，于是边落到了 `52b` 自己身上。

`DfaEngine.resolveCallee` 是另一条独立的解析路径，同一个缺陷的第二个入口：
`if (cands.size() == 1) return cands.get(0);` 这一行**在检查 owner 之前**，所以裸名只有一个候选时
连 owner 都不看就返回；候选多于一个时 owner 查找全部 miss ⇒ 返回 `null` ⇒
`computeParamOrigins` 的 `callee == null` 分支把**裸名下的所有候选**的形参标脏。
两个方向都是「一个到不了任何函数的调用点决定了某个函数的形参契约」。

---

## 3. 修法

**判据（`CallGraphBuilder.namesAbsentOwnerType`）：** 调用点**点名了 owner**、**接收者操作数说这个
owner 是一个类型**、并且**程序里没有这个类**。

「接收者操作数说这个 owner 是一个类型」有两种形状，都是前端已经写进 IR 的：

* 静态调用 `ClassName.method(x)` —— `args[0]` 是 `Const.ofString(classScopeFqn)`；
* 实例调用 `new ClassName().method(x)` —— `args[0]` 是那个 NEW 的临时变量，其静态类型就是该类。

**不满足就一律不动：** owner 是变量名（`sb.append/1`、`LOG.info/1`）或字面量 `scope` 时，
接收者类型是 `UNKNOWN` 或与 owner 对不上——那是「我不知道是哪个类」，不是「这个类不在这里」，
保守解析保持原样。**程序里有这个类、但方法声明在别处**（可能是继承来的）同样保持原样。

**「程序里有哪些 owner」（`CallGraphBuilder.knownClassNames`）读四处：**
`enclosingClass()`、`declaringScope()`、`module()`，以及**签名里点名的 owner**
（先剥掉参数表与尾部 arity，免得把参数里的 `java.lang.String` 当成 owner）。
每处都同时登记「原样」与「简单名」两种拼写。**只读 `enclosingClass` 是不够的**——
模块级函数没有 enclosing class，见 §4.3。

**两处落地：**

| 位置 | 改动 |
| --- | --- |
| `GlobalCallGraphBuilder.r723ResolveCalleeSigGlobal` | `resolveByNamedOwner` 返回 `null` 之后、裸名兜底之前：判据成立就返回**原样 `calleeSig`**（该 builder 既有的「未解析」拼写 ⇒ 被调方成为占位节点，不接边） |
| `DfaEngine.computeParamOrigins` | 每条 CALL 先问判据；成立就 `continue`——**既不记 clean 也不记 dirty**，一个到不了任何函数的调用点对任何形参都不携带判定 |

`DfaEngine` 侧的诊断同时改了口径：给出**真实总数**（列表仍封顶 50 条）。

---

## 4. 自写用例

### 4.1 探针（`D:\work\tmp\r44\fnprobe\fnprobe.py`，两组各 2 个文件）

| 组 | 形状 | 旧侧 | 新侧 |
| --- | --- | --- | --- |
| `fn/` | `Alpha.runSink` 的形参直落 SQL sink 且**无人可证干净**；`Beta` 调 `new Gamma().runSink("harmless")`，`Gamma` **不在程序里** | **0 条发现**（owner 错接 1 条；`Alpha::runSink#0 -> always clean: true`，理由是 `Beta:5` 的字面量） | **1 条发现**（owner 错接 0 条） |
| `quiet/` | `Gamma` 调 `new Alpha().runSink("harmless")`——`Alpha` 就是被点名的类 | 0 条 | **0 条**（`Alpha::runSink#0 -> always clean: true`，理由是 `Gamma:5` 的字面量） |

⇒ 旧侧红 / 新侧绿，且「真 owner 仍能证干净」这一格没有位移。

### 4.2 单元测试（`AbsentOwnerCarriesNoVerdictTest`，6 例）

| 用例 | 钉住 |
| --- | --- |
| `aCallToAnAbsentClassDoesNotProveAPresentClasssParameterClean` | 缺席的类 + 字面量 **不能**把别人的形参证干净（**旧侧红**） |
| `aCallToTheRealOwnerStillProvesTheParameterClean` | 真 owner + 字面量仍然证干净 |
| `aCallToAnAbsentClassDoesNotDirtyAParameterItsRealCallerProvesClean` | 缺席的类 + 脏实参 **不能**把别人的形参弄脏 |
| `aReceiverTheFrontEndCouldNotTypeKeepsTheConservativeResolution` | 接收者类型未知（owner 是 `scope`）保持保守解析 |
| `aClassTheProgramHasKeepsTheConservativeResolutionWhenTheMethodIsElsewhere` | 程序里**有**这个类但方法在别处 → 保持保守解析（**本轮改动的边界，写出来而不是藏起来**） |
| `aModuleLevelFunctionIsNotAnAbsentOwner` | 模块级函数的 owner 写在**签名**里，**不是**缺席的 owner（**修回归时加的**，见 §4.3） |

### 4.3 修法自己引入过一个回归，已修

第一版 `knownClassNames` 只读 `fn.enclosingClass()`。**模块级函数没有 enclosing class**：
Python 前端把 owner 写进**签名**（`unknown_key.ask():any`）而把 `enclosingClass` 留空，
于是「程序里没有叫 `unknown_key` 的类」成立，判据把一条**真实**的模块内调用判成「缺席的类」，
边被丢掉，污点停在调用处，**下标处的发现消失**。

运行时证人（`-Dplumb.diag.paramClean=ask` 跑 `unknown_key.py`）：

```
param-clean audit: in the last round 2 call site(s) carried no verdict ...
  [unknown_key:5 calleeSig=unknown_key.ask/0 reaches no function here ...,
   unknown_key.ask():any:2 calleeSig=builtins.input/0 reaches no function here ...]
```

模块测试抓到它：`DictKeyIsNotAnIndexTest.pythonAKeyWhoseKindIsUnknownIsStillAPosition`
（6 例 1 失败，`Expecting actual not to be empty`）。

**修法：** 已知 owner 集合改读四处 —— `enclosingClass()`、`declaringScope()`、`module()`，
以及**签名里点名的 owner**（先剥掉参数表与尾部 arity，避免把参数里的 `java.lang.String` 当成 owner）。
修后同一条日志只剩 `builtins.input/0`（真正的库类型），入口点从 2 降到 1（边回来了），
`DictKeyIsNotAnIndexTest` 6/0/0，`AbsentOwnerCarriesNoVerdictTest` 6/0/0。

**Java 语料不受影响**：修后重跑 A/B，五个跑法的发现数与位移**逐位相同**
（整库 2 820 = 2 820，c02 800 → 795），无判定调用点数也一个没变（7 542 / 1 710 / 1 939 / 2 178 / 1 721）
—— Java 方法的签名不带 owner，这一处修正对它是空操作。

---

## 5. 定向 A/B（`D:\work\tmp\r44\ab.py`）

同一 200 个文件、同一配置、同一 classpath；旧侧是 `C:\plumb-tmp-archive\r44-audit`（只带诊断、
不带修法的 jar），新侧是带修法的 jar。发现按 `(文件名, 行, 列, 规则, 严重度, 消息)` 多重集比。

| 跑法 | 旧侧 | 新侧 | removed | added | owner 错接 旧 → 新 |
| --- | --- | --- | --- | --- | --- |
| library（200） | 2 820 | 2 820 | **0** | **0** | 0 → 0 |
| c00 | 637 | 637 | 0 | 0 | 0 → 0 |
| c01 | 753 | 753 | 0 | 0 | **3 → 0** |
| c02 | 800 | **795** | **5** | 0 | **3 → 0** |
| c03 | 636 | 636 | 0 | 0 | 0 → 0 |

**c02 少掉的 5 条**（`D:\work\tmp\r44\removed.py` 逐条读 enclosing 方法）：
`71b:110` / `21:493` / `22b:249` / `41:190` / `51b:105` —— **全部在 `goodG2BSink`，
按语料标签全部是误报**。整库一侧 removed 0 / added 0 ⇒ **没有丢任何真阳性**。

**切块并集 vs 整库：**

| | 整库 | 切块并集 | 只在整库 | 只在切块 |
| --- | --- | --- | --- | --- |
| 旧侧 | 2 820 | 2 826 | 0 | **6** |
| 新侧 | 2 820 | 2 821 | 0 | **1** |

剩下那条是 c03 的 `52c:105`：c03 里 `52c` **没有任何调用方**（`52b` 在 c02），
形参未绑定即源 —— 这是引擎对**不完整语料**的既定行为（`computeParamOrigins` 的注释：
「a parameter nobody binds is a source: the trust boundary really is there」），
不是本轮这个缺陷，**刻意没动**。

**被判定为「无判定」的调用点数（新侧，最后一轮，真实总数）：**

| 跑法 | 无判定的调用点 | 墙钟 |
| --- | --- | --- |
| library（200） | **7 542** | 146.8 s |
| c00 | 1 710 | 66.1 s |
| c01 | 1 939 | 48.3 s |
| c02 | 2 178 | 47.8 s |
| c03 | 1 721 | 43.0 s |

这些绝大多数是**库类型**的调用（`java.sql.*`、`javax.servlet.*`、`testcasesupport.*`）——它们的裸名在程序里
本来就没有候选，所以旧侧也是「查不到 ⇒ 不记判定」，本轮对它们**没有行为变化**。
真正被改掉的是「裸名在程序里**有**候选、但被点名的类不在程序里」那一小撮；
整库 removed 0 / added 0 就是这一点的量度。

（墙钟是**并发**测的：这一轮与模块测试同时在跑，所以比 §2.1 那张表里的数字慢，不可用于性能比较。）

---

## 6. 门禁与模块测试

| 项 | 结果 |
| --- | --- |
| `scripts/check_test_coverage.py` | **OK**（827 个测试文件，每个都在 surefire 允许名单里） |
| `scripts/check_doc_hygiene.py` | **ok** |
| `scripts/capability_baseline.py --check` | **OK: no capability was lost**（103 checkers / 1 158 rules / 70 sink families / 27 fact kinds / 65 input source patterns / 22 receiver passthrough families，全部与基线相同） |
| `scripts/check_juliet_configs.py` | **OK**（107 个 per-CWE 配置，0 个丢掉自己的规则，0 个死白名单项） |
| `scripts/format.py --check` | **all files are formatted**（1 958 个源文件） |
| `plumb-dfa` 模块测试 | **2 112 例 / 0 失败**（R43 是 2 106，+6 正是本轮新增的 `AbsentOwnerCarriesNoVerdictTest`） |
| `plumb-main` 模块测试 | **669 例 / 7 失败 / 0 错误**，20 分 42 秒。7 个失败**全部不属本轮**，逐个给了证人（见 §6.1） |

### 6.1 `plumb-main` 那 7 个失败的归属

跑法：`-pl plumb-main -am test -Dtest=io.github.maijunsec.plumb.main.*Test`
（完整 `-pl plumb-dfa,plumb-main -am test` 会跑超工具 50 分钟上限，所以单独跑 plumb-main 套件）。

**6 个 —— `MetadataReadOperationsScanE2ETest`，全是同一个形状：**

```
Expecting actual:  ["java.nio.file.Files.getLastModifiedTime/2"]
to contain exactly:["Files.getLastModifiedTime/2"]
```

测试期望**简单名**的 sink 键，引擎报的是**全限定名**。三条证据说明它与 R44 无关：

1. `plumb-dfa/src/main/resources/sink-families.yaml` 在 **HEAD** 上的条目就是全限定的
   （`^java\.nio\.file\.Files\.getLastModifiedTime(/\d+)?`），而 HEAD 上的测试断言要的是简单名 ——
   这个不一致在 HEAD 就存在。
2. 同一个测试类在 **2026-12-25** 的旧侧日志里已经失败（`D:\work\tmp\cov\p35\maven_old_test.log`：
   `Tests run: 25, Failures: 16`，当时 actual 是空列表）。四天前就红。
3. **本轮判据在这几条调用上是空操作**：`r48ResolveCalleeSigCore` 在裸名没有候选时
   `return calleeSig`（`CallGraphBuilder.java:550-552`），与本轮早返回返回的是**同一个值**；
   `DfaEngine` 侧旧路径本来也不给判定。200 文件 A/B 的 removed 0 / added 0 也量到了这一点
   （比较键含完整消息，消息里带 `via <键>`）。

> 更正一处此前的记录：早先把它们归给在飞的 `plumb-tac/.../CalleeKeyNormalizer.java`。
> 读了那个 diff（+15/−5），它改的是 Scala 的 `owner.:::` / `owner.::` 运算符切分，与
> `java.nio.file.Files` 的全限定名无关。真正的成因是上面第 1 条。

**1 个 —— `TsVirtualDispatchE2ETest.theSubclasssMethodIsTheOneThatRuns`（期望有发现，实际 `""`）：**

把它写成独立探针 `D:\work\tmp\r44\tsprobe\dispatch_subclass.ts`，用**三个 jar** 扫同一份源码：

| jar | 日期 | 发现 |
| --- | --- | --- |
| `C:\plumb-tmp-archive\baseline-r6.jar` | 12-26 | **0** |
| `C:\plumb-tmp-archive\r38-engine-old.jar` | 12-28 | **0** |
| 本轮带修法的 jar | 12-29 | **0** |

两个旧 jar 都早于 R44，且**都不打包 TS 侧车**（`jar tf` 里没有 `ts-sidecar/*/translator.mjs`），
所以三次跑用的是**同一个**仓库侧车、只有引擎不同 —— 旧引擎同样是 0 条，**R44 不是成因**。
本轮诊断也旁证：那条 TS 探针上「点名了程序里没有的类型」的调用点只有
`child_process.exec/1`，`Base.run/0` 照常解析，判据没有在虚派发那条边上发火。

---

## 7. 没做的 / 留账

| 项 | 状态 |
| --- | --- |
| 全量 46 180 文件语料 | **没跑**。本轮判据是自写用例 + 200 文件/四切块定向 A/B，与前几轮全量口径不可比 |
| 「程序里**有**这个类、但方法声明在别处」 | **保持保守解析**（可能是继承来的声明）。引擎本来就不建模继承/虚派发，这一格留给后面的轮次 |
| `plumb.diag.paramClean` 的开关 | 诊断用系统属性打开，正常扫描不记录。owner 审计是常驻 WARN（上限 50 条 + 真实总数） |
| `plumb-main` 的 7 个既有红 | **不属本轮**（§6.1 给了证人），本轮没修：`MetadataReadOperationsScanE2ETest` 6 个（sink 键全限定 vs 简单名，HEAD 上目录与断言就不一致）、`TsVirtualDispatchE2ETest` 1 个（TS 虚派发，旧 jar 同样 0 条） |
| 提交 | **未提交**。工作树里还有别人的未提交文件，本轮只动了自己那几处 |
| R43 报告与 ROADMAP 的更正 | 已改：`R43-PERFORMANCE.md` §0 第 3 条、§4.1、§7 三行；`ROADMAP.md` §1 表格与结论、§2 整节 |
