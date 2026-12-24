# 规则开发：AI prompt / CWE 标签 / 外部工具 ID / 加新规则

[English](../../rules/RULE-AUTHORING.md) | [中文](../README.md)

本文档讲怎么写一条规则：它带的 AI prompt、CWE 标签从哪来、与外部工具的等价 ID、
以及加一条新规则的步骤。规则主清单见 `RULES.md`；Style 规则操作（启用禁用 / 改参数）见 `RULE-STYLE-OP.md`。

## 1. AI augmentation 与每条规则的 prompt

每条 `DfaChecker` / `AstChecker` 自己持有 `getAiPrompt(Finding) -> String`：

- 返回 `null` = 该规则**不走** AI dedup
- 返回非 null = LLM 收到这条规则的 prompt + finding 详情 + dataflow trace + 源码窗口，输出 TP / FP / UNKNOWN

prompt 默认由 checker 提供。手写 override 见：
- 52 个 `DfaChecker` + `TaintedCheckerBase`（auto-generated from `TaintRule` 元数据）
- `plumb-style/src/main/java/io/github/maijunsec/plumb/style/security/HardcodedCredentialsCheck.java`
- `plumb-style/src/main/java/io/github/maijunsec/plumb/style/error/EmptyCatchBlockCheck.java`
- `plumb-style/src/main/java/io/github/maijunsec/plumb/style/style/BadShiftCheck.java`

用户的 `--rule-prompts-dir` 仍可 override（`<rule-name>.md` 文件覆盖对应 checker 的 inline `getAiPrompt` 返回值）。

**三级覆盖链**：
1. `TaintedCheckerBase` 自动从 `TaintRule` 元数据生成（ruleId / sourceKindName / sinkFamilyKey / cwe / severityLabel / domain）
2. DfaChecker / AstChecker 手写 inline `getAiPrompt`（少数高价值规则）
3. `--rule-prompts-dir` 用户 `.md` 覆盖（最优先）

详见 `docs/usage/CLI.md` §2.2。

## 2. CWE 标签从哪来

CWE 标签有两个独立来源，新增规则时要知道自己的规则属于哪一个：

| 规则类型 | CWE 来源 | 怎么加 |
| --- | --- | --- |
| AST 规则（`plumb-style`） | `RuleDef` 构造参数里的 CWE 列表 | 在 `new RuleId(...)` 之后的 `RuleDef` 里传 `List.of("CWE-xxx")` |
| DFA 规则（`plumb-dfa`） | `plumb-dfa/src/main/resources/cwe-mappings.yaml` | 在该 YAML 里加一条 `finding-key: CWE-xxx` 映射 |

DFA 映射的 key 是 **finding key**：`{CheckerName}`，或者一个 checker 对不同 sink family
发不同 CWE family 时用 `{CheckerName}_{SinkFamilyShortName}`。所以 YAML 长这样：

```yaml
mappings:
  MyChecker: CWE-XXX
  MyChecker_sub: CWE-YYY
```

AST 规则的 CWE 会随 finding 进入 NDJSON 的 `cwe` 字段；DFA 规则的 finding key 则通过
`cwe-mappings.yaml` 查表。**改 emit-id 字符串不影响 CWE**——两者不是同一份映射。

## 3. 与外部工具的等价 ID

有**两种**东西都被叫作「外部 ID」，而它们不是同一份映射。

**`RuleDef.aliases` 携带的是 Plumb 自己的别名**——同一条规则在 Plumb 里被接受的
其它写法。一条规则可以有一个规范 id 和若干兼容别名：

```java
new RuleId("ast-error-empty-catch-block", "EMPTY_CATCH_BLOCK"),
// ...
List.of("ast-error-catch-block-strict", "empty-catch-block");
```

这些 id 用户可以写进 `rules.enabled` 或 allowlist。它们**不是**
PMD / SpotBugs / Checkstyle / SonarQube 的 id。

**与外部工具的等价关系是另一份独立的映射**，写在 `docs/plumb-style-rules.md` 每条规则的
「外部等价规则」/ "external equivalents" 条目下。这份映射由`scripts/gen_rules_doc.py` **推导**出来，而不是在源码里声明的：生成器读 checker 的
javadoc，找显式提及（"Checkstyle's `Foo`"、"SonarQube S1234"），再回退到一张命名模式
对照表。它覆盖 **PMD、SpotBugs、Checkstyle、SonarQube**，仅此四个。
一条规则如果没有检测到等价规则，就会明说没有——这是常态，不是缺口。

完整表由 `scripts/gen_rules_doc.py` 生成在 `docs/plumb-style-rules.md`。

**全方位对比**（实现机制 / CWE 覆盖 / 误报率 / 性能 / AI 集成 / Plumb 定位）见 [`RULE-TOOL-COMPARISON.md`](RULE-TOOL-COMPARISON.md)。

## 4. 添加新规则的步骤

**先选一条路。** AST 规则有两种加法：

| | 写 Java checker | 写 Kotlin DSL 规则 |
| --- | --- | --- |
| 适合 | 进产品默认规则集、复杂逻辑、需要 AI dedup prompt | 项目自带规则、快速加一条形态检查、跟着上游规则走 |
| 落地 | `plumb-style` 模块 + `CheckerCategories` 注册 | 一个规则文件（XML / YAML） |
| 分发 | 跟代码一起发布 | 跟项目配置一起走 |
| 文档 | 本文 §13.1 | [`../tech/KOTLIN-DSL.md`](../tech/KOTLIN-DSL.md) |

数据流 / 污点规则**只有一条路**：YAML + `plumb-dfa` 的 checker（本文 §13.2 / §13.3）。
DSL 引擎只做 AST 规则。

### 13.0 Pattern 选型决策（Style 规则前置步骤）

**写新 Style checker 之前先选 Pattern**。`AstDispatcher` 的分发表是通过反射
checker 声明的 `visit(NodeType, StyleContext)` 方法建出来的，所以单个 checker 内部多次
`findAll` / `walk` 会导致每文件被 walk 多次。Pattern 选型决策表：

```
[新 AST checker 写之前]
   ↓
[1. 我要处理什么节点？]
   ↓
   ├── 多种类型无关节点？(e.g. "BinaryExpr 上的 if/else 分支")
   │     ↓
   │   1.a 每个类型一个 visit(X, ctx) 重载 → Pattern D
   │      (AstDispatcher 单次 walk, 不写 visit(CU))
   │      例子: ObjectHijackCheck.visit(ClassOrInterfaceDeclaration, ctx)
   │
   └── 只关心一种节点 (e.g. 只看 MethodCallExpr)
         ↓
      2. 用 per-node visit(X, ctx) → Pattern D
         (AstDispatcher walk 时只在该节点类型命中时触发)
         例子: EnvVarCheck.visit(MethodCallExpr, ctx)
      │
      └── 2.b 需要 file-level 上下文 (Imports / Comments / 跨节点关系)
            ↓
         2.b.1 在 visit(CU) 里手工一次 walk + instanceof 分发 → Pattern A 改良
         2.b.2 如果是 [Import + Class + AnnotationExpr] 等少量明确类型
               → 用 n.findAll 多次, 但**保证 fA ≤ 2**
               → Pattern A (可接受)
         2.b.3 都不行, 才允许 Pattern C (n.walk 多次)
```

**选型红线**（强制约束）：

- ❌ **禁止** Pattern B（`visit(CU) + n.findAll(A) + n.findAll(B) + ...` 3+ 次）
- ❌ **禁止** 循环里嵌 walk（`for (X : n.findAll(A)) { n.walk(B, ...) }`）
- ❌ **禁止** Pattern D+（visit(CU) + per-node visit 同时存在）
- ⚠️ **限制** Pattern A 最多 2 次 findAll；超过必须降级到 Pattern D
- ✅ **优先** Pattern D（per-node visit 重载，AstDispatcher 单次 walk）

**当前 plumb-style checker 的 walk 模式评价**：

| Pattern | 评价 |
| --- | --- |
| A（单次 findAll） | ✓ 已最优 |
| B（多次 findAll） | ⚠️ 反模式，改成 A 或 D |
| C（多次 walk） | ⚠️ 反模式，改成 A 或 D |
| D（per-node visit 重载） | ✓ 推荐，AstDispatcher 单次 walk |
| D+（per-node + CU 同时存在） | ⚠️ 二选一 |
| E / E0（不属上述分类） | 需单独确认 |

**改造方向**：B / C 是主要优化目标，改为 A 或 D 可把每文件的 walk 数降下来。定量盘点脚本
不随文档保留，需要时直接扫 `plumb-style/src/main/java` 下各 `*Check.java` 的
`n.walk(` / `n.findAll(` 调用次数重新统计。

### 13.1 加新 Style 规则

1. 在 `plumb-style/src/main/java/io/github/maijunsec/plumb/style/<category>/FooCheck.java` 写规则，实现 `AstChecker` 接口。`<category>` 子目录**就是**分类。
2. 跑 `python scripts/gen_categories.py` 重新生成 `CheckerCategories.java`。那个文件是**自动生成的**（`// AUTO-GENERATED by scripts/gen_categories.py -- DO NOT EDIT`），生成器从 checker 所在的子目录推出它的分类——所以没有手写的 `m.put` 要加，手改这个文件会在下次重新生成时丢掉。
3. 跑 `mvn -o -pl plumb-style install` rebuild。
4. `java -jar plumb-main/target/plumb-main-0.1.0-SNAPSHOT-all.jar --list-rules | grep FooCheck` 验证。

⚠️ 直接放在包根目录的 checker **没有**分类，根本不会进 `CheckerCategories`——
`byCategory(...)` 选不到它。这种要用 `load("<glob>")` 或 `register(...)`。
（目前只有一个这样的 checker：`ObjectHijackCheck`。）

注意两条加载路径：`AstCheckerRegistry.builtins()` 走 classpath 扫描，**不**依赖
`CheckerCategories`；漏登记影响的是按分类加载的路径 `byCategory(...)`。

### 13.2 加新 DFA Unified 规则

1. 在 `plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/checkers/<family>/FooChecker.java` 写规则，实现 `DfaChecker` 接口（或继承 `TaintedCheckerBase`）。
2. 在 `ScanRunner.buildDfaCheckers()` 加一行 `checkers.add(new io.github.maijunsec.plumb.dfa.checkers.<family>.FooChecker());`，并挂上对应的 YAML flag。
3. 在 `plumb-dfa/src/main/resources/checkers.yaml` 加一条 checker 条目（`enabled` 决定默认开关）。
4. 在 `plumb-dfa/src/main/resources/cwe-mappings.yaml` 加一条 `finding-key: CWE-xxx` 映射。
5. 跑 `mvn -pl plumb-dfa install` rebuild。
6. `java -jar plumb-main/target/plumb-main-0.1.0-SNAPSHOT-all.jar --list-rules | grep <rule-id>` 验证。

### 13.3 加新 Taint Rule

1. 在 `plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/taint/TaintRuleRegistry.java` 加一条 `m.put("<rule-id>", TaintRule.of(...))`。
2. **在 `plumb-dfa/src/main/resources/sink-families.yaml` 注册 source / sink 模式**（不存在
   `TaintCatalog` 这个类——早期文档提到的它从未存在）。sanitizer 若不是某个 sink family 的
   固有属性，则由 `TaintedCheckerBase.isSanitizer(...)` 判定，它是**private** 方法、
   内置清单之外还会读项目在 `sanitizers.yaml` 里声明的那些——子类覆盖不了它，
   所以新的 sanitizer 要加在那里。
3. 在 `plumb-dfa/src/main/resources/cwe-mappings.yaml` 加一条对应映射。
4. rebuild + verify。

#### sink pattern 怎么写（重要）

sink pattern 用**全限定名**写，并**锚定**在 `^`：

```yaml
- '^org\.springframework\.jdbc\.core\.JdbcTemplate\.query(/\d+)?'
```

锚定是必要的：`SinkPattern` 用 `Matcher.find()` 做**子串**匹配，
`^org\.apache\.commons\.io\.IOUtils\.read` 不锚定就会匹配到
`...IOUtils\.readAllBytes` 这样的别的方法。

**不要**因为「怕写错包名」而把包名省略。匹配时会自动派生一份
**前缀可选**的变体（见 `SinkFamily.SinkPattern.relaxedForm`）：

```
^org\.springframework\.jdbc\.core\.JdbcTemplate\.query(/\d+)?
        ↓
^(?:[\w.]+\.)?JdbcTemplate\.query\b(/\d+)?
```

这解决的是 TAC 的一个硬约束：**callee signature 只有在符号解析器能解析
接收者类型时才是全限定名**。第三方依赖的 jar 不在分析 classpath 上时
（扫描一个不带依赖 jar 的项目是常态），IR 里写的是 simple name：

```
org.springframework.jdbc.core.JdbcTemplate.query/2   ← 解析成功
JdbcTemplate.query/2                                   ← 解析失败
```

没有这份前缀可选的变体，**所有框架 sink（Spring JdbcTemplate、MyBatis、
Jackson、Guava）会静默失配**——分析照常跑完，只是一条 finding 都不报。

变体的四条边界：

- **只在接收者是 simple name 时启用**。全限定名的 callee 走严格形式，
  所以精确匹配永远优先。
- **只放宽包前缀**，类名和方法名仍然必须精确匹配。
  `JdbcTemplate.query` 不会匹配 `NamedParameterJdbcTemplate.query`。
- **方法名后加了词边界 `\b`**。否则 `JdbcTemplate.query` 会连
  `JdbcTemplate.queryForList` 一起匹配上，而这两者的参数下标不同。
- **脚本语言不问这份变体**。变体的前提是符号解析器**没解析出来**，而脚本语言
  根本没有这样的解析器：它的接收者是全局绑定或模块命名空间
  （`http.get/1`、`net.connect/2`），这个名字本身就是 callee 的身份。在那里
  问这份变体，等于把脚本的 `new URL(userInput)` 判给 Java 的
  `java.net.URL` 构造器——一个既不开文件也不连主机的构造器。所以
  JavaScript、TypeScript、ArkTS 只问严格形式。

改动目录，改的也是从它生成的那些文档。`RULES.md` 与 `RULE-TOOL-COMPARISON.md`
引用的是目录的**规模**，所以一个加了 pattern 却没有重新生成它们的提交，
会让仓库写下一个已经不再为真的数字——而提交本身不会说这件事。重新生成，
并把结果和改动一起暂存：`python scripts/gen_rules_overview.py` 与
`python scripts/gen_tool_comparison.py`。

pre-commit 钩子会拒绝"改了目录却没带上它们"的提交。
`python scripts/check_generated_documents.py` 在提交之外说同一件事；而且它问的是
**索引**而不是工作树：工作树已经重新生成、但没有暂存，那仍然是一个会写下旧数字的
提交，同样会被拒。

#### 多个方法名要写在一组里

一条 pattern 要同时点好几个方法名，它们必须放在**一组**里：

```yaml
- '^org\.apache\.commons\.logging\.Log\.(debug|error|fatal|info|trace|warn)(/\d+)?'
```

不在组里的 `|` 会**结束那个限定名**。它后面的东西各自成为一个分支，而引擎用
`find()` 匹配——于是**自己成为一个分支**的东西，会在 callee 签名的**任何位置**
被找到：

```
'^org\.apache\.commons\.logging\.log\.debug|error|fatal|info|trace|warn(/\d+)?'
```

它会匹配 `com.example.OrderService.info/1`，因为 `info(/\d+)?` 这个分支根本没
提 owner。一个族里有这么一条没分组的 alternation，这个族就会认领**所有**方法名
叫 `error`、`fatal`、`info`、`trace` 或 `warn` 的调用——不管接收者是谁。

`SinkPatternNameFormTest` 拒绝这样的目录：它读引擎实际加载的每一条 pattern，
遇到第一条没分组的 alternation 就失败。

#### passthrough 表：语言，以及分桶

两张 passthrough 表——`receiver-passthrough.yaml` 与 `argument-passthrough.yaml`
——既说清一个 family 属于哪种语言，也能说清单条 pattern 属于哪种语言：

```yaml
families:
  collection-getters:
    enabled: true
    languages: [java, kotlin, scala, groovy, csharp]
    patterns:                     # family 里的每种语言都能到达
      - '^((?:[\w.]+\.)*)Map\.get(/\d+)?'
    by_language:                  # 只有该语言能提到的符号
      csharp:
        - '^((?:[\w.]+\.)*)Dictionary\.get(/\d+)?'
```

`languages:` 是闸门。不声明语言的 family 对所有语言生效；声明了的，只对声明
的那些语言生效。桶只属于一种语言，桶里的 pattern 只在那里触发。

桶里的语言不在 family 自己的 `languages:` 里，这个桶就是死的：family 在那种
语言上根本不生效，桶里的 pattern 永远不会触发。loader 读到时会说出这件事。

#### 一个桶可以声明多种语言

两种语言可能到达**同一批**库符号：TypeScript 和 JavaScript 由同一个前端读取，
产生同样的 callee signature，所以它们的代码能提到的符号是一份清单而不是两份。
把这份清单写两遍，两份就会慢慢分叉；而一份自相矛盾的目录，其行为取决于文件
恰好是用哪种语言写的。

所以桶的键可以声明多种语言，用逗号分隔：

```yaml
    by_language:
      typescript,javascript,arkts:
        - pattern: '^(?:node:)?child_process\.(exec|execSync)(/\d+)?'
          arg_index: 0
```

每种被点名的语言都会拿到这些 pattern，并且各自单独与 family 自己的
`languages:` 闸门对照：桶里点名了 family 不覆盖的语言时，那种语言的那一份会被
丢弃，loader 会说出这件事。

#### 脚本语言：按模块写的目录

TypeScript、JavaScript 和 ArkTS 是通过**模块**而不是通过类去够它们的库的：
`child_process.exec` 是 `child_process` 模块的一个函数，没有类可以点名。所以目录
点名的是这个函数从哪个模块导入而来。

| callee key | 它是什么 |
| --- | --- |
| `child_process.exec/2` | 从 `child_process` 模块导入的 `exec` |
| `node:child_process.execSync/2` | 同一个模块，换成 Node 16 之后偏好的写法 |
| `<unknown>.eval/1` | 全局 `eval`：自由函数没有接收者、也没有模块可点名，所以 owner 是「未知」的替身 |

点名模块正是规则保持精确的原因。一份只点名方法名的目录会认领程序里的每一个
`exec`——包括 `RegExp.exec`，它跑的是正则表达式而不是命令，而 `exec` 是脚本程序
里最常见的方法名之一。

这两种形状的差别有个值得记住的原因。模块级函数是通过模块到达的，所以它的 owner
是那个模块；自由函数根本没有接收者对象、也没有模块可点名，于是 owner 是「未知」
的替身（`<unknown>`，见下）。这就是为什么 `eval` 的 pattern 只点名方法
（`\.eval\b(/\d+)?`），而模块级的 pattern 点名模块。

#### 没有人能点名的 owner 的替身

接收者类型前端推不出来的调用——基本类型，或者程序自己造出来、只存在在局部
变量里的对象——**没有 owner 可点名**。前端 nevertheless 会给它一个，而这个
替身的形状很重要：它必须**不可能被误认成真 owner**。

替身是 `<unknown>`。尖括号不是模块路径的一部分，也不是类名的一部分，所以按模块
或按类点名的目录不可能顺手认领这类调用。

误认正是全部的理由。一个叫 `logging.py` 的文件里调 `logger.error(userInput)`，
以前到达引擎时是 `logging.error/1`——文件自己的模块名——而目录里的
`^logging\.(debug|info|...)\b` 就认领了它，于是自带 logger 的程序被报成 log
injection sink。一个叫 `pickle.py` 的文件同样撞进了反序列化 sink。换成
`<unknown>` 之后，owner 如实说明：没人知道。

要认领这类调用的规则必须**故意**写出这个替身。目录里正好两处这么写——全局
`eval` 和全局 `fetch`——而它们是目录里最后两条「只点名方法」的 pattern：改完之后，
每一条 pattern 都锚定在 callee key 的开头。其余的族都不许认领 owner 是这个替身的
调用，`SinkPatternNameFormTest` 对整个目录说了这件事。

**这个替身既不是类名也不是模块名。** 仓库里已经用 `<php>` 表示 TAC 没有对应物的
语言构造——那是「TAC 表达不出来的东西」的替身。`<unknown>` 表示的是 TAC **能**
表达的东西：一次真实的调用，只是接收者类型推不出来。两回事，所以两个词。

#### 这份约定要有一条走完整链路的测试

目录和前端之间有一份**约定**，而约定就是上面那条命名约定：模块级函数的调用，owner 是
这个函数**从哪个模块导入的**。目录写的是 `child_process.exec`，前端必须正好产出这个
名字。

没有东西单独检查这份一致。目录侧的测试是手搓 TAC 的，所以它证明的是「目录能匹配**测试
里手写的**名字」；前端侧的测试证明的是「前端产出它**被写成要产出**的东西」。两边对不上
时谁都不会发现——而它们**确实会对不上**，因为这份约定要在两边各实现一次。

对不上时的症状是最糟的那种：不崩溃、不告警，扫描报告程序干净。一个跑污点命令的程序
和一个没跑的程序看起来一模一样，差别只是一个字符串没匹配上。

所以检查要走完整条链路——源码、前端、TAC、引擎、目录、**finding**——而断言要落在
finding 上，因为 finding 才是产品，TAC 只是通往它的手段。

**一条约定一条链路测试，不是一种语言一条。** 要钉住的是约定，而脚本语言不止一种约定：

| 约定 | 长什么样 | 钉在哪里 |
| --- | --- | --- |
| owner 是函数**从哪个模块导入** | `child_process.exec`、`re.compile` | 命令族那条链路测试 |
| owner 是一个**类** | `document.write` 的 owner 是 `Document` **类型** | `ScriptSinkFamilyEndToEndTest` |
| 污点值是调用的**结果** | `socket.recv` 是**源**：到达的字节是调用**返回**的东西 | `ScriptSinkFamilyEndToEndTest` |
| owner 是一个**命名空间** | PHP 全局函数的 owner 是它名字被限定时所在的那个命名空间 | `ScriptSinkFamilyEndToEndTest` |

#### 脚本语言的 semantics 表按操作命名，不按 owner

库语义表决定一次调用是否把接收者的污点带进结果，污点引擎在把一次调用当作字符串
透传之前会查这张表。它的键是 callee key，而 callee key 只有在前端能解析出接收者
类型时才带 owner。在脚本语言里字符串是**原始类型**，而原始类型不带类符号：对着
TypeScript 编译器实测，字符串接收者的类型根本不报符号，数组接收者报 `Array`，
类实例报它自己的类。

于是，在脚本程序里承载污点的那些操作——字符串的那些——恰恰是一张按 owner 写的表
点不到名的。所以脚本语言的表按**操作**命名：

```java
LanguageSemantics.Entry.byMethod("trim", TaintBehaviour.PRESERVES)
```

比较时忽略大小写，与引擎自己的方法名分类一致：两者必须对齐，否则引擎认成 trim
的调用找不到 PRESERVES 条目，污点就停在那里。代价是按方法名的条目分不清字符串的
`trim` 和用户对象的 `trim`，所以这张表只列那些「无论在哪里拼写、行为都相同」的
操作。

#### Python：同样的形状，而且别名被解析掉了

Python 和脚本语言一样，是通过**模块**到达它的库的，而前端会把别名解析掉，所以目录
点名的是函数**被导入自**的那个模块，而不是程序里写的那个名字。

| callee key | 它是什么 |
| --- | --- |
| `os.system/1` | `os.system`，也包括 `from os import system` |
| `subprocess.run/1` | subprocess 家族 |
| `builtins.eval/1` | 内建函数：owner 是 Python 自己提供它的那个模块 |
| `pickle.loads/1` | 字节串是第一个参数 |
| `os.environ.get/1` | 环境变量：值不是程序自己选的 |

这个形状带来两条规则。只点名方法名的规则会认领程序里的每一个 `loads`——而
`json.loads` 是最常见的一个，它解析 JSON，不构造对象。另外，内建函数是按 Python
提供它们的那个模块命名的，所以 `eval` 是 `builtins.eval` 而不是 `eval`。

Python 的 semantics 表同样是按方法名写的，原因和脚本语言一样。Python 的字符串是
原始类型，前端推不出接收者类型时退回 `<unknown>`：只有带注解的参数才会带着
类型到达，所以按 owner 写的表只会点名带注解的那一半，把普通的那一半丢掉。

Python 没有覆盖到的部分，以及原因：

- `socket.connect`，以及程序自己造出来的对象上的其他方法：接收者的类型推不出来，
  owner 就是 `<unknown>`——所有推不出类型的接收者共用这一个名字，一条 pattern 点过去
  会把程序里每一个 `.execute` 都认领，所以这条调用没有可以被精确匹配的名字。
- 读文件：内容是通过文件对象上**之后**的一次调用到达的，而那次调用有同样的、
  点不出名字的 owner。

#### PHP：按 PHP 自己写的限定名

PHP 用命名空间限定名字，全局函数写作前导反斜杠。目录点名的是 PHP 自己写的那个限定名：

| callee key | 它是什么 |
| --- | --- |
| `\system/1` | 全局函数：`system`，在命名空间里调用它也是这个形状 |
| `App\Support\sanitize/1` | 命名空间里的函数 |
| `App\Http\Greeter::greet/1` | 静态方法 |
| `<php>.include/1` | `include`、`require`、`require_once`：语言构造，前端给它们一个合成 owner |

由此带来两件事。对内建函数的调用是**黑盒**——前端没解析出来——所以污点能不能穿过它由
semantics 表决定，而表里的 DISSOCIATES 条目正是把污点停在那些真的不承载污点的调用上的
东西：解析出来的数字不是它被解析自的那段文本，摘要也不是。

还有，方法名必须按 PHP 的分隔符来读。全局函数的 key 里根本没有点——`\trim/1`——只按点
切分的读法会把整串当成方法名，方法名清单就一条都匹配不上。引擎自己的读法和 semantics
表的读法现在都按「点或反斜杠」切分，因为两者必须对齐。

PHP 桶里的每个名字都以词边界结尾，这不是装饰。引擎对 sink pattern 是按**子串**匹配的，
所以一个没有边界的 `system` pattern 也会认领 `systemctl`——而一个自己定义了
`system_info` 的项目就会被报成命令注入。

PHP 没有覆盖到的部分，以及原因：

- `eval`：前端把它降级成一个未知值而不是一次调用，所以没有 callee key 可供规则点名。
- 超全局 `$_GET`、`$_POST` 之类：它们是容器读取而不是调用，所以没有 callee key 可供规则点名。
  它们由下面第二种源声明覆盖。

#### 不是调用的源：source variables

目录里其他每一个源都是 callee 签名，而目录匹配的也正是签名。PHP 超全局不是调用——`$_GET['user']`
是容器读取——没有签名可点名，值到达时也不带任何标记。`$_GET['x']` 流进 `system()` 是 PHP 最经典
的漏洞形态，而一个只能点名的目录什么都看不见。

所以一个源族可以声明 SOURCE VARIABLES：承载不可信数据的变量名，按语言分域。

```yaml
taint.sources.web:
  source_variables:
    php:
      - '_GET'
      - '_POST'
      - '_REQUEST'
      - '_COOKIE'
```

引擎在函数入口处、参数旁边把它们标成源，因为超全局在完全相同的意义上就是一个信任边界入口：
请求就是经过它到达程序的。它带的标签是引擎别处已经认识的 `input:` 那个，所以这份值像参数的值
一样，在被常量赋值之后仍保留污点。

分域正是关键。`_GET` 这个名字在 PHP 里是「请求的查询串」，在别的语言里什么都不是，所以声明里
写了语言，引擎按正在分析的语言去要名字。若这条规则到处都生效，任何有一个叫 `_GET` 的字段的
Java 程序都会被认领。

有两个名字是刻意不收的，理由是「请求」和「配置」的区别。`$_SERVER` 把请求头和服务端自己的设置
混在一起，把整个数组标成不可信就会声称攻击者控制不了的值；`$_FILES` 里是 PHP 自己生成的临时
文件名。

#### 容器的条目：脚本语言的进程级输入

源也不总是变量。脚本语言的进程级输入是从一个容器里读出来的——`process.env`、`sys.argv`——
而键就在 IR 里：读取降级成一个 `ARRAYLOAD`，base 是容器，index 是常量键。所以声明的名字可以是
一条**路径**，引擎在读取发生的地方认出它。

```yaml
taint.sources.env:
  source_variables:
    typescript,javascript,arkts:
      - 'process.env'
```

关键是「条目」而不是「容器」。`process.pid`、`process.platform`、`process.cwd` 是关于这台机器的
事实，不是关于攻击者的，所以一条点名整个 `process` 对象的规则会把它们一起认领。

这一条不是新想法，而是补一个不一致：目录早就把 Go 的 `os.Getenv`/`os.Args`、C# 的
`System.getenv`、Java 的 `System.getProperty` 当作源。脚本语言是唯一没有对应物的，而它们恰好
就是那些输入要从容器里读的语言。

#### 脚本语言自己的 sink：值落到哪里

只认源、不认 sink 的规则层只有一半。脚本语言能读 `process.env`、`sys.argv` 之后，
下一个问题就是这个值**落**到哪里——答案是目录还没点名的一批 API。

它们各自落进一个已经有规则在读的族，所以新加的 pattern 会走到一条 finding，而不是一个
无处可去的匹配：

| 族 | 读它的规则 | 脚本语言补上的 |
| --- | --- | --- |
| `log.sinks` | `dfa-taint-log-injection` | `Console.log`、`builtins.print`、`logging.info`、`logging.log`、`error_log`、`syslog` |
| `sql.sinks` | `dfa-taint-sql-injection` | `mysql.query`、`pg.query`、`knex.raw`、`mysqli_query`、`PDO::query`、`cursor.execute` |
| `header.sinks` | `dfa-taint-http-response-splitting` | `header`、`mail` |
| `cookie.sinks` | `dfa-taint-cookie-injection` | `setcookie`、`setrawcookie` |
| `reflection.sinks` | `dfa-taint-unsafe-reflection` | `call_user_func`、`call_user_func_array` |
| `code-injection.sinks` | `dfa-taint-code-injection` | `eval` |
| `open-redirect.sinks` | `dfa-taint-open-redirect` | `django.shortcuts.redirect`、`flask.redirect` |

怎么写一条 pattern 由三件事决定，三件都是对着 side car **量**出来的，不是猜的。

**值在参数表的哪个位置。** 引擎按「用户参数 N」读被污染的参数，而 TAC 把**接收者**放在
`args[0]`。脚本语言的模块调用里接收者是模块；PHP 的全局函数里接收者是这个名字被限定时的
命名空间。两种情况下第一个用户参数都是 `args[1]`。

| 调用 | 被污染的值 | `arg_index` |
| --- | --- | --- |
| `Console.log(input)` | 第一个用户参数——第二个也是，因为 `console.log` 会打印它拿到的每个参数 | `[0, 1]` |
| `logging.info(name)` | 第一个用户参数 | `0` |
| `print(input)` | 第一个用户参数——目录也把 JVM 的 `java.io.PrintStream.println` 当日志 sink | `0` |
| `logging.log(INFO, input)` | **第二个**用户参数——级别排在前面 | `1` |
| `error_log($name)` | 第一个用户参数 | `0` |
| `syslog(LOG_ERR, $name)` | **第二个**用户参数——优先级排在前面 | `1` |
| `mysql.query(input)` | 第一个用户参数 | `0` |
| `mysqli_query($link, $name)` | **第二个**用户参数——连接排在前面 | `1` |
| `PDO::query($name)` | 第一个用户参数 | `0` |
| `cursor.execute(sql)` | 第一个用户参数 | `0` |
| `header($line)` | 第一个用户参数——名字和值在 PHP 里是同一个字符串 | `0` |
| `mail($to, $subject, $body)` | **第二个**用户参数——那就是主题，而主题就是一个 header | `1` |
| `setcookie('a', $name)` | **第二个**用户参数——cookie 名字排在前面 | `1` |
| `setrawcookie('a', $name)` | 第二个用户参数——cookie 名字排在前面 | `1` |
| `call_user_func($name, $arg)` | **第一个**用户参数——那就是被调用的函数 | `0` |
| `eval($code)` | 第一个用户参数 | `0` |
| `redirect($url)` | 第一个用户参数 | `0` |

**一个名字能认领到什么。** 引擎是按**子串**匹配 pattern 的，所以这些桶里的每个名字都以词
边界收尾：`Console.logger` 不是日志调用，`header_size` 不是写 header，`mysqli_query_all`
不是查询。

**一个桶服务哪些语言。** 桶按「量它的那个语言」限定。`error_log` 是 PHP 的 sink 而不是 Java
的，`Console.log` 是脚本语言的 sink 而不是 Java 的——Java 程序两样都没有。

**PHP 程序能遮蔽内置函数。** PHP 允许程序定义一个与内置函数同名的函数，而前端给两者的
callee key 完全一样：程序自己定义的全局 `mail()` 和调用内置的那个，都到达成 `\mail/3`。
所以一条点名 PHP 全局函数的 pattern，也会认领程序自己那个函数。这就是点名 PHP 全局
函数的代价，和命令那批函数早就承担的代价一样。

目录刻意**不**点名的三样东西，以及理由：

- **通过变量写的响应。** 脚本程序里响应对象是个局部变量——`res.setHeader(...)`、
  `res.cookie(...)`——owner 就是程序给这个变量起的名字，一条松到能点住它的 pattern 会把
  程序里每一个 `.setHeader` 都认领。
- **游标上的 SQL 调用。** Python 里 `cursor.execute` 的 owner 是 `<unknown>`，不是游标的类：
  前端不会给一个只通过局部变量看到的对象点名。所以没有名字可供 pattern 指过去，而且所有
  解不出来的接收者共用这个 owner，指过去的 pattern 会把程序里每一个 `.execute` 都认领；
  Python 的 SQL sink 暂时还不在目录里。
- **写标准输出。** 两个语言都点不出 `process.stdout` 的类——TypeScript 侧车报
  `<unknown>.write/0`，ArkTS 侧车把**调用所在的那个文件**当 owner（`page.write/0`）
  ——所以这个键取决于文件，而不是 pattern 能点名的任何东西。

#### 脚本语言自己的 sink：格式化串、pattern、页面

第二轮给脚本语言补 sink，问的还是第一个问题——**污点值落到哪里**——只不过这次问的是把值变成
文本、变成 pattern、变成页面的那些 API。

| 族 | 读它的规则 | 脚本语言加了什么 |
| --- | --- | --- |
| `format-string.sinks` | `dfa-taint-format-string` | `util.format`、`printf`、`sprintf`、`vprintf`、`vsprintf` |
| `regex.sinks` | `dfa-taint-regex-injection` | `re.compile` 及其兄弟、`preg_match` 及其兄弟 |
| `xss.sinks` | `dfa-taint-xss-injection` | `Document.write`、`django.utils.html.mark_safe` |
| `open-redirect.sinks` | `dfa-taint-open-redirect` | `django.shortcuts.redirect` |

**值落在哪里。** 规则和第一轮一样：接收者在 `args[0]`，所以第一个用户参数是 `args[1]`，
`arg_index` 从用户参数数起。

| 调用 | 污点值 | `arg_index` |
| --- | --- | --- |
| `util.format(fmt, input)` | **第一个**用户参数——格式化串 | `0` |
| `sprintf($fmt, $x)` | **第一个**用户参数——格式化串 | `0` |
| `re.compile(pattern)` | **第一个**用户参数——pattern | `0` |
| `preg_match($pattern, $subject)` | **第一个**用户参数——pattern | `0` |
| `document.write(text)` | **第一个**用户参数——文本 | `0` |
| `mark_safe(text)` | **第一个**用户参数——文本 | `0` |
| `redirect(target)` | **第一个**用户参数——目标 | `0` |

**三种 owner，三种形状。** `util.format` 的 owner 是这个函数来自的**模块**，而那个模块可能写成
`util` 也可能写成 `node:util`（运行时偏好的那个名字），所以 pattern 两种都收。`re.compile` 的
owner 是 `re` 模块。`document.write` 的 owner 是 **`Document` 这个类型**：这是唯一一个 owner 是
类而不是模块的情形。

**pattern 不能认领什么。** 认领了 `re.compile` 的桶不能认领 `re.escape`——后者是**转义**一个
pattern，不是**使用**一个；`preg_quote` 和 `django.utils.html.escape` 同理。只是以 sink 的名字
开头也不算：`util.formatAll` 不是格式化调用，`Document.writeAll` 也不是一次写入。每一个都有
一条测试钉着这句话。

**源是反过来的。** `socket.recv` 是**源**，而源的 pattern 匹配的是那次**调用**，污点值是调用的
**结果**——到达的字节——所以源桶根本不带 `arg_index`。sink 桶点的是**参数**，源桶点的是**结果**。
这就是 `taint.sources.network` 和上面四个族的全部差别，也是源那条 pattern 不写参数下标的原因。

**构造器怎么被点名。** `new RegExp(userInput)` 和 `new Function(userInput)` 是脚本语言的正则
注入和代码注入，目录里各有一个族能收它们。它们到达引擎时是一条 NEW 指令，而引擎的构造器路径
是**按 callee 签名**去查族的——所以 NEW 必须带着签名。

构造器的签名形状是 `<类名>.<init>/<实参数>`：`RegExp.<init>/1`、`Function.<init>/2`、
`scala.util.matching.Regex.<init>/1`、`\SoapClient.<init>/1`。关于它有三件事：

- **类名取的是语法上的构造点，不是类型。** 前端也会报出这个构造产出的类型，而那恰恰是不该
  拿来当键的东西：一个值可以被上下文赋予别的类型，于是类型可能点出一个程序从没构造过的类。
  ArkTS 那条 lane 把这件事摆得很清楚——`new RegExp(input)` 报出的类型是 `Object`，名字是
  `RegExp`；按类型造键就会点出一个程序从没构造过的类。
- **实参数数数的是「传进去的实参」，而构造器没有 receiver 槽。** 调用把 receiver 放在
  `args[0]`，所以调用的第一个用户参数在 `args[1]`；构造器的实参就是构造器自己的实参，按顺序
  排。所以 `new RegExp(input)` 里那个 pattern 的 `arg_index` 是 `0`，**没有偏移**——而构造器的
  第二个参数是 flags，flags 从来不带污点，pattern 指到它就什么都不报。
- **每个语言按自己的写法限定类名。** PHP 的全局类保留前导反斜杠，命名空间用反斜杠分隔：
  `\SoapClient.<init>/1`，写 pattern 时那个反斜杠要写两次。
- **pattern 不能写死元数。** 同一个类可以用不同的实参数数被构造出来：TS 侧车把
  `new RegExp(input)` 报成 `RegExp.<init>/1`，把 `new RegExp(input, 'g')` 报成
  `RegExp.<init>/2`；PHP 侧车把 `new PDO($dsn)` 报成 `\PDO.<init>/1`，把
  `new PDO($dsn, 'u', 'p')` 报成 `\PDO.<init>/3`。写成 `RegExp.<init>/1` 的 pattern 只会命中
  前一种形状、后一种漏掉——那是漏报，而且没有任何东西会提示：扫描是绿的，规则是登记在册的，
  而它本来要报的那一例没有报出来。所以 pattern 要么把元数写成 `(/\d+)?`，要么根本不写：
  目录是用 `find()` 匹配的，不写元数的 pattern 会命中这个被调方的所有形状。写死元数的
  pattern 构建会直接拒绝。

也有 lane 把构造器的名字落在 CALL 上而不是 NEW 上——JVM 字节码那条 lane 就是，因为 class 文件里
的分配和构造器调用是两条指令。两种都无妨：目录看到的是同一个名字，同一条 pattern 照样命中。

#### 参数必须是什么类型：`expects_type`

污点域是字符串域：每个被污染的值都被当成字符串。这在大多数时候是对的，而在一种可观察的
情况下是错的。一个**可以证明**是数字的值不是字符串，所以一个被污染的数字到达一个需要字符串
的 sink 时，那并不是这个漏洞——`os.system(42)` 抛的是 TypeError，它不会执行一条命令。

所以一个族可以声明它的参数必须是什么类型：

```yaml
command.sinks:
  cwe: CWE-78,CWE-77,CWE-88,CWE-93,CWE-114,CWE-147,CWE-494
  severity: CRITICAL
  expects_type: string
  patterns:
    - pattern: '^os\.system(/\d+)?'
      arg_index: 0
```

引擎认识的词是 `string`、`int`、`long`、`float`、`double`、`decimal`、`boolean`、`byte`、
`short` 和 `char`。引擎不认识的词会把门控**关掉**，这是最坏的一种错：这个族看起来有类型，
其实没有。目录门禁会为这种词让构建失败。

**门控只在值可以证明是错类型时才触发。** 数据流保留一个变量可能持有的那些类型——程序声明的
类型，以及被复制进它的那个值的类型——而告警只有在**每一个**类型都与期望类型不兼容时才被
抑制。只要有一个成员是兼容的，告警就留着；不知道的类型什么都证明不了：分析对它一无所知的
值，和以前一模一样地被报出来。

**这些类型从哪来。** 规则作者不必关心，但值得知道。门控读的是程序**声明**的类型，以及一个调用
**产出**的类型：变量的声明类型、被复制进它的那个值的类型、以及一个调用的结果的类型。最后一种
由前端为它看得见的调用写下来 —— 内置函数（`int`、`len`）和同一个模块里的函数 —— 由引擎为它
看不见的调用写下来：引擎把调用解析到声明上，从那里读出类型。一个类型无人知晓的值，和以前
一模一样地被报出来。

**哪些族应该声明。** 漏洞需要攻击者控制**文本**的族应该声明 `string`：数字携带不了载荷，
所以一个被污染的数字不是那个漏洞。而漏洞本身就在**非字符串**上的族不能声明——
`format-string.sinks` 恰恰是"格式串不对"这个缺陷本身，而 `deserialization.sinks` 收的是流，
不是字符串。

**它没有说什么。** 它没说这个值是安全的。它说的是这个族描述的漏洞不可能通过一个别的类型的
值发生。没有声明任何东西的族，和以前一模一样地被报出来。

#### 家族可以问自己的问题

多数家族问的是同一个问题：**用这个值还能不能表达出攻击**。字符约束能回答它——攻击需要的字符
被排除了，攻击就写不出来。

漏洞本身不在这件事上的家族，问的是别的，引擎就得知道该问哪个。两个钩子说明了这一点：

| 钩子 | 这个家族问的问题 | 用它的家族 |
| --- | --- | --- |
| `TaintedCheckerBase.asksAboutValidation` | 这个值是不是**没被校验就**跨过了边界？ | `trust-boundary.sinks` |
| `TaintedCheckerBase.asksAboutDestination` | 服务器最后是不是去了调用方指定的地方？ | `ssrf.sinks`、`open-redirect.sinks` |

两个钩子默认都是 `false`，所以没有声明自己问题的家族，仍然问那个默认的问题，它的行为不变。

**为什么 trust-boundary 家族问的是另一个问题。** 它的 finding 不是「这个载荷过去了」，而是
「这个值从不可信跨到可信，中间没有任何东西检查过」。对这样的家族，约束本身就是那次检查：
一个只放行特定字符的白名单就是一次校验，值过了它，就不是没校验就跨过去了。

**为什么 SSRF 家族问的是另一个问题。** 它的 finding 不是「这个载荷过去了」，而是「服务器去了
调用方指定的地方」。字符约束回答不了：`api.svc.local` 通过任何字符检查，它仍然是调用方选定的
目的地。能回答的是关于**目的地**的证明——引擎手里就有这样一条证明：当程序把 URL 的**主机名**
拿去和白名单里的字面主机名比对之后，请求就只会去那几个主机名，不管调用方在 URL 里塞了什么。

open-redirect 家族问的是同一个问题的另一种形状：开放重定向和 SSRF 是同一个风险的两种表现——
决定最后落到哪个主机上的是调用方。所以它读同一条证明。

这条证明记在污点**源**上，而不是记在守卫点名的那个变量上，因为两者不是同一个变量：校验
`host` 的程序完全可能拿 `url`、或者拿从同一个 URL 里读出来的第二份主机名去开 socket。说它们
是同一个值的，是它们**来自哪里**。

**规则作者要为此做什么。** 什么也不用做，除非这个家族就是这几个之一。钩子是家族自己的问题，
引擎这边的答案已经在那儿了。
