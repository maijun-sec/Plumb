# Plumb 文档索引

[English](../README.md) | [中文](README.md)

`docs/` 只放**产品文档**：描述系统**是什么、怎么工作、怎么扩展**。全部以当前代码为准，
改代码就要改对应文档。

判断一份内容该不该进这里：**如果它在一次重构后仍然成立，它属于产品文档。**
反之（记录某次改动、某轮审计、某次评测）就不要写进来——那类内容一旦沉淀进产品文档就会
变成无法验证的断言。

---

## `tech/` — 技术架构

| 文件 | 内容 | 中文 |
| --- | --- | --- |
| [`ARCHITECTURE.md`](../tech/ARCHITECTURE.md) | 全局架构：7 阶段流水线、模块依赖图、checker 实现形态、关键设计决策、Build-system 自动发现、rule-id 一致性、扩展点、测试体系 | [中文](tech/ARCHITECTURE.md) |
| [`MULTI-LANGUAGE-IR-DESIGN.md`](../MULTI-LANGUAGE-IR-DESIGN.md) | **多语言设计**：源码 AST -> IR -> TAC -> DFA 流水线、Kotlin 与 Scala 前端、规则层里的语言维度、前后端分离与无源码消费者、构建路线图 | [中文](../MULTI-LANGUAGE-IR-DESIGN.md) |
| [`TAC.md`](../tech/TAC.md) | 三地址码格式：IR 类、指令集、CFG、序列化 | [中文](tech/TAC.md) |
| [`TAC-COVERAGE.md`](../tech/TAC-COVERAGE.md) | **TAC 前端覆盖契约**：每个翻译器降解了哪些源码构造、没有降解哪些，以及一个缺口是被报告还是静默 | [中文](tech/TAC-COVERAGE.md) |
| [JVM-LANGUAGE-GAP.md](../tech/JVM-LANGUAGE-GAP.md) | **实测出来的 JVM 差距**：三个 TAC 前端丢了什么、代价是什么，从两个参考 DFA 实现借用了哪些思路，以及哪些 sink family 根本没有任何 watcher | | [中文](tech/TAC-COVERAGE.md) |
| [CSHARP-FRONTEND-ANALYSIS.md](../tech/CSHARP-FRONTEND-ANALYSIS.md) | **加入 C#**：两个商业工具如何产出 C# IR、给 Plumb 的 sidecar 路线，以及 C# 前端需要的 TAC 改动 | | [中文](tech/TAC-COVERAGE.md) |
| [GO-FRONTEND-ANALYSIS.md](../tech/GO-FRONTEND-ANALYSIS.md) | **加入 Go**：为什么 JVM 解析不了 Go 的类型、原生 Go sidecar 路线、四个 IR 缺口与关闭它们的决策、构建捕获必须供出什么，以及 Go 的 TAC 如何生成 | | [中文](tech/GO-FRONTEND-ANALYSIS.md) |
| [TYPESCRIPT-FRONTEND-ANALYSIS.md](../tech/TYPESCRIPT-FRONTEND-ANALYSIS.md) | **加入 TypeScript 与 JavaScript**：为什么 JVM 够不到编译器、Node sidecar 路线、这门语言需要的 keyed 命名空间，以及 sink 目录匹配的那个命名约定 | | [中文](tech/TYPESCRIPT-FRONTEND-ANALYSIS.md) |
| [ARKTS-FRONTEND-ANALYSIS.md](../tech/ARKTS-FRONTEND-ANALYSIS.md) | **加入 ArkTS**：编译器自己的文法、它需要的三个设置，以及让这三者保持诚实的 sidecar 路线 | | [中文](tech/ARKTS-FRONTEND-ANALYSIS.md) |
| [PYTHON-FRONTEND-ANALYSIS.md](../tech/PYTHON-FRONTEND-ANALYSIS.md) | **加入 Python 3**：sidecar 驱动的运行时、这门语言有的那些命名空间，以及它们降成的 TAC 形状 | | [中文](tech/PYTHON-FRONTEND-ANALYSIS.md) |
| [PHP-FRONTEND-ANALYSIS.md](../tech/PHP-FRONTEND-ANALYSIS.md) | **加入 PHP**：解析器自己的 AST、PHP 自己遵守的命名空间规则，以及 sink 目录匹配的限定被调用者名 | | [中文](tech/PHP-FRONTEND-ANALYSIS.md) |
| [`DATA-FLOW.md`](../tech/DATA-FLOW.md) | **数据流分析**：引擎骨架、fact 域、污点 / 边界 / 指向 / 控制流四类分析、可空性三值语义、Z3 的真实作用、call graph 策略 | [中文](tech/DATA-FLOW.md) |
| [`ENGINE-GAP-ANALYSIS.md`](../tech/ENGINE-GAP-ANALYSIS.md) | **实测差距清单**：配置里声明、但没有任何分析代码消费的引擎特性，以及按优先级排列的补齐工作清单 | [中文](tech/ENGINE-GAP-ANALYSIS.md) || [`CROSS-FUNCTION-ANALYSIS.md`](../tech/CROSS-FUNCTION-ANALYSIS.md) | 跨函数分析主干：summary 机制、调用图视角 | [中文](tech/CROSS-FUNCTION-ANALYSIS.md) |
| [`CROSS-FUNCTION-OPERATION.md`](../tech/CROSS-FUNCTION-OPERATION.md) | `Operation` 体系：常量传播 / 指向 / null / 数值范围 / 副作用的 summary 侧与消费侧 | [中文](tech/CROSS-FUNCTION-OPERATION.md) |
| [`CROSS-FUNCTION-AI-TRACE.md`](../tech/CROSS-FUNCTION-AI-TRACE.md) | 周边：并行 worklist、跨文件验证、已知限制、AI 增强层、Re-Act 框架 | [中文](tech/CROSS-FUNCTION-AI-TRACE.md) |
| [`DFA-AUGMENTATION-DESIGN.md`](../tech/DFA-AUGMENTATION-DESIGN.md) | 为什么 AST 不够用，以及 DFA 增强技术 | [中文](tech/DFA-AUGMENTATION-DESIGN.md) |
| [`STYLE-RULES.md`](../tech/STYLE-RULES.md) | 风格类实现：`AstDispatcher`、`AstCheckerRegistry`、典型 checker 模式 | [中文](tech/STYLE-RULES.md) |
| [`KOTLIN-DSL.md`](../tech/KOTLIN-DSL.md) | **Kotlin DSL AST 规则引擎**：规则文件格式、匹配器语言、编译/求值模型、`--dsl-rules` 用法 | [中文](tech/KOTLIN-DSL.md) |
| [`LANGUAGE-RULES.md`](../tech/LANGUAGE-RULES.md) | 语言从哪里进入污点引擎：规则配置的实测调查，以及按语言布局需要改动什么 | [中文](tech/LANGUAGE-RULES.md) |
| [`JULIET-MEASUREMENT.md`](../tech/JULIET-MEASUREMENT.md) | **Juliet 测量到底测了什么**：收窄后的规则集、精确匹配、从活引擎读来的规则 → CWE 映射，以及语料尚未检验到的能力 | [中文](tech/JULIET-MEASUREMENT.md) |
| [`LANGUAGE-COVERAGE.md`](../tech/LANGUAGE-COVERAGE.md) | **语言覆盖度矩阵**：分析在各受支持语言里能走到哪一步——能力、规则、语言三者的网格，每条缺口背后的实测，缺口清单与优化优先级，以及测量所用的真实样本 | [中文](tech/LANGUAGE-COVERAGE.md) |
| [`MODULE-MERGE.md`](../tech/MODULE-MERGE.md) | 模块结构与依赖边界 | [中文](tech/MODULE-MERGE.md) |
| [`CACHE.md`](../tech/CACHE.md) | 磁盘 IR 缓存：`--output-dir` 机制、文件格式、key、兼容性 | [中文](tech/CACHE.md) |
| [`TAC-STORE.md`](../tech/TAC-STORE.md) | **TAC 存储**：三个可以分开运行的阶段 —— 捕获、生成、分析 —— 编译数据库格式、SQLite 存储，以及让存储能在另一台机器上被分析的加载期路径重映射 | [中文](tech/TAC-STORE.md) |

## `rules/` — 规则

| 文件 | 内容 | 中文 |
| --- | --- | --- |
| [`RULES.md`](../rules/RULES.md) | 主清单：数量概览（数字均从配置文件实测）、严重度 / 类型 / emit-id、taint 与 DFA checker | [中文](rules/RULES.md) |
| [`RULE-STYLE-OP.md`](../rules/RULE-STYLE-OP.md) | Style 规则操作：分布、5 层启用/禁用机制、改规则参数 | [中文](rules/RULE-STYLE-OP.md) |
| [`RULE-AUTHORING.md`](../rules/RULE-AUTHORING.md) | 规则开发：加新规则的步骤、CWE 标签一致性、AST checker 选型 | [中文](rules/RULE-AUTHORING.md) |
| [`RULE-TOOL-COMPARISON.md`](../rules/RULE-TOOL-COMPARISON.md) | Plumb vs PMD / SonarQube / SpotBugs / Checkstyle / Checkstyle | [中文](rules/RULE-TOOL-COMPARISON.md) |
| [`plumb-style-rules.md`](../plumb-style-rules.md) | 自动生成：每条 style rule 的 Javadoc + 外部工具等价映射 | 仅英文 |
| [`plumb-style-rules-index.md`](../plumb-style-rules-index.md) | 自动生成：style rule 索引 | 仅英文 |

## `usage/` — 使用

| 文件 | 内容 | 中文 |
| --- | --- | --- |
| [`CLI.md`](../usage/CLI.md) | CLI 完整手册：flag 列表、YAML schema、AI augmentation、退出码、故障排查 | [中文](usage/CLI.md) |
| [`CLI-EXAMPLES.md`](../usage/CLI-EXAMPLES.md) | 典型场景示例 + 命令与默认配置对照 | [中文](usage/CLI-EXAMPLES.md) |
| [`CLI-REFERENCE.md`](../usage/CLI-REFERENCE.md) | 项目路径族 / build-system 自动发现 / YAML v2 速查 | [中文](usage/CLI-REFERENCE.md) |
| [`ENVIRONMENT.md`](../usage/ENVIRONMENT.md) | 环境变量与 AI 配置：代码实际读取哪些变量、AI provider 配置、CI 示例 | [中文](usage/ENVIRONMENT.md) |

## `build/` — 打包发布

| 文件 | 内容 | 中文 |
| --- | --- | --- |
| [`PACKAGE.md`](../build/PACKAGE.md) | 发布形态、启动器逻辑、smoke test、跨平台注意 | [中文](build/PACKAGE.md) |

## 端到端测量

| 文件 | 内容 | 中文 |
| --- | --- | --- |
| [`../testcase/SUPPORT-MATRIX.md`](../../testcase/SUPPORT-MATRIX.md) | 每个 testcase category 的实测 TP / TN 数字与 known-limitation | 仅英文 |
| [`../testcase/README.md`](../../testcase/README.md) | 怎么跑一个 category、harness 的语义、case 状态定义 | 仅英文 |

支持矩阵的数字由 `scripts/write_support_matrix.py` 从各 category 的 `RESULT.json` 生成，
不要手改。

---

## 快速链接

| 问题 | 去哪 |
| --- | --- |
| 第一次用 | [`usage/CLI.md`](../usage/CLI.md) |
| 具体场景 | [`usage/CLI-EXAMPLES.md`](../usage/CLI-EXAMPLES.md) |
| flag / YAML 写法 | [`usage/CLI-REFERENCE.md`](../usage/CLI-REFERENCE.md) |
| 环境变量 / API key | [`usage/ENVIRONMENT.md`](../usage/ENVIRONMENT.md) |
| 有哪些规则 | [`rules/RULES.md`](../rules/RULES.md) |
| 加自定义规则 | [`rules/RULE-AUTHORING.md`](../rules/RULE-AUTHORING.md)、[`tech/ARCHITECTURE.md`](../tech/ARCHITECTURE.md) §10 |
| 用 Kotlin DSL 写 AST 规则 | [`tech/KOTLIN-DSL.md`](../tech/KOTLIN-DSL.md) |
| 系统整体怎么跑 | [`tech/ARCHITECTURE.md`](../tech/ARCHITECTURE.md) |
| **数据流分析怎么工作** | **[`tech/DATA-FLOW.md`](../tech/DATA-FLOW.md)** |
| 指向分析 / 可空性 / 污点 | [`tech/DATA-FLOW.md`](../tech/DATA-FLOW.md) §3–§5 |
| 跨函数怎么总结 | [`tech/CROSS-FUNCTION-ANALYSIS.md`](../tech/CROSS-FUNCTION-ANALYSIS.md) |
| 磁盘缓存 | [`tech/CACHE.md`](../tech/CACHE.md) |
| 三阶段扫描（捕获、生成、分析） | [`tech/TAC-STORE.md`](../tech/TAC-STORE.md) |
| 出包上线 | [`build/PACKAGE.md`](../build/PACKAGE.md) |
| 跟其他工具怎么比 | [`rules/RULE-TOOL-COMPARISON.md`](../rules/RULE-TOOL-COMPARISON.md) |
| 精确率 / 召回率现状 | [`../testcase/SUPPORT-MATRIX.md`](../../testcase/SUPPORT-MATRIX.md) |

---

## 维护约定

1. **引用类名必须能在源码里搜到。** 文档里出现的每个 Java 类都要真实存在——重构会静默地让引用失效（包路径段被删是最常见的一种）。
2. **数字不要手写。** 规则数、source/sink 模式数、testcase 得分都有生成或测量路径；写不出测量命令的数字就不要写。
3. **改动架构时同步改文档。** `DATA-FLOW.md` 描述引擎骨架，`ARCHITECTURE.md` 描述模块边界；改动其中之一必须检查另一处是否还在说同一件事。
4. **不要写轮次流水。** 变更记录属于 git log，不属于 `docs/`。文档只写「现在是什么样」。
5. **过程文档不进 `docs/`。** 审计报告、覆盖率快照、优化路径这类内容要么不留，要么把**已经验证过**的结论直接写进对应的产品文档，并去掉轮次编号。

---

## 仓库其他位置

- `testcase/config/min.yaml` — 最小配置示例：`inputs` 指向仓库内的样例源码，可直接运行。

---

## 两种语言

英文是权威源，放在 `docs/`。中文对照版放在 `docs/zh/`，文件名与结构完全一致。
`scripts/check_i18n_docs.py` 会在两棵树漂移时让构建失败：缺少对照文件、标题结构不同、
少了表格行、少了代码块、链接失效，或者缺少语言切换入口。

规则目录（`plumb-style-rules.md` 与 `plumb-style-rules-index.md`）由源码自动生成，
只保留英文；翻译一份会在每次生成时产生漂移。

### 新增一份文档

新文档要在两棵树里各加一份，相对路径相同。少一份，门禁就失败。

两个版本的**结构**必须一致，因为门禁比较的就是结构：

| 属性 | 要求 |
| --- | --- |
| 文件名与路径 | 相同，相对 `docs/` 和 `docs/zh/` |
| 标题 | 数量相同、层级相同、顺序相同 |
| 表格 | 每张表的数据行数相同 |
| 代码块 | 数量相同 |
| 链接 | 每个相对链接都能解析 |

标识符一律不译：类名、flag 名、包名、文件路径、命令、rule id、代码块内容
全部保持原样。翻译的是它们周围的散文。

每页顶部有一行语言切换，链接必须指向另一种语言的那一页。对 `docs/usage/` 下的文档，
英文那行先爬一层到英文索引、再横跨进中文树；中文那行爬两层到英文文档、再回到中文索引。
这些链接是相对的，所以从本地文件系统、`file://` URL、或发布包里的一份拷贝打开时，
切换都能正常工作。什么都不需要起服务，也不需要构建。

两版的散文**不**做逐句比较 —— 逐句比较需要在构建里放一个翻译模型，
假装能做到只会让门禁说谎。门禁比较的是结构，而结构是读者真正用来导航的东西。
措辞不同不算失败，少了一节算。
