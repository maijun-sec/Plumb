# 数据流分析（plumb-dfa）

[English](../../tech/DATA-FLOW.md) | [中文](../README.md)

本文档描述 `plumb-dfa` 的实际实现。全部内容对照源码核实；文中每个类名都可在
`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/` 下找到，引用格式为 `文件:行号`。

引擎既不是 IFDS，也不是 tabulation solver；它是一个 per-checker 的正向数据流引擎，
配一个独立的指向性求解器和一个只在特定检查里启用的 Z3 误报过滤器。

---

## 1. 引擎骨架

### 1.1 入口与两个阶段

入口是 `DfaEngine`（`engine/DfaEngine.java`），对外三个运行模式：

| 方法 | 用途 |
| --- | --- |
| `run(TacProgram)` (`:525`) | 单程序 |
| `runSequential(TacProgram)` (`:2628`) | 单线程 |
| `runParallel(TacProgram, int)` (`:2588`) | 顶层 worklist 并行 |
| `runWithGlobalStore(List<TacProgram>, int)` (`:553`) | 跨文件全局 store（CLI 默认策略 `global`） |

所有模式最终都走同一个骨架。真正的调度在 `runWorklist`（`:2693`）：

```
initEngine(ctx)              // 所有 checker 一次
warmUpMethodSummaries(...)   // 路径无关的语法级摘要预热
computeParamOrigins(...)     // 跨函数形参来源标签，传播到定点
solvePointsTo(...)           // 全程序指向性，一次求解
  ↓
每个函数（依赖计数归零才入队）:
  analyseOneFunction(ctx, fn)      // 正向指令遍历
  summariseOneFunction(ctx, fn)    // 收集 summary 进共享 cache
  ↓
finish(ctx)
```

### 1.2 「逆向非流敏感 + 正向流敏感」到底对应什么

这是本引擎最容易被文档写错的地方，所以按代码逐条对照：

| 说法 | 代码里的对应物 | 是否准确 |
| --- | --- | --- |
| 逆向、非流敏感的前置分析 | `warmUpMethodSummaries` (`:1146`) → `MethodSummaryBuilder.build` | **部分准确**。它是一次线性 IR 扫描，分类 return 形态、收集副作用，**没有数据流求解**。它是路径无关的语法摘要，不是反向流分析。 |
| 正向、流敏感的指令遍历 | `analyseOneFunction` (`:2846`)，按 `bbRpoOrder(fn)` 遍历 | **准确**。每个 checker 维护自己的正向格（taint / nullable / interval），在指令上传播。 |
| 指向性是独立前置求解 | `solvePointsTo` (`:1207`) | **准确**。全程序一次求解，结果挂在 `AnalysisContext` 上，所有 checker 共享同一个不动点。 |

**关键事实：引擎没有「先跑一遍逆向、再跑一遍正向」的两个独立数据流 pass。** 只有一次
正向遍历；summary 是这次遍历的产物，而不是另一遍分析的输入。

### 1.3 指令顺序：BB-RPO，块内正向

`bbRpoOrder(TacFunction)`（`:3280`）：

- 基本块按 **reverse post-order** 排列（DFS 后序再反转，`:1347-1350`）
- 块内指令保持**原始正向顺序**（`:1358-1363`）

块内为什么不反转：引擎里每个 checker 都是正向格，反转块会把 use 排在 def 之前，直接破坏
传播。（`DfaEngine` 类注释早期声称「BB-RPO + intra-block reverse」，与实现不符，已更正。）

### 1.4 Checker SPI

`DfaChecker`（`engine/DfaChecker.java`）：

```
initEngine(ctx)
  for fn in callgraph RPO:
    initFunction(ctx, fn)
    for ins in bbRpoOrder(fn):
        if ins is CALL:  SummaryApplier.apply(ins, ctx, ins.args)
                         sideEffectConsumer().recordCall(ins, ctx)
        checkInstruction(ins, fn, ctx)
    finishFunction(ctx, fn)
  finish(ctx)
```

**summary 契约**：函数体内部的缺陷直接 `ctx.reporter().report(...)` 发出，**不进 summary**；
只有「调用方需要知道的事」才进 `FunctionSummary`，由 `FunctionSummary.merge` 合并进
`ctx.summaryCache()`，按函数签名索引。caller 侧遇到 CALL 时用 `SummaryApplier.apply`
消费它。

---

## 2. Fact 域

`fact/Fact.java` 的 `Fact` 是四元组 `(FactKind, operand, value, 来源指令)`。

`FactKind.Trait` **不是引擎执行的机制,而是意图声明**。没有任何生产代码读取 trait:
`FactKind.has(Trait)` 存在,但只有测试调用它,引擎从不调用。事实的实际传播由**拥有它的
checker** 自己实现 —— 污点传播在 `taint/TaintedCheckerBase.propagateMOVE(...)` 里直接
完成,和 trait 无关。`plumb-dfa/src/test/java/io/github/maijunsec/plumb/dfa/fact/FactTraitSemanticsTest.java`
把这个事实钉住:它断言生产代码里不存在任何 `.has(...Trait...)` 调用。

> 为什么值得写清楚:`PROPAGATED_BY_DECL` 读起来像一个开关 —— 加上它,引擎就应该把事实从
> 定义复制到所有使用处。实际不是这样。保留 trait 是有理由的(它们让清单可读、也是未来
> trait 驱动传播的输入),但它们**今天不是机制**。

`BuiltinFactKinds.registryWithBuiltins()` 注册 **15 个**内置 kind
(`BuiltinFactKinds.java:226-321`):

| kind 名 | 常量 | 位置 | 声明的 trait |
| --- | --- | --- | --- |
| `dfa-taint-untrusted-source` | `UNTRUSTED_SOURCE` | `:77` | SOURCE, BY_DECL, THROUGH_CALL |
| `dfa-taint-untrusted-sink` | `UNTRUSTED_SINK` | `:87` | SINK, IS_PATH_SINK |
| `plumb.nullable.may-be-null` | `MAY_BE_NULL` | `:98` | BY_DECL |
| `plumb.numeric.may-be-zero` | `MAY_BE_ZERO` | `:106` | BY_DECL |
| `plumb.resource.alloc-source` | `ALLOC_SOURCE` | `:117` | BY_DECL, THROUGH_CALL |
| `plumb.resource.free-sink` | `FREE_SINK` | `:127` | IS_PATH_SINK |
| `plumb.pointer.deref-sink` | `DEREF_SINK` | `:138` | IS_PATH_SINK |
| `plumb.array.index-sink` | `INDEX_SINK` | `:146` | IS_PATH_SINK |
| `plumb.numeric.overflow-hazard` | `NUMERIC_OVERFLOW_HAZARD` | `:156` | NOT_PROPAGATED_THROUGH_LOOP, IS_PATH_SINK |
| `plumb.sensitive.data` | `SENSITIVE_DATA` | `:167` | SOURCE, BY_DECL, THROUGH_CALL |
| `plumb.sensitive.pii` | `SENSITIVE_PII` | `:177` | SOURCE, BY_DECL, THROUGH_CALL |
| `plumb.loop.induction` | `LOOP_INDUCTION` | `:188` | NOT_PROPAGATED_THROUGH_LOOP |
| `plumb.call.unmodeled-callee-ret` | `UNMODELED_CALLEE_RET` | `:200` | BY_DECL, THROUGH_CALL |
| `plumb.call.return-value-folded` | `RETURN_VALUE_FOLDED` | `:226` | BY_DECL |
| `plumb.call.side-effect-recorded` | `SIDE_EFFECT_RECORDED` | `:238` | BY_DECL |

**这是两个不同的清单,不是一个**:`io.github.maijunsec.plumb.dfa.config.ConfigLoader.parseFactKinds`
(`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/config/ConfigLoader.java:867-904`)先把这 15 个内置 kind 放进 registry,再用
`fact-kinds.yaml` 的 **12 个** 条目覆盖或追加 —— YAML 的条目用另一套命名
(`UntrustedSource`、`MayBeNull`、`Freed` 等)。两者名字空间不同但**落在同一个 registry 里**,
所以有效的事务种类是 27 个。`capability_baseline` 把两个清单分开测量(`builtin:` /
`yaml:` 前缀),少任何一个都会被拒。

> 注意 `ConfigLoader` 有两个:`plumb-main` 的那个读扫描配置(YAML `inputs:` / `checks:`),
> `plumb-dfa` 的这个读引擎配置(`sink-families.yaml` / `fact-kinds.yaml` / `checkers.yaml`)。
> fact kind 属于后者。

**重要区分**:fact 域不等于「四类分析各有一个 fact kind」。实际只有 taint / sensitive
有 source 类 kind;boundary、points-to、control-flow **都没有对应的 fact kind**,它们由各自
独立的机制计算(见下)。

---

## 3. 四类分析

### 3.1 污点分析（taint）

**驱动类**：`taint/TaintedCheckerBase.java`（注意它在 `dfa/taint/` 包下，不在
`dfa/checkers/taint/`）。它**同时是抽象基类和传播引擎**——这与文档里
「子类只需几行」的印象不同：`checkers/taint/` 下 45 个具体子类大量覆写
`checkInstruction`（全仓库共 48 个 `extends TaintedCheckerBase`，
另外两个是 `BoundaryConstraintChecker` 和基类自身）。

- 状态：`taintedVars: Map<TacVar, String>`（`:290`）与 `taintPaths`（`:931`）
- 传播：`propagateMOVE`（`:3378`）等按指令种类分派
- sink 判定：按 `sinkFamilyKey` 查 `SinkFamilyRegistry`（`config/SinkFamilyRegistry.java:22`，在
  `io.github.maijunsec.plumb.dfa.config` 包），**不是** IFDS 框架
- 跨函数：`FunctionSummary` + `Operation.TaintPropagate`

**source / sink / sanitizer 表在哪里**：没有 `TaintCatalog`。实际是两个 registry：
`TaintRuleRegistry`（`taint/TaintRuleRegistry.java:27`，按 rule id 与 sink family 建索引）与
`SinkFamilyRegistry`（`:22`，带 `lookupAll` 缓存）。

**sink pattern 的名字形式**：TAC 的 callee signature 只有在符号解析器能解析接收者
类型时才是全限定名（`java.sql.Statement.executeQuery/1`）；解析不了时保留 simple
name（`JdbcTemplate.query/2`）——扫描一个不带依赖 jar 的项目时，第三方类型全部走这条
路径。`SinkPattern` 因此除了严格形式，还机械派生一份**前缀可选**的变体
（`SinkFamily.SinkPattern.relaxedForm`）：

```
^org\.springframework\.jdbc\.core\.JdbcTemplate\.query(/\d+)?
        ↓
^(?:[\w.]+\.)?JdbcTemplate\.query\b(/\d+)?
```

变体只在接收者是 simple name 时启用，且只放宽包前缀：类名与方法名仍须精确匹配，
方法名后还有词边界 `\b`，所以 `JdbcTemplate.query` 不会连 `queryForList` 一起匹配。
没有这份变体，所有框架 sink 会静默失配。细节见
[规则编写指南](../rules/RULE-AUTHORING.md#133-加新-taint-rule)。

**脚本语言不问这份变体**。变体的前提是符号解析器没解析出来，而脚本语言根本没有
这样的解析器：它的接收者是全局绑定或模块命名空间（`http.get/1`、`net.connect/2`），
这个名字本身就是 callee 的身份。在那里问这份变体，等于把脚本的
`new URL(userInput)` 判给 Java 的 `java.net.URL` 构造器。

### 3.1.0b 缓解措施可以是关于 sink 接收者的事实

不是所有缓解措施都是对被污染值做的收窄操作。有些是关于 **sink 被调用在哪个对象上** 的事实，sink 检查必须去查这些事实。

JEP-290 的 `ObjectInputFilter` 就是这种情况。`UnsafeDeserializationChecker` 的规格里点名 `ObjectInputFilter` 和
`resolveClass` 是它必须认的 sanitizer，而很长时间里没有任何东西实现它。这个 filter 不是对被污染字节的收窄 —— 它是
**stream** 的属性：同一批字节走有 filter 的 stream 是安全的，走没有 filter 的 stream 就不安全。所以：

- tracker（`taint/DeserializationFilterTracker.java`）按 stream 变量记录：这个 stream 上是否挂了一个**能 REJECT** 的
  filter。
- sink 检查问的是它即将上报的那个**接收者**。
- 只有能 reject 才算限制。PATTERN filter 的 pattern 以 `!*` 结尾才算限制；不带 `!*` 的 pattern 会放行它没提到的每一个
  类，所以它什么也没限制。LAMBDA filter 的函数体里能返回 `REJECTED` 才算限制；只返回 `ALLOWED` 或 `UNDECIDED` 的函数体
  是"部分缓解"，finding 必须还在。
- 它**只对 deserialization 这个 family 生效**。一个 filter 说的是"这些类可以被重建"；它对日志、命令行、SQL 语句什么都没说。

tracker 的按函数状态在每个函数边界清空，但 lambda 的函数体是在 `initEngine()` 里按程序索引一次的 —— 在任何函数被访问
之前，因为 sink 检查是在指令遍历**还在进行**的时候问这个问题的。

### 3.1.1 框架入口点：源不是一次调用，而是一个参数注解

只认 `HttpServletRequest.getParameter(...)` 的扫描器在 Spring 代码里**看不到任何源** ——
框架是**按注解**把请求值绑到方法参数上的，controller 体内根本没有 request 对象：

```java
@GetMapping("/orders")
public void search(@RequestParam("customer") String customer) {
  repository.findByCustomer(customer);   // 值来自 HTTP 请求
}
```

所以源是一个**参数注解**，IR 已经记了这些
（`TacFunction.paramAnnotations()`）。

注解清单只有一份：`plumb-rules` 的
`io.github.maijunsec.plumb.rules.framework.FrameworkInputAnnotations`，共 **30** 个绑定注解，覆盖 5 个框架：

| 框架 | 注解 |
| --- | --- |
| Spring MVC / Spring Data | `RequestParam` `PathVariable` `RequestBody` `RequestHeader` `RequestAttribute` `CookieValue` `RequestPart` `ModelAttribute` `SessionAttribute` `MatrixVariable` |
| JAX-RS / Jakarta REST | `QueryParam` `PathParam` `HeaderParam` `CookieParam` `FormParam` `BeanParam` `MatrixParam` |
| Quarkus REST | `RestPath` `RestQuery` `RestHeader` `RestCookie` `RestForm` `RestMatrix` `RestBeanParam` |
| Micronaut | `Body` `Header` `QueryValue` `Part` `RequestBean` |
| Jakarta Servlet | `WebParam` |

清单的源头是 `scripts/framework_input_annotations.py`（每个名字都记了它被核对过的框架文档），
Java 侧由 `scripts/gen_framework_annotations.py` 生成。

**为什么必须只有一份**：污点引擎（决定污点流从哪开始）和 AST 的输入校验检查器
（决定这个值要不要被校验）必须对"什么是用户输入"有同一个理解。清单里有名字但两层
只认一部分，或者两层各自写一份，信任边界就会不对称——一层当攻击者可控、另一层
当默认可信。`scripts/check_framework_annotations.py` 守这个不变量：清单里的每个名字，
两层都必须认。

**信任边界由绑定注解决定，不由端点注解决定**：JAX-RS 和 Quarkus REST 的端点注解
**同名**（`@Path` `@GET` `@POST` …），光看端点注解分不出两者；但绑定注解不同
（`@QueryParam` vs `@RestQuery`），而且这正是报告里该写清楚的东西。所以污点标签形如
`param:customer@spring-mvc:RequestParam` —— 前缀 `param:` 保持不变（几十处
`startsWith("param:")` 判断依赖它），框架限定词是**后缀**。

### 3.1.2 请求 Bean：源不是一次调用，也不是参数注解，而是字段声明

**容器注解**（`@RestBeanParam` `@BeanParam` `@RequestBean`）绑定的不是一个值，而是一
**组**值：框架把请求值绑到 bean 的**字段**上，绑定注解在字段上，不在参数上。

```java
public class Parameters {
  @RestQuery("customer")     // 绑定注解在这里
  public String customer;
}

public void search(@RestBeanParam Parameters params) {
  repository.findByCustomer(params.customer);   // 值在这里进入
}
```

难点在于**怎么找到那个字段**。bean 类没有任何方法，也没有初始化器，所以它在 IR 里
**根本不产生任何函数** —— `TacFunction.fieldAnnotations()` 只能描述"声明该函数的类"的字段，
一个没有函数的类就没有字段注解，于是 `@RestQuery` 对整个引擎**完全不可见**：到达 SQL
sink 的值没有框架来源可写。

修法分两层：

- **TAC**：`TacProgram.classFieldAnnotations()` 记录**每一个**被声明的类的字段注解，不管
  该类有没有函数；`MergedProgram` 把它跨编译单元聚合（和 `classToParent` 一样）。
- **DFA**：`FrameworkFieldBindings` 在 `FIELDLOAD` 处解析：接收者的**类型**决定看哪个类
  的字段，**字段名**决定看哪个字段，字段上的**绑定注解**决定来源和框架。

所以标签是 `param:params.customer@quarkus-rest:RestQuery` —— 名字是**限定过的字段
表达式**，因为读者需要知道是哪个 bean 的哪个字段。

**容器参数本身是"载体"（carrier），不是源**：它的标签是 `param:params@carrier`。框架
**没有**绑定的字段不能报成框架入口点 —— 那是个假声明，因为没有任何注解绑过它。这个模型
**不抑制任何 finding**：载体仍然是污点的，所以从请求 bean 派生出来的值照样到达 sink、照样
被报出来。

### 3.1.3 keyed 命名空间：map 访问就是一条带键的路径

在 Java 里，下标是**数组位置**：`a[0]` 和 `a[1]` 是两个不同的位置，下标是整数。而在
JavaScript、Python、PHP 里，下标指向的是一个**命名空间里的条目**，键是**字符串**：
`obj[k]`、`d[k]`、`$a[$k]`。在 JavaScript 里这两种写法甚至是同一件事 —— `obj.userId`
和 `obj["userId"]` 是同一个位置，而 `arr[0]` 就是 `arr["0"]`。

访问路径这套词汇正好有它需要的形式：`TacAccessPath.MapKey` 命名一条条目，
`TacAccessPath.LazyMapKey` 命名一条键解析不出来的条目，`TacAccessPath.MapKeySet` 命名
所有条目。让这个命名空间成立的那条规则是：**解析不出的键代表所有键，两个方向都是**。

- 通过解析不出的键读，可能落在任何一条条目上，所以它看得见写到某个具名条目的污点；
- 通过解析不出的键写，可能落在任何一条条目上，所以后来读某个具名条目也看得见它。

两个**不同**的具名条目之间永远不会互相覆盖 —— `obj.userId` 和 `obj.role` 是两个位置；
字段也永远不会覆盖 map 条目。Python 有属性命名空间和下标命名空间，PHP 有属性命名空间
和数组命名空间，它们是同一个对象上的不同位置，所以访问路径这套词汇把它们分开
（`Reference` 对 `MapKey`）。

**这些部件分别在哪。**

| 部件 | 位置 |
| --- | --- |
| 哪些语言的下标是 keyed 的 | `SourceLanguage.hasKeyedContainers()` |
| 键的形状 | `AccessPathBuilder.keySelector(...)` |
| 条目的位置 | `AccessPathBuilder.mapPaths(...)` |
| 匹配规则 | `TacAccessPath.coversLocation(...)`，由 `AccessPathTaintStore.read(...)` 读取 |
| 读与写 | `TaintedCheckerBase.readKeyedEntry(...)`、`TaintedCheckerBase.recordKeyedStore(...)` |

**两个根，以及它们之间的不对称。** 写会记在接收者的**对象身份**下（指向求解器能解析
时），同时也记在接收者的**变量**下，这样后来解析不出对象的读也能找到它。读在有对象
身份时用它，**只在没有**的时候才用变量根：变量根能活过一次重新赋值，所以对引擎
**能够**解析的接收者回退到它，会把过期的污点当成新鲜的报出来。

**变量根的作用域是持有这个变量的那个文件。** 光一个变量名不是程序里的一个位置：`t_t8`
是按文件计数的计数器，所以一个目录里的每个文件都有一个；`slot` 则是每个收下它的方法的
形参。存这些根的 store 是全程序共享的 —— 每个位置一个槽，整个运行里所有函数共用 ——
所以不带作用域的根会把每个文件的 `slot` 并成一个槽，一个文件写下的东西会被另一个文件
读回来。因此根里带上这个变量所在文件的路径：一个源属于读到它的那个文件，而同一个文件
里的两个函数可能仍在谈同一个对象 —— 那是这个文件自己的事。取不到文件时改用所在函数的
合并程序键（`enclosingClass :: signature`），那更严格，所以分不开的宁可拆开也不要合并。
对象身份不受影响：它指的是分配点，而分配点本来就是程序里的一个位置。

**前端要发出什么。** 属性访问就是一次下标访问，所以它是 `ARRAYLOAD` / `ARRAYSTORE`，
下标操作数就是那个键 —— 前端知道的键名是字符串常量，不知道的是变量。下标是数组位置
的语言保持数组追踪器那套语义，所以"这是不是一个 keyed 命名空间"这个问题跟的是语言，
不是操作码。

**容器的条目存在哪。** 指向求解器把容器的条目放在「单元」里，单元的身份是
（对象，键）这一对。分析能定下来的键只指向一个单元；定不下来的键代表容器的兜底单元。
**键的形状**决定这是哪一类单元：字符串常量指向一个**条目**，整型常量指向一个**位置**。
两者是不同的位置；而把每个字符串键都当成「下标 0」读，等于让同一个对象的每个成员共用
一个槽 —— 写进其中一个的值就流到了别的成员上。走一个解不出来的键的写操作，
同时也要落进数组的兜底单元 —— 因为 push 并不说自己会占
哪个下标，而读一个**已知**下标必须看到「未知下标的写」可能存进去的东西。脚本语言自己的
容器类型也在这套模型里：TypeScript 的 `Array.push` 和 Python 的 `list.append` 都是容器
操作，不认它们的话，推进列表的值对把它取出来的那次读就是不可见的。

**命名条目的键不是位置，规则也这么说。** 指向求解器在两类键之间画了线；报「下标没检查」的那条
规则也得画同一条线。`dfa-taint-unchecked-array-index` 在「来自程序之外的值被当下标用」时报 ——
而字符串键不是下标。在 Python 里列表是用整数索引的，所以字符串键要么是映射的键，要么是 TypeError，
两者都不是能越出数组的下标。

规则问的是**键**，而键是程序绑定的一个**名字**：`key = input()`。所以前端得说得出这个名字装的是什么
—— 而 Python 前端本来就知道：调用的结果被标成了字符串，而**名字**没有把类型带过去。名字是 UNKNOWN，
规则对它什么也说不出，于是把映射的一条条目报成了没检查的数组下标。现在前端会记下「绑定到调用
结果」的那个名字的类型，答案取自调用自己的下降 —— 那正是决定**调用的是哪个函数**的地方，所以模块
import 进来的名字不会被当成同名的内置函数。

规则只在 Python 里被这样问，因为别的语言不一样：在 JavaScript 里 `arr["0"]` 就是 `arr[0]`，所以那里的
字符串键也可能就是一个位置。

**容器的种类说了算，键的种类说了不算。** 字符串键指向一条条目，但那只是答案的一半：**整数**键
同样能指向字典的一条条目 —— 键是名字还是数字，跟它指向的是不是一个位置没有关系。分开「映射」
和「序列」的是**容器**：列表是用位置索引的，字典不是。所以规则需要的事实是容器的种类，而这件事
得由前端来说。

TAC 的类型种类里没有 MAP，加一个要动线上协议和每个侧车，所以字典是 **CLASS**：一个对象的引用，
不是数组 —— 而这正是字典**是**的东西，也是规则读的那一种。前端把这件事记下来（字典字面量，
以及 `dict()` 的结果），规则去问容器：在 Python 里只有**序列**是按位置索引的（列表、元组、
文本、bytes），而映射的下标指的是**一条条目**，所以那里没有能越出去的位置。

**集合根本没有下标。** 集合既不是映射，也不是序列：它没有 `__getitem__`，所以 `items[index]` 抛的是
`TypeError`，不是一个能越出去的下标。前端把集合的种类记成**对象**的种类 —— 与字典同一种，理由也一样：
这个容器不是按位置索引的。于是规则问容器，得到的是「没有位置能越出去」。构造器造的集合、集合字面量、
frozenset 都是这样读的，而 CWE-129 对它们一个字的都没说。

**这里不主张什么。** 分析算不出种类的键仍然是位置：规则排除不掉它是整数，而排除不掉的位置就是位置。
容器也一样：分析算不出它的种类，它就仍然按序列算 —— UNKNOWN 不等于「已知它不是序列」。文本**是**
序列，仍然按位置索引。而这个问题只在 Python 里被问：在 JavaScript 里数组就是一个带数字属性名的
对象，所以那里的 `arr["0"]` 真的是 `arr[0]`。

**钉在哪里。** `DictKeyIsNotAnIndexTest`（在 `plumb-dfa`）用六种形状钉住这个断言：用字符串键写的
字典、用字符串键读的字典、用字符串键写的列表、用**整数**键写的列表、分析算不出种类的键，以及 Java
的数组。前三种沉默，后三种不沉默。`DictKeyE2ETest`（在 `plumb-main`）把同样的断言拿真实的扫描跑一遍，
Python 与 TypeScript 各一份。

`MappingIsNotASequenceTest`（在 `plumb-dfa`）用七种形状钉住容器这一半：用**整数**键写的字典、
构造函数造出来的字典、读而不是写的字典、用**整数**键写的列表、算不出种类的容器、文本，
以及 Java 的数组。前三种沉默，后四种不沉默。`MappingIsNotASequenceE2ETest`（在 `plumb-main`）
把同样的断言拿真实的扫描跑一遍，Python 与 TypeScript 各一份。

### 3.1.4 检查器可以读到哪些证明

sink 检查只问一个问题——但那一个问题由**家族**（family）自己声明，引擎能给出的答案有好几种。
这一节列出这些答案分别是什么、从哪里来。

**两张透传表：由被污染的值「构造出来」的值，继承它的污点。**

| 表 | 形状 | 位置 |
| --- | --- | --- |
| 接收者表（receiver） | 接收者的污点到达返回值（`url.getHost()`） | `config/ReceiverPassthrough.java`、`resources/receiver-passthrough.yaml` |
| 实参表（argument） | 实参的污点到达返回值（`URI.create(url)`） | `config/ArgumentPassthrough.java`、`resources/argument-passthrough.yaml` |

两张表都按被调用者、按语言逐条开启，而且只在引擎对该被调用者没有摘要时才查。
**任何一张表没写的被调用者，其返回值是干净的**：引擎不会假设「一个不认识的调用会把实参的污点
传下去」，因为那个假设会把程序里每一次调用的结果都染上污点。

这两张表也是「一个库自己的词汇表」被写下来的地方。对引擎而言 `java.net.URI` 不是一个 URL，
它只是一个 JDK 类型，它有个 `getHost` 方法会返回主机名——引擎唯一能知道这件事的方式就是表里
的一条记录。没有这些记录，被解析成对象的 URL 是个干净对象，从它里面读出来的主机名是个干净
字符串，而两处都是**静默**的：污点就停在那里，从它们构造出来的请求看起来像是用常量构造的。

**套在值外面的「盒子」带着里面那个值的污点。** `Optional` 就是一个盒子：工厂把值放进去，
访问器再把它取出来。两边都得有表记录——只有工厂没有访问器，会留下一个带污点的盒子
而没人看得见它的内容；只有访问器没有工厂，读的是一个干净盒子，里面什么也没有。

访问器必须是「读盒子」的那一个。`orElse` 在盒子里有东西时返回盒子里的东西，所以盒子的污点
就是读者的污点。`orElseGet` **刻意不是**一条记录：盒子空的时候它返回的是 **supplier** 的值，
那个值从来没从盒子里出来过——盒子里装的是调用方给的值，这说明不了 supplier 的值是什么。

**盒子得先被认出「是盒子」，而认出它靠的是类型。** 访问器的名字是按「它被调用在什么东西
上」起的：`optional.orElse("")` 只有在引擎知道这个盒子是 `Optional` 的时候，才是
`java.util.Optional.orElse/1`。这个类型来自符号求解器，而符号求解器是靠**实参**的类型来给
一次调用定类型的——于是实参定不出类型的那次调用，整个调用都定不出类型
（`Optional.ofNullable(request.getParameter("x"))` 就是这样：servlet API 不在 classpath 上），
盒子的访问器只能带一个 `scope` 接收者发出来，任何规则都匹配不上。一张「已知工厂」的小表
回答这个问题：工厂的**所属类**和名字说明它造的是什么，这与实参是什么无关。这张表要同时用
这两样做键，因为光有名字说明不了——`of` 既是造盒子的工厂，也是造列表和造映射的工厂。

**守卫模型：程序「检查过」一个值，就对它证明了一些东西。**

`taint/RegexGuardTracker.java` 读一次正则检查，把它变成被检查值上的一条 `CharsetRestriction`。
它认四种匹配器写法：

| 语言 | 调用 | 模式在哪 | 值在哪 |
| --- | --- | --- | --- |
| PHP | `preg_match(P, S)` | 第 0 个实参 | 第 1 个实参 |
| Python | `re.fullmatch(P, S)` 及其两个兄弟 | 第 0 个实参 | 第 1 个实参 |
| JavaScript / TypeScript | `/P/.test(S)` | **接收者** | 第 0 个实参 |
| Java | `String.matches(P)` | 第 0 个实参 | **接收者** |

Java 的 `matches` 是**整串匹配**：模式两端天然是锚定的，不管它自己写没写，所以引擎把没写锚定的
模式当成写了锚定的来读（`RegexGuardTracker.restrictionOfJavaMatch`）。这条证明成立于守卫
**放行**的那条路径上；守卫挡掉的那个块会被记下来，在那个块里的 sink 保留它的 finding——因为那里
的值还是客户端送来的那个值。

**家族可以问自己的问题。** `TaintedCheckerBase.asksAboutValidation` 让 trust-boundary 家族把一条
字符约束读成一次**校验**；`TaintedCheckerBase.asksAboutDestination` 让一个家族读一条关于请求
**目的地**的证明。

**攻击需要哪些字符，是问 sink 的，而不只是问家族。**

字符约束回答的是「用这个值还能不能把攻击写出来」。需要哪些字符，取决于 sink 收到这个值时它所在的**上下文**，
而一个家族并没有一个上下文：XSS 家族里既有 HTML 响应构造器，也有 JSON、CSV、socket 写入器，而 CSV 的一格是由
`=`、`+`、`-`、`@` 打开的——这些字符在 HTML 上下文里一个都用不上。如果把字符约束写在家族上，它就会在不描述
那些 sink 的上下文里把 finding 压掉，那是漏报。

所以上下文写在 sink **条目**上，在 `sink-families.yaml` 里：

```yaml
- pattern: '^django\.http\.HttpResponse\b(/\d+)?'
  arg_index: 0
  breakout: html
```

`config/BreakoutContext.java` 拥有各个上下文，以及属于每个上下文的字符；目录里写的是上下文的名字，不是字符
本身。没有写上下文的条目保留它的 finding——引擎在那里拿不出证明。两条都匹配上、却写了**不同**上下文的条目，
引擎同样什么都拿不到，理由也一样：它无法判断哪一条描述的是这个 sink，而猜一个就是拿漏报冒充约束。

`SinkFamily.breakoutFor` 问的是**匹配上这个 callee 的那些条目**，用的是和实参位置同一套匹配
（`SinkFamily.matches`），所以上下文和实参位置永远来自同一批条目。

**目的地证明：被白名单校验过的主机名。**

别的家族问的是「用这个值还能不能表达出攻击」，字符约束能回答。SSRF 家族问的是另一件事：
「服务器最后是不是去了调用方指定的地方」。字符约束回答不了——`api.svc.local` 通过任何字符检查，
它仍然是调用方选定的目的地。

open-redirect 家族问的是同一个问题的另一种形状：开放重定向和 SSRF 是同一个风险的两种表现——
决定服务器（这里是浏览器）最后落到哪个主机上的是调用方。所以这两个家族读同一条证明，对应的
sink 目录是 `ssrf.sinks` 和 `open-redirect.sinks`。

能回答的是关于主机名的证明。引擎记录每个**主机名**来自哪个污点源
（`TaintedCheckerBase.recordHostExtraction`），枚举了某个主机名的守卫会把那个源的「主机名已校验」
记下来，sink 检查则问：我要报的这个值，是不是来自一个主机名已被校验的源。

这条证明记在**源**上，而不是记在守卫点名的那个变量上，因为两者不是同一个变量：校验 `host` 的程序
完全可能拿 `url`、或者拿从同一个 URL 里读出来的第二份主机名去开 socket。说它们是同一个值的，
是它们**来自哪里**。

**构造器路径问的问题和调用路径一样。** `NEW` 指令和任何一次调用一样是个 sink，它的检查读同样
的事实：类型闸门、domain 闸门、中性化判定、可达性判定。其中中性化这一关原先只在调用路径上问，
于是构造器会报出引擎已经证明是错的 finding。

### 3.2 边界分析（boundary）

`checkers/boundary/`，全部继承 `BoundaryConstraintChecker`。每个子类把算术谓词
写成字符串交给 Z3：

| checker | 检测 | 谓词 |
| --- | --- | --- |
| `ArrayBoundsConstraintChecker` | 数组越界 | `idx < 0`、`idx >= length` |
| `DivZeroConstraintChecker` | 除零 | `rhs == 0` |
| `OverflowConstraintChecker` | 溢出 | `sinkPredicate` |
| `UnderflowConstraintChecker` | 下溢 | `result < typeR.lo` |

区间抽象的实现类是 `checkers/boundary/Range.java`（**不是** `Interval`——该类不存在），
带方法长度阈值的 `Range` 定义在 `:56`。

数组越界这条规则问的是**两个**问题，而这两个问题问的是两个不同的值。

第一个——「下标可能为负吗？」——问的是**下标**，区间格能回答它。第二个——「下标可能越过末尾吗？」——
问的是**数组**，下标自己的区间回答不了：下标 4 写进四个元素的数组里就是越界，哪怕 4 完全不是负数。

**与常量的比较不会把区间变宽。** 区间格用**合流**收窄守卫，而合流取的是两个区间里**更宽**的那个。
比较蕴含的区间有两端，只有一端是事实：`index < 3` 说下标最多是 2，另一端是类型的最小值，
比较对这一端什么都没说。把这一端合流进去，就把类型的最小值带进了活区间，活区间从此不再说
「一个从 0 开始的计数器不可能为负」。于是问「这个下标可能为负吗？」的规则在

```java
for (int index = 0; index < 3; index++) {
    data[index] = 1;               // 报成 (index < 0)
}
```

上开火，而同一个程序把那句多余的守卫写出来——`if (index >= 0)`——却是沉默的。于是比较蕴含的区间
取比较**说出**的那一端，和变量**被赋过**的那一端——程序实际放进它的那批值的范围。比较加进来的，
就正好是它说的那些。循环给出的那个界是关于计数器区间的**上端**的，它不该把**下端**也赔掉。
形参没有被赋过任何值，所以它那一端仍是类型的界，比较对它也什么都没说。

所以 `ArrayBoundsConstraintChecker` 自己记着这个长度。分配语句把长度交给它填的那个变量
（`new int[4]`），数组的副本把长度一起带走（`int[] alias = data;`），而一个被换成别的东西的变量
就把长度丢掉。规则接下来问下标能不能触到那个长度，问的是**程序在这次访问处**持有的值——也就是
到达这次访问的每一个写都同意的值。写彼此不一致时，规则退回下标的**赋值区间**——下标被赋过的
每一个值的合流——当下标的最大可能值触到长度时，规则报出来。

**长度是程序拿来做比较的一个数。** 数到数组长度的循环——`for (int i = 0; i < items.length; i++)`
——每一步都在跟一个**数**比较，而分析知道的数正是比较能拿来收窄计数器的那个数。长度是记数组长度的
那个检查器知道的，而它就停在那里：长度没有进到区间格里，于是比较收窄不了任何东西，循环的那个界
成了一个谁也不认识的数，最后一步越出数组的下标也就没被报出来。

```java
int[] items = new int[4];
for (int i = 0; i < items.length; i++) {
    items[i + 1] = 9;            // 报成 (t_t3 >= 4)
}
```

长度是经一个**钩子**进到区间格的。基类问它的子类某条指令返回什么，记数组长度的那个检查器替程序
问长度的两种方式回答：调用（`len(items)`）与读成员（`items.length`）。不记数组长度的检查器什么都
不答，长度就仍然是未知的——于是问「这个下标能不能触到末尾」的那条规则也就不说话。

长度放在**变量**里还是同一个长度，因为这个值像别的值一样被复制：`int n = items.length;` 把那个数
放进 `n`，数到 `n` 的循环被界住的方式也一样。

**循环的计数器由循环**自己那个条件**界住。** 计数器在用到它的那次访问**之后**才自增，而引擎每块只走
一遍，所以计数器被赋过的那些值说明不了它数到了哪儿——只说明它是从零开始的。循环的条件说的是剩下
那部分：计数器一路数到那个界，所以那个界**就是**计数器会取到的值。

```java
int[] small = new int[2];
for (int i = 0; i < 4; i++) {
    small[i] = 9;                // 报成 (i >= 2)
}
```

**为什么读条件而不是读守卫。** 守卫给出的是一个上界，而上界不是程序会取到的值：
`int i = 5; if (i < 10) { arr[i] = 1; }` 说下标至多 9，而下标是 5。循环的条件不一样——计数器一路数
到那个界，所以那个界会被取到。于是这个界来自**循环**，规则是从循环自己的条件上把它读下来的。

**循环是怎么认出来的。** 循环就是一条**回边**：跳向自己上面那个块的跳转。自然循环＝头块，加上那些
不经过头块就能到尾巴的块。循环的**测试**是那两只臂分居这个集合两侧的分支——循环体里的分支两只臂
都在里面，而结束循环的那个分支有一只臂在外面。比较式可能落在分支**之前**的那个块里（前端把比较
放在标签之后、分支放在比较之后），所以要从分支往前回溯找。`LT` 给出的界计数器取不到，`LE` 给出的
界它会取到，其余比较不给界。

规则取它手里两个上端里**较大**的那个——下标被赋过的那个区间的上端，和循环给的那个界。两个都是
这次访问处下标所持值的上界，所以较大的那个才不会偏小；较小的那个会相信一个程序从没到达过的界。

**这里不主张什么。** 这个界是循环条件所**比较**的那个变量的界，所以条件比较的是别的东西的循环，对
下标什么也不说。倒着数的计数器不受它约束——`for (int i = 3; i >= 0; i--)` 的条件里没有上界。这个界
对从别处来的下标什么也没说：循环里的 `items[other]` 照样报「下标可能为负」。两个循环界住同一个变量
时取**较紧**的那个，因为两个界同时成立。

**Python 的负下标是从末尾数起的。** `items[-1]` 是列表的最后一个元素，合法；四元素列表的
`items[-5]` 才是 `IndexError`。所以 Python 下标的下界是**负的长度**，不是 0：长度知道的时候规则问
`(index < -length)`，不知道的时候规则不说话——字典、从文件读进来的列表、形参，它们的长度分析都
算不出来，而说不出话的规则不报。Java 与 TypeScript 的下界仍是 0，因为那里的负下标就是错误。

**位置装着数组，长度跟着数组一起走。** 把数组写进一个位置，就是把长度写进那个位置
（`holder.data = new int[4]`），再从这个位置读出来，长度也就跟着出来（`holder.data[index]`）。
长度仍然是**这个函数**的长度：别的函数填的位置在这里没有长度，因为里面的数组是在这个函数没见过
的地方分配的。

**位置是一条路径，不是「接收者 + 字段」。** 前端起名字的方式和程序不一样。它把 `outer.inner`
读进一个**临时量**，而且**每次读进的都是不同的临时量**——于是 `outer.inner.data` 的写和它的读
落在两个除了临时量名字之外毫无关系的变量上。按接收者的变量名做键的跟踪器，因此把程序里的**一个**
位置看成了**两个**，长度就走不过去了。按**路径**做键（`outer.inner.data`）的位置是一个位置，长度
就走得过去。路径是从产生接收者的那些读搭起来的，所以任意深度的读链都落在同一个位置上：

```java
outer.inner.data = new int[4];   // 路径 outer.inner.data 记着长度 4
outer.inner.data[index] = 1;     // 同一条路径，而下标触到了长度
```

写一个位置会忘掉它**下面**的位置：上面例子里中间那个字段现在装着另一个对象，而属于旧对象那个
成员的长度，说的是一件已经不在那儿的事。

**长度是程序可以用的一个值。** `int n = data.length;` 是普通代码，而当 `n` 被当下标用时，规则对它
有两个问题要问。第一个是它**可能为负**吗：数组的长度永远不为负，所以「下标可能为负」说的是一个
不可能为负的数。第二个是它**能触到**它所索引的那个数组的末尾吗：当这个数是已知的时候，它就是那个
数组被分配时的长度。

```java
int[] a = new int[4];
int n = a.length;   // n 是 a 的长度：它是 4，而且它永远不为负
int[] b = new int[4];
b[n] = 1;           // 越过了 b 的末尾——报成 (n >= 4)
```

**「事实」和「值」是分开记的。** 长度永远不为负，即使它的**数**并不知道：作为参数传进来的数组在这里
没有长度，但从它读出来的那个值仍然是一个长度。所以规则对一个变量记两条事实——它**装着**一个长度，
以及那个长度**是几**——而第一条不等第二条。

**长度也跟着位置走。** 位置也能装着长度，和变量一样：`n = data.length` 把一个长度写进位置，再把位置
读出来，长度也就出来了。模块**与自己的函数共享**的名字住在**作用域对象**里，所以那里的写和读是位置而不是
变量——只按变量记的长度会停在写的那一步，而规则就会继续对着一个长度说「下标可能为负」。

**长度有三种读法。** Java 读数组上的成员「length」（一个 field 是 "length" 的 FIELDLOAD），侧车读
接收者命名空间里同名的属性（一个键是名字 "length" 的 ARRAYLOAD），而 Python 和 PHP 根本没有成员
可读：它们用一个 CALL 来问——`len(data)` 和 `count($data)`。不是数组的东西上叫「length」的成员不是
长度，所以要先问接收者的类型，再认这个名字。

**一个用来问长度的调用。** Python 的内建函数由它的 owner 点名：`builtins.len/1` 说明这个名字是内建
的，不是程序自己的函数。PHP 没有这样的 owner——`count` 是全局函数——所以证据在调用本身：文件里没有
声明过的 `count` 调用是一个 UNINTERPRETED 调用，而引擎看不进去的那一个就是内建的。文件**声明过**的
调用是程序自己的函数，而恰好叫 `count` 的方法也不是内建的。

**长度不进区间格。** 跟踪下标区间的那张格在守卫处是**并集**收窄的：把区间收成 [0, 4] 的守卫会让它
重新变成 [0, MAX]。所以长度进了那张格就会把每一个它碰到的区间**变宽**，而
`for (int i = 0; i < data.length; i++)` 就会变成一条新的「下标可能为负」。规则因此把长度**留在**格子
外面，自己来问。代价是：长度不与算术组合（`data.length + 1` 仍然是未知），而写成
`i < data.length` 的守卫不会被收窄——它什么也不说，和从前一样。

**长度跨过调用，问题在调用处问。** 越界这个问题的两半分居调用的两侧：**被调方**知道自己用了哪个
下标，**调用方**知道自己传进去的数组有多长。两边都不知道全部，所以得有一边告诉另一边。被调方把
它在每个形参的数组上用过的下标发布出去（`Operation.ArrayIndexUse`），调用方拿它和自己传进去的
数组的长度比：

```java
static void write(int[] data) { data[4] = 0; }   // 发布「形参 0 被索引到 4」
write(new int[4]);                              // 长度在这里是 4，而 4 >= 4
```

发现报在**调用处**，因为只有那里两半都知道。谁也框不住的下标，被调方不发布——「下标可能是任何值」
对数组该有多长什么也说明不了——而调用方若不知道自己传的数组有多长，就得不到发现。

**长度是关于**一次分配**的事实。** 一个装着两个不同长度数组的变量（`flag ? new int[1] : new int[9]`）
根本没有长度：走查最后看到的长度是关于其中**一个**数组的事实，而程序可能持有的是另一个。于是长度
只有在每一次赋值都同意它的时候才留得住。

**位置有两种拼法，一份前端一种。** Java 的前端把属性写成 FIELDSTORE、读成 FIELDLOAD，所以位置是
接收者的**路径**再加字段的名字。侧车把属性放在接收者的**命名空间**里，用名字寻址——一个下标是属性名字的
ARRAYSTORE 和 ARRAYLOAD——所以位置是接收者的**路径**再加那个名字。同一个程序因此在一种语言里是字段，
在另一种语言里是带键的访问，只认其中一种拼法的跟踪器，在另一种里就是沉默的。

**问的是这次访问处的值，不是它被赋过的每一个值的合流。** 上界问的是一个问题——下标能不能越过
末尾——而它问的是程序**在这次访问处**持有的值。当所有到达这次访问的写放的是同一个常量时，引擎
知道这个值，规则先问它：`index = 7; index = 2;` 在这次访问处下标是 2，而 7 是程序已经不再持有的
值。合流是**退路**而不是答案：它是沿着**时间**做的合流，于是把那些被覆盖掉的值也带了进来。写
彼此不一致时——两条分支写了两个不同的下标——这个值不知道，于是由合流来决定，因为在下标是那个更大
的值的那条路径上，访问确实越过了末尾。

**程序已经定下来的条件，定下它的那条分支。** 一个由程序定下来的比较做分支，只有可能跑的那条
分支留下。由比较**合取**而成的条件同样定得下来：`index >= 0 && index < 4` 在任何一半为假时就是
假的，于是下标为 7 时这条分支跑不了——里面的访问不是一条发现。读分支条件的那段过去只找比较、
找到就停，于是合取条件把它的分支留在分析里，跑不了的代码照样被报出来。

**模块自己留着的名字是变量，守卫因而够得着它的用处。** Python 的模块层也是一个作用域，绑在那里的
名字是全局的：模块的函数可以读它。侧车因此把这样的名字放在模块的作用域对象里——一个**槽**——好让
函数读得到，而读一个槽每次都产生一个**新的临时量**。在模块层这就让守卫和名字的用处成了两个不同的
变量，于是程序自己写下的守卫（`if index >= 0:`）对随后的下标什么也说明不了，规则就报出一个程序已经
证明在范围内的下标。Python 写成一条守卫的链式比较（`if 0 <= index < len(items):`）同样是这个形状。

槽是为**内层作用域碰到过**的名字存在的：把它当全局读的函数、读它的类体、用 `global` 写它的函数。
没有任何内层作用域碰过的名字是模块自己的局部变量，它就住在变量里——于是守卫和用处点名**同一个**
变量，守卫够得着用处。槽的规矩因此是：周围有东西看得见它时它是槽，没有东西看得见时它是普通变量。

合流是退路而不是活区间：活区间会被守卫就地收窄，`if (data >= 0)` 把它收成 `[0, MAX]`，于是读
「最大值」的规则会把程序员为了把下标留在范围内而写的那道守卫本身报出来。守卫不是赋值，所以它不
收窄合流。

规则刻意**不说**的两件事：

- **不知道长度的数组，根本没有上界。** 别的函数填的位置里的数组在这里没有长度，可能有两种长度的
  数组也没有；规则不能在自己都不知道数组有多长的时候断言下标越界。作为**参数**传进来的数组是唯一
  有答案的情形，而答案在调用处问：调用方知道长度。
- **根是路径的一部分。** 两个对象、同一个成员名、两个不同的长度不会共用一条；被重新赋值的接收者会
  忘掉它先前那些位置的长度——同一个名字后面可能指着另一个对象，而先前那个对象的长度，说的是一件已经
  不在哪儿的事。
- **谁也框不住的下标，对上界什么也说明不了。** 规则要把一个数和长度比，而没有数的下标比不了。
  那是污点规则的活——`dfa-taint-unchecked-array-index` 才是说「这个下标来自外面」的那条规则。

**证人。** `ArrayBoundsUpperBoundTest`（在 `plumb-dfa`）钉住分配与副本；`ArrayBoundsFieldLengthTest`
钉住位置的 Java 拼法：一例说数组的长度穿过字段到了读者手里，一例说 `this` 的字段也到得了；对照几例说
下标在数组内时沉默、两个对象两个长度不会共用一条、被重新赋值的接收者会忘掉字段、别的函数填的字段在
这里没有长度。`AttributeArrayLengthE2ETest`（在 `plumb-main`）拿真实的扫描跑另一种拼法：每个侧车
语言一份程序，数组放在属性里、下标触到末尾；旁边各有一份对照，下标留在范围内。
`ArrayBoundsDecidedConditionTest`（在 `plumb-dfa`）钉住由「这次访问处的值」定下来的两种形状：合取
条件为假时它那条分支不报；下标在访问之前被覆盖过时也不报。它的对照几例说：下标确实越过末尾时
照样报，两条分支写了不同下标时照样报，只守了一边的守卫不会把另一边变安全。
`DecidedConditionE2ETest`（在 `plumb-main`）把同样的断言拿真实的扫描跑一遍，四种语言各一份。
`ArrayBoundsLoopGuardTest`（在 `plumb-dfa`）钉住循环的计数器：被常量界住的计数器不按下界报，
而把守卫写出来的同一个程序答案一致。它的对照几例说：来自程序之外的下标照样报；真的数到零以下的
计数器照样报；数到零为止的计数器不报；守在另一个变量上的守卫不会让这个下标沉默。
`PythonNegativeIndexE2ETest`（在 `plumb-main`）钉住 Python 的下界：序列之内的负下标不报；小于负长度
的下标要报；程序自己不知道的下标照样报；字典的键不是位置；同形的 Java 程序照样报。
`ArrayBoundsCrossFunctionTest`（在 `plumb-dfa`）钉住跨过调用的那个长度：下标触到调用方传进去的数组
的长度时，报在**调用处**；下标留在数组内时不报；实例方法的接收者槽不会把实参挪位；没人调用的被调方
沉默；调用方不知道长度时沉默；形参数组副本就是同一个数组；装着两个不同长度数组的变量根本没有长度。
`LoopBoundFromLengthTest`（在 `plumb-dfa`）钉住界是数组**长度**的那个循环：最后一步越出数组的下标要报；
下标**就是**计数器时不报；长度放在变量里还是同一个长度；本来就管用的常量界照样报；这个函数没有分配的
数组，它的长度是未知的，这时规则什么也不说。`LoopBoundLengthE2ETest`（在 `plumb-main`）把同样的断言
拿真实的扫描跑一遍，Python、Java 与 TypeScript 各一份。
`LoopCounterBoundTest`（在 `plumb-dfa`）钉住下标**就是**计数器的那种循环：数到另一个数组的长度、却写进
一个更短数组里的计数器要报；数到比数组长的常量的计数器要报；数到它自己写进去的那个数组的长度的
计数器不报（这份沉默正是要点）；倒着数的计数器不报；界比长度小的那个不报；从程序外进来的下标照样报。
`LoopCounterBoundE2ETest`（在 `plumb-main`）把同样的断言拿真实的扫描跑一遍，Python、Java 与
TypeScript 各一份，并留着 Python 那一例作对照——它说明缺的是那个**形状**，不是那种语言。
`ArrayBoundsNestedFieldLengthTest`（在 `plumb-dfa`）钉住**嵌套**的那个位置：数组写进
`outer.inner.data` 再读回来，长度到了读者手里；链有三层深时长度照样到得了。对照几例说：下标在
数组内时沉默、两个对象两个长度不会共用一条、中间字段被换掉后会忘掉它的成员、根被重新赋值后会忘掉
它的位置、别的函数填的嵌套字段在这里没有长度。`NestedAttributeArrayLengthE2ETest`（在
`plumb-main`）把同样的断言拿真实的扫描跑一遍，四种侧车语言各一份。
`ArrayBoundsLengthValueTest`（在 `plumb-dfa`）钉住长度**作为值**：下标是一个四元素数组的长度、又索引
一个四元素数组时，按**上界**报；同一个下标落在十元素数组里时沉默；字段里的数组的长度是知道的；长度的
副本还是长度；写进字段再读出来的长度还是长度；而作为参数传进来的数组的长度是未知的——这时规则对上界
什么也不说，因为它不知道那个数，而对下界也什么也不说，因为一个数不出来的长度依然永不为负。
`ArrayLengthValueE2ETest`（在 `plumb-main`）把同样的断言拿真实的扫描跑一遍，四种侧车语言各一份——
Python 还跑两遍，一遍在类里面，一遍在**模块级**，那里的名字是模块自己的——并加上对照：程序自己的
`count` 不是内建的长度。
`PythonScopeSlotLoweringTest`（在 `plumb-frontend`）钉住模块作用域的**形状**：没有任何内层作用域碰过
的名字住在变量里、对它的守卫和对它的用处点名同一个变量、而模块的函数读过的名字仍然是槽——所以那个值
仍旧跨进函数里。`PythonModuleScopeE2ETest`（在 `plumb-main`）把同样的断言拿真实的扫描跑一遍：模块级
名字上的守卫够得着下标、链式比较也够得着、根本没有守卫的下标照样被报、而函数读过的名字仍旧把它的值带
进函数里。

### 3.3 指向分析（points-to）

`points/PointsToSolver.java`。源码明确声明这是**约束传播求解器，不是 tabulation 求解器**
（`:38-40`），结构参考 Qilin（`:36`）。

- **堆抽象**：field-sensitive `(receiver, name)`（`:173`）、数组单元（`:176`）、以及独立的
  Map/List `containerCells`（`:141`）
- **上下文敏感**：`AbstractObject.Policy` 三档，默认 **`CALL_SITE`（1-CFA）**
  （`points/AbstractObject.java:309`），可经 `TuningConfig.effectivePointsToPolicy()`
  覆盖
- **调用绑定**：调用的接收者绑到被调方的接收者变量——TypeScript / JavaScript / Java / PHP 里是
  `this`（**局部量**），Python 里是 `self`（**第一个形参**）——于是方法知道自己是被哪个对象调用的，
  同一个类的两个对象是两个位置，而不是一个
- **构造绑定**：`NEW` 把它分配出来的对象绑到该类初始化函数的接收者变量上——程序自己写的构造器，
  或者是前端为「没写构造器的类」合成的那个——于是初始化函数写的成员属于分配它的那段代码所持有的
  对象。没有这条绑定，构造器里写的字段就写在一个谁也不持有的对象上，于是「那个成员的成员」
  根本不是一个位置。这条绑定只在「初始化函数自己没有形参」时才做：初始化函数若是由调用方
  **传参**进来的，这个交接引擎还建模不了；那里若还绑接收者，初始化函数的形参——引擎把它当成
  信任边界——就成了「凡读到该字段写下的成员」的源头，于是持有常量的成员也会被报出来
- **不使用 Z3**：`points/` 下没有任何 solver 引用；Z3 只出现在 `solver/` 的路径条件里
- 求解一次（`DfaEngine.solvePointsTo`，`:1207`），失败降级为「无 alias 信息」而非崩溃

### 3.4 控制流检查（controlflow）

`checkers/controlflow/` 下 17 个类，**全部直接 `implements DfaChecker`，没有共同基类**：
`DeadlockChecker`、`CollectionSelfReferenceChecker`、`IteratorConcurrentModificationChecker`、
`ServletAtomicityDfaChecker`、`XxeChecker`、`EqualsCalledOnNullChecker`、`OffByOneChecker`、
`MissingCryptoInitChecker`、`TryCatchFinallyChecker`、`UnlockNotLockedChecker`、
`OrmUnnecessaryGetDfaChecker`、`SingletonRaceDfaChecker`、`OrmLostUpdateDfaChecker`、
`CompareWithSelfChecker`、`OrmLoadNullCheckDfaChecker`、`UncaughtExceptionPropagator`、
`DeferredReleaseInLoopChecker`。

它们是 17 个独立的 TAC 模式检查器，只是共用一个包名，**不是**某种统一的数据流分析。

---

## 4. 可空性：三值事实域

`AnalysisContext.mayBeNull(...)`（`engine/AnalysisContext.java:802`）是**对指向性
求解器的转发**，本身不存事实。五个通道是 `PointsToSolver` 的私有字段：

- `nullFields` `:173`
- `nullArrayCells` `:176`
- `nullContainerCells` `:179`
- `nullReturns` `:182`
- `nullVars` `:185`

**三值语义**（`PointsToSolver.java:115-132` 解释了为什么 null 不能做成 `Obj` 哨兵：那样所有
null 会互相 alias，污染 `mayAlias`）：

| objects | null 事实 | 结论 |
| --- | --- | --- |
| 非空 | 无 | 确定是对象 |
| 空 | 有 | 确定为 null |
| 空 | 无 | **未知**（绝不等于 null） |

⚠️ `AnalysisContext.java:802-806` 的 javadoc 明确警告：`mayBeNull == false` **不是**非 null 的证明
（未被建模的写入不留痕迹）。这与「空集合不能证明安全」是同一条不变量。

---

## 5. Z3：只做误报过滤

Z3 在整个引擎里只有**三个**调用点，都在 `TaintedCheckerBase.java` 里：
`:5561` 在 sink 上报路径上，`:5881` 与 `:5889` 在调用点上。

可达性判定在**一个**地方完成，`TaintedCheckerBase.isPathSuppressed`，位于 sink 上报路径上。
两条 sink 路径都经过它：CALL 路径和构造器路径（`checkSinkAtNew`）——
因为构造器和普通调用一样，也是 sink。

判定分两步，顺序有意义：

```java
// 1. 算术矛盾。在这里判定，答案是精确的。
if (sourceHasContradictoryGuards(av, ctx)) return true;

// 2. 求解器，处理子类提供的谓词。
String composed = composePathCondition(pathConditionForSink(av, family, ins, ctx));
if (!composed.isEmpty()) {
    SolverZ3Bridge.Result r = solverBridge.check(composed, Map.of());
    if (r == SolverZ3Bridge.Result.UNSAT) return true;   // 抑制
}
```

**矛盾由算术判定，而不是由求解器判定。** 两个 bridge 对无法绑定的变量都当作自由变量并回答 SAT，
这正是它们被设计成的那种保守答案：「路径可能是可达的」。而两个界之间的矛盾是一个关于算术的陈述，
算术能精确判定它 —— 不需要对变量的可能取值做量化。同一变量上的两个界如果没有任何取值能同时满足
（`n > 5` 和 `n < 3`），意味着 source 不可能持有这样的值，因此它到不了 sink。

只检查 **source 变量自己**的守卫。另一个变量上的守卫说明不了这个 source 能否到达 sink；
而函数中不同位置记录的两个守卫，在 sink 处也不同时成立。这两条限制都是为了保证
这个判定不会抑制一个真实存在的 finding。

### 5.1 跨函数判定：被调用方的「前置条件」

`:5726` 与 `:5734` 这两个调用点回答的是另一个问题：**这次调用能不能正常返回？**
它们是唯一可能产生「跨函数矛盾」的地方，原因值得说清楚。

被调用方可以发布关于**它自己变量**的事实——它持有的守卫、它的返回值满足的条件。
而这些事实是关于**被调用方的变量、在被调用方的出口处**的；调用方的守卫是关于
**调用方的 source 变量、在调用方的 sink 处**的。把两者合取，是把「两个不同变量、
两个不同时刻」放在一起说，所以即使求解器答 UNSAT 它也不是矛盾——那只是名字碰巧相同。
这正是「机制在、却不生效」的原因：**不是少了一行，而是形状上根本无法互相矛盾。**

唯一能与调用方守卫矛盾的跨函数事实是**前置条件**：被调用方说「这个实参必须满足 P，否则调用抛异常」。

```java
static String check(String s, int lim) {
  if (lim <= 0) {
    throw new IllegalArgumentException("limit must be positive");
  }
  return s;
}
```

被调用方通过记录**每个受守卫的抛出点处生效守卫的否定**来发布这个要求
（`recordFormalPreconditions`），并挂在它所约束的形参上。调用方随后在调用点
（`callCannotCompleteNormally`）：

1. 把前置条件实例化到**本次调用**传下去的实参上——把被调用方的形参名换成调用方的变量名，
   于是两边说的是同一个变量；
2. 与调用方自己在这个实参上的守卫合取，取的是**路径作用域**的那一组
   （在调用点生效的守卫，不是函数级的并集——见下）；
3. 问求解器，同时也问算术矛盾判定——因为纯 Java 的回退 bridge 把未绑定变量当作自由变量，
   永远判不了这一类矛盾；
4. 得出结论：被调用方在这里抛异常，所以这次调用不会返回。

一个不会返回的调用不会给它的目标变量赋值，也不会写进调用方的变量。
所以被调用方返回的东西到不了调用方的 sink，污点也不会穿过这次调用。
`Operation.SolverZ3Precondition` 用两种形式携带这个条件：给求解器用的谓词字符串，
以及给算术判定用的结构化比较。

前置条件是**必要**条件，所以漏掉一个抛出点只会让它变弱，不会变强。
另有两条限制，保证这个判定不会抑制真实存在的 finding：

- 只有**受守卫的**抛出点算数。无条件的抛出是另一条（也更强）的陈述
  （「这个函数永远不会正常返回」），保守读法把它留给既有语义。
- 同一形参上的多个前置条件是**择一**，不是合取：摘要缓存按集合并集合并同签名的函数，
  而一个代码库里有很多函数共用同一个签名。任意一个变体能正常返回，这次调用就能正常返回，
  所以析取才是可靠的读法；空析取会被拒绝。

- `pathConditionForSink`（`:8021`）在基类里就有实现：把那对冲突的守卫作为谓词返回，
  这样读 finding 的人能看出它为什么被抑制。子类可以覆写它，提供求解器能求值的谓词。
- 语义明确：这个判定**只用于抑制误报，绝不用于发现缺陷**（`:3237`）
- 调用链：`CachedZ3Bridge`（LRU 4096 项，`solver/CachedZ3Bridge.java:41-66`）→
  `Z3Bridge`（native Z3，失败回退 `LocalSolverBridge`）
- `StructuralImply`（`solver/StructuralImply.java`）是先于 SMT 的廉价一级判定
  （`x >= N` 蕴含 `x != 0` 之类，`PathCondition.java:157`）

**`path_sensitivity` 是一个真实的开关。** `none` 关闭整个判定，所有 finding 都会报出；
其余档位开启它。判定关闭时，引擎也会跳过收集守卫 —— 因为收集本身是每条指令的真实开销。
无法识别的档位按 `full` 处理，所以配置文件里的拼写错误会保留过滤器，而不是悄悄丢掉它。

### 5.2 PathCondition 与 GuardTracker 是两套东西

| | PathCondition | GuardTracker |
| --- | --- | --- |
| 位置 | `solver/PathCondition.java:157` | `taint/GuardTracker.java:51` |
| 形态 | mini-DSL 的**谓词字符串列表** | 每函数一份的**结构化 guard 栈** |
| 生命周期 | 累积于路径 | 按函数重置（`:48-49`） |
| 用 Z3 | 经 `GuardStore` 两级判定 | **完全不引用** Z3 |

二者唯一的交汇是单向的：checker 从 `GuardTracker` 读结构化 guard，再**字符串化**写入
`GuardStore`（例：`DivByZeroChecker.java:203-207`），并在 summary 里记
`Operation.SolverZ3Predicate`。

Z3 由 `tools.aqua:z3-turnkey` 提供，自动下载对应平台 native lib。

### 5.3 native 库的临时目录不再堆积

`tools.aqua:z3-turnkey` 在运行时不下载任何东西：它把各平台的共享库**随包带进来**，加载器把
它们解压到一个新建的临时目录 —— 约 18 MB —— 再从那里加载。加载器把目录和文件都登记到
`File.deleteOnExit()`。

**为什么目录没被删掉。** Windows 上已加载的共享库删不掉：进程还持有文件，退出时的删除失败，而
加载器的退出钩子不报这个失败。于是每个碰过 Z3 的进程都留下一个目录，而目录数随**进程数**走，
不随求解次数走 —— 实测：6 次求解只产生 1 个目录；语料跑批每个 driver 一个 JVM，于是一轮留下
每个 driver 一个目录（一轮 13 到 14 个，约 250 MB；曾在一台机器上积到 134 个 / 2.3 GB）。

**为什么没有开关可关。** 加载器的 `getTemporaryLibraryDir` 调 `Files.createTempDirectory("turnkey",
...)`，没有属性可改解压位置；native 类的静态块无条件调 `TurnKey.load` —— 没有「先试系统库」的
分支可落。能清理这些目录的地方只剩扫描器自己。

**清理器做什么。** `Z3NativeLibraryCleaner.clean()` 在库被加载**之前**跑，每个进程一次。两条规矩
决定哪些目录算残留：

| 规矩 | 它决定什么 |
| --- | --- |
| 形状 | 这个目录是加载器的，只当它装着加载器解压出来的那个库 —— 光看名字只是任何程序都能遵守的约定 |
| 年龄 | 这个目录在本进程启动**之前**就在盘上，且留出的余量足以覆盖加载器「解压到加载」之间的窗口 |

删除遇到第一个删不掉的文件就停：一个用不掉的文件说明这个目录属于某个活着的进程，把它剩下的
文件一起拿走，会拿走那个进程可能还要用的东西。

**为什么在库被加载之前跑。** 加载器是在库第一次被用到时才创建它解压进去的那个目录。在那一刻
之前跑清理，意味着本进程即将创建的那个目录**不可能**是候选 —— 不靠年龄之类的规矩，而是因为那
会儿它还根本不存在。

**为什么每个进程只跑一次。** 列举临时目录在一个塞了几千条目的机器上约 20 ms，而求解器是一个
问题一个问题地问的；每个问题清一次就是每个问题白清一次：它要清的是**上一个**进程留下的东西，
第一遍之后就全没了。

**它修不掉什么。** 本进程自己的目录要等后面某一轮才被清掉：库正被加载着，没有进程能删掉自己
正在用的那一个。

**它被钉在哪里。** `Z3NativeLibraryCleanerTest`（在 `plumb-dfa`）直接看目录本身 —— 只看求解器
**答案**的证人会在一台什么都要清的机器上照样绿，因为目录在不在，答案都是一样的。证人种下加载器
形状的目录，然后逐个说它们的下场。

---

## 6. Call graph

`cg/CallGraphStrategyFactory.create`（`:36-70`）实际支持：

| 名字 | 实现 |
| --- | --- |
| `cha` | `ChaCallGraphStrategy` |
| `rta` | `RtaCallGraphStrategy` |
| `vta` | `VtaCallGraphStrategy` |
| `1cfa` | `OneCfaCallGraphStrategy` |
| `2cfa` | `TwoCfaCallGraphStrategy` |
| `stub` | `StubCallGraphStrategy` |
| `cached:<name>:<path>` | `CachedCallGraphStrategy` |

跨 TU 的 `createCrossTu`（`:110-112`）只支持 `global` → `GlobalCallGraphStrategy`（**CLI
默认**）与 cached 两种。

⚠️ **文档早期声称存在 `0-CFA`，代码中不存在**，且未知名字会直接抛异常
（`:64-68`）——不是「没写进文档」，是「选不了」。

另注：这里的 `1cfa` 是**调用图**策略，与 §3.3 指向分析的 `CALL_SITE` policy 是两套独立
开关。

### 6.1 上下文深度是一份「调用边预算」

`context_depth`（`tuning.yaml`，默认 `2`）说的是：**引擎最多能跨过多少条调用边**，从被分析的函数
追到污点的来源。它过去是一个开关：任何大于零的值行为都一样，于是把深度设成 `1` 再设成 `2` 的用户
量了两次同一次分析，得出「这个设置没用」的结论。

| 深度 | 什么能到达被分析函数的 sink |
| --- | --- |
| `0` | 别的函数里的东西一律不到达 —— 每条 finding 都在一个函数内 |
| `1` | 来源在直接被调用方里的污点 |
| `2` | 来源在被调用方的被调用方里的污点 |
| `3` | 来源在三跳之外的污点 |

机制分五部分：

- **摘要带着深度。** 每个摘要记录它交出去的污点的**折叠深度**（`FunctionSummary.foldDepth()`）：
  该污点**落到调用方手里时已经跨过**多少条调用边。函数自己读了源 ⇒ 交出去的污点跨过一条边；
  函数从自己的被调用方拿到污点 ⇒ 跨过两条。
- **调用方自己的污点不收费。** 属于**形参**的污点 —— 调用方自己的值经参数绕回来 —— 从未离开调用方的
  栈帧，跨过零条边，摘要记 `0`。把自己那个被污染的参数往下传三层再传回来的链，在深度 `1` 上必须能
  找到；为它走过的那些调用收费，等于把预算变成最常见形状上的漏报。
- **调用方按摘要说的付。** 只有 `callee.foldDepth() <= context_depth` 时才折叠
  （`TaintedCheckerBase.java:6085`）。
- **深度按污点标签记，不按变量记。** 一个标签命名一条污点事实，因而也命名一条来源；复制另一个变量
  的污点时变量保留标签，也就保留了深度 —— 于是复制路径完全不需要记账，而且漏不掉的复制也不会被数错。
- **被预算切断的折叠是「预算耗尽」，不是 finding。** 它记在
  `AnalysisBudget.Dimension.CONTEXT_DEPTH` 上，含义是「这些 finding 是更深预算下会找到的那些的
  子集」—— 与摘要缓存拒绝、函数级超时走同一条通道。

⚠️ **预算分级的是摘要折叠**，也就是承载污点来源的那条通道。程序级字段视图
（`crossFnClassFieldTaint`、`accessPathTaintStore`）没有调用图距离可分级：深度为 `0` 时别的函数
写的字段不允许被消费（函数内不许读别人的写），但深度 ≥ `1` 之后这个视图不再细分。

⚠️ **`checkers.yaml` 里每个 checker 的 `context_depth` 没有任何分析代码读它。** 生效的深度来自
`tuning.yaml`；`CheckerConfig.contextDepth()` 没有调用者。今天这两个旋钮不会冲突 —— 因为只有一个
真正存在。

### 6.2 callee 签名的参数个数分隔符是最后一个斜杠

一个 callee 的写法是 `<限定名>/<参数个数>`：`Console.log/1`、`demo.ShapeScoped.run/2`。参数个数是
追加在末尾的一个数字，所以分隔符是**最后一个**斜杠 —— 仓库自己的代码一直就是这么约定的
（`CalleeKeyNormalizer`、`PointsToSolver`、`SinkFamily`、`LanguageSemantics`）。

**限定名自己为什么也可能带斜杠。** 脚本类前端把「模块」写成文件相对于扫描根目录的路径，所以放在
子目录里的文件，它的模块名里就带着斜杠：`ts/Helper`。这个文件里的一个函数是 `ts/Helper.run`，
它的调用签名 `ts/Helper.run/1` 里有**两个**斜杠；把名字和参数个数分开的是**后面那个**。

**按第一个斜杠切会付出什么代价。** 引擎查一次调用要查两遍：一遍用**声明处**的名字和参数个数
（`DfaEngine.nameArity` 取最后一个点之后的那一段），一遍用**调用处**的名字和参数个数
（`DfaEngine.nameArityOfCall`）。两种拼法对不上，这次调用就解析不到 —— 而解析不到的调用，对所有
依赖它的契约都是不可见的：

| 契约 | 它向调用点问什么 |
| --- | --- |
| 形参干净性契约 | 「**每一个**调用点传的都是分析能证明干净的值吗？」 |
| 内容契约 | 「每一个调用点传的都是内容可证干净的容器吗？」 |
| 形参来源映射 | 「这个形参收到的是哪个来源？」 |

调用解析不到，这三样都只能回答「不知道」，形参于是留在**信任边界**上，一个装着常量的成员就被
报成污点 —— 而且来源写的就是那个形参名。这个 finding 是**缺一条边**造出来的误报，而被报的程序
打的是字面量。

**规矩。** 凡是读 callee 签名的解析，一律在**最后一个**斜杠处切。决定一次调用能不能解析的是
`DfaEngine.nameArityOfCall` 和 `DfaEngine.qualifierOf` 这两个；其余的解析是从同一套写法里读出
owner 和方法名。这条规矩在仓库里被写了十五遍，所以现在只写一遍 —— 见 §6.4。

### 6.3 目录布局不改变分析的结果

上面这条规矩有一个值得单独写出来的后果，因为它是**唯一一条能一次盖住所有契约**的说法：
**同一份程序放在目录树的哪个位置，发现的结果必须一样。**

一个要读 callee 签名的契约，并不知道自己拿到的 owner 是个包名、类名，还是一条路径。脚本类前端
让它变成一条路径（`ts/Helper`），而一个切错位置的契约就会去回答一个程序根本没写过的名字。
目录布局正是把「答错」变成「答对」的那个变量，所以测试要动的就是它。

**这条性质是什么。** 同一份程序扫两遍 —— 一遍放在扫描根目录上，一遍放在子目录里 —— 然后比较
两遍的发现集合。两者必须相等。平铺的那一遍是对照组：一个什么都报的规则也能满足「放在子目录里
也扫到了东西」，而它和这个缺陷一样是错的。要相等才是这条性质，而且答案既可以是一条发现，也可以
是沉默 —— 因为「把沉默变成发现」和「把发现变成沉默」是同一个缺陷的正反两面。

**钉在哪里。** `LayoutEquivalenceE2ETest`（在 `plumb-main` 里）用七种形状说这条性质，每一种走到
一份不同的契约：成员之成员（形参干净性契约）、累加器（累加器目录）、数字解析（数字解析目录）、
带引号的字面量与被加倍的引号（字面量上下文跟踪器）、异常消息（异常消息识别）、以及跨过函数边界
的调用（summary 与调用图）。语料里带着同一条性质：分类 12 的用例放在 `src/ts` 下面，它们的模块名
本来就带着斜杠。

**为什么是性质而不是形状清单。** 这个缺陷从来不是「一条规则把一种形状搞错了」。凡是读 callee
签名的契约，都在各自的文件里读它，而修好其中一处，其余的照样答得不一样。关于某一种形状的说法
看不见这一点；关于目录布局的说法能看见。

### 6.4 callee 签名只在一处解析

上面那条规矩在仓库里被写了**十五遍**，每遍就写在刚好需要它的那个契约里，于是每一遍都是一处
「签名可能切错位置」的地方。十五遍都切错了：参数个数的分隔符是最后一个斜杠，而这十五遍都在
第一个斜杠处切。

现在这份解析只有**一处**。`CalleeKeyNormalizer.splitCalleeKey` 负责切，返回一个
`CalleeKeyParts`；凡是读 callee 签名的契约，读的都是这个值。引擎里这样的读法有 36 处，分布在
20 个文件里。

**切出来的这几项是什么。** 签名在**最后一个**斜杠处切开 —— 一边是限定名，一边是参数个数；限定名
再在**最后一个**点处切开 —— 一边是 owner，一边是方法名。限定名本身按签名的写法原样留着，因为切开
会丢东西：限定名以点开头时 owner 是空的、方法名是剩下那一段，两项合起来并不是那个名字。

**这几项回答什么。** 三个问题，而它们是三个不同的问题：

| 问题 | 答案 |
| --- | --- |
| 这个签名带参数个数吗？ | `CalleeKeyParts.hasArity` |
| 这个限定名里一个点都没有吗？ | `CalleeKeyParts.hasOwner` |
| owner 是谁 —— 它可以是空的吗？ | `CalleeKeyParts.owner` |

`hasOwner` 与 `owner` 刻意是两个问题。限定名里一个点都没有，是根本没有 owner；限定名的点**在最
前面**，是有 owner 的，只是这个 owner 是空的。问前一个问题的契约，不能拿后一个问题的答案来打发。

**钉在哪里。** `CalleeKeyPartsTest`（在 `plumb-tac` 里）用几种没有别的证人的形状说这次切分：带
斜杠的 owner、JVM 内部写法（`java/lang/String`）、不带 owner 的名字、不带参数个数的签名、点开头的
名字，以及不是数字的参数个数。契约层的证人（`CalleeAritySeparatorTest`、
`CalleeSignatureSlashTest`、`SummaryKeySlashTest`、`CalleeResolutionSlashTest`）和端到端的那个
（`LayoutEquivalenceE2ETest`）从外面钉住同一次切分。

**哪些不在里面。** 不是这份解析的副本的那些读法，留在原地：PHP 的反斜杠分隔符、C++ 的作用域分
隔符、下标形式的属性访问、以及构造器后缀。它们是另一条规矩，不是这条规矩的第二份副本 —— 把它们
并进来，等于让共享解析去回答一个它并不负责的问题。owner 分隔符现在有**自己的一份读法**（见 §6.6），
反斜杠与作用域分隔符是接下来要迁过去的那两处。

**为什么回退矩阵塌成了一条腿。** 上一轮的矩阵有四条腿，因为那次切分住在四个地方。现在只有一条：
把决定分隔符的那一行改回去，所有钉住这次切分的证人**同时变红**；改回来，它们又同时变绿。

---

### 6.5 每处读 callee 签名的地方都有自己的证人

§6.4 说的是这份解析只有一处。它没有说的是：被折进来的那些读法能不能**被改坏** —— 也就是说，
后来改动其中一处时，会不会被发现。回退矩阵回答了这个问题，答案是不能：上一轮折进来的十处读法，
一处自己的证人也没有，它们只被语料钉住。

没有单元测试够得着的读法，就是一次改动可以在没有任何测试察觉的情况下改坏的读法。所以这十处要
补证人 —— 但先要**量**清楚其中哪些**能**被证人，因为一个不可能失败的证人不是证人。

**这个问题是怎么量的。** 对每一处读法都问两遍同一个问题：一遍用现在的共享解析，一遍把它切回
**第一个**斜杠 —— 也就是这一整轮工作要对付的那个缺陷。两份答案做差集。答案在缺陷下不变的读法，
就不可能被这个缺陷证人，而这是关于那处读法的事实，不是测量的疏漏。

**量出来的结果。** 十处里有九处的答案会变，一处不会。

| 读法 | 答案会变吗 | 它回答什么 |
| --- | --- | --- |
| `SinkFamily.moduleStripped` | 会 | 去掉模块之后剩下什么类名 |
| `SinkFamily.SinkPattern.receiverTypeOf` | 会 | 这个签名的 receiver 类型 |
| `SinkFamily.hasSimpleNameReceiver` | 会 | receiver 是不是简单名 |
| `PointsToSolver.bareName` | 会 | 容器调用的方法名 |
| `PointsToSolver.resolveCallee` | 会 | 一个调用落到哪个声明 |
| `PointsToSolver.constructedClassName` | 会 | 构造器构造的是哪个类 |
| `UncontrolledRecursionChecker.isSelfRecursion` | 会 | 这个调用是不是又进了自己 |
| `DeferredReleaseInLoopChecker.isRelease` | 会 | 这个调用是不是释放了什么 |
| `LanguageSemantics.methodNameOf` | 会 | callee 的方法名 |
| `ReturnsItsArgument.argumentIndex` | **不会** | 哪个参数被原样交还 |

**那一处无法被证人的。** `ReturnsItsArgument` 的表里放的是引擎自己的 callee 名（不带参数个数），
比如 `Object.freeze`、`Object.seal`，没有一个带斜杠。这处读法把末尾的参数个数剥掉，再拿剩下的
去查表，所以限定名里带斜杠的签名，只能查出一个表里没有的键。每一组试过的签名，两种切法给出的
答案都一样 ⇒ 这处读法**不可观测**，写不出一个诚实的证人。这里把它记成一条已知的边界，而不是
把它打扮成一个已覆盖的用例。

**哪些形状带斜杠。** 有两个前端把斜杠放进了类名前面：

- **脚本**前端把类名写成它所在目录的名字，所以模块里的一个调用读作 `modA/store.UserStore.run/1`；
- **Go** 的类型名是 `import/path.Name`，所以嵌套包里的包级函数读作 `database/sql.Open/1`，
  `*sql.DB` 的方法读作 `database/sql.DB.Close/0`。

两种形状都带**两个**斜杠，而参数个数的分隔符是最后那个。这不是边角情况：sink 目录里有
`^database/sql\.Open(/\d+)?`、`^os/exec\.Command(/\d+)?`、`^net/http\.SetCookie(/\d+)?` 这些条目 ——
它们的 owner 本身就是一个带斜杠的路径。

**第一个证人抓到的缺陷。** 新的证人里第一个**首跑即红**。`SinkFamily.moduleStripped` 在上一轮被
改成从共享解析里读类名和方法名，而这次改写把两者之间的点弄丢了：它产出的是 `UserStorerun/1`，
一个什么都没指到的签名。上一轮的语料看不见它 —— 这个形状要求 receiver 带模块，**并且**目录里的
模式按简单类名写，而语料里没有这种用例 —— 上一轮的证人也看不见它，因为它们没覆盖这处读法。
这就是一处没有证人的读法从外面看到的样子：引入缺陷的那次改动是绿的。

**每个新证人钉住什么。**

| 证人 | 它钉住的读法 |
| --- | --- |
| `SinkFamilyModuleReceiverTest` | 带模块的 receiver 仍能匹配到按类名写的那一族 |
| `SinkFamilyReceiverTypeTest` | receiver 类型是整个读下来的 |
| `PointsToSolverCalleeKeySlashTest` | 调用能被解析、构造器能说出自己的类、容器仍保有它的裸名 |
| `DeferredReleaseInLoopSlashTest` | 释放是按方法名被认出来的 |
| `UncontrolledRecursionSlashTest` | owner 带斜杠时自调用仍被认出来 |
| `LanguageSemanticsSlashTest` | 方法名是从限定名里读出来的 |

为此有六个辅助方法改成了包级可见：`SinkFamily.SinkPattern.receiverTypeOf`、
`SinkFamily.hasSimpleNameReceiver`、`PointsToSolver.bareName`、`PointsToSolver.resolveCallee`、
`PointsToSolver.constructedClassName`，以及 `DeferredReleaseInLoopChecker.isRelease`。这个仓库本来
就这么干：`UncontrolledRecursionChecker.isSelfRecursion` 和 `LanguageSemantics.methodNameOf` 当初
就是包级可见的，理由一样。

**答案会变、但行为不会变的三处。** 九处里有三处属于这种：`receiverTypeOf`、`hasSimpleNameReceiver`
和 `bareName`。它们的答案在缺陷下会变，而它们的消费者把差异盖住了。按简单类名写的模式拿 receiver
类型去比，而 `null` 和带模块的 owner 都不是简单名。宽松（relaxed）变体这道闸门只在前端解析不出
receiver 类型时才有意义，而会改变它答案的那些带斜杠 owner，本来就被严格形式匹配上了。裸名是用来
做分支的，而错值是 owner 的第一段路径，它跟这条规则认识的容器操作名一个都对不上。所以这三处的
证人钉的是**读法**，不是端到端的行为 —— 把这一点说清楚才是重点。

**本机量不了的部分。** 发出延迟调用的正是 Go 侧车，它确实会发：`defer` 语句被降级成带
`Effect: "DEFERRED"` 的调用。本机跑不了它，所以 Go 语料与 Go 前端在这里仍然是没有测过的。Go 的
**形状**是量过的 —— 它们就在上面的证人里 —— 而一个真正的 Go 程序没有被扫过。

---

### 6.6 owner 分隔符有自己的一份读法

§6.4 把**参数个数**的分隔符收到了一处。**owner** 分隔符却还是谁需要谁自己切，而且五个
control-flow checker 里各自揣着**一模一样**的那份切法 —— 逐字相同，连 javadoc 都互相指着。

**为什么它是另一份读法，而不是第一份的延伸。** `splitCalleeKey` 回答的是「限定名在哪里结束、参数
个数从哪里开始」，而它切出来的限定名是在**点**处切的。这是大多数前端的写法，但不是唯一一种：字节码
前端用井号写类与成员（`pkg.Class#run`），PHP 用反斜杠写命名空间，C++ 用两个冒号写作用域。这些是
**另一条规矩**（分隔符不是点），把它们并进那一份，等于让它去回答一个它并不负责的问题。

所以分隔符是一个**参数**：`CalleeKeyNormalizer.splitOwnerMethod(sig, ".", "#")` 与
`CalleeKeyNormalizer.methodNameOf(sig, ".", "#")`。规矩处处相同 —— owner 在**最后一个**分隔符处结束，
方法名是它后面那段，参数个数在**最后一个斜杠**处切，也就是 `splitCalleeKey` 用的那一个。

**改了什么。** control-flow 那五份副本没了，连带两处手写着同样切法的内联读法也没了 ——
`NullDerefChecker` 的按名猜测与 `UncontrolledRecursionChecker` 的自调用比较。现在有**七处**走同一份
读法。

**没变什么，以及两个例外。** 那几份副本彼此是一致的，所以这次是收敛而不是改行为 —— 但有两个例外，
都在不出现的形状上，两个都是量过的：

| 形状 | 改之前 | 改之后 | 为什么 |
| --- | --- | --- | --- |
| `modA/UserStore/1` —— 没有方法名的模块路径 | `modA` | `modA/UserStore` | 旧答案把模块路径当成了方法名 |
| 空签名（null） | 五份里有一份抛 NPE | 五份都是 `null` | 另外两份本来就回答 `null` |

**还分着的部分。** Jimple 的**括号形式**（`pkg.Class#run(int):void`）由四个 ORM 与 servlet checker
读。括号形式是**声明**的签名而不是调用的签名，那一块归 `canonicalCalleeKey`。PHP 反斜杠与 C++ 作用域
是语言自己的 owner 分隔符，而新读法把它们当参数收，所以它们在 §6.7 里迁到了新读法上。

**钉在哪里。** `CalleeOwnerMethodTest`（在 `plumb-tac` 里）用几种没有别的证人的形状说这次切分：点号
owner、井号 owner、没有 owner 的名字、模块路径、Go 包路径、嵌套类、签名里出现但分隔符集合里没有的
那个分隔符、不带参数个数的签名，以及什么都没指到的签名。`OwnerSeparatorMethodNameTest`（在
`plumb-dfa` 里）把那五个 checker 钉在那一份读法上。

**为什么矩阵有两条腿。** 这份读法有两种坏法，证人两种都得抓住：参数个数切在**第一个**斜杠 ——
就是 §6.2 说的那个缺陷 —— 以及 owner 分隔符取**第一次**出现的位置。每条腿各自把自己的证人弄红。
第三条腿（多字符那条规矩被去掉）属于 §6.7，那条规矩就是从那里来的。

---

### 6.7 owner 分隔符有一条「分隔符本身是名字」的规矩

§6.6 给 owner 分隔符一份自己的读法。仍有三处自己切限定名：污点引擎的方法名读法、语义表的读法，
以及 guard tracker 的 owner 读法。它们问的是三个不同的问题，切法却是同一种。

**为什么这份读法还差一条规矩。** Scala 把集合运算符写成 `owner.::`，那里的两个冒号**就是**方法名 ——
它后面没有名字。一份不管三七二十一就在双冒号处切的读法，会回答出一个空名字，然后它喂给的那条约定
就去问一个程序里根本没写过的方法。所以共享读法把这件事说清楚：**超过一个字符**的分隔符，在后面没有
名字时不分开，由它**前面**那个分隔符分开。**一个字符**的分隔符在结尾时仍然分开，所以以点号结尾的限定名
仍然回答出空方法名 —— 和它之前回答的一样。

**三个读法各问什么，以及为什么它们故意不一致。** 分隔符是参数，每个读法传自己的问题需要的那几个：

| 读法 | 分隔符 | 它问的问题 |
| --- | --- | --- |
| `TaintedCheckerBase.methodNameOf` | `.`、`\`、`::` | 「这是一个名叫 trim 的**方法**吗？」—— 答案是限定名最后一段，不管它被什么限定过 |
| `LanguageSemantics.methodNameOf` | `.`、`\` | 「这是**全局函数** trim 吗？」—— 答案是整个限定名 |
| `RegexGuardTracker.guardMatchOf` | `.`、`\` | 「这是标准库自己的匹配器之一吗？」—— owner 必须是那个模块自己的 |

语义表故意不切双冒号：`\PDO::trim/1` 是一个**方法**，只是碰巧叫 trim，而方法不该继承同名全局函数的
语义。

**没变什么。** 三个读法在二十三种形状上与共享读法对过 —— 常见的那些、PHP 的方法、带命名空间的全局
函数、Python 的模块、Java 的类、Scala 的运算符，以及分隔符结尾的那些形状。每一个上面的答案都一样。

共享读法与那几份唯一不一致的地方是空签名（null）：读法回答 `null`，而污点引擎那一份之前回答空字符串。
那两份各自保留着自己的 null 守卫，所以它们的答案不变 —— 不一致只留在读法里面。

**是量出来的，不是选出来的。** 两个候选规矩与它们要替换的那几份对过，两者之间的差别不是口味问题：

| 候选 | 规矩 | 结论 |
| --- | --- | --- |
| plain | owner 在最后一个分隔符处结束 | 在 `owner.::` 上错 —— 回答出空名字 |
| named | 分隔符后面有名字时才分开 | 在 `owner.` 上错 —— 回答出整个限定名 |
| **multi** | 超过一个字符的分隔符，后面没有名字时不分开 | **在每一个形状上，答案都与那几份一致** |

**钉在哪里。** `CalleeOwnerMethodTest`（在 `plumb-tac` 里）用几种没有别的证人的形状说这条规矩：结尾
的双冒号、PHP 的方法、PHP 的命名空间。`OwnerSeparatorFamilyTest`（在 `plumb-dfa` 里）钉住污点引擎
与 guard tracker 的读法，`LanguageSemanticsOwnerSeparatorTest`（在 `plumb-dfa` 里）钉住语义表的读法
—— 包括它故意不切的那个双冒号。

**为什么矩阵有第三条腿。** 这份读法现在有三种坏法：参数个数切在第一个斜杠、owner 分隔符取第一次出现的
位置，以及多字符那条规矩被去掉 —— 那会让 `owner.::` 又回答出空名字。每条腿各自把自己的证人弄红。

---

### 6.8 四个 checker 读的是一个没有前端会发出的形状

四个 DFA checker —— `OrmUnnecessaryGetDfaChecker`、`OrmLoadNullCheckDfaChecker`、
`OrmLostUpdateDfaChecker` 和 `ServletAtomicityDfaChecker` —— 各自手工从调用签名里切出方法名。
它们找的是井号加参数列表：`pkg.Class#run(int):void`。

**没有前端会发出这个形状。** 通到引擎的各条通道写出来的是：

| 通道 | 它写出的形状 | 写在哪里 |
| --- | --- | --- |
| Java 源码 | `pkg.Class.method/1` | `TacTranslator.methodSig` |
| 字节码调用点 | `pkg.Class.method/1` | `JimpleOperandConverter.calleeSigOf` |
| 字节码声明 | `pkg.Class.method(int)` | `JimpleToTacConverter` |
| 脚本侧车 | `owner.method/arity` | `translator.mjs` |

全仓唯一带井号的调用签名，是字节码通道里写死的字面量 `java.lang.reflect.Array#length/0`，它带的
是斜杠，不是参数列表。没有东西产生的形状，什么都匹配不上，所以这四个 checker 不可能触发。

**实测说了什么。** 四个探针，各自是 checker 同名缺陷的教科书样例，用引擎扫：**四条规则各 0 条**。
同一批文件上别的规则正常报，所以扫描确实跑了。

**修法要包含的东西。** 方法名现在走共享读法，在点号和井号处切。但方法名不是唯一错的地方：这四个
checker 里有三个还按前端不产生的形状读 IR。

| 形状 | checker 读的是 | IR 里其实是 |
| --- | --- | --- |
| 接收者 | `args[0]` 是接收者，于是 servlet 的属性名是从接收者槽读出来的 | 接收者在 `args[0]`，第一个用户实参在 `args[1]` |
| 分配 | 构造器是一次调用 | `new User()` 是一条 `NEW` 指令，调用签名是 `User.<init>/0` |
| 比较 | `u == null` 是一个分支 | `u == null` 是一条 `BINOP` 指令，分支测的是它的结果 |
| 别名 | 值直接绑到变量上 | 值落在临时量上，再由一条 `MOVE` 搬到变量 |
| 属性 | 读属性是一次字段读 | 在 PHP 里读属性是一次容器访问 —— 键就是属性名的 `ARRAYLOAD` |

**规则在哪些分隔符处切。** 「类和成员」不止一种写法：JVM 写点号，字节码通道写井号，PHP 写
`owner::member`，命名空间在反斜杠后面。读法把分隔符当参数，所以一条**任何语言**都要认得出的
规则，拿到的是认全四种分隔符的那份读法 —— 点号、井号、命名空间反斜杠、双冒号。ORM 规则正是
这样的规则：它问的是一次调用「是不是 ORM 访问器」，而这次调用可能来自任何前端。在那之前它们只
拿到点号和井号，于是 PHP 的调用根本读不出来，这些规则在 PHP 上连话都说不上一句。

双冒号仍然遵守它一直遵守的那条规矩：**超过一个字符**的分隔符，后面没有名字时不分开，所以
Scala 的 `owner.::` 仍然回答出一个名叫 `::` 的方法。

**能触发之后暴露的东西。** 语料从来没点过这四条规则 —— runner 只传它那些用例点名的规则 —— 所以
语料的读数对它们两个方向都不说明问题。只打开这四条规则、直接扫语料自己的 Java 源文件，读数是：

| 规则 | 发现数 | 是什么 |
| --- | --- | --- |
| `orm-unnecessary-get-dfa` | 21 | 全部是结果没被用到的 `java.util.Map.get` 或 `java.util.List.get` |
| `orm-lost-update-dfa` | 17 | 全部是程序自己 new 出来、写了个字段的普通对象 |
| `orm-load-null-check-dfa` | 0 | 语料里没有 load 调用 |
| `servlet-atomicity-dfa` | 0 | 这条规则默认关着 |

这张表是**本节接下来要讲的 ORM 证据闸门之前**的读数 —— 因为这张表要说的是：规则一旦能读出形状，
它们立刻说了什么。加上闸门之后，同一次扫描说的是 **0、0、0、0**：那 38 条全是集合或普通对象，
而闸门正是把这两者分开的东西。

于是形状只是第一个缺陷，不是最后一个：**方法名不等于 ORM。** `Map` 有 `get`，`List` 有 `get`，
`Reader` 有 `read`，而一个从来不持久化任何东西的程序，没有什么可丢的。

**各语言说了什么。** 这几条规则在配置里写的是 `java, kotlin, scala`，但机制本身不绑语言：同一份
读法能回答 TypeScript 的调用（它的前端写点号）。PHP 是完全答不出来的那种 —— PHP 的方法调用写成
`owner::member`，而这些规则拿到的是只认点号和井号的那份读法。规则匹配的方法名是 Java 和 Spring
的写法（`get`、`find`、`findById`、`load`…），所以在 ORM 写法不同的语言上（Doctrine 的
`findOneBy`、Python 的 `session.get`），这些规则保持沉默。那是名字表的边界，不是读法的边界。

配置里写的是 `java, kotlin, scala`，而只扫某一种语言的扫描照它的话做了：日志里写着「language
filter: dropped the checker orm-unnecessary-get-dfa ([java, kotlin, scala])」，一个带这个缺陷的
PHP 程序什么也没报。现在范围是 `all`，因为机制里没有语言专属的部分 —— 规则读的是被调用方的方法
名，问的是 owner 是不是 ORM 访问器。

**ORM 证据。** DFA 层能看到的只有两样，而且都不是注解：

- 调用的 **owner** —— 一个类型。继承 `JpaRepository` 的仓储是 ORM 访问器，因为程序的类层次这么
  说；`java.util.Map` 不是，不管它叫什么。
- 程序**自己那些持久化调用**。程序在某个地方持久化过的类型，是程序当记录保存的类型，而「这一
  个没被持久化」这句话只对这种类型有意义。

AST 层有真正的答案 —— `@Entity` 注解 —— AST 那几条规则用的就是它。DFA 层的替代品更弱，所以它
被当成**过滤**用：分不清 ORM 和集合的规则就闭嘴，而不是猜。这是拿召回换精度，且是故意的。

**这份证据的代价。** 这些边界是约定的一部分，不是脚注：

| 形状 | 看得到吗 | 为什么 |
| --- | --- | --- |
| 继承已知 ORM 类型的仓储 | 看得见 | 类层次说的 |
| 名字是 `*Repository`、`*Dao`、`*DAO` 的仓储 | 看得见 | 框架用的约定 |
| 按名字已知的 ORM 类型（`org.hibernate.Session`、`javax.persistence.EntityManager`、`EntityManager`、`JpaRepository`…） | 看得见 | 名字就是那个类型 —— 但光秃秃一个 `Session` 不算，这个名字太常见 |
| 字段上有映射注解的实体 | 看得见 | IR 保留了每个声明字段的注解 |
| 程序在某个地方持久化过的实体 | 看得见 | 程序自己的 persist 调用 |
| 在别的模块里声明、在这里从没被持久化的实体 | 看不见 | DFA 层没有跨模块的类型表 |
| 不继承任何东西、名字也不像仓储的类 | 看不见 | IR 里没有任何东西说它是 ORM |
| 既继承基类又实现 `JpaRepository` 的类 | 看不见 | 类层次表每个类只记一个父类 —— 先记的是基类 |

**钉在哪里。** `OrmDfaCheckerMethodNameTest`（在 `plumb-dfa` 里）把六个教科书样例和四个反例过一遍
真实 Java 前端，说清每个 checker 会在什么上触发：按约定的仓储、按类层次的仓储、null 检查已成死
代码的 load、程序在别处持久化过的实体、字段上有映射注解的实体，以及一个方法里读、另一个方法里写
的 servlet 属性 —— 对照的是不浪费任何数据库访问的 `Map.get`、可能真会返回 null 的 `Loader.load`，
程序从不持久化的对象，以及**确实被读了**的 find 结果。

`OrmDfaCheckerPhpTest`（在 `plumb-dfa` 里）把同样的主张过一遍**真实 PHP 前端**，因为形状不一样
的地方就在 PHP：方法调用写成 `owner::member`，读属性是容器访问而不是字段读。它那两个反例是
PHP 上最要紧的：结果确实被读了的时候必须沉默，而程序在别处持久化过的临时实体必须报出来。

源码特意走前端：手写 TAC 的测试证明的是 checker 对着测试自己写的 TAC 的行为，而缺陷恰恰是引擎
从来见不到 checker 读的那个形状。

还有一条证人是空的。`R812FollowupV2TraceVerificationTest` 断言自己的发现时用了一个只可能为假的条
件 —— 断言从来没执行，所以不管引擎做什么，这个用例都过。它现在无条件断言。

**为什么矩阵要单独一条腿。** 这四个 checker 有三种坏法：它们读的形状、它们期待的 IR 形状、以及
它们据以过滤的 ORM 证据。每条腿各自把自己的证人弄红。

---

### 6.9 ORM 规则说的是每种语言自己的 ORM

§6.8 给 ORM 规则找到了能读的形状。它们匹配的**名字**仍然是 Java 和 Spring 的写法，而它们**能看到的
调用**仍然只有程序自己能解析出来的那些。

**实测说了什么。** 一个跨语言语料 —— 每种语言一个工程根，各自带一个仓储形状的访问器、一个框架
访问器、一个临时实体 —— 只打开三条 ORM 规则扫描：

| 语言 | 改之前 | 改之后 |
| --- | --- | --- |
| PHP | 0 | 4 |
| Python | 1 | 2 |
| TypeScript | 0 | 3 |
| ArkTS | 0 | 3 |
| Go | 0 | 1 |
| C# | 0 | 1 |
| **合计** | **1** | **14** |

Java 语料改前改后都是 **0**：加上 ORM 证据闸门之后，它里面就没有这三条规则要说的话，而这次改动
也没有编出一句来。

数字没动的部分背后是两个各自独立的缺陷。

**第一个：名字是某个 ORM 的名字。** Spring Data 说 `findById`，Doctrine 说 `findOneBy`，
TypeORM 说 `findOne`，SQLAlchemy 的 session 说 `get`。规则只认第一个，所以在别的语言上它们一
句话都不说 —— 而它们为之写的那段代码就摆在眼前。这些名字现在住在 `OrmVocabulary` 里，每种语言
一张表。

**拼写也是语言的拼写，连大写都是。** EF Core 把它的读取叫 `Find`，GORM 也把自己的叫 `Find`，
都是大写 F，而 JVM 上那些 ORM 用的是小写。一张只装了小写写法的表，在用大写那两个生态上是沉默
的 —— 而 EF Core 的 `DbSet.Find(id)` 与 GORM 的 `db.Find(&users)` 正是那两个生态里最常做的读取。
实测：一个访问器是 `Microsoft.EntityFrameworkCore.DbSet` 的 C# 程序里，那次调用的 owner 是对的，
却仍然一句话不说 —— 因为那个名字不在表里。

**为什么表是按语言分的，而不是一张大表。** `find` 这个名字本身不是 ORM 名字：`List` 有 `find`，
`Map` 有 `get`。让一次调用成为 ORM 调用的是**一对** —— 名字和 owner —— 而 owner 是证据另外读的
那一半。按语言拆开，让每张表只留那种语言的 ORM 真正用的写法，这一对才有意义：在 PHP 程序上
`find` 说的是 Doctrine，在 Java 程序上说的是 Spring Data。

**第二个：框架的访问器是黑盒。** 框架访问器 —— Doctrine 的 `EntityManager`、SQLAlchemy 的
`Session`、TypeORM 的 `EntityManager` —— 它的实现在**库**里，不在被分析的程序里。前端解析不了
它，于是把它降成 `UNINTERPRETED` 而不是 `CALL`：这次调用的效果未知，但它的**名字**和**owner**
是知道的。而这两样正是 ORM 规则要读的东西 —— 所以一条只认 `CALL` 的规则，说的是应用程序**自己
的**仓储类，对应用程序真正查询的那个 ORM 保持沉默 —— 而那才是要紧的那一半。

读黑盒扩大的是规则**考虑**的调用集合，不是规则**触发**的调用集合。owner 仍然必须由共享证据判
定是 ORM 访问器，方法名仍然必须是那种语言的 ORM 用的写法。一个没解析出来的 `Map.get` 是黑盒
调用，名字叫 `get`，owner 是 `java.util.Map`，证据说 owner 是平台类型 —— 规则于是保持沉默。

**owner 必须在每种语言里都认得出来。** 证据按限定名认识 ORM 类型（`Doctrine\ORM\EntityManager`、
`sqlalchemy.orm.Session`、`typeorm.EntityManager`、
EF Core's persistence context），也按仓储约定认识（`*Repository`、`*Dao`、`*DAO`）。
有两种形状需要自己的一份语言：

| 形状 | 为什么是按语言的 |
| --- | --- |
| `Session` | 在 Python 里它是 SQLAlchemy 的 session，而且几乎总是；在 PHP 里它是 Laravel 和 Symfony 的 HTTP session，在 Java 里它当 web session 的次数和当 Hibernate 的次数一样多 |
| 平台前缀 | 集合类型永远不是 ORM 访问器，不管它叫什么 —— 而集合类型是按语言不同的（`java.util.Map`、`builtins.dict`、`collections.OrderedDict`） |

Python 前端把一次调用的 owner 记成裸类名 —— 从 `sqlalchemy.orm` 导入的 session 写成 `Session`，
前面没有模块 —— 所以限定名在那里根本拿不到，那种语言自己的一份表是认出这个 ORM session 的唯一
办法。

**这份读法付的代价。** 对 load 结果的 null 检查现在从**操作数**上读，而不是从它的打印形式上读：
变量打印成名字加类型，字面量打印成它的值，而 IR 知道哪个是哪个。规则问 IR。

**它被钉在哪里。** `OrmVocabularyTest`（在 `plumb-dfa`）钉住表本身，因为这些名字只住在表里：一张
丢了某种语言写法的表不会让规则测试变红 —— 规则测试会在它碰巧用的那种语言上继续绿。它对每个名
字说两件事：它在用这种写法的 ORM 的语言里是一次读，在 ORM 不这么写的语言里不是。

`OrmDfaCheckerCrossLanguageTest`（在 `plumb-dfa`）把一个 SQLAlchemy 的 `session.get` 和一个
TypeORM 的 `findOne` 送过**真实前端**，连同要紧的那半边负例 —— 属性被读到的结果必须保持沉默。

**为什么矩阵又多了两条腿。** 词汇表和黑盒读法是两个分开的改动，每一个都得能单独失败：词汇表那
条腿让按语言的证人变红，黑盒那条腿让框架访问器的证人变红。

**矩阵找到的是证人上的洞，不是改动上的洞。** 黑盒那条腿第一次跑回来是**绿的** —— 把整个黑盒读
法关掉，什么都没坏。原因：最初那三条跨语言证人用的都是程序**自己**的类（`Session`、
`UserRepository`），它们降成的是能解析的调用，根本到不了黑盒那条路。**够不到自己要钉的代码的
证人不是证人。**

于是补了两条：

| 证人 | 它够到的形状 |
| --- | --- |
| 程序解析不了的框架访问器 | owner 的类型是程序**没有声明**的，前端于是把这次调用降成黑盒 |
| 写全名的 session | 注解写成字符串，前端于是保留完整限定名，owner 是那个 ORM 的 session 而不是裸名 |

第一条正是黑盒那条腿打红的；第二条证明证据认得出 ORM session 的**限定名**，而不只是裸名。

### 6.10 编译器叫不出名字的接收者，由注解叫出名字

调用的 owner 是接收者的类型，TypeScript 与 ArkTS 侧车向编译器要它：接收者的类型指向声明，而声明
的符号知道它写在哪些命名空间里。

**编译器没有名字可给的时候。** 接收者的类常常是**框架**的类 —— 来自项目没装、或者没解析出来的
包。这时编译器给出的接收者类型是 `any`，`any` 没有名字，于是这次调用**没有 owner**。没有 owner
的调用键指向每一种类里所有同名的方法，目录就认领不了它，程序于是扫得干干净净。实测：
`this.em.find("User", id)` 配上 `private em!: EntityManager`，产出的键是 `find/2` —— 只有方法名，
再无别的 —— 而那些按 owner 匹配的 ORM 规则根本没看见这次调用。

**源码是知道的。** 程序说了接收者是什么：字段写的是 `private em!: EntityManager`，那个注解就写着
类的名字。声明自己的节点带着这个注解，所以侧车在编译器自己给不出名字时回落到它
（`Translator.declaredTypeNameOfNode`）。

**为什么这个回落排在最后。** 编译器的答案更好：它知道程序眼里的那个类，连同它住在哪个模块里。
而原始类型接收者的答案排在更前面 —— `number` 的接收者属于 `Number`，不是 `number`。

**它答不了什么。** 类型什么也没说的字段 —— `private em: any` —— 仍然没有 owner：`any` 不叫任何
类。键还是 `find/2`，而这是诚实的答案。

**Python 把这件事写在类体里。** Python 侧车本来就读局部变量和形参的类型，所以「`session` 形参
带注解」的函数里那句 `session.get(User, 1)` 本来就有 owner。缺的是**属性**：方法的接收者常常
是类自己的一个 —— `self.session.get(User, 1)` —— 而属性的类型写在类体里，
`def __init__(self, session: Session)` 说的就是 `self.session` 是什么。侧车在降低这个类的方法
**之前**先读类体，并把属性的类型记在拥有它的那个类名下，于是同名的两个类不共用各自的属性。

**PHP 也把这件事写在类体里，而那里的 owner 是「错」而不是「没有」。** 方法的接收者常常是一个属性
—— `$this->em->find('User', 1)` —— 而 PHP 侧车**本来就有**正确的形状：它问接收者的类型，问不到
才回落。但它对属性问不出来：**带类型的属性**（`private EntityManager $em;`）压根没被读，而**构造
器接手的属性**（`$this->em = $em;`）只在构造器里知道。于是这次调用的 owner 是**代码所在的类**
—— 一个错的 owner，比没有更糟：那个键指向的是应用程序自己类里的一个方法。侧车现在在降低这个类的
成员**之前**先读类体里的属性类型，而属性读取会把它的类型带进它被复制到的局部变量里。

**类还会继承属性。** 那张表按**声明**属性的那个类记账，于是「子类读的是基类声明的属性」这种
形状找不到东西：那个属性不在子类自己的类体里。这形状很常见 —— 一个抽象 service 把 session、
entity manager 或 repository 放在一处，具体 service 继承它 —— 而它在两种语言里都丢了 owner。
实测：Python 的调用键是 `<unknown>.get/2`，而基类写的是 `Session`；PHP 的调用键是代码所在的
类，而基类写的是 `EntityManager`。

所以两侧车现在查属性时会**沿基类链**往上走：先是自己这个类，再是它继承的类，如此下去。这就是
语言解析这个名字的顺序，所以子类重新声明的属性会**遮住**基类的那个。这条链以模块里声明过的类
为界：程序没声明的基类 —— 框架的基类 —— 不叫得出任何身份，链就停在那里。

**这条链够不到的地方。** 基类在**另一个文件**里是看不见的：侧车一次翻译一个文件，而它继承的
那个类只是这个文件里的一个名字，不是一个它读过的类。实测：把基类放到第二个文件里，Python 仍然
产出 `<unknown>.get/2`，PHP 仍然产出代码所在的类。这条链够得到**同一个文件**里的基类，再往前
就没有了。

**调用产出的是被调用方声明的那个值。** session 常常是由工厂造出来的 —— `session = make_session()`
—— 而工厂说了自己返回什么：`def make_session() -> Session`。变量拿到的正是那个东西，所以它的类型
是已知的，变量上的那次调用也就有了 owner。此前变量根本没有类型：Python 的键是 `<unknown>.get/2`，
PHP 的键是代码所在的类 —— 比没有 owner 更糟。

所以两侧车都读那个声明：函数自己的 `->` 注解，或者方法的注解；PHP 侧读方法声明的返回类型。那个
声明就是源码对结果自己的陈述，而来自另一个文件、另一个模块的工厂，这侧车看不见它的声明 ——
变量于是没有类型，而这是诚实的答案。

**声明那个方法的类，未必是代码所在的类。** service 常常调用一个自己没有声明的方法：
`self.make_session()` 声明在基类里，或者 `$this->em()` 声明在一个 **trait** 里 —— PHP 把 trait
的成员复制进使用它的类，所以 trait 的成员**就是**这个类的成员。那条声明记在声明它的那个类名下，
所以只查代码所在那个类的查找找不到东西 —— 而一次没有声明返回类型的调用，结果就没有类型。实测：
Python 的调用键是 `<unknown>.get/2`，而基类写的是 `Session`；PHP 的调用键是代码所在的类，
而 trait 写的是 `EntityManager`。

所以两侧车现在查的时候**走文件自己声明出来的那条链**：先是自己这个类，再是它用的那些 trait，
然后是它继承的类。这条链是个队列，所以用了两个 trait 的类两个都看得到。类自己声明的成员压过
trait 的，trait 的压过基类的 —— 这就是语言解析这个名字的顺序。

**trait 与基类有同一个界限。** trait 在另一个文件里也是看不见的：侧车一次只翻译一个文件，它用的
那个 trait 只是这个文件里的一个名字，不是一个它读过的 trait。这条链够得到文件自己声明的东西，
再往前就没有了。

**接收者也必须知道。** 放在属性里的工厂 —— `self.factory.create()` —— 只有在属性的类型已知时才
够得着。在 Python 里，**构造**出来的赋值就说明了属性是什么：`self.factory = Factory()` 叫出了那
个类，所以不需要注解。

**装饰器不是原因。** 这个症状最早是在带装饰器的类上看见的，装饰器是错的怀疑对象：实测，带与不
带装饰器，owner 丢的方式一样。真正的触发条件是接收者的类型叫不出名字，而带装饰器的类只是让这件
事更容易发生 —— 框架的类通常由一个带装饰器的 service 导入。

**它被钉在哪里。** `TsUnresolvedTypeOwnerTest`、`ArktsUnresolvedTypeOwnerTest`、
`PythonUnresolvedTypeOwnerTest` 与 `PhpUnresolvedTypeOwnerTest`（在 `plumb-frontend`）驱动**真实
侧车**：一条说注解里的名字进了调用键，另一条说没人能叫出名字的接收者仍然没有 owner，另外两条
说基类自己的声明进了调用键 —— 继承它的那个类，和什么都继承不了的那个类。
`PythonCallResultTypeTest` 与 `PhpCallResultTypeTest` 驱动同样的侧车，不过问的是调用的**结果**：
一条说绑在调用上的变量拿的是被调用方声明的类型，另一条说什么都不声明的调用让那个变量没有类型。
`PhpInheritedTypeTest` 与 `PythonInheritedTypeTest` 驱动同样的侧车，不过问的是**声明成员的那个
类**：一条说 trait 声明的成员就是使用它的类的成员，一条说基类声明的成员就是子类的成员，还有一条
说什么都不声明的成员让接收者没有类型。

### 6.11 迭代器工厂的结果不在怀疑之列

空指针规则建立在一个前提上：从调用里拿到的值可能不存在 —— 被调用方是未知的，调用方不能想当然地
假定它存在。这个前提对每个调用都成立，唯独对那些**造出了这个值**的调用不成立：下面这个迭代器工厂，
以及 §6.18 里的那个构造器。

**结果按构造就在场的那个迭代器工厂。** 迭代器是被这次调用**造**出来的，不是查出来的：
`items.iterator()` 交回来的是一个迭代器，而一个什么都没返回的方法根档就不是迭代器。规则没法说
这件事，于是它把前提套到了循环里唯一一个不可能不存在的值上。在一份 Python 语料上实测：空指针
的发现落在两个循环的**迭代器**上 —— 就是前端无法确定可迭代对象类型的那两个 —— 而不是落在程序
本身的问题上。

**名字是语言自己的那一个。** IR-P 要求协议的 callee 名字是真实的方法名，所以每个前端写的是自己
语言里的那个名字：Java、C#、Go 是 `iterator`，Python 是 `__iter__`，C# 的是 `GetEnumerator`、
PHP 的是 `getIterator`，TypeScript 与 ArkTS 则是计算属性 `Symbol.iterator`。引擎本来就知道这些
名字 —— `TaintedCheckerBase.isIteratorFactory` 读的就是它们 —— 所以这个例外来自协议，而不是来自
猜测。

**它不碰的是容器。** 容器仍然在怀疑之列。对一个来自调用的值做循环，报出来的仍然是容器：
`items = lookup()` 后面跟 `for item in items:`，报的是这次调用的结果，因为调用的结果可能不存在，
而这正是规则的前提。只有循环从容器上造出来的那个迭代器，不在怀疑之列。

**它被钉在哪里。** `IteratorFactoryNullDerefTest`（在 `plumb-dfa`）在 Java 程序上驱动这条规则：
一条说普通调用的结果仍然被报出来，另一条说迭代器工厂不被报出来。
`IteratorFactoryNullDerefE2ETest`（在 `plumb-main`）在 Python 文件上跑真实的扫描：一条说迭代
协议造出来的迭代器不被报出来、而程序自己的发现还在，另一条说调用的结果仍然被报出来。
`IteratorFactoryRecognitionTest`（在 `plumb-dfa`）把名字本身钉住：每种语言拼写一条，外加一条
说普通调用不是工厂。

### 6.12 接收者不是实参，所以不计入参数个数

callee 键用「拥有者 + 名字 + 参数个数」称呼一个被调用方（见 §6.2）。引擎把函数的**摘要**写在**声明
侧**给出的键下，在**调用侧**给出的键下读它，所以一次查找的两端必须用同一套办法数参数 —— 而决定这次
查找成败的那个数就是参数个数。

**接收者是什么。** 方法是**在某个东西上**被调用的：一个实例，或者一个类。那个东西写在调用的接收者
槽位里，它不是作为实参传进去的，所以它不在调用所数的参数里。Java 的 `this` 不是参数，TypeScript
的不是，PHP 的 `$this` 不是声明出来的参数，Go 与 C# 的也不是。

**唯一把接收者数进去的前端。** Python 把接收者写成方法的第一个参数（`def run(self)`），侧车的签名
把它跟别的参数一样列了出来。声明侧写下的是 `app.Only.run/1`，调用侧写下的是 `Only.run/0`：每个方法
的键两端差了一个。下面这张表是整个形状的全部，取自一个 Python 文件：

| 形状 | 声明侧写下 | 调用侧写下 |
| --- | --- | --- |
| 实例方法 | `app.Holder.run/0` | `Holder.run/0` |
| 自带一个参数的实例方法 | `app.Holder.run_with/1` | `Holder.run_with/1` |
| 静态方法 | `app.Holder.make/1` | `Holder.make/1` |
| 类方法 | `app.Holder.build/1` | `Holder.build/1` |
| 模块的函数 | `app.make_value/1` | `app.make_value/1` |

**这要付的代价。** 查找什么也没找到，而查找什么也没找到不是一个错的答案 —— 它是没有答案。方法自己的
函数体照样被扫、它自己的发现照样被报出来；它**返回**的东西却到不了调用方。一个把程序没有选过的值
交回来的方法，把它交进一个看不见它的调用方，而那次调用之后的每一条发现都丢了。在一份 Python 语料
上实测：一个方法的污点返回值到达命令 sink 时没有被报出来，而写成模块函数的同一个形状被报出来了。

**规则。** 声明侧数的是**实参**，不包括接收者。Python 侧车现在在函数确实有接收者时把它从计数里拿掉
—— `Translator.function_signature` 问 `has_receiver`，它分得清实例方法、类方法和静态方法 —— 于是
它的声明与调用侧一致了，其它前端本来就是一致的。

**为什么改在前端。** 引擎不能去猜键的两端哪一端是对的。差一个的键就是找不到东西的键，而一个靠猜的
规则会把摘要发布在一个没人读的键下。所以数错了的前端就是得改的前端。

**它不改变什么。** 方法自己的函数体照样被分析，一个返回程序自己写下的常量的方法照样沉默。

**它被钉在哪里。** `PythonMethodArityTest`（在 `plumb-frontend`）把键的两端钉住：一条说方法的声明
带着它调用时用的参数个数，其余几条钉边界 —— 模块的函数保住自己的计数，静态方法与类方法没有接收者
可拿，方法自己的参数留着。`PythonMethodReturnTaintE2ETest`（在 `plumb-main`）在 Python 文件上跑真实
的扫描：一条说方法的污点返回值到达调用点上的 sink，两条对照说返回常量的方法保持沉默，而模块函数的
返回值仍然到达 sink。

### 6.13 构造表达式说的是它造了什么

调用的键由拥有者、名字与参数个数组成（见 §6.2、§6.12）。拥有者就是接收者的类型，所以接收者没有
类型的调用，它的键一个类都没有指名。

**没有拥有者的键指的是什么。** 每一种类里每一个同名同参数个数的方法。目录认领不了这样的键，摘要
缓存也解析不了它 —— 查找的两端写法不同，于是查找什么也找不到。方法一直都在，只是这次调用没有指名
它。

**接收者的类型是同一个问题，有三个答案。** Python 前端在一个地方回答它 ——
`Translator.type_of_receiver` —— 三个答案是：**名字**是变量，类型是它的绑定带来的；**属性**是字段，
类型是类体给它的；**构造表达式**是一个新对象，类型是它造出来的那个类。第三个原先没有，而它偏偏
最常出现：`Child().run()` 与 `child.run()` 是同一个方法。

**这要付的代价。** 方法照样被分析、它自己的发现照样被报出来；它**返回**的东西却到不了调用方 ——
本该承载它的那次调用没有拥有者可以承载。

**规则。** 接收者是构造表达式时，指名本模块为它声明的那个类。本模块没有声明的类什么也不指名 ——
前端不认识这样的类，而一个它无法担保的拥有者，会是一个指向错误方法的拥有者。**函数**的结果也不是
构造：前端不可能知道一个函数返回什么。

| 接收者 | 指名的拥有者 |
| --- | --- |
| `child.run()`，其中 `child = Child()` | `Child` |
| `Child().run()` | `Child` |
| `Unknown().run()`，本模块没有声明的类 | 无 |
| `helper().run()`，其中 `helper` 是模块的函数 | 无 |

**它被钉在哪里。** `PythonReceiverTypeTest`（在 `plumb-frontend`）把前端写下的拥有者钉住：一条说
构造表达式指名它的类，一条说变量仍然指名它持有的那个类，两条边界说本模块没有声明的类与函数的结果
都不指名任何拥有者。`PythonConstructorReceiverE2ETest`（在 `plumb-main`）在 Python 文件上跑真实的
扫描：一条说在构造上调用的方法到达 sink，两条对照说返回常量的方法保持沉默，而经由变量到达的同一个
方法仍然到达 sink。

### 6.14 调用可能跑的是子类的那个方法

调用的 key 写的是接收者的**静态**类型（§6.2、§6.12），可真正跑起来的是**对象**所属那个类声明的方法。

**查找回答的是什么。** 引擎把摘要写在声明方法的那个类名下，按调用给出的 key 去读（§6.2）。调用给的是静态类型，
于是查找停在基类的摘要上。子类覆写了方法，跑的是它自己的方法体：调用方拿到的是子类的值，基类的摘要对此一无所知。
子类的方法本身被分析了、它自己的发现也被报了，可它**返回**的东西到不了调用方。

**哪些类可能跑这次调用。** 回答这个问题的是运行期类型。指向分析知道接收者持有哪些对象，而对象的类由造出它的那次分配
定死，于是接收者的运行期类型指的就是真正跑的那个类。运行期类型不知道时，静态类型的每个子类都可能跑这次调用 ——
这是 CHA 的答案，也正是调用图自己用的答案（§6.1）。

**是层级说了算，不是名字说了算。** 从接收者的类**继承**下来的类可能跑这次调用；只是声明了同名方法的类不会，因为调用
够不着它。类层级是唯一能把这两者区分开的东西。

**静态方法不会被覆写。** 没有接收者的调用（静态方法）不参与派发，同名的子类方法对它没有任何贡献。

**规则。** 回答一次调用的摘要 = 静态类型的摘要 ∪ 真正可能跑这次调用的那些类的摘要。并集在调用点一次算完；可能跑的
那些类，指针分析知道时取接收者的运行期类，不知道时取静态类型的子类。

| 接收者 | 可能跑这次调用的类 |
| --- | --- |
| `base.run()`，`base` 持有的是 `Child` | `Child` |
| `base.run()`，`base` 持有的是 `Middle` | `Middle` |
| `base.run()`，`base` 的类型不知道 | 静态类型的每个子类 |
| `Holder.run(x)`，静态方法 | 无 |

**证人。** `CalleeSummaryKeysVirtualLookupTest`（在 `plumb-dfa`）钉住派发集合：一例说子类实例上的调用由子类的摘要回
答，一例说基类的摘要不回答它，一例说运行期类型不知道时每个子类都可能回答，一例说没有接收者的调用不派发。
`JavaVirtualDispatchE2ETest`（在 `plumb-main`）跑真实扫描：一例说子类的方法才是跑的那个方法，对照组说中间类的对象不
会跑孙类的方法、对象**就是**孙类时会跑、以及不继承的类不参与派发。

**它没有改变什么。** 派发走的是前端记下来的层级。Java 这一侧记的是类型自己的名字和它继承的类，Java 前端对嵌套类型
和顶层类型都记。

### 6.15 侧车的类层级进同一张表

§6.14 的派发要走一张「类 → 它的父类」的表。Java 这一侧是前端翻译时填的；别的语言前端都是侧车，那张表一直是空的。

**侧车本来就知道什么。** 线上协议有一条 `types` 通道：每个声明的类型一条，写着类型自己的名字和它继承的类。
Python 和 PHP 的侧车一直在发；TypeScript 和 ArkTS 的侧车在 capabilities 里声明了这条通道，发来的却是空数组 ——
它们的翻译器从来没收集这些声明。Java 这一侧也没有读这条通道，于是这些声明谁都没读。

**这条链。** 映射器读这条通道，并把两边的名字都归一成短名 —— 表是按短类名索引的，带限定的名字和短名必须落在同一个
键上。前端把层级和函数一起交出去，程序再登记它：还是 Java 前端填的那张表，填法也一样。

**它没有改变什么。** 表属于一个程序，而程序是这次扫描分析的那批文件：合并时把每个文件的表都合进去，所以同一个
程序里另一个文件声明的类也在表里，调用可以派发到住在另一个文件里的子类。程序里没有的类（库、依赖）不在表里，
派发够不着它。只声明了同名方法、却没有父类的类也不贡献任何东西：表记的是子类到父类的映射，没有父类的类在表里
没有位置。

| 语言 | 层级从哪来 |
| --- | --- |
| Java | 前端翻译这个文件时记的 |
| Python、PHP | 侧车的 `types` 通道 |
| TypeScript、ArkTS | 侧车的 `types` 通道，翻译器现在会填它 |

**证人。** `SidecarTacMapperClassParentsTest`（在 `plumb-frontend`）钉住读法：一例说子类被读成它所继承的那个类的
孩子，一例说带限定的名字被归一成短名，一例说没有父类的类不贡献任何东西，一例说没有这条通道的响应给出空层级。
`PythonVirtualDispatchE2ETest`（在 `plumb-main`）跑真实扫描：一例说子类的方法才是跑的那个方法，对照组说只是继承
而没有覆写的子类不改变答案、以及不继承的类不参与派发。

### 6.16 实现了接口的类，在接口的下面

**这张表有三个视图。** 父类槽每类只放一个父类 —— 它继承的那个 —— 而它正是向上的走法最先问的那个（§6.17）。
子表按**向下**的方向放每一条边：每个类，它下面有哪些类。边集按**向上**的方向放每一条边：
每个类，它被声明拥有哪些父类型。

**接口那条边为什么需要自己的视图。** 一个类既继承一个类又实现一个接口，它有两个父类型，却只有一个槽。
槽留给父类，因为它是这两个里更有意义的一个。接口那条边因此只存在于那两个边的视图里。

**派发走的偏偏是子表。** 派发问的是「调用点说的那个类下面有哪些类」（§6.14）：经由接口的调用跑的是实现，
而实现在接口的下面。不在子表里的边，向下的走法找不到。

**这条边得活过合并。** 引擎读的是**合并后**的程序，而合并只搬父类槽。接口那条边恰好是没抢到槽的那一条，
于是合并把它丢了 —— 派发在合并后的视图上向下走，接口下面什么也找不到。现在合并搬每一条边，程序把它们记在
`classEdges()` 里。

**表里的名字必须是摘要缓存认得的名字。** 派发是拿表里点名的那个类去问缓存，而缓存是按 IR 对那个类的拼写建键的。
线上协议带两种拼写：简单名和限定名。表取的是限定名，按最后一个点分段归一。多数语言两种拼写归一后是同一个串，
PHP 不是：PHP 的类在 IR 里是 `\Tainted`，在线上协议的简单名里是 `Tainted`。表于是点了一个缓存从没听过的名字，
派发在它下面什么也找不到。

**侧车本来就在报这条关系。** PHP 报它的 `implements`，Python 报第二个及以后的基类，TypeScript 报它的 `implements`
—— 都在带父类那条 `types` 通道里（§6.15）。在这之前，映射器读了父类，把其余的丢掉了。

**证人。** `ClassHierarchyInterfaceEdgeTest`（在 `plumb-tac`）钉住：一例说实现接口的类在接口的下面，一例说父类槽
仍然是父类，一例说每一条边都留着，一例说**合并后**的程序仍然有那条接口边。`InterfaceDispatchE2ETest`（在
`plumb-main`）把整个形状端到端跑一遍，Python、PHP、TypeScript 各一例：经由接口的调用跑到实现的函数体，
实现里造出来的污点到达 sink。

### 6.17 层级是一张图，向上的走法按图走

**有两个问题是靠往上的走法回答的。** 「这个调用点的被调方法，是哪个类**声明**的」（§6.14 里的查找），
以及「这个接收者是不是被调方说的那个类的实例」（§6.12 里的接收者检查）。两个走法都只跟父类槽 ——
每类一个父类型 —— 于是都只跟一条链。

**一条链够不到什么。** 一个类既继承一个类又实现一个接口，它有**两个**父类型，却只有一个槽。
接口不在任何一条链上，于是接口声明的那个方法对查找是不可见的。查找于是落到裸键上 ——
那个谁都不点名的键，它归谁由引擎碰巧先写了哪个方法决定 —— 而接口方法返回的值也就到不了调用方的 sink。

**现在按边走。** 程序本来就留着每一条边（§6.16），所以这两个走法拿到边集，按广度优先走：
**每个**父类型都问一遍，并且每一个都继续往下走。接口走到了，接口自己的父类型也走到了。

**更近的那个父类型仍然先赢。** 走法先问子类**继承**的那个类，再问它**实现**的那个接口 ——
这正是语言自己解析这个方法的顺序：类自己的继承压过旁边的接口。

**不带边集的调用保留旧的答案。** 不带边集的那几种走法仍然只走它们一直走的那条链，
所以不知道接口这回事的调用方，答案不变。

**证人。** `CalleeSummaryKeysGraphWalkTest`（在 `plumb-dfa`）钉住这个走法：一例说既继承基类又实现
接口的类两者都被问到，一例说不带边集的调用方保留旧的链，一例说接口的摘要是回答这次调用的那一个，
一例说基类的方法压过接口的，一例说走法会跟着接口自己的父类型继续走。
`InterfaceGraphDispatchE2ETest`（在 `plumb-main`）跑真实的扫描：Java 那例说接收者静态类型是类时，
跑的是接口的方法；对照几例说接收者是接口时也跑、类没有基类时也跑、基类实现接口时跑的是基类的方法；
Python 两例说同一个形状换成「第二个基类声明该方法」也一样。

### 6.18 造出对象的调用不会交回一个不存在的值

空指针规则建立在一个前提上（见 §6.11）：从调用里拿到的值可能不存在 —— 被调用方是未知的，调用方不能
想当然地假定它存在。这个前提对每个调用都成立，唯独对那些**造出了这个值**的调用不成立。§6.11 是其中
之一，这一节是另一个。

**那个把对象造出来的调用。** `dict()` 造出一个字典，`list()` 造出一个列表。这个对象不是查出来的，
是被造出来的 —— 交回它的这次调用就是造出它的这次调用，所以不存在「它可能没造出来」这回事。规则没法
说这件事，于是它把前提套到了程序里唯一一个不可能不存在的值上：程序刚刚造出来的那个字典，被报成了
「可能为 null」的值。

**知道这件事的是前端。** 一次调用无论造出了什么，看上去都一样，所以引擎自己算不出来。于是由前端来说：
一条指令可以带着它造出的那个类，就写在它的 `ctorType` 上 —— 这正是 `NEW` 与 `THROW` 指令早就用的那个
字段。此前没有任何侧车在 CALL 上填过它，所以这个字段在那里的含义是空的；现在由 Python 侧车来填，
`Translator.constructed_type_of` 问被调用方是不是一个**内建类型**，并且当结果是一个**引用**时，把它
造出的那个类（`builtins.dict`、`builtins.list`）写在指令上。

**引擎读的是种类，不是「字段在不在」。** 线上协议对没带类型的字段没有 `null`：一条对类什么都不说的
指令带的是 UNKNOWN 类型，而 UNKNOWN 不是一个类。所以 `NullDerefFromReturnDfaChecker.constructsAnObject`
问的是种类。问「字段在不在」会朝另一个方向错：那样每个调用的结果都会变得不容置疑，这条规则会在它本来
要报的那些发现上彻底沉默。

**它不碰的是什么。** 结果的前端放不进任何一个类里的调用，仍然在怀疑之列：这个值仍然可能不存在，因为
被调用方仍然是未知的。只有说出了自己造出了哪个类的调用才不在怀疑之列，而它是通过说出那个类来说的。

**这个主张说的是内建，不是那个名字。** 模块自己声明了同名函数（`def dict()`）、或者某个作用域把这个名字
绑到自己的值上（局部变量、形参、import），怀疑都留着：被调用的不是那个内建，而模块自己的函数想造什么
就造什么。

**它被钉在哪里。** `ConstructedObjectIsNotNullTest`（在 `plumb-dfa`）把这条规则钉在六个形状上：构造
器造出的字典、造出的列表、当作接收者用的对象、分析一无所知的调用、模块自己声明的同名函数，以及一个
Java 方法的结果。前三个沉默，后三个不沉默。`ConstructedObjectE2ETest`（在 `plumb-main`）把同一个说法
跑成一次真实扫描：Python 程序造出来的那个字典不被报出来，而分析一无所知的调用、模块自己声明的同名
函数与 Java 方法的结果仍然被报出来。

### 6.19 黑盒调用的接收者，就是被这次调用解引用的那一个

空指针规则会检查它能看进去的每一次调用的接收者：接收者可能不存在，就报出来。引擎看不进去的调用
是**黑盒**，而规则停在了那里 —— 在 API 目录没有覆盖的语言里，黑盒被整条忽略，接收者也一样。

**黑盒是什么。** 被调用方前端解析不出来的调用：一次库调用，一次落在程序没有说出类型的值上的调用。
侧车把它降成 UNINTERPRETED，引擎看到的是一个没有函数体的调用。这种调用的**结果**前提来自目录：
黑盒的结果只有在目录点了这个调用的名字时才可能不存在，落在 `nullable-return.calls` 或
`nullable-return.false-calls` 里。

**接收者的问题是另一个问题。** 接收者是**分析**知道的一个值：一个分析已经学过它可能不存在的变量。
在它上面的成员调用会解引用它 —— 这里每种语言都是，因为成员调用要读接收者的成员，而读一个不存在
的东西的成员就是那个失败。所以这个答案完全不需要 API 知识，目录对它无话可说。

**这次改动做了什么。** 黑盒那条路现在即使在目录沉默的地方也检查接收者。接收者槽位对于没有接收者的
调用 —— 一个自由函数、一次静态调用 —— 放的是**拥有者的名字**，所以不解引用任何东西的调用没有接收者
可报：要有东西可解引用，接收者必须是一个变量。

**它不改变什么。** **结果**的前提没有动：黑盒的结果只有在目录点了这个调用的名字时才可能不存在，目录
没有覆盖的语言仍然没有「缺席的黑盒结果」。只有接收者被检查，而且只在分析已经知道它可能不存在的时候
才检查 —— 一个证明了这个值在的守卫照样让它沉默。

**它被钉在哪里。** `BlackBoxReceiverNullDerefTest`（在 `plumb-dfa`）把这条规则钉在六个形状上：用在
一个来自调用的值上的成员调用、自由调用的实参、被守卫的成员调用、程序写出来的接收者、程序造出来的
接收者，以及本来就报出来的 Java 接收者。第一个被报出来，其余都不报。
`BlackBoxReceiverNullDerefE2ETest`（在 `plumb-main`）把同一个说法跑成一次真实扫描：Python 的成员调用
被报出来，自由调用的实参不报，Java 的接收者仍然报。

### 6.20 Python 的值类型不可能不存在

空指针（来自返回值）规则怀疑每一个来自调用的值：被调用方是未知的，调用方不能想当然。而对 Python
**语言自己**说是 str 或 int 的值，这个前提是错的：Python 的 `str`、`bytes`、`int`、`bool`、`float`
都是**值** —— `None` 是它自己那一种类型的值，所以这几种类型的值不可能是它。列表也是值。

**前端说出来的是什么。** 侧车给调用的落点定型：`input()` 造出一个 str，`int(x)` 一个 int，
`len(x)` 一个 int，`sorted(xs)` 一个列表。这个种类就在指令上，引擎读它而不是猜它。

**为什么只有内建函数能作证。** 对**程序自己**的函数的调用，类型来自注解，而 Python 不强制执行
注解：一个声明 `-> str` 的函数照样可能返回 None。内建函数是语言自己说清楚的，所以只有它们能替自己
的结果作证。两者靠拥有者区分，因为程序自己的函数是按它声明所在的模块命名的：`builtins.input/0` 是
内建，`app.fetch/0` 是程序自己的。

**这次改动做了什么。** 规则不再怀疑这样一个调用的结果，于是落在它上面的成员调用不再被报出来：
`text = input(); text.strip()` 是在一个 str 上的成员调用，而它没有任何「不存在」的成分。

**它不改变什么。** 缺席的值本身照样被报出来 —— `text = None; text.strip()` 是在解引用一个不存在的东西。
声明出来的返回类型照样被怀疑，因为那是程序的说法，而语言不强制它。别的语言里的字符串照样是引用、
照样被怀疑：一个 Java 的 String 可能是 null。

**内建函数的答案只对内建函数有效。** 程序可以占掉内建函数的名字：模块可以声明一个同名函数，
或者正在落低的那个作用域可以把这个名字绑到自己的值上 —— 一个局部变量、一个参数、一次导入。
Python 在函数编译时就决定了名字的作用域，所以这样一个局部变量在整个函数体里都遮蔽着内建函数。
于是那次调用调用的是**程序自己**的值，它返回什么是程序自己的事：`def input(): return None`
返回的就是 None，而语言关于那个内建函数的表对它什么也没说。所以侧车不为程序自己绑定的名字说出
内建函数的返回类型，引擎的怀疑也就留在原地。侧车在构造这一侧本来就是这个看法 —— 它也不为被
遮蔽的名字点名一个内建类 —— 于是内建函数调用的两侧现在都先看程序自己的绑定。

**它不声称什么。** 侧车只为内建函数说出内建函数的**类型**，不为程序绑定的名字说；它也把这样一个调用
按程序自己的值命名，而不是按它遮蔽的内建函数命名 —— 于是程序占掉名字的调用进不了这道门，sink 目录
和 source 目录也不认领它。剩下的是前端自己的类型推断，而它信任注解。

**它被钉在哪里。** `PythonValueTypeIsNotNullTest`（在 `plumb-dfa`）把这条规则钉在八个形状上：内建函数
返回的文本、内建函数返回的数字、内建函数返回的计数、内建函数返回的列表、缺席的值本身、声明出来的
返回类型、被程序占掉名字的内建函数，以及来自一次调用的 Java 字符串。前四个沉默，后四个被报出来。
`PythonValueTypeIsNotNullE2ETest`（在 `plumb-main`）把同一个说法跑成一次真实扫描：文本沉默，缺席的值
和被遮蔽的内建函数被报出来。

### 6.21 值类型的方法返回的是值

空指针（来自返回值）规则怀疑每一个来自调用的值：被调用方是未知的，调用方不能想当然。而对 Python
**值类型**的方法，这个前提是错的：`str`、`bytes`、`int`、`bool`、`float` 的方法没有一个返回 None ——
这些类型是**值**，而 `None` 是它自己那一种类型的值。

于是 `cleaned = text.strip()` 造出一个 str，`cleaned.upper()` 是在一个 str 上解引用，而它没有任何
「不存在」的成分。

**由三个问题决定。** 调用键里的**拥有者**说的是这**是哪一个方法**：`str` 的方法按 `str` 命名，程序
自己那个类的方法按那个类命名 —— 而它可能返回任何东西，包括 None。**接收者**槽位区分**方法调用**和
**自由调用**：自由调用把它所调用的模块放在那个槽位里，那是**常量**；方法调用放的是**接收者**，那是
**变量**。程序自己那个函数的自由调用同样可能返回 None，所以它保留着那份怀疑。接收者的**种类**是
第三个：它说的是前端把「方法被调用的那个值」看成了什么，而值类型的种类就是值的种类。

**程序可以对拥有者说「不算」。** 程序可以占掉一个内建类型的名字 —— 一个叫 `str` 的类 —— 于是那个名字
指的是**程序自己的**类，而不是内建的类型。单看拥有者分不出来，因为前端是照着源码的拼法写拥有者的；
所以引擎改问**程序自己**，而程序声明的类就是程序自己的函数声明在里面的那个类。于是那份怀疑留着，
因为程序自己的方法可能返回 None。

**协议方法不在其列。** Python 自己的 `__init__` 返回 None，而协议方法正是可能这样的那些：
`text.__init__()` 交回 None。所以名字以两个下划线开头的方法保留着那份怀疑。

**它不改变什么。** 缺席的值本身照样被报出来 —— `text = None; text.strip()` 是在解引用一个不存在的
东西。程序自己的自由调用照样被怀疑，程序自己那个类的方法也一样，一个叫 `str` 的类也一样，列表的方法
也一样。声明出来的返回类型照样被怀疑，因为那是程序的说法，而语言不强制它。别的语言里的字符串照样是
引用、照样被怀疑。

**它不声称什么。** 前端对接收者的种类是被信任的，所以一个**声明**成值类型、实际放着别的东西的程序 ——
一个注解成 `str`、实际装着别的对象的参数 —— 会被照单全收。这是前端自己的类型推断本来就有的那个
信任，而它被记成一条已知边界，而不是被糊过去。

**它被钉在哪里。** `PythonMethodOfAValueTypeTest`（在 `plumb-dfa`）把这条规则钉在八个形状上：str 的
方法的结果、缺席的值本身、程序自己的自由调用、程序自己那个类的方法、一个叫 `str` 的类、列表的方法、
声明出来的返回类型，以及来自一次调用的 Java 字符串。第一个沉默，其余七个被报出来。
`PythonMethodOfAValueTypeE2ETest`（在 `plumb-main`）把同一个说法跑成一次真实扫描：结果沉默，缺席的
值被报出来，叫 `str` 的类被报出来，而污点仍然穿过那次方法调用。

### 6.22 程序占掉的内建函数，不是目录点名的那个内建函数

一次调用是按**名字**解析的，所以一个把内建函数的名字占为己有的程序，说的是别的东西。Python 在函数
编译时就决定了名字的作用域，所以一个局部变量在整个函数体里都遮蔽着内建函数，而模块绑定的名字是模块里
每个函数都看得见的全局。

**缺陷是什么。** 前端把这样一个调用按它遮蔽的内建函数命名：程序声明了自己的 `eval`，那次调用就被写成
`builtins.eval/1`。有两个目录读这个名字。**sink 目录**认领 `builtins.eval` 和 `builtins.exec`，于是
程序自己的函数被报成代码注入的 sink。**source 目录**认领 `builtins.input`，于是程序自己的 `input()`
被报成「用户的输入从这里来」—— 而程序拿那个值做的一切，都被报成一条攻击者能控制的流。

**谁占了这个名字。** 前端知道模块声明了什么、每个作用域绑定了什么，所以它能说出这个名字归谁；语言
关于内建函数的那张表对程序占掉的名字什么也没说。程序占掉一个内建函数的名字有四种方式：声明一个同名
函数、声明一个同名类、把名字绑到自己的值上，或者正在落低的那个作用域绑定了它 —— 一个局部变量、一个
参数、一次导入。

**前端拿它怎么办。** 这样一个调用不再按内建函数命名。调用模块自己声明的函数时，它按模块命名
（`app.eval/1`）；调用程序自己持有的值时，它是一个黑盒 —— 前端会说出来，因为引擎看不进去。

**引擎拿它怎么办。** 黑盒的结果只有在目录点了这个调用的名字时才可能不存在，而目录点不了这一个：前端
按程序自己的值给它命名，语言那张表里的任何模式都配不上它。但这里的前提不是语言的，而是程序自己的：
调用一个程序绑定的名字，调用的是程序自己的值，而程序可能从它返回 None。于是引擎改问**程序**：这个名字
是不是你绑的，怀疑就留着。

**它不改变什么。** 没人占掉的内建函数仍然按它命名，仍然带着那条流：`builtins.eval/1` 仍然是代码注入
的 sink，`builtins.input/0` 仍然是用户的输入来的地方。值类型的方法仍然保留它所属类型的名字
（`str.strip/0`），因为那个名字是**类型**的，而程序没有占掉这样一个名字。

**它被钉在哪里。** `PythonShadowedBuiltinNameTest`（在 `plumb-frontend`）把命名钉在六个形状上：占掉
内建函数名字的程序函数、内建函数本身、同名的局部变量、模块绑定的名字、值类型的方法，以及前端看不进去
时给出的那条通知。`PythonShadowedBuiltinSinkTest`（在 `plumb-dfa`）把两个目录钉住：程序自己的 `eval`
沉默，内建 `eval` 被报出来；程序自己的 `input` 沉默，内建 `input` 仍然带着那条流。
`PythonShadowedBuiltinDoubtTest`（在 `plumb-dfa`）把怀疑钉住：内建函数名字的局部变量留着它，程序没有
绑过的名字不留，没人占掉的内建函数造出一个对象。

### 6.23 一次调用的结果保留自己的类型

调用的键是按**拥有它的类型**命名的：`str.strip/0` 是字符串类型的一个方法，`os.path.join/2` 是一个模块的
函数。拥有者是占位符 `<unknown>` 的键什么也没点名：它指向每个类里每个同名的方法，于是没有目录能认领它，
摘要缓存也解析不了它。

**缺陷是什么。** 前端知道一次调用的结果的**种类** —— 字符串、整数、布尔、浮点 —— 却没把**类型名**写下来；
接收者本身是一次调用时，它也答不上来。于是 `len(text).bit_length()` 被落成 `<unknown>.bit_length/0`，
`input().strip()` 也是。

**前端现在怎么做。** 一次调用的结果带着自己类型的名字：落低算出来的种类给它名字，语言那张表说出一个内建函数
无论参数是什么都返回什么 —— `input()` 是 str，`len()` 是 int。这个名字就是下一次调用的拥有者按什么命名，
于是 `len(text).bit_length()` 是 `int.bit_length/0`，`input().strip()` 是 `str.strip/0`。

**它不改变什么。** 程序自己函数的调用可能返回任何东西，所以它的结果的类型仍然不知道，键仍然是占位符：
`<unknown>.strip/0`。程序占掉的名字同样对它返回什么什么也没说。值类型的方法仍然对它自己返回什么什么也没说，
所以「方法的结果」上的调用仍然是占位符。

**它被钉在哪里。** `PythonResultTypeOwnerTest`（在 `plumb-frontend`）把四个形状钉住：内建函数的结果上的
方法调用、装着这样一个结果的名字、程序自己调用的结果，以及程序占掉的内建函数。

### 6.24 黑盒调用也要带上容器里的污点

**缺陷是什么。** 程序把用户的输入放进一个列表、再把列表 join 成一个字符串时，没有被报出来：
`exec(",".join([value]))` 用用户的数据拼出一个字符串，而到达 sink 的正是那个字符串。污点停在 join 上。

**为什么停在那里。** 容器的污点住在它的**元素**里：容器本身是干净的，污点在元素上。目录说「这个调用把参数
传下去」的那种调用会问容器「你吐出什么」，污点于是穿过去了。而**黑盒**问的是另一个问题 —— 参数**本身**是否
带污点 —— 答案是没有。同一个问题问两遍、两个答案，污点就停在调用上了，发现也就漏了。

**引擎现在怎么做。** 两条路问同一个问题：参数是带着污点，还是装着带污点的东西？收到装着污点数据的容器的黑盒
于是把那份污点传下去，和解析后的调用一模一样。

**它不改变什么。** 干净数据的容器什么也不带；程序从容器里读出元素时，元素里的污点照样找得到。这个改动**只会
增加**污点，不会去掉任何污点。

**它被钉在哪里。** `PythonContainerTaintTest`（在 `plumb-dfa`）把黑盒钉住，以及三个对照：干净数据的容器、
本来就问对了问题的解析后调用，以及不经调用、从容器里读出元素。

### 6.25 嵌套函数声明要把它捕获的值交出去

**缺陷是什么。** TypeScript 或 ArkTS 程序在另一个函数里声明了一个函数，并在里面读了外层函数的值，
发现就丢了：

```ts
export function nestedDecl(request: any): void {
  const value = request.cmd;
  function inner(): void { exec(value); }
  inner();
}
```

sink 是在程序里的 —— `inner` 本身就是一个函数 —— 但它读的那个值不在 `inner` 的作用域里，
污点于是到不了它。**实测：没有发现。** 同一个程序把嵌套函数写成「变量里装的闭包」，就能报出来。

**为什么停在那里。** TAC 里没有嵌套函数，也没有函数值，所以嵌套函数会变成一个自己的函数，
它从周围作用域读到的那些值就是它的**捕获**。装在变量里的闭包早就把捕获交出去了：调用时
把它们当闭包的**首参**传过去。嵌套的函数**声明**没有：它降级出来时一个参数都没有，
它读的那个名字在 TAC 里是个自由变量。

**前端现在怎么做。** TS 侧车与 ArkTS 侧车都问编译器：嵌套声明读了哪些名字；留下周围那个函数绑定的那些；
然后把这些名字当声明的首参降级。到达它的调用按同样的顺序、在源码写的参数之前把它们交过去。

**它不改变什么。** 模块顶层声明的函数不是闭包：没有作用域可以取值，它的参数就是源码写的那些。
**模块**绑定的名字不在「声明嵌套函数的那个函数」的作用域里，所以不会被交出去。捕获的值是**干净**的、
而且调用到达了它时，它仍然是干净的：调用把值传过去，引擎绑定的是调用传过来的东西。

**它的代价。** 从来没被调用过的嵌套函数，会带着「捕获值即参数」被分析，而参数就是污点源 ——
所以那里的干净捕获会被报出来。这是「变量里装的闭包」早就在付的同一笔代价。从「捕获值不在作用域里」
的作用域发起的调用根本没法把它们交出去：那次调用变成黑盒，损失记成 `closure-out-of-scope` 的 drop。

**它被钉在哪里。** TS 侧车自己的 smoke test 把这个形状钉住，ArkTS 的那个在它自己的侧车里钉同一个形状：
捕获的值是首参、调用把它们交出去、arity 把它们算进去、模块顶层的函数不是闭包、
以及从作用域外发起的调用是黑盒并带 drop。

### 6.26 `global` 的名字就是模块的名字

**缺陷是什么。** PHP 程序把用户的输入放进一个模块级变量，再在一个用 `global` 声明它的函数里读那个变量，
发现就丢了：

```php
<?php
$value = $_GET["cmd"];

function reachesGlobal() {
    global $value;
    system($value);
}
```

sink 是在程序里的，值也是用户的。**实测：没有发现。** 同一个程序把值当参数交给那个函数，就能报出来。

**为什么停在那里。** PHP 每次请求只有一个全局作用域，模块自己的代码就跑在它里面。函数**看不到**它：
函数读的名字是它自己的，除非有 `global` 语句把它绑过去 —— 那时它才是全局作用域的名字。
于是这两个名字是两个位置，模块那次写带上的污点停在模块自己的函数里。侧车把这次绑定记下来了，
而没有人消费它：TAC 里没有作用域，所以函数里的那个名字是那个函数的局部变量，而它从来没有被写过。

**前端现在怎么做。** PHP 侧车在降级之前先把文件读一遍，找到那些 `global` 语句，
给它们绑定的名字一个落脚点：全局作用域。活在某个作用域里的名字是一个**槽**，
而槽就是对一个合成 owner 的字段访问，owner 的类型标着这个作用域。
模块的写落进槽里，函数的读从槽里出来，引擎跨函数的字段追踪于是把值从一个函数带到另一个。
引擎没有改：它本来就有的那个字段追踪，就是跨函数边界传值的那条事实。

**它不改变什么。** **没有**声明 `global` 的函数保留自己的名字：PHP 不让函数看到模块的变量，这里也不让。
模块级、但没有任何函数去够的名字仍然是模块自己的局部变量 —— 它不是槽，
所以对那个值的判断和对它的使用仍然是同一个值，判断依然对使用说话。
活在全局作用域里、但装的是干净值的名字，依然是干净的。

**它的代价。** 探针量不出来的代价：模块自己经由一个「同时也是槽」的名字的流向 —— 直白的、带判断的 ——
和以前报得一模一样。

**它被钉在哪里。** PHP 侧车自己的 smoke test 把这个形状钉住：模块的写落进作用域里、函数的读从作用域里出来、
两边用同样的方式标同一个作用域、没有函数去够的名字仍然是普通变量、
以及没有声明 `global` 的函数保留自己的名字。

## 7. 规则数量

「多少条规则」有两个不同的口径，文档早期混用了：

| 口径 | 数量 | 出处 |
| --- | --- | --- |
| **引擎实际配置的 checker** | **44 项，其中 42 项启用** | `plumb-dfa/src/main/resources/checkers.yaml` |
| `plumb-rules` 的 `RuleRegistry` | 85 | `plumb-rules/.../RuleRegistry.java` |

**[实测]** `checkers.yaml` 的 44 项：`DivideByZero`、`IntegerOverflow`、`NullDereference`、
`ResourceLeak`、`SensitiveDataLeak`、`UncheckedReturn`、`ConstantCondition`、
`OrmLoadNullCheckDfa`、`OrmUnnecessaryGetDfa`、`OrmLostUpdateDfa`、`SingletonRaceDfa`、
`ServletAtomicityDfa`、`BoundaryOverflow`、`BoundaryUnderflow`、`BoundaryDivZero`、
`BoundaryArrayBounds`、`RegexInjection`、`ServerSideTemplateInjection`、`HttpParameterPollution`、
`DangerousFileInclusion`、`NoSqlInjection`、`JsonInjection`、`XQueryInjection`、`XsltInjection`、
`XmlInjection`、`FilePermission`、`CodeInjection`、`CookieInjection`、`CredentialExposure`、
`DenialOfService`、`FormulaInjection`、`HeaderInjection`、`InsecureCommunication`、
`InsecureRandomFamily`、`LogInjectionFamily`、`PrivacyViolation`、`ResourceInjection`、
`SettingManipulation`、`Ssrf`、`Xxe`、`WeakCrypto`、`CleartextCredential`、`Cors`、
`ImplicitIntent`。

**[实测]** 其中两项在文件里被关掉了：`SingletonRaceDfa` 与 `ServletAtomicityDfa`。
所以一次运行加载的是 42 个检查器，而早期文档给出的那个 16，是这个文件刚写下来时的条目数。

⚠️ `RuleRegistry.java` 里登记的许多 `io.github.maijunsec.plumb.dfa.checker.*` / `io.github.maijunsec.plumb.dfa.taint.*`
类名在 `plumb-dfa` 下**不存在**（例如 `:1010` 指向 `io.github.maijunsec.plumb.dfa.taint.TaintAnalysis`），
该 registry 明显陈旧，**不能**用它推断规则总数。

---

## 8. 并发模型

| 阶段 | 并行 | 说明 |
| --- | --- | --- |
| 解析（JavaParser） | 是 | 文件级，门槛 800 文件 |
| 翻译（AST → TAC） | 是 | 与解析同一轮 |
| 风格检查 | 是 | AST visitor，无跨文件状态 |
| **DFA（`runParallel`）** | **是** | 顶层 worklist：依赖计数归零的函数入 `readyQ`（`:950-955`） |
| 报告输出 | 否 | 单文件写 |

并发上限由 `--max-parallelism` 控制（默认 `nCPU - 1`，下限 1）。

⚠️ 文档早期称「Taint 必须单线程，跨函数共享 summary cache」——**已过时**。引擎有并行
worklist；单线程约束只存在于 `GuardStore`（`solver/GuardStore.java:20` 有明确说明）。

---

## 9. 与磁盘缓存的关系

```
文件 ─parse+translate─▶ TacProgram ───[可序列化]───▶ cache/programs/<sha1>.tac
                          │
                          ▼
                     MergedProgram ──[可序列化]───▶ cache/merged.tac
                          │
                          ▼
                       DFA ────  cache/callgraph.tac  ────  (可选)
```

详见 [`CACHE.md`](../../tech/CACHE.md)。

**两条版本轴，不是一条。** IR 带着两个版本号，它们回答的是两个不同的问题：

| 版本 | 回答什么问题 | 谁要跟着动 |
| --- | --- | --- |
| `IrSerializer.VERSION` | 磁盘上的 IR 缓存是什么字节形状？ | 本次构建以外谁都不用动 |
| `SidecarProtocol.IR_VERSION` | 侧车发出的是什么 TAC 形状？ | 每个侧车 |

它们过去是一个数，而那种做法错在只有以后才看得出来。内存里那个容器的改动 —— 程序的函数按声明它的类和签名一起建键 ——
必须把磁盘格式的版本往上推，因为用旧格式写的缓存里存着一个程序，其中两个同名方法有一个压根没被翻译过。
推了磁盘版本就等于推了线上版本，于是每个侧车 —— 它们发出的 TAC 一个字都没变 —— 都在握手时被拒绝。
整次扫描于是报「有文件没解析出来」，而不是报它自己的发现；那条拒绝读起来像是侧车坏了，而不是版本号对不上。
