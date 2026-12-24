# 三地址码（TAC）格式规范

[English](../../tech/TAC.md) | [中文](../README.md)

本文档定义 Plumb 中间表示（IR）的 TAC 格式。所有 Java 源代码 / 字节码最终都翻译成 TAC，再交给 DFA 引擎分析。

## 1. 设计目标

| 目标 | 说明 |
| --- | --- |
| 数据流友好 | 单一定义/单一使用（SSA-lite），便于 forward/backward flow analysis |
| 可序列化 | 带字段布局的 IR 类（`TacProgram` / `TacFunction` / `TacInstruction` / `TacCfg` / `TacBasicBlock` / `TacType` / `TacOperand` / `TacGuard` / `TacDrop` / `TacLabelRef` / `TacValueDomain` / `TacAccessPath` / `TacResumePoint` / `MergedProgram` / `SourceMap` 等 15 个）全部 `implements Serializable`，可通过 `IrSerializer` 写盘（见 §6） |
| 与语言无关 | 名字 + 类型的命名约定，不嵌 Java 17 语法糖 |
| 紧凑 | 一份 ~5000 文件的仓库，其 IR 序列化到磁盘约 150 MB 量级 |

## 2. 顶层容器

### 2.1 `TacProgram`

```java
public final class TacProgram implements Serializable {
    private transient Path sourcePath;       // 来自 .java / .class / .jar（transient，不参与序列化）
    private final String typeName;          // 主类名
    private final Map<String, TacFunction> functions;   // signature -> fn
    // 额外：classToParent, classToChildren, lambdaBindings
    // 额外：sourceMap, programProblems, classFieldAnnotations
}
```

`typeName` 是短类名（不含包名）。多顶层类的文件只保留第一个作为 `typeName`，其它类的方法也被翻译进 `functions`。

### 2.2 `MergedProgram`

```java
public final class MergedProgram implements Serializable {
    private final List<TacProgram> sources;
    public TacProgram asProgram();          // 合并成一个虚拟 program
}
```

`MergedProgram.asProgram()` 返回一个 `TacProgram` 视图，函数集合是 `sources.flatMap(p -> p.functions().values())`。用于跨 TU 扫描。

## 3. 函数

### 3.1 `TacFunction`

```java
public final class TacFunction implements Serializable {
    private final String name;               // "main"
    private final String signature;         // "Demo#main"
    private final String enclosingClass;    // "Demo"
    private final TacType returnType;
    private final List<TacOperand.TacVar> params;
    private final List<TacOperand.TacVar> locals;
    private final List<TacInstruction> instructions;  // 线性流
    // 额外：origin, classAnnotations, methodAnnotations, fieldAnnotations,
    //        paramAnnotations, tryRegions
    // try/catch/finally 的区间（public final，供 CFG builder 用）：
    //        tryStart/tryEnd, catchStart/catchEnd, catchLabels,
    //        finallyLabel, finallyStart/finallyEnd
}
```

`signature` 是 `<enclosingClass>#<name>` 的格式（构造器、`<clinit>` 同理）。这是 call graph 的 key。

### 3.2 `TacVar` 与 `TacOperand`

```java
public sealed interface TacOperand extends Serializable
        permits TacOperand.TacVar, TacOperand.Const { }

public static final class TacVar implements TacOperand {
    private final String name;        // "x" / "t0" / "this"
    private final TacType type;
    private final boolean isTemp;     // 翻译器生成的临时变量
}

public static final class Const implements TacOperand {
    public enum Kind { INT, LONG, FLOAT, DOUBLE, DECIMAL, BOOL, CHAR, STRING, NULL }
    private final Kind kind;
    private final Object value;
    private final TacType type;
}
```

TAC 是 3 地址：每个 `TacInstruction` 最多 1 个 `dest`（目标）+ 2 个 lhs（操作数）。lhs 可以是 `TacVar`（命名存储）或 `Const`（字面量）。

### 3.3 `TacType`

```java
public final class TacType implements Serializable {
    public enum Kind {
        BOOLEAN, BYTE, SHORT, CHAR, INT, LONG, FLOAT, DOUBLE, DECIMAL, STRING,
        CLASS, ARRAY, NULL, VOID, UNKNOWN
    }
    private final Kind kind;
    private final Object payload;   // kind == CLASS 时是短类名；
                                   // kind == ARRAY 时是元素类型 (TacType)
}
```

`className()` 在 `kind == CLASS` 时返回 `(String) payload`；`arrayComponent()`
在 `kind == ARRAY` 时返回元素类型。

`STRING` 走 fast path；`CLASS` 只保留短名（不含包）。泛型擦除。

## 4. 指令集

`TacInstruction.Kind` 共 22 种：

| Kind | 字段 | 含义 |
| --- | --- | --- |
| `MOVE` | `dest = lhs1` | 简单赋值 / phi / cast 一边 |
| `BINOP` | `dest = lhs1 <op> lhs2` | 二元运算（+、-、==、&&、\|\|） |
| `UNARYOP` | `dest = <op> lhs1` | 一元运算（-、!、~、++、--、cast） |
| `CALL` | `dest = calleeSig(args...)` | 方法调用；dest 可为 null（`void` 调用） |
| `NEW` | `dest = new <type>(args...)` | 构造对象 |
| `NEWARRAY` | `dest = new <type>[lhs1]` | 数组分配 |
| `ARRAYLOAD` | `dest = lhs1[lhs2]` | 数组读 |
| `ARRAYSTORE` | `lhs1[lhs2] = dest` | 数组写 |
| `FIELDLOAD` | `dest = lhs1.<fieldName>` | 字段读（static 时 lhs1 为 null） |
| `FIELDSTORE` | `lhs1.<fieldName> = dest` | 字段写 |
| `INSTANCEOF` | `dest = lhs1 instanceof <type>` | 类型检查 |
| `BRANCH` | `if (lhs1) goto trueLabel else falseLabel` | 条件分支 |
| `JUMP` | `goto label` | 无条件跳转 |
| `LABEL` | `label:` | 基本块标签 |
| `RETURN` | `return [lhs1]` | 方法返回 |
| `THROW` | `throw lhs1 : <type>` | 抛异常。`ctorType` 字段带着抛出的类型——而它正是 catch handler 匹配时比对的依据 |
| `CATCH_HANDLER` | `catch (<type>) -> dest` | 入口 catch 块（dest 是 catch 参数） |
| `FINALLY_ENTER` | `finally:` | 入口 finally 块 |
| `NOP` | — | no-op |
| `NULL_CHECK` | `dest` | 编译器插入的空检查：`dest` 为 null 则抛 NPE；否则 `dest` 被证明非空 |
| `HAVOC` | `dest` | 这个**值**是未知的：前端遇到了无法降解的构造，为受影响的值发射本指令，同时通过 `FunctionProblem` 说明无法降解的是什么。它既不是污点，也没有被证明为干净——它表示分析不知道 |
| `UNINTERPRETED` | `dest = <uninterpreted>(callee)` | 这个**调用**的效果是未知的：它可能返回任意值，也可能带有副作用。与 `HAVOC` 的区别在于未知的位置——`HAVOC` 说“值未知”，`UNINTERPRETED` 说“调用的效果未知”。按保守处理：其参数上的污点会传播，结果也可能带污点 |

`CATCH_HANDLER` 和 `FINALLY_ENTER` 让 try/catch/finally 显式进入 IR（同时给 CFG 加 `exceptionSuccessors` 边）。具体语义：

- **`CATCH_HANDLER` (`catch (<type>) -> dest`)** —— catch 块入口。`dest` 是 catch 参数绑定（运行时一定非 null，类型由 throws 推导）。`TaintedCheckerBase` 看到 `CATCH_HANDLER` 时把 `dest` 标记为 NNE（Non-Null Evidence），并把关联 `THROW` 指令的 taint label 透传到 `dest`。这是为什么 `NullDerefChecker` 不报"catch (NullPointerException e) { e.x ... }"——`e` 被绑死为非 null。
- **异常到得了哪个 handler** —— CFG builder 按**类型**决定异常流边。`THROW` 带着抛出的类型，`CATCH_HANDLER` 带着声明的类型 ⇒ ⇒ 声明类型不可能是抛出类型实例的 handler **不可达**，而**第一个**接得住它的 handler 会**遮蔽**它后面的那些 ⇒ ⇒ 类型未知时（没有类型的 throw，或异常类型没人知道的调用）**所有 handler 都保持可达** —— 那是不会丢流的过近似。类型关系本身是世界知识 ⇒ ⇒ 所以它由 `ExceptionTypeMatcher` 提供，而不是进 TAC；默认那一份是随 IR 一起发布的目录。
- **`FINALLY_ENTER` (`finally:`)** —— finally 块入口。CFG builder 给所有 try 内基本块 + 所有 catch 块（以 `THROW` 结尾的）都加一条到 FINALLY 块的 exception edge，模拟"无论 try/catch 怎么走，finally 一定跑"的语义。
- 旧的 `L_CATCH_<Type>` / `L_FINALLY` 标签名 pattern 保留——Label-based tooling（UnusedLabelChecker / SARIF / cache-key normaliser）不破。


### 4.0 `NULL_CHECK` — 只能用来消除误报，不能用来证明安全

`NULL_CHECK` 是**编译器插入的空检查**：若 `dest` 为 null 则抛 NPE，否则 `dest` 被证明非空。

**它的用途严格限于消除误报。** 空指针检查器用它知道某个值**已经被证明非空**，
因此不必再报。它**绝不能**被用来**证明运行时安全**：

- Kotlin 的编译器插入检查可以被 `-Xno-param-assertions` / `-Xno-call-assertions` 去掉；
- ProGuard/R8 的 `-assamenosideeffects` 会把字节码里的检查剥掉。
- **"字节码里没有检查" 不等于 "运行时是安全的"。**

**不要把下面这些映射成 `NULL_CHECK`**：

- `kotlin.jvm.internal.Intrinsics.areEqual` —— data class 生成的 `equals()` 用的空安全比较
  辅助函数。它不是空检查；当成空检查会把"这两个值相等"污染进非空事实集。
- `kotlin.jvm.internal.Intrinsics.throwUninitializedPropertyAccessException` —— `lateinit`
  的访问检查。它不是空检查。

**读过类型系统的源码前端不需要这个 opcode**（可空性已经在 `TacType.isNullable()` 里）。
它用于**类型系统表达不了的控制流收窄**：smart cast、显式的 `requireNotNull`，
以及来自 Java 互操作的平台类型。

### 4.1 二元 / 一元运算符

```java
public enum BinaryOperator {
    ADD, SUB, MUL, DIV, MOD,
    AND, OR, XOR, SHL, SHR, USHR,
    EQ, NE, LT, LE, GT, GE,
    LAND, LOR
}

public enum UnaryOperator {
    NEG, NOT, BITNOT,
    PRE_INC, PRE_DEC, POST_INC, POST_DEC,
    CAST
}
```

`CAST` 的目标类型在 `TacInstruction.castType` 上。`LAND`/`LOR` 是短路与/或（不强制求值 rhs）。

### 4.2 CALL 签名

`calleeSig` 用 `<FQN>#<method>(<param-types>)` 格式，例如 `java.lang.Runtime#exec(String)`。重载区分靠完整签名。

对于 lambda 调用，calleeSig 是合成的 `lambda$N`，对应 `TacProgram.bindLambda` 登记的绑定。

## 5. CFG

```java
public final class TacCfg implements Serializable {
    private final String functionSig;
    private final List<TacBasicBlock> blocks;      // 顺序排列
    private final Map<Integer, List<Integer>> successors;          // block id -> 后继 id
    private final Map<Integer, List<Integer>> exceptionSuccessors;  // block id -> 异常流后继 id
    private final int entryId;
}

public final class TacBasicBlock implements Serializable {
    private final int id;                 // 块号
    private final List<Integer> indices;  // 所属指令在 TacFunction.instructions 里的下标
}
```

基本块**不持有指令列表**，只持有下标；指令本身留在 `TacFunction.instructions` 里。
边也**不是对象引用**，而是 `block id -> 后继 block id 列表` 的映射。
数据流引擎用 `succs(blockId)` 取普通后继，用 `exceptionSuccs(blockId)` 取异常流后继
（try 区域里的块抛异常时，通往对应 catch 块；try 有 finally 时还要通往 finally 块）。

`TacCfgBuilder.build(fn)` 把 `TacFunction.instructions` 切分成基本块，正确处理：
- 顺序流（MOVE/BINOP/CALL/...）落在同一块
- `BRANCH` / `JUMP` 结束当前块
- `LABEL` 开始新块
- `RETURN` / `THROW` 终止当前块
- `CATCH_HANDLER` / `FINALLY_ENTER` 开始新块，CFG builder 接入 try/catch 边

## 6. 序列化（IrSerializer）

所有 IR 类实现 `java.io.Serializable` + `serialVersionUID = 1L`。`io.github.maijunsec.plumb.tac.io.IrSerializer` 提供 `writeProgram / readProgram / writeMerged / readMerged / writeObject / readObject`，后端是 `ObjectOutputStream` + `BufferedOutputStream`，可选 `.gz` 后缀触发 GZIP 包装。

文件格式：

```
┌──────────┬──────────────┬─────────────────┐
│ MAGIC    │ VERSION      │ <Object>        │
│ 0x504C554D (4B)        │ (Java 序列化)   │
│ 0x00000001 (4B)        │                │
└──────────┴──────────────┴─────────────────┘
```

文件命名见 `docs/usage/CLI.md` §5.3 与 `plumb-main/.../OutputLayout.java`。

## 7. TAC 生成流水线

```
.java  →  JavaParser  →  CompilationUnit  →  ParsedSource
                                                  │
                                                  ▼
                                          TacTranslator
                                                  │
                                                  ▼
                                              TacProgram
                                                  │
                                                  ▼
                                          TacCfgBuilder  →  TacCfg
                                                  │
                                                  ▼
                                          DfaEngine（plumb-dfa）
```

`TacTranslator` 的实现位于 `plumb-tac/src/main/java/io/github/maijunsec/plumb/tac/translate/TacTranslator.java`。它递归访问 CompilationUnit 的每个节点，把 statement 翻译成线性的 `TacInstruction` 流。CFG 由 `TacCfgBuilder` 离线构建（`plumb-tac/.../TacCfgBuilder.java`）。

字节码路径（`.jar` / `.class`）通过 `BytecodeAnalyzer`（plumb-tac 内部），把 SootUp 的 Jimple 进一步降为 TAC，结构与源代码路径相同。

## 8. 与 SSA 的差距

Plumb TAC **不是完整 SSA**：
- 没有 `φ` 函数；同一个变量在分支合并点不会自动 join
- 分支条件会重复出现（如 `if (a > 0) { a = 1; } use(a);` 的 use 看不到 a 被定义过）

这意味着：
- forward dataflow 需要在每条 BRANCH 上复制 last-def
- 跨函数推理靠 `summaryCache`（callee summary 复用），不靠 SSA 形式

约束求解（Z3）在 `plumb-dfa` 的 `solver` 包里，但那是**在 fact 上做约束求解**，
不是把 TAC 改写成 SSA 形式：TAC 本身保持上面的非 SSA 形态。
