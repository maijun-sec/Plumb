# R58 —— 另一个文件里的 sink 也是 sink

**日期：** 2026-12-31　**基线：** `3ddaeb3f`（R57）
**靶子：** R57 留账的 CWE-690 跨类变体 —— 13 个整段沉默的 variant 里，本轮只做「直接传参」
形状的 5 个（22a / 51a / 52a / 53a / 54a，各 8 个 bad 方法，共 40 个文件）。
**本轮改动：** 一个检查器（`plumb-style`）+ 一个新测试类（15 例）。派生文档未改。

---

## 0. 五句话

1. **缺的不是分析深度，是「另一个文件」这四个字。** 过程间半边的表是 `unit.walk(MethodDeclaration.class)`
   建的 —— 只有**正在被扫的那个编译单元**。而 `(new X_22b()).badSink(data)` 的调用**带 scope**，
   在查表之前就被 `if (mc.getScope().isPresent()) continue;` 丢掉了；就算不丢，被调方也不在表里。
2. **修法：** 检查器按类名去**同目录**解析 `<X>.java`，把那个类的方法摘要成「哪些形参被无护栏地解引用
   / 哪些形参被转手给谁 / 哪些方法永远不会返回 null」。链条可以跨文件走多跳，52a/53a/54a 是两到四跳。
3. **两个必须先问的问题，否则这一轮只会制造误报：** ① 调用方传过去的值，是不是来自一个**永远不会返回
   null** 的兄弟静态方法（`getStringBuilderGood()` 返回 `new StringBuilder(...)`）？② 调用方自己在
   赋值与调用之间有没有做过 null 检查？两个都问过，才去看被调方。
4. **自写用例 15 条**：新侧 15/15 绿；**旧侧（R57 引擎 + 同一份测试类）恰好 5 条红**，正是 5 条
   「应报」用例，10 条「必须沉默」两侧都绿。模块测试 `plumb-style` **1 411 run / 0 failures /
   0 errors**（R57 是 1 396，15 正是新测试类）。
5. **语料：** CWE-690 全族 491 个文件 **1 010 → 1 050（+40，移除 0）**，全部来自本规则（363 → 403），
   另 3 条规则逐位不变（410 / 72 / 165）；bad 侧覆盖 **192 → 232 / 296**；5 个目标 variant 各
   **0/8 → 8/8**；整段沉默的 variant **13 → 8**；**本规则 good 侧 138 → 138（+0）**。

---

## 1. 靶子与形状

R57 之后 13 个 variant 整段沉默，按形状分五类：

| 类 | variant | 形状 | 本轮 |
| --- | --- | --- | --- |
| A 直接跨文件传参 | 22a / 51a / 52a / 53a / 54a | `(new X_XXb()).badSink(data)` | **做** |
| B 经容器 / 数组 | 66a / 67a / 72a / 73a | 数组、容器字段、`Vector`、`LinkedList` | 留账 |
| C 经类型转换 | 71a | `badSink((Object) data)` | 留账 |
| D 经字段 / 序列化 | 68a / 75a | 不传参、`Serializable` | 留账 |
| E 经继承 | 81a | `baseObject.action(data)` 虚方法 | 留账 |

A 类的调用点（`CWE690_..._Class_String_22a.java`）：

```java
public void bad() throws Throwable {
    String data = null;
    data = CWE690_NULL_Deref_From_Return__Class_Helper.getStringBad();   /* 可能返回 null */
    badPublicStatic = true;
    (new CWE690_NULL_Deref_From_Return__Class_String_22b()).badSink(data);
}
```

被调方（`..._22b.java`）：

```java
public void badSink(String data) throws Throwable {
    if (CWE690_..._Class_String_22a.badPublicStatic) {
        String stringTrimmed = data.trim();     /* 没有任何 null 检查 */
        IO.writeLine(stringTrimmed);
    } else {
        data = null;
    }
}
```

**链长不是 1。** 22a / 51a 是一跳；**52a / 53a / 54a 是两到四跳** —— 中间文件只把形参原样转手：

```
54a.bad() -> 54b.badSink(data) -> 54c.badSink(data) -> 54d.badSink(data) -> 54e.badSink(data).toString()
53a.bad() -> 53b.badSink(data) -> 53c.badSink(data) -> 53d.badSink(data).toString()
52a.bad() -> 52b.badSink(data) -> 52c.badSink(data).toString()
```

所以「解析被调方」这一步必须能跟着转手走，只做一跳会拿到 0/24。

**同一个文件的 good 侧会撞上来：** `goodG2B()` 用的是**好源**（`getStringBuilderGood()`，返回
`new StringBuilder("...")`）配**坏 sink**（`goodG2BSink` 同样无检查地解引用）。只解析被调方的话，
每个文件会同时多出 1 条误报 —— 40 条真阳性换 40 条误报，净收益是 0。

## 2. 修法

`checkCrossFileCall`（`NullDerefFromReturnAstCheck`）：

```java
private void checkCrossFileCall(MethodCallExpr mc, StyleContext ctx) {
  Expression scope = unwrapEnclosed(mc.getScope().orElse(null));
  if (!(scope instanceof ObjectCreationExpr receiver)) return;
  if (receiver.getType().getScope().isPresent()) return;
  String calleeClass = receiver.getType().getNameAsString();
  if (!isSimpleJavaName(calleeClass)) return;
  Path dir = siblingDir(ctx);
  SiblingClass callee = factsFor(dir.resolve(calleeClass + ".java"));
  SiblingMethod target = callee.methods.get(mc.getNameAsString() + "/" + arity);
  if (target == null || !target.instanceMethod) return;
  for (int i = 0; i < arity; i++) {
    ...
    if (callLine <= ar.line) continue;
    if (hasNullCheckBetween(ar.line, callLine, argName, mc)) continue;   /* 调用方自己的护栏 */
    if (ar.init != null && valueKnownNonNull(ar.init, dir)) continue;   /* 源侧确定非空 */
    if (!reachesUnsafeParam(callee, name, arity, i, dir, 0, new HashSet<>())) continue;
    ctx.report(...);
  }
}
```

* **`unwrapEnclosed` 是这一轮的第一个坑。** `(new Sink()).badSink(data)` 在 JavaParser 里，
  `mc.getScope()` 是 `EnclosedExpr`，**不是** `ObjectCreationExpr`。第一次跑自写用例时 5 条「应报」
  全红而 9 条「必须沉默」全绿 —— 形状判断本身没生效，测出来的正是「一条都不报」。
  Juliet 的每个 sink 都是带括号写的，不拆这层括号这一轮就是 0。
* **接收者只认 `(new X())` 且类型名不带限定。** 变量、字段、转换、限定名接收者都是「要猜的类」，
  猜错就是误报；这些形状留账。
* **被调方必须能确定：** `<dir>/<X>.java` 存在、能解析、**恰好**声明一个叫 `X` 的类型；方法按
  `名字/元数` 唯一，**同名同元数的重载直接删掉**（分不开就不推理）；`(new X()).m()` 只认实例方法。
* **同目录 = 调用方自己所在的包目录**，所以在那里找到的类就是那个无限定名指向的类。
* **转手链：** `Forward(calleeClass, calleeMethod, calleeArity, fromParam, toArg)` 记录「本方法第
  `fromParam` 个形参被当作第 `toArg` 个实参传给谁」。`reachesUnsafeParam` 沿这条边走，
  `visited` 防环，`MAX_CROSS_FILE_HOPS = 8` 封顶（54a 的链是 4 跳）。
* **源侧 `valueKnownNonNull`：** 初始化表达式是 `Helper.getX()`（scope 是简单类名）时，去同目录解析
  那个类，要求它是**静态**方法且**每一个 `return`** 都是 `new X()` / 字面量。它只会**压掉**发现，
  所以判断错了只损召回、不增误报。
* **调用方护栏：** 复用同文件半边的 `hasNullCheckBetween` —— 调用方自己检查过，就不该报。
* **缓存：** 兄弟类的事实缓存在检查器实例上（每个 worker 一份，跨文件复用），**不在 `init()` 里清**。
  存的是摘要不是 AST。解析失败 / 文件不存在都记成 miss，不重试。

## 3. 自写用例：15 条，`NullDerefFromReturnCrossFileTest`

全部用 `@TempDir` 写真实文件（兄弟解析需要真目录）。

| 组 | 条数 | 期望 | 旧侧（R57） | 新侧 |
| --- | --- | --- | --- | --- |
| 应报：一跳 / 两跳 / 被调方只护另一分支 / 危险形参不在第 0 位 / 源有一个 null 返回 | 5 | 报 | **5 红** | 全绿 |
| 必须沉默：被调方先检查 / 源永不返回 null / 被调方文件不存在 / 重载分不开 / 接收者是变量 / 被调方是静态方法 / 实参不是裸名字 / 调用写在赋值之前 / 调用方自己检查过 / 两文件互相转手成环 | 10 | 沉默 | 全绿 | 全绿 |

旧侧那 5 条红**正好**是 5 条「应报」用例。10 条「必须沉默」在旧侧也是绿的 —— 新侧的绿不是因为
断言太松，旧引擎本来就不会报它们。

## 4. 实测

### 4.1 自写用例与旧侧对照

| 量 | 旧侧（R57 引擎 + 新测试类） | 新侧（R58 引擎） |
| --- | --- | --- |
| `NullDerefFromReturnCrossFileTest`（15 例） | **5 红 / 10 绿** | **15 绿** |
| `plumb-style` 模块测试 | 1 396 run / 0 failures（R57 的读数） | **1 411 run / 0 failures / 0 errors** |

**探针（5 个文件，同一个 jar 两侧各一次）：**

| 探针 | 形状 | R57 jar | R58 jar |
| --- | --- | --- | --- |
| `Probe22a` + `Probe22b` | 跨文件 `(new Probe22b()).badSink(data)`，sink 无检查解引用 | **0** | **1**（`bad():void`，第 10 行） |
| `Probe22aOk` + `Probe22bOk` | sink 先检查 | 0 | 0 |
| `Probe22aLit` | 传字面量 | 0 | 0 |
| `Probe22b` / `Probe22bOk` | 被调方文件本身 | 0 | 0 |

### 4.2 CWE-690 全族（491 个 `.java`，`cwe690.yaml` 的 6 条规则，`cgStrategy: cha`）

| 量 | 旧侧（R57） | 新侧（R58） | 差 |
| --- | --- | --- | --- |
| 发现总数 | 1 010 | **1 050** | **+40** |
| `ast-security-null-deref-from-return-ast` | 363 | **403** | +40 |
| `dfa-taint-null-dereference` | 410 | 410 | 0 |
| `ast-security-unchecked-return` | 72 | 72 | 0 |
| `ast-style-null-deref-from-return` | 165 | 165 | 0 |
| 移除的发现 | — | — | **0** |
| bad 侧覆盖（任一规则） | 192 / 296 | **232 / 296** | +40 |
| variant 22a / 51a / 52a / 53a / 54a | 各 0 / 8 | **各 8 / 8** | +8 × 5 |
| 整段沉默的 variant | 13 | **8** | −5 |
| 沉默文件 | 104 | **64** | −40 |
| 本规则 bad / good 条数 | 224 / 138 | **264 / 138** | +40 / **0** |
| 本规则方法精度（按方法 / 按条数） | 0.6222 / 0.6188 | **0.6600 / 0.6567** | +0.0378 / +0.0379 |
| 全规则方法精度（(文件, 方法) 去重） | 0.6000 | **0.6364** | +0.0364 |
| 全规则精度（按条数） | 0.5760 | **0.6025** | +0.0265 |
| 全规则 good 条数 / good 方法数 | 254 / 160 | **254 / 160** | 0 / 0 |

逐条 diff：**added 40 / removed 0 / unchanged 1 010**。40 条新增全部来自本规则，落在 40 个不同文件：

| 归属 | 条数 |
| --- | --- |
| `bad():void` | 30 |
| `bad(HttpServletRequest,HttpServletResponse):void` | 10 |
| 按 variant：22a / 51a / 52a / 53a / 54a | 各 8 |

**移除 0 是结构性的，不是运气：** 本轮只**新增**一条报告路径（跨文件调用），同文件半边一行未动，
`ctx.report` 只能加不能减。所以这一轮只可能新增。

**good 侧 +0：** 40 条新增的 `sink_function` 全部以 `bad` 开头；本规则 good 条数 138 → 138，
全规则 good 条数 254 → 254、good 方法数 160 → 160。§1 里担心的 `goodG2B`（好源配坏 sink）一条没进来
—— 那是 `valueKnownNonNull` 挡住的那一类。

### 4.3 对照家族：CWE-643（74 个文件，**只开这一条规则**）

| 量 | 旧侧 | 新侧 |
| --- | --- | --- |
| 产物 SHA-256 | `CFDFEC66…` | `CFDFEC66…`（**相同**） |
| 产物大小 | 355 148 字节 | 355 148 字节 |
| 行数 | 835 | 835 |

这条规则单独打开时在这个家族里本来就有大量发现（355 KB ndjson），而本轮**一条都没变** —— 那里没有
`(new X()).m(data)` 形状。它只能说明「这里没动」，不能说明「别处也不会动」（§6）。

### 4.4 范围

* 本轮只跑 CWE-690 全族 + CWE-643 的 74 个文件。**默认扫描下的其它家族未测。**
* `ast-style-null-deref-from-return`（另一个检查器）与两条 DFA / 其它规则**没有改动**，语料读数逐位不变（§4.2）。
* 探针与语料产物在 `D:\work\tmp\r58a\`，不在仓库里。

### 4.5 旧侧可复算

R57 基线产物 `s690-r57-final.ndjson` 本轮实测 **1 010 行 / 425 154 字节、SHA-256 `F459048C…`**，
与 R57 报告里记录的基线**逐字节相同**。所以 §4.2 的旧侧读数不是引用旧文件，是本轮实跑。

### 4.6 对「提交进仓库的那份源码」的复核

`python scripts/format.py` 检查 **1 941** 个源文件，输出 `all files are formatted` —— **一个字节都没改**。
所以本轮用来扫语料的 jar 就是**提交进仓库的那份源码**的产物，不需要像 R57 那样用格式化后的 jar 重扫
一遍才能对得上。

## 5. 门禁

| 门禁 | 结果 |
| --- | --- |
| `format.py --check` | exit 0（1 941 个源文件） |
| `gen_categories.py --check` | exit 0 |
| `capability_baseline.py --check` | exit 0 |
| `check_test_coverage.py` | exit 0（805 个测试文件） |
| `check_doc_hygiene.py` | exit 0 |
| `check_doc_index.py` | exit 0 |
| `check_doc_numbers.py` | exit 0 |
| `check_generated_documents.py` | exit 0 |
| `check_juliet_configs.py` | exit 0 |

9 道全 exit 0。

## 6. 留账（明示）

* **8 个 variant 仍整段沉默**（各 8 个 bad 方法，共 64 个文件）：66a（数组）、67a（容器字段）、
  68a（不传参 / 字段）、71a（类型转换）、72a（`Vector`）、73a（`LinkedList`）、75a（序列化）、
  81a（继承 / 虚方法）。本轮只做了 A 类。
* **接收者只认 `(new X())`。** 变量、字段、转换、限定类型名的接收者一律不解析 —— 需要类型信息才能
  知道那是谁的类。
* **只解析同目录。** 跨包 / 跨目录的兄弟类不解析（本目录就是调用方所在的包，所以这是有依据的收窄，
  不是「碰巧能解析」）。
* **源侧确定非空只用在新的跨文件半边。** 同文件半边自己的 `goodG2B` 类误报（138 条）**没动** ——
  动它会改掉 R57 已经复核过的判定。
* **`assigns` 只记最后一次赋值**：同一方法里「先传参、后赋值」会漏（用例
  `callPrecedesTheAssignment_staysSilent` 钉住这个边界）。
* **重载分不开就不推理**：同名同元数的方法直接删掉，宁可漏。
* **默认扫描下的其它家族未测**（§4.4）。
