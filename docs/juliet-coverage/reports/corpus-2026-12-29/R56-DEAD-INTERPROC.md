# R56 —— `ast-security-null-deref-from-return-ast` 的过程间半边从来没跑过

**日期：** 2026-12-31　**基线：** `6b482657`（R55）
**靶子：** ROADMAP §6 长尾表里 CWE-690 的 84 条漏报 —— 「variant 21/22/41/51/52/53/54/75/81 整段不报」。
实测（R55 jar，CWE-690 全族 491 个文件）：variant **21 / 41** 整段 0/8，而它们的 sink
就在**同一个类**里（`badSink(String data)`，无限定名调用）。
**本轮改动：** 一个检查器（`plumb-style`）+ 一个新测试类（13 例）。派生文档未变。

---

## 0. 五句话

1. **这不是「判据不够宽」，是「判据从来没执行过」。** `isParamUnsafelyDereferenced` 的 walk
   开头写着 `if (firstNullCheck <= firstDeref) return;`，而两个计数器初值都是
   `Integer.MAX_VALUE` —— 第一个节点上 `MAX <= MAX` 就成立，walk 一个节点都不记，
   `firstDeref` 永远是哨兵，方法对**任何**方法的**任何**形参都返回 `false`。
   于是 `interprocUnsafeParams` 永远是空表，调用点那半边（`bad()` 把可能为 null 的值交给
   一个不加检查就解引用形参的 `badSink`）一次都没报过。
2. **修法：** 不再提前 return；把「形参的每个解引用点」和「形参的每个 null 检查行」都收下来，
   逐个解引用点判「有没有被覆盖」—— 被**包住它的 `if (data != null)`** 覆盖，或被**更早的一行**
   null 检查覆盖；检查在解引用**之后**则不算。
3. **自写用例 13 条**：新侧 13/13 绿；**旧侧（R55 引擎）恰好 3 条红**，正是 3 条「应报」的一跳用例；
   8 条「应沉默」与 2 条「不回退」两侧都绿。模块测试 `plumb-style` **1 383 run / 0 failures /
   0 errors**（R55 是 1 370，+13 正是新测试类）。
4. **语料：** CWE-690 家族 491 个文件 **985 → 1 005（+20，移除 0）**，全部来自本规则
   （338 → 358），另外 3 条规则逐位不变。bad 侧覆盖 **172 → 188 / 296**；
   variant 21 与 41 各 **0/8 → 8/8**。
5. **移除 0 是结构性的，不是运气：** 旧实现恒返回 `false` ⇒ 过程间半边不可能产生任何发现，
   所以本轮**只可能新增**。实测移除 0 条，与这个论证一致。

---

## 1. 靶子与根因

R55 jar 扫 CWE-690 全族（491 个文件，`CWE690.yaml` 的 6 条规则，`cgStrategy: cha`），
按 `bad` 侧归属统计覆盖：

| variant | bad 方法 | 覆盖 | 沉默 | 形状 |
| --- | --- | --- | --- | --- |
| 01–11、13–17、31、42、45、61a、74a | 8 每组 | 8 | 0 | 单方法 / 字段 / 其它 |
| 12 | 8 | 4 | 4 | 两个 `staticReturnsTrueOrFalse()` 门控 |
| **21** | 8 | **0** | **8** | `bad()` → `badSink(data)`，**同一个类** |
| **41** | 8 | **0** | **8** | 同上（另一种控制流变体） |
| 22a / 51a / 52a / 53a / 54a / 66a / 67a / 68a / 71a / 72a / 73a / 75a / 81a | 8 每组 | 0 | 8 | sink 在**另一个类 / 文件** |

21 与 41 的形状（`Class_String_21`）：

```java
public void bad() throws Throwable {
    String data;
    data = CWE690_NULL_Deref_From_Return__Class_Helper.getStringBad();  /* 可能返回 null */
    badPrivate = true;
    badSink(data);                       /* 无限定名调用，同一个类 */
}

private void badSink(String data) throws Throwable {
    if (badPrivate) {
        String stringTrimmed = data.trim();   /* 没有任何 null 检查 */
        IO.writeLine(stringTrimmed);
    }
}
```

`bad()` 里没有解引用（`data` 只是被传走），`badSink` 里 `data` 是形参、没有赋值记录 ——
**两半边单独都够不着**，只有过程间那半边能报。而那半边是死的。

死因就在那三行：

```java
final int[] firstDeref = {Integer.MAX_VALUE};
final int[] firstNullCheck = {Integer.MAX_VALUE};
md.walk(Node.class, n -> {
  if (firstNullCheck[0] <= firstDeref[0]) return;   /* MAX <= MAX ⇒ 第一个节点就 return */
  ...
});
if (firstDeref[0] == Integer.MAX_VALUE) return false;   /* 永远走这里 */
```

**探针（同一个 jar 两侧各一次）：** `Probe21.java` 就是上面那个形状的最小版。

| jar | `Probe21.java` 的发现 |
| --- | --- |
| R55 | **0 条** |
| R56 | **1 条**，落在调用点（第 7 行 `badSink(data)`，`sink_function` = `bad():void`），消息 `Variable \`data\` is passed to \`badSink\` which dereferences its \`data\` parameter without a null check (CWE-690).` |

## 2. 修法

```java
private static boolean isParamUnsafelyDereferenced(MethodDeclaration md, String paramName) {
  ...
  for (Node deref : derefs) {
    if (isEnclosedByNullCheck(deref, paramName)) continue;      /* 包住它的 if (data != null) */
    boolean guarded = false;
    for (int check : checkLines) { if (check < derefLine) { guarded = true; break; } }
    if (!guarded) return true;
  }
  return false;
}
```

* **包住它的 null 检查**算护栏 —— 这样单行写法 `if (data != null) data.trim();` 不会误报；
* **更早一行的 null 检查**也算护栏 —— 这是与单方法半边 `hasNullCheckBetween` **同一套行近似**，
  所以 `if (data == null) return; data.trim();` 不会误报；
* **之后的检查不算** —— `data.trim(); if (data != null) ...` 正是这条规则要报的东西。

## 3. 自写用例（13 条，`NullDerefFromReturnInterprocTest`）

| 组 | 条数 | 期望 | 旧侧（R55） | 新侧 |
| --- | --- | --- | --- | --- |
| 一跳应报（方法调用解引用 / 字段解引用 / 检查在解引用之后） | 3 | 报 | **3 红** | 全绿 |
| 必须沉默（先检查后解引用 / 单行检查 / 形参根本没被解引用 / 传字面量 / 传 `new` 出来的对象 / 另一个对象上的调用） | 6 | 沉默 | 全绿 | 全绿 |
| 钉住的缺口（两跳链条；先护栏后无护栏） | 2 | 沉默 | 全绿 | 全绿 |
| 不回退（单方法半边仍报 / 单方法有护栏仍沉默） | 2 | 报 / 沉默 | 全绿 | 全绿 |

旧侧那 3 条红**恰好是** 3 条「应报」的一跳用例；其余 10 条两侧都绿 ——
新侧的绿既不是「引擎本来就会报」，也不是「断言太松」。

## 4. 实测

### 4.1 自写用例与旧侧对照

| 量 | 旧侧（R55 引擎 + 新测试类） | 新侧（R56 引擎） |
| --- | --- | --- |
| `NullDerefFromReturnInterprocTest`（13 例） | **3 红 / 10 绿** | **13 绿** |
| `R1110AliasAwareNullCheckTest`（5 例） | 5 绿 | 5 绿 |
| `R790cNullDerefFromReturnCheckTest`（10 例） | 10 绿 | 10 绿 |
| `plumb-style` 模块测试 | 1 370 run / 0 failures（R55 的读数） | **1 383 run / 0 failures / 0 errors** |

### 4.2 CWE-690 家族（491 个 `.java`，排除 `antbuild`，`CWE690.yaml` 的 6 条规则）

| 量 | 旧侧 | 新侧 | 差 |
| --- | --- | --- | --- |
| 发现总数 | 985 | **1 005** | **+20** |
| `ast-security-null-deref-from-return-ast` | 338 | **358** | +20 |
| `dfa-taint-null-dereference` | 410 | 410 | 0 |
| `ast-security-unchecked-return` | 72 | 72 | 0 |
| `ast-style-null-deref-from-return` | 165 | 165 | 0 |
| 移除的发现 | — | — | **0** |
| bad 侧覆盖（任一规则） | 172 / 296 | **188 / 296** | +16 |
| 本规则自身的 bad 侧覆盖 | 163 | **179** | +16 |
| 方法精度 bad/(bad+good) | 0.5851 | **0.5960** | +0.0109 |

新增 20 条 = **bad 侧 16 条**（variant 21 与 41 各 8 个形状）+ **good 侧 4 条**（见 §5）。
逐变体：21 与 41 从 0/8 到 **8/8**；variant 12 仍是 4/8（本轮未动，见 §6）。

### 4.3 对照家族：CWE-643（在范围的 74 个文件，**只开这一条规则**）

| 量 | 旧侧 | 新侧 |
| --- | --- | --- |
| 产物 SHA-256 | `CFDFEC66…` | `CFDFEC66…`（**相同**） |
| 产物大小 | 355 148 字节 | 355 148 字节 |

这一条规则单独打开时在这个家族里本来就有大量发现（355 KB ndjson），而本轮**一条都没变** ——
「同一个类里把可能为 null 的值传给一个无检查解引用形参的方法」这个形状在 CWE-643 的 74 个文件里
不存在。它只能说明「这里没动」，不能说明「别处也不会动」（见 §6）。

### 4.4 范围

* juliet 的 per-CWE 配置里，**只有 `CWE690.yaml` 启用这条规则**（配置的白名单由规则自己的 CWE 标签
  生成，规则标签是 `CWE-690`），所以 Juliet 测量面就是 CWE-690 这一族 —— 本轮整族扫完。
* 不限白名单的默认扫描会把它跑在所有代码上；本轮只量了 CWE-690 全族 + CWE-643 的 74 个文件
  （§4.3），**其余家族未测**。
* `ast-style-null-deref-from-return`（另一个检查器）与三条 DFA/其它规则**没有改动**，
  语料读数逐位不变（§4.2）。

### 4.5 对「提交进仓库的那份源码」的复核

门禁 `format.py --check` 在格式化后 exit 0（1 938 个源文件）。派生文档
`gen_rules_doc.py` / `gen_rules_index.py` 重跑后 **git 无改动**（本轮只改了方法 javadoc，
类 javadoc 未变）。

与 R55 不同的是：格式化后重建的 jar 与格式化前的 jar **不是逐条目相同** ——
`NullDerefFromReturnAstCheck.class` 一个条目内容不同（20 587 字节 vs 20 587 字节，
大小相同、内容不同，是行号表随格式化位移）。所以本轮**不能**用「字节相同」代替重扫，
改为用格式化后的 jar 重扫 CWE-690 全族并与格式化前的产物比对（见 §4.6）。

### 4.6 格式化后 jar 的复核重扫

| 复核项 | 结果 |
| --- | --- |
| CWE-690 全族（格式化后的 jar） | 与格式化前的产物**逐字节相同**（1 005 行 / 422 945 字节，SHA-256 `69DA5829…`；逐条 diff：added 0 / removed 0） |

也就是说 §4.2–§4.3 的读数对**提交进仓库的源码**成立。

## 5. 两个口径：为什么 good 侧也涨了 4 条

新增的 4 条 good 侧全部落在 `goodG2B`（`Class_String_21` / `_41`、`Class_StringBuilder_21` / `_41`）。
看源码：`goodG2B()` 的源是 `CWE690_..._Helper.getStringGood()` —— **一次方法调用**，
而 `goodG2BSink(String data)` 是不加检查就 `data.trim()` 的「坏 sink」。语料把它标成 good，
是因为**源**保证非 null（helper 返回硬编码字符串）；本规则的判据是
「赋值自方法返回值（`isMethodResultOrUnknown`）就当它可能为 null」，认不出
`getStringGood()` 不会返回 null。

**这不是本轮新造的一类误报：** 同一个规则的单方法半边在旧侧就已经这么报了 ——
旧侧落在 `goodG2B` 上的本规则发现是 **34 条**，新侧是 **38 条**（+4 正好是这 4 条）。
换句话说 R56 只是把**同一套判据**从「同一个方法里」扩到「同一个类里隔一次调用」，
good 侧的行为跟着一起搬过去，没有新增判据。

* **语料标签口径：** 方法精度 0.5851 → 0.5960，没有变差；
* **语义口径：** 这 4 条与旧侧那 34 条同属一类 —— 「源是方法调用、规则按可能为 null 处理」。
  要消掉这一类得让规则知道 `getStringGood()` 不会返回 null，那是过程间返回值的空值性分析，
  不在本轮范围内。

## 6. 留账（明示）

* **CWE-690 的跨类变体整段仍不报**（22a / 51a / 52a / 53a / 54a / 66a / 67a / 68a / 71a / 72a / 73a /
  75a / 81a，各 8 个 bad 方法）：sink 在**另一个类**里（`(new ..._22b()).badSink(data)`、
  `baseObject.action(data)`），本规则的 `interprocUnsafeParams` 只建**同一个编译单元**的表。
* **variant 12 仍有 4/8 沉默**（三个 `*_trim` 形状 + `Class_StringBuilder`）：两个
  `staticReturnsTrueOrFalse()` 门控把源与 sink 各分成两支，本轮没有碰这个形状。
* **行近似的代价被钉住**：`guardedUseFollowedByAnUnguardedOne_staysSilent` —— 先被护栏的解引用
  之后还有一个无护栏的解引用时，规则仍沉默（更早一行的 null 检查被当成护栏）。
  要改得引入支配关系判断，不在本轮。
* **两跳链条沉默**（`bad() → mid() → badSink()`），用例钉住。
* **默认扫描下的其它家族未测**（§4.4）。
* 扫描产物与脚本在 `D:\work\tmp\r56\`，不在仓库里。
