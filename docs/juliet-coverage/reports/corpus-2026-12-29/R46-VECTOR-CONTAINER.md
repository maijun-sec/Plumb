# R46 —— Vector 是唯一没被建模的容器，以及它暴露的构造判据

**日期：** 2026-12-30　**基线：** `8a519fa0`（R43+R44）
**靶子：** 路线图 §4 的跨文件容器流（flow variant 72，332 个用例）。
**本轮分两步：** 第一步把 Vector 建模进容器目录；第二步修掉第一步**暴露**出来的既有缺陷
（带参数的构造函数把容器内容判成不可证干净）。第二步不是第一步的补丁——它的证人是一棵
**没有第一步改动**的树。

---

## 0. 五句话

1. **Vector 是 JDK 容器家族里唯一没被目录覆盖的。** 目录按 owner 简单名的**尾缀**匹配
   （`LinkedList`/`ArrayList` 结尾是 `list`，`HashSet` 是 `set`，`HashMap` 是 `map`），
   `vector` 不以任何一个家族名结尾 ⇒ 写侧 `isMutator` 与读侧 `isAccumulatorRead` 同时落空。
2. **第一步的语料读数是 1:1 镜像：bad\* +100、good\* +100。** 增益与误报一样多，
   所以第一步**单独不能提交**。
3. **第一次读数是假的。** 归属脚本把注释替换成等长空格时**把注释里的换行也换掉了**，
   每个方法的行号整体前移（本例 13 行），`badSink` 的发现被归给了它后面声明的 `goodG2BSink`。
   修正前读到的「TP 不动、FP +72」是**归属错了**，不是引擎行为。
4. **1:1 镜像的成因不是 Vector 不精确。** LinkedList（variant 73）在旧引擎上 TP=51、**FP=0**
   —— 引擎对已建模的容器是按调用点区分的。真正的成因是**既有缺陷**：
   `DfaEngine.applyContainerEffects` 认定「带参数的构造函数 ⇒ 容器内容不可证干净」，
   于是被调方的形参成了源；Juliet 的 variant 72 每个 Vector 都写 `new Vector<Integer>(5)`
   （**容量**），而 variant 73 的 LinkedList 是无参构造。**旧 jar 在 `new ArrayList<>(5)` 上
   本来就报这个误报**，只是 Vector 之前没人读得回来。
5. **第二步把判据改成「构造函数只能把实参放进对象」。** 实参全部可证干净（含容器实参的**内容**）
   ⇒ 内容可证干净。语料实测：**误报 100 → 0**，同时 **8 个 bad\* 方法丢了发现**——那 8 个的源全是
   **硬编码常量**（`Integer.MAX_VALUE`、`Short.MAX_VALUE + 5`），按污点口径它们本就不是
   「攻击者可控」。

---

## 1. 靶子：定向探针（每个 variant 只扫自己的 a/b 两个文件）

| variant | 形状 | 旧侧发现 |
| --- | --- | --- |
| 01 | 函数内 | ✅ |
| 66 | 数组 | ✅ |
| 67 | Container 对象 | ✅ |
| 68 | 返回值 | ✅ |
| 71 | 字段 | ✅ |
| **72** | **Vector** | **❌ 零条** |
| 73 | LinkedList | ✅ |
| 74 | HashMap | ✅ |
| 75 | 序列化 | ✅ |

`72b` 与 `73b` 的读**都是** `x.remove(2)`；`72a` 与 `73a` 的写**都是** `x.add(0, data)`。
**唯一差别是类型名。**

---

## 2. 第一步：目录的两个方向各加一个 `vector` 分支

`AccumulatorCatalog.ownerIs(owner, typeNames…)` 用 `simple.equals(t) || simple.endsWith(t)`。
写侧加 `add` / `addall` / `addelement` / `insertelementat` / `setelementat` / `insert` / `set`；
读侧加 `get` / `get_item` / `remove` / `elementat` / `firstelement` / `lastelement`。
**没有改** `receiver-passthrough.yaml`（探针证明引擎侧足够）。

**自写用例** `VectorContainerFlowTest`（5 例）：新侧 5/0；旧侧（不含本轮目录改动）5 例中 4 红
——两条目录断言、同函数端到端、跨类端到端；「只装常量的 Vector 保持沉默」两侧都绿。

---

## 3. 归属脚本的缺陷（方法论，务必记下）

`r46_ab.py` 的 `strip()` 用 `" " * len(m.group(0))` 替换注释与字符串字面量。
长度保住了，**换行没保住**：注释里的换行变成空格，后面每个偏移都映射到更早的行号。

```
CWE197_..._int_Environment_to_byte_72b.java
  实际： badSink 23–32，goodG2BSink 35–44
  脚本： badSink 10–19，goodG2BSink 22–31      ← 整体前移 13 行
  于是：第 29 行（badSink 的 sink）被归给 goodG2BSink
```

修正版 `D:\work\tmp\r46\recheck.py` 保留换行，并且**用被扫描的那份输入建索引**（家族里有同名
文件分布在不同 `sXX` 目录，按名字建索引会取到没被扫过的副本）。

**修正前**：TP 27→27、bad\* gained 0、FP +72（三个家族合计）。
**修正后**：bad\* **+100**、good\* **+100**、其它 0。

---

## 4. 1:1 镜像的成因

**证人 1 —— LinkedList 是精确的。** variant 73（CWE-197，66 文件）旧 jar：**TP=51、FP=0**。
引擎对已建模容器的形参是按调用点区分的，所以镜像不是「容器形参本来就分不开」。

**证人 2 —— 好路径自己就脏。** 只留一个干净调用方（`A.good()` 里 `data = 2`，
`new Vector<Integer>(5)`，`add(0, 2)`，调 `B.goodSink(v)`）：新侧仍报 4 条；
**换成无参构造 `new Vector<Integer>()` 就干净**。

**证人 3 —— 旧 jar 在别的容器上本来就有这个误报。** `new ArrayList<Integer>(5)` + 只装常量，
**旧 jar** 就报 `goodSink(ArrayList<Integer>)` 的数值截断。

**证人 4 —— 代码位置。** `DfaEngine.applyContainerEffects` 的 `NEW` 分支：

```java
boolean noArguments = ins.args == null || ins.args.isEmpty();
containerVars.put(dest, noArguments ? Boolean.TRUE : Boolean.FALSE);
```

「构造函数带参数就可能把实参存进对象」——对 `new Cookie("lang", data)`、
`new ArrayList<>(collection)` 成立，对**容量**参数不成立。形参默认是信任边界
（`TaintedCheckerBase:2183` 把每个形参 `markSource` 成 `param:<name>`），
所以「内容不可证干净」⇒ 被调方形参是源 ⇒ 只装常量的容器在下游被报。

---

## 5. 第二步：构造函数只能把实参放进对象

**判据：** 构造函数能放进对象的只有它的**实参**，所以实参全部可证干净时内容也可证干净。
实参本身是容器时问**内容**问题——`new ArrayList<>(other)` 拷的是 `other` 的**元素**，
干净的引用指向脏容器不是干净的拷贝。

**两处改动（都在 `DfaEngine`）：**

1. `NEW` / `NEWARRAY` 分支改问 `constructorContentIsClean(ins, cleanVars, containerVars)`。
2. `MOVE` 分支：源是**字面量**时**不记内容事实**。原实现给它写 `FALSE`，而
   `containerVars` 不是「容器表」而是「每个变量的内容事实」——一个标量因此被当成了
   「内容不可证的容器」。缺省仍然是「不可证干净」（所有读者都走 `getOrDefault(…, FALSE)`），
   保守方向不变。

**已知边界（写进了 javadoc）：** 一个变量在某个定义上是容器、在后面的定义上被赋成字面量时，
内容事实会被丢掉；这还要求它**每个**定义在值通道上都干净，而容器自己的 `NEW` 从来不是，
所以形状是「从总是干净的形参里取出容器、置空、再拷贝」。

**自写用例** `ConstructorContentCleanlinessTest`（4 例）：新侧 4/0；旧侧（提交+R45+R46，
**不含**本轮构造规则）4 例中 **2 红**，恰好是两条「必须沉默」的用例；
「脏元素仍须报」与「脏容器的拷贝不得变干净」两侧都绿。

---

## 6. 实测

### 6.1 单元（`plumb-dfa`）

| 树 | 命令 | 结果 |
| --- | --- | --- |
| 新侧（提交+R45+R46+构造规则） | `-Dtest=ConstructorContentCleanlinessTest,VectorContainerFlowTest,ArrayLengthBoundTest,ContainerAccumulatorTest` | **24 例 / 0 失败** |
| 旧侧（提交+R45+R46） | 同上 | **24 例 / 2 失败**（两条「必须沉默」） |

### 6.2 语料（v72 三个家族 + v73 对照，同一个 `cwe113.yaml`、同一个 classpath）

旧侧 = 提交+R45+R46 的 jar；新侧 = 再加构造规则。**归属用修正后的脚本。**

| 家族 | 文件 | bad\* / good\* | 旧侧 TP / FP | 新侧 TP / FP |
| --- | --- | --- | --- | --- |
| CWE-789 v72 | 84 | 84 / 126 | 72 / 42 | **69 / 0** |
| CWE-400 v72 | 78 | 78 / 186 | 66 / 77 | **64 / 52** |
| CWE-197 v72 | 66 | 66 / 99 | 54 / 33 | **51 / 0** |
| CWE-197 v73（对照） | 66 | 66 / 99 | 51 / 0 | **51 / 0（零位移）** |

合计：**误报 100 → 0**（good\* 丢 100 个方法），**TP 丢 8 个**（bad\* 丢 8 个方法），新增 0。

**丢掉的 8 个全是硬编码常量源**（逐个核过源文件）：

| 文件 | 源 |
| --- | --- |
| `CWE789_..._max_value_{ArrayList,HashMap,HashSet}_72b` | `data = Integer.MAX_VALUE` |
| `CWE400_..._max_value_for_loop_72b` / `..._sleep_max_value_72b` | `count = Integer.MAX_VALUE` |
| `CWE197_..._int_large_to_{byte,short}_72b` / `..._short_large_72b` | `data = Short.MAX_VALUE + 5` |

**两个口径必须分开报：**

* **按语料标签**：TP −8、FP −100。语料把 `bad*` 方法里的发现记成真阳性，而这 8 个方法的
  「缺陷」是**常量过大**（截断 / 资源耗尽确实会发生），但**没有攻击者输入**。
* **按污点语义**：去掉的是 108 条「攻击者可控」判据不成立的发现——100 条落在 `good*`（缓解路径），
  8 条落在 `bad*`（常量源）。污点规则的消息是「可能截断**攻击者可控**的位」，对
  `Integer.MAX_VALUE` 不成立。

### 6.3 相对第一步之前的净效果（提交+R45 → 提交+R45+R46+构造规则）

| 家族 | TP | FP |
| --- | --- | --- |
| CWE-789 v72 | 30 → **69**（+39） | 0 → 0 |
| CWE-400 v72 | 41 → **64**（+23） | 52 → 52（不动） |
| CWE-197 v72 | 21 → **51**（+30） | 0 → 0 |
| 合计 | **+92** | **±0** |

CWE-400 的 52 个误报是**既有**的，两侧相同，不属本轮。

---

## 7. 留账

* **同一尾缀缺口还有 `Hashtable` / `Properties`**（不以 `map` 结尾），以及 `Iterator` /
  `Enumeration` 的 owner 不在读侧家族里（yaml 侧有 `Iterator.next`）。本轮只补有语料证人的 Vector。
* **容量参数以外的构造函数**仍按「实参是否可证干净」判定；一个会**自己读外部输入**的构造函数
  （实参全是字面量）会被判成干净——与无参构造的既有处理一致，本轮没有改变这个前提。
* **`containerVars` 仍然是「每个变量的内容事实」而不是「容器表」**；本轮只在字面量赋值处不写条目，
  没有把「是不是容器」单独建模。
* **常量源的 8 个用例**在语料口径下记成漏报：那是 CWE-197/CWE-400 的**非污点**形状
  （常量过大），要报它需要一条不看污点的规则。
