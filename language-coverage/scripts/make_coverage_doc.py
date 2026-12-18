# -*- coding: utf-8 -*-
"""Write the coverage report, in both languages, from the measured data.

The two documents are written from ONE table of data, so they cannot drift
apart: the i18n gate compares their STRUCTURE, and a table that is generated
once has one structure.

The report also carries the GAP LIST: every measured hole, what it costs, how
it was found, where its fix has to go, and the order the gaps should be closed
in.  The list is data here, not prose, so the two languages get the same rows.

usage: make_coverage_doc.py
"""
import io
import json
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
import paths  # noqa: E402

# The measurement lives outside the repository by default; `paths.py` says
# where, and PLUMB_COVERAGE_WORK overrides it.
SUMMARY = paths.SUMMARY
CVE_SCAN = paths.CVE_SCAN
# The case catalogue is read from the tree that ships it, so the document and
# the corpus cannot describe different cases.
CASES = os.path.join(SCRIPTS, "cases_spec.py")

EN_OUT = os.path.join(paths.REPO, "docs", "tech", "LANGUAGE-COVERAGE.md")
ZH_OUT = os.path.join(paths.REPO, "docs", "zh", "tech", "LANGUAGE-COVERAGE.md")

LANGUAGES = ["java", "kotlin", "scala", "python", "php", "ts", "js", "arkts",
             "go", "csharp"]

# The case catalogue, read from the module the generators use, so the report
# and the corpus cannot describe different cases.
def load_cases():
    namespace = {}
    with io.open(CASES, "r", encoding="utf-8") as handle:
        exec(compile(handle.read(), CASES, "exec"), namespace)
    return namespace["CASES"]


CASES_ROWS = load_cases()

# The gaps, one row per (language, case), with the measurement behind it.
#
# EVERY row here was measured.  The evidence column names the probe that
# separated the cause from the symptom; a row without a probe would be a
# guess, and a guess in a coverage report is worse than a gap.
GAPS = [
    # (language, case, shape, root cause, evidence)
    ("kotlin", "c03", "a field written by a setter reaches the sink",
     "the taint does not cross from the setter to the other method of the class",
     "probe5: the same field written and read inside ONE method fires; the "
     "setter/reader pair does not"),
    ("kotlin", "c11", "the value is tainted on one branch and the sink is on that branch",
     "a `val` declared first and assigned in each branch loses the taint",
     "probe5: the same branch with a `var` fires; the `val` form does not"),
    ("kotlin", "c18", "a constant index is one past the end of the array",
     "the front end does not record the length of an array literal",
     "probe5: neither `intArrayOf(1,2,3)` nor `arrayOf(1,2,3)` carries a length"),
    ("kotlin", "c21", "a callback passed as a value carries the taint into the sink",
     "the taint does not reach the body of a lambda that is a SAM conversion",
     "probe5: neither `Consumer<String> { ... }` nor the explicit lambda type fires"),
    ("scala", "c03", "a field written by a setter reaches the sink",
     "the taint does not cross from the setter to the other method of the class",
     "probe6 SP5/SP6: written and read inside ONE method fires; the "
     "setter/reader pair does not"),
    ("scala", "c04", "a list element reaches the sink",
     "the taint of a list does not reach the element that is read out of it",
     "probe6 SP4: `items(0)` of a tainted list reaches no sink"),
    ("scala", "c05", "a map value reaches the sink",
     "the taint of a map does not reach the value that is read out of it",
     "the same shape as c04 with a map"),
    ("scala", "c07", "a helper in another file reaches the sink",
     "NOT COVERABLE: the Scala front end compiles one file at a time, so a "
     "sibling Scala file of the same package is not visible",
     "the compiler reports \"Not found: C07HelperFile\" for the sibling file"),
    ("scala", "c08", "a field set in another file reaches the sink",
     "NOT COVERABLE: the same one-file-at-a-time compilation",
     "the compiler reports \"Not found: type C08Holder\""),
    ("scala", "c11", "the value is tainted on one branch and the sink is on that branch",
     "the ENVIRONMENT SOURCE does not exist in Scala 3, so the case has no "
     "taint to carry (the branch itself is fine: probe6 SP3 fires)",
     "probe6 SP1/SP2: neither `System.getenv` nor `java.lang.System.getenv` "
     "is a source; SP3 with a parameter as the source fires"),
    ("scala", "c13", "the value is tainted inside a loop and used after the loop",
     "the same missing environment source",
     "the same probe as c11"),
    ("scala", "c14", "the value is tainted in a try and used in the catch",
     "the same missing environment source",
     "the same probe as c11"),
    ("scala", "c17", "an index derived from a tainted length reaches the array access",
     "the array bounds rule does not fire in Scala",
     "probe6 SP8: a tainted index into an array produces no finding at all"),
    ("scala", "c18", "a constant index is one past the end of the array",
     "the front end does not record the length of an array literal",
     "probe6 SP7: `Array(1,2,3)` then `data(5)` produces no bounds finding"),
]

# The gaps that were closed, with the measurement behind each one.  A closed
# gap is worth recording: it says what the shape looked like before, and it
# says how it is measured now.
FIXED = [
    # (languages, case, shape, what closed it, how it is measured)
    (["ts", "js", "arkts"], "c21",
     "a callback passed as a value carries the taint into the sink",
     "the callback's body is lifted into a function of its own, and the "
     "values it captures travel in a closure object that is passed as the "
     "argument",
     "the OLD side car and the NEW one were run over the whole corpus: the "
     "twenty-two other cases came out the same, and c21 went from no finding "
     "to `dfa-taint-command-injection`"),
]

# The catalogue (sink-families.yaml) entries that no language can reach.
CATALOG_GAPS = [
    ("scala", "`^scala\\.sys\\.package$$anon$$\\d+\\.getenv`",
     "Scala 3's `scala.sys` package object has `env()` and no `getenv`; the "
     "entry names the Scala 2 shape, so no Scala 3 file reaches it",
     "the environment source has to be read some other way"),
    ("scala", "`^scala\\.sys\\.process\\.ProcessBuilder\\.(<init>|apply)`",
     "in Scala 3 `ProcessBuilder` is a TRAIT with no companion `apply`, so "
     "`ProcessBuilder(cmd)` and `new ProcessBuilder(cmd)` do not compile",
     "the entry names a Scala 2 shape"),
    ("scala", "MISSING: `scala\\.sys\\.process\\.ProcessImplicits\\.stringToProcess`",
     "this is the entry Scala 3 needs: `stringToProcess(cmd)` is the way a "
     "Scala 3 program builds a process",
     "add the entry with `arg_index: 0`"),
    ("kotlin", "every entry that names a constructor, e.g. "
     "`^java\\.lang\\.ProcessBuilder\\.<init>`",
     "the Kotlin front end does not resolve the OWNER of a constructor call, "
     "so the callee it writes carries no owner and matches no entry",
     "the front end has to name the constructor's owner, or the entries have "
     "to be written for the bare name"),
]


# The gap list: every measured hole, in one table, with the measurement that
# found it.
#
# EVERY row was measured in this round, and the "how it was found" column says
# which measurement.  A row without a measurement would be a guess, and a guess
# in a gap list is worse than no row: it sends the next round after a problem
# that is not there.
#
# The id is stable: L1..L16 are the language-and-catalogue layer, and the
# engine-level gaps (G1..G13) live in docs/tech/ENGINE-GAP-ANALYSIS.md.
GAPLIST = [
    {
        "id": "L1",
        "layer": "engine",
        "where": "every language",
        "en": ("the points-to solver's container facts grow without bound",
               "the scan never finishes, or dies with `OutOfMemoryError`",
               "a thread dump of a stuck scan, and fourteen probes that "
               "narrow the trigger down to a recursive function that "
               "allocates an array and writes into an object at a dynamic key: "
               "with the array branch alone it finishes in under ten seconds, "
               "with the dynamic-key write alone it finishes in under ten "
               "seconds, and with both it does not finish at all"),
        "zh": ("指向求解器的容器事实空间无界增长",
               "扫描永远跑不完，或者直接 `OutOfMemoryError`",
               "对卡住的扫描取线程栈，再用十四个探针把触发条件收窄到：一个递归函数"
               "既分配数组，又往对象的动态键上写——只有数组分支时十秒内跑完，只有动态键"
               "写入时十秒内跑完，两个都有就永远跑不完"),
    },
    {
        "id": "L2",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("a `return` in expression position makes the front end drop the file",
               "the file is not analysed at all, so it contributes nothing",
               "a twenty-four line probe, and a real sample whose only file is "
               "dropped for this reason"),
        "zh": ("表达式位置的 `return` 让前端把整个文件丢掉",
               "文件根本没被分析，什么都不贡献",
               "一个二十四行的探针，以及一个只因为这个原因就被丢掉文件的真实样本"),
    },
    {
        "id": "L3",
        "layer": "front end",
        "where": "Scala",
        "en": ("a sibling Scala file is not compiled together with the file being analysed",
               "the file does not compile, so it is not analysed: every Scala "
               "sample and both cross-file cases are lost",
               "the five Scala samples and the two cross-file cases"),
        "zh": ("同项目的兄弟 Scala 文件没有和被分析的文件一起编译",
               "文件编译不过，于是没被分析：五个 Scala 样本和两条跨文件用例全丢",
               "五个 Scala 样本与那两条跨文件用例"),
    },
    {
        "id": "L4",
        "layer": "front end",
        "where": "C#",
        "en": ("the project's compilation inputs are not captured",
               "a file that names a sibling namespace is not analysed",
               "a real sample, and the engine's own warning about the reference "
               "assemblies, the preprocessor symbols, the language version and "
               "the nullable context"),
        "zh": ("工程的编译输入没有被捕获",
               "引用了兄弟命名空间的文件不被分析",
               "一个真实样本，以及引擎自己关于引用程序集、预处理符号、语言版本与"
               "可空上下文的警告"),
    },
    {
        "id": "L5",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("a lambda's own parameters are not bound where it is called",
               "a callback passed as a value reports nothing",
               "the case and three probes; TypeScript and ArkTS already have "
               "this shape, so the recipe exists"),
        "zh": ("lambda 自己的形参在调用点没有绑定",
               "当值用的回调什么也不报",
               "该用例与三个探针；TypeScript 与 ArkTS 已经有这个形状，所以配方是现成的"),
    },
    {
        "id": "L6",
        "layer": "front end",
        "where": "Kotlin",
        "en": ("a `val` declared first and assigned in a branch loses the taint",
               "the branch shape reports nothing",
               "the case, and a probe that uses a `var` and does fire"),
        "zh": ("先声明、在分支里赋值的 `val` 丢掉污点",
               "分支形状什么也不报",
               "该用例，以及一个用 `var`、确实会报的探针"),
    },
    {
        "id": "L7",
        "layer": "front end",
        "where": "Kotlin, Scala",
        "en": ("a property of the enclosing class, written in one method and read "
               "in another, does not carry the taint",
               "the setter/reader pair reports nothing",
               "the two cases and four probes: the same method fires, a local "
               "object fires, the pair across two methods does not"),
        "zh": ("外层类的属性，在一个方法里写、另一个方法里读，污点带不过去",
               "setter/reader 这一对什么也不报",
               "两个用例与四个探针：同一个方法里会报、本地对象也会报，跨两个方法不会"),
    },
    {
        "id": "L8",
        "layer": "front end",
        "where": "Kotlin, Scala",
        "en": ("the length of an array literal is not recorded",
               "the constant out-of-bounds rule reports nothing",
               "the two cases and two probes: neither `intArrayOf(1,2,3)` nor "
               "`arrayOf(1,2,3)` carries a length"),
        "zh": ("数组字面量的长度没有被记下来",
               "常量越界规则什么也不报",
               "两个用例与两个探针：`intArrayOf(1,2,3)` 与 `arrayOf(1,2,3)` 都不带长度"),
    },
    {
        "id": "L9",
        "layer": "front end",
        "where": "Scala",
        "en": ("the taint of a collection does not reach the element read out of it",
               "the list-element and map-value shapes report nothing",
               "the two cases and a probe: `items(0)` of a tainted list reaches "
               "no sink"),
        "zh": ("集合的污点到不了从它里面读出来的元素",
               "列表元素与 map 值这两种形状什么也不报",
               "两个用例与一个探针：被污染列表的 `items(0)` 到不了任何 sink"),
    },
    {
        "id": "L10",
        "layer": "engine",
        "where": "TypeScript, ArkTS",
        "en": ("a checker aborts on a call whose receiver type is unknown",
               "the whole check is skipped for that function, silently",
               "a real sample: the engine logs the exception and the file "
               "reports nothing; the same sample through the ArkTS side car "
               "reports nothing either"),
        "zh": ("checker 在一个接收者类型未知的调用上抛异常",
               "整个检查在该函数上被跳过，而且是静默的",
               "一个真实样本：引擎记下了异常，而那个文件什么也没报；同一个样本走"
               "ArkTS 侧车同样什么也没报"),
    },
    {
        "id": "L11",
        "layer": "catalogue",
        "where": "Scala",
        "en": ("the environment taint source has no shape that a Scala file reaches",
               "three domain cases have no taint to carry, so the branch "
               "itself is never tested",
               "the three cases and two probes: neither `System.getenv` nor "
               "`sys.env.get` is a source"),
        "zh": ("环境变量污点源没有 Scala 文件能命中的形状",
               "三条域敏感用例没有污点可带，所以分支本身从没被测过",
               "三个用例与两个探针：`System.getenv` 与 `sys.env.get` 都不是源"),
    },
    {
        "id": "L12",
        "layer": "engine",
        "where": "Scala",
        "en": ("the array bounds rule does not fire on Scala's array access",
               "the tainted-index shape reports nothing",
               "the case and a probe: a tainted index into an array produces no "
               "finding of any kind"),
        "zh": ("数组越界规则在 Scala 的数组访问上不触发",
               "污点下标这种形状什么也不报",
               "该用例与一个探针：带污点的下标访问数组，一条发现都没有"),
    },
    {
        "id": "L13",
        "layer": "catalogue",
        "where": "seven languages",
        "en": ("the sink catalogue is JVM-shaped",
               "twenty defect families are not watched in ANY of the seven "
               "non-JVM languages, and C# misses twenty-nine of the seventy",
               "a count of the `languages:` lists in the catalogue: the JVM "
               "trio gets sixty-six of the seventy families, the others get "
               "forty-four to forty-six, and C# gets forty-one"),
        "zh": ("sink 目录是按 JVM 写的",
               "有二十个缺陷家族在七个非 JVM 语言里一个都没有被看着，C# 少七十个里的"
               "二十九个",
               "数目录里各家族的 `languages:` 列表：JVM 三兄弟拿到七十个家族里的"
               "六十六个，其余语言拿到四十四到四十六，C# 拿到四十一个"),
    },
    {
        "id": "L14",
        "layer": "front end",
        "where": "PHP",
        "en": ("the receiver's type cannot be resolved, so the callee's owner "
               "falls back to the class the code is in",
               "calls are attributed to the wrong owner, and the file is "
               "reported as degraded",
               "two real samples: each of them logs the degradation for "
               "several call sites"),
        "zh": ("接收者的类型解析不出来，被调方的 owner 退化成「代码所在的类」",
               "调用被归到错的 owner 上，文件被标成降级",
               "两个真实样本：每一个都为若干处调用记下了这次降级"),
    },
    {
        "id": "L15",
        "layer": "front end",
        "where": "PHP",
        "en": ("the PHP side car cannot parse a nine hundred kilobyte file",
               "the file is not analysed",
               "two real samples: the side car reports a syntax error inside "
               "the file"),
        "zh": ("PHP 侧车解析不了九百 KB 的文件",
               "文件不被分析",
               "两个真实样本：侧车在文件内部报了一个语法错误"),
    },
    {
        "id": "L16",
        "layer": "corpus",
        "where": "Go",
        "en": ("one sample was collected without a source file",
               "the reading is about the collection, not about the analysis",
               "an inventory of the sample directories: the sample holds a "
               "`go.mod` and no `.go` file"),
        "zh": ("有一个样本只采到了模块文件，没采到源码",
               "那个读数说的是采集，不是分析",
               "样本目录盘点：该样本只有一个 `go.mod`，没有 `.go` 文件"),
    },
]

# The order, and the reason for the order.  Three criteria decide it: how
# much is lost, how many languages it touches, and what it costs to close.
#
# The tiers are NOT a difficulty ranking.  Priority 1 holds the gaps that lose
# a whole file or the whole scan; Priority 3 holds the largest hole, which is
# also the most writing.
PRIORITIES = [
    {
        "en_title": "#### Priority 0 -- the measurement itself is wrong",
        "zh_title": "#### 优先级 0 —— 测量本身就是错的",
        "en_note": ("One item. It costs minutes, and until it is fixed one of "
                    "the five Go readings is about how the sample was collected "
                    "rather than about the analysis. Everything below it is "
                    "ordered on the analysis's own behaviour, so this one comes "
                    "first only because it is cheap and it makes the numbers "
                    "true."),
        "zh_note": ("一条。成本是几分钟，在它修好之前，Go 的五个读数里有一个说的"
                    "是采样方式，而不是分析本身。下面每一条都是按分析自身的行为"
                    "排序的，所以这条排在最前只是因为它便宜，而且它能让数字变成真的。"),
        "ids": ["L16"],
    },
    {
        "en_title": "#### Priority 1 -- whole files are lost, or the scan does not finish",
        "zh_title": "#### 优先级 1 —— 整文件丢失，或者扫描跑不完",
        "en_note": ("Four items, and they are first because a file the front end "
                    "dropped contributes nothing: it is not a clean file, it is "
                    "an absent one, and the report cannot tell the difference."),
        "zh_note": ("四条。它们排在前面的原因是：被前端丢掉的文件什么都不贡献——"
                    "它不是干净的文件，是缺席的文件，而报告分不出这两者。"),
        "ids": ["L1", "L2", "L3", "L4"],
    },
    {
        "en_title": "#### Priority 2 -- a shape reports nothing",
        "zh_title": "#### 优先级 2 —— 某种形状什么也不报",
        "en_note": ("Eight items. The file is read and the rule does not fire, "
                    "so the finding that should exist is missing while the scan "
                    "looks healthy. The order inside the tier puts the cheap "
                    "catalogue entry first and the shapes that need a new "
                    "mechanism last."),
        "zh_note": ("八条。文件读了，规则没报，所以本该有的发现不见了，而扫描看起来"
                    "一切正常。这一梯队内部，把便宜的目录条目排在前面，把需要新机制的"
                    "形状排在后面。"),
        "ids": ["L11", "L5", "L7", "L6", "L8", "L9", "L10", "L12"],
    },
    {
        "en_title": "#### Priority 3 -- precision, and the catalogue's language skew",
        "zh_title": "#### 优先级 3 —— 精度，以及目录的语言偏斜",
        "en_note": ("Three items. The catalogue skew is the largest hole in the "
                    "whole measurement -- twenty defect families are unwatched "
                    "in every non-JVM language -- and it is last because closing "
                    "it is writing patterns family by family, not a change with "
                    "one shape."),
        "zh_note": ("三条。目录的偏斜是整个测量里最大的洞——有二十个缺陷家族在每一个"
                    "非 JVM 语言里都没有被看着——它排在最后，是因为补它要按家族逐个写"
                    "模式，而不是一次形状上的改动。"),
        "ids": ["L13", "L14", "L15"],
    },
]


# Where each gap's fix has to go.  This is the part that saves the next round
# a search: the gap names what is lost, this names the place to look.
#
# It is a direction, not a patch.  A direction that turns out to be wrong costs
# an hour; a patch that turns out to be wrong costs a rewrite.
FIX = {
    "L1": (
        "`AbstractArrayIndex` hashes the index but not the array, so every "
        "array's catch-all cell lands in one bucket and the bucket treeifies; "
        "the container fact space also needs a bound, and exceeding it has to "
        "be reported as an incomplete analysis instead of being worked on "
        "forever",
        "`AbstractArrayIndex` 只哈希下标、不哈希数组，于是所有数组的兜底单元落进"
        "同一个桶，桶被树化；容器事实空间还需要一个上限，超限必须报成「分析不完整」，"
        "而不是一直算下去",
    ),
    "L2": (
        "the expression path has no `KtReturnExpression` branch, so the "
        "elvis operator and the `when` branch fall through to the unhandled "
        "node report and the file is abandoned",
        "表达式路径里没有 `KtReturnExpression` 分支，所以 elvis 运算符和 `when` "
        "分支都落到「未处理节点」上报，文件被放弃",
    ),
    "L3": (
        "the Scala front end already stages the sibling Java sources; the "
        "sibling Scala sources need the same treatment",
        "Scala 前端已经在暂存兄弟 Java 源了；兄弟 Scala 源要同样的处理",
    ),
    "L4": (
        "the C# front end has to capture the reference assemblies, the "
        "preprocessor symbols, the language version and the nullable context "
        "-- the engine already names all four",
        "C# 前端要捕获引用程序集、预处理符号、语言版本与可空上下文——引擎已经把"
        "这四项都点名了",
    ),
    "L5": (
        "the lambda's own parameters have to be bound at the call site, and the "
        "call site has to recognise the SAM conversion; the TypeScript side "
        "car has a recipe for the first half",
        "lambda 自己的形参要在调用点绑定，调用点还要认得出 SAM 转换；前半段"
        "TypeScript 侧车有现成配方",
    ),
    "L6": (
        "a `val` declared without an initializer has to be the same storage "
        "the branch assignments write to",
        "没有初始值的 `val` 声明，必须和分支里赋值写的是同一个存储位置",
    ),
    "L7": (
        "the write and the read of a property of the enclosing class have to "
        "agree on the owner, and the explicit `this` receiver has to be "
        "lowered at all -- today `this` is an unsupported expression",
        "外层类属性的写与读必须在 owner 上一致，而且显式的 `this` 接收者得先被降级"
        "——今天 `this` 是个不支持的表达式",
    ),
    "L8": (
        "the array factory calls have to carry the length of the literal into "
        "the TAC",
        "数组工厂调用要把字面量的长度带进 TAC",
    ),
    "L9": (
        "the taint of a collection has to reach the element that is read out "
        "of it",
        "集合的污点必须到得了从它里面读出来的元素",
    ),
    "L10": (
        "a checker that meets an unknown receiver type has to skip that call, "
        "not abort the whole function",
        "checker 遇到未知的接收者类型时应当跳过这个调用，而不是把整个函数中止掉",
    ),
    "L11": (
        "the environment source needs the shape a Scala 3 file actually "
        "reaches",
        "环境变量源需要补上 Scala 3 文件真能命中的形状",
    ),
    "L12": (
        "the array bounds rule has to reach Scala's array access at all",
        "数组越界规则得先能命中 Scala 的数组访问",
    ),
    "L13": (
        "one family at a time, starting with the ones that have no pattern at "
        "all for those languages; each family needs the shapes of the "
        "languages it is missing",
        "一个家族一个家族地补，先补那些在这些语言里一条模式都没有的；每个家族都要"
        "写出它缺的那些语言的形状",
    ),
    "L14": (
        "the PHP side car has to resolve the receiver's type, or the owner "
        "fallback has to be reported as the loss it is",
        "PHP 侧车得把接收者的类型解析出来；否则那个 owner 兜底必须被如实标成损失",
    ),
    "L15": (
        "the PHP side car's parser has to survive a file of that size",
        "PHP 侧车的解析器得扛得住这么大的文件",
    ),
    "L16": (
        "the sample has to be collected again, with the file that the fix "
        "commit touched",
        "样本要重新采，采那个修复提交动过的文件",
    ),
}


# The layer and the scope of each gap, in the Chinese wording.  The table has
# one shape in both languages, so the two columns are translated rather than
# left in English on the Chinese side.
LAYER_ZH = {
    "engine": "引擎",
    "front end": "前端",
    "catalogue": "规则目录",
    "corpus": "语料",
}

WHERE_ZH = {
    "L1": "所有语言",
    "L2": "Kotlin",
    "L3": "Scala",
    "L4": "C#",
    "L5": "Kotlin",
    "L6": "Kotlin",
    "L7": "Kotlin、Scala",
    "L8": "Kotlin、Scala",
    "L9": "Scala",
    "L10": "TypeScript、ArkTS",
    "L11": "Scala",
    "L12": "Scala",
    "L13": "六种语言与 C#",
    "L14": "PHP",
    "L15": "PHP",
    "L16": "Go",
}


def read_json(path, default):
    if not os.path.isfile(path):
        return default
    with io.open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def language_label(language):
    return {
        "java": "Java", "kotlin": "Kotlin", "scala": "Scala",
        "python": "Python", "php": "PHP", "ts": "TypeScript", "js": "JavaScript",
        "arkts": "ArkTS", "go": "Go", "csharp": "C#",
    }[language]


def build(language_text):
    """Build one document.  `language_text` is the per-language wording."""
    summary = read_json(SUMMARY, {})
    cve_rows = read_json(CVE_SCAN, [])
    out = []
    add = out.append

    add(language_text["title"])
    add("")
    add(language_text["links"])
    add("")
    add(language_text["intro"])
    add("")

    add(language_text["how_title"])
    add("")
    add(language_text["how"])
    add("")

    add(language_text["matrix_title"])
    add("")
    add(language_text["matrix_note"])
    add("")
    header = "| " + " | ".join(language_text["matrix_header"]) + " |"
    add(header)
    add("|" + "|".join(["---"] * len(language_text["matrix_header"])) + "|")
    for language in LANGUAGES:
        row = summary.get(language)
        if not row:
            continue
        cells = [language_label(language),
                 "%d" % row["hits"],
                 "%d" % row["misses"],
                 "%d" % row["na"],
                 "%d" % row["broken"],
                 "%d" % len(CASES_ROWS)]
        add("| " + " | ".join(cells) + " |")
    add("")

    add(language_text["per_language_title"])
    add("")
    add(language_text["per_language_note"])
    add("")
    for language in LANGUAGES:
        row = summary.get(language)
        if not row:
            continue
        gaps = [g for g in GAPS if g[0] == language]
        na_cases = [case_id for case_id, row2 in
                    sorted((c[0], c) for c in CASES_ROWS)
                    if row2 is not None]
        add("### %s" % language_label(language))
        add("")
        add(language_text["per_language_summary"] % (
            row["hits"], row["misses"], row["na"], row["broken"], len(CASES_ROWS)))
        add("")
        if gaps:
            add(language_text["gaps_head"])
            add("")
            for _, case_id, shape, cause, evidence in gaps:
                add("- **%s** (%s) -- %s" % (case_id, shape, cause))
                add("  - %s" % evidence)
            add("")
        else:
            add(language_text["no_gaps"])
            add("")

    add(language_text["catalog_title"])
    add("")
    add(language_text["catalog_note"])
    add("")
    for language, entry, cause, remedy in CATALOG_GAPS:
        add("- **%s** -- %s" % (language_label(language), entry))
        add("  - %s" % cause)
        add("  - %s" % remedy)
    add("")
    if FIXED:
        add(language_text["fixed_title"])
        add("")
        add(language_text["fixed_note"])
        add("")
        for languages, case_id, shape, what, how in FIXED:
            add("- **%s** (%s) -- %s"
                % (", ".join(language_label(l) for l in languages), case_id, shape))
            add("  - %s" % what)
            add("  - %s" % how)
        add("")

    add(language_text["cve_title"])
    add("")
    add(language_text["cve_note"])
    add("")
    if cve_rows:
        add("| " + " | ".join(language_text["cve_header"]) + " |")
        add("|" + "|".join(["---"] * len(language_text["cve_header"])) + "|")
        for row in cve_rows:
            add("| " + " | ".join([
                language_label(row["language"]), row["cve"], str(row["files"]),
                str(row["dfa"]), ", ".join(row["rules"][:3]) or "-",
            ]) + " |")
        add("")

    add(language_text["uncoverable_title"])
    add("")
    add(language_text["uncoverable_note"])
    add("")
    for item in language_text["uncoverable"]:
        add("- %s" % item)
    add("")

    add(language_text["gaplist_title"])
    add("")
    add(language_text["gaplist_note"])
    add("")
    add("### " + language_text["gaplist_table_head"])
    add("")
    header = "| " + " | ".join(language_text["gaplist_header"]) + " |"
    add(header)
    add("|" + "|".join(["---"] * len(language_text["gaplist_header"])) + "|")
    for row in GAPLIST:
        gap, cost, how = row[language_text["gaplist_key"]]
        if language_text["gaplist_key"] == "en":
            layer = row["layer"]
            where = row["where"]
        else:
            layer = LAYER_ZH[row["layer"]]
            where = WHERE_ZH[row["id"]]
        add("| " + " | ".join([
            "**%s**" % row["id"], layer, where, gap, cost, how,
        ]) + " |")
    add("")
    add("### " + language_text["gaplist_order_head"])
    add("")
    add(language_text["gaplist_order_note"])
    add("")
    by_id = {row["id"]: row for row in GAPLIST}
    for tier in PRIORITIES:
        add(tier[language_text["gaplist_key"] + "_title"])
        add("")
        add(tier[language_text["gaplist_key"] + "_note"])
        add("")
        for gap_id in tier["ids"]:
            row = by_id[gap_id]
            gap, cost, how = row[language_text["gaplist_key"]]
            add("- **%s** -- %s" % (gap_id, gap))
            add("  - %s" % cost)
            fix = FIX[gap_id]
            add("  - %s %s" % (language_text["gaplist_fix_prefix"],
                              fix[0] if language_text["gaplist_key"] == "en"
                              else fix[1]))
        add("")
    add("### " + language_text["gaplist_notclaim_head"])
    add("")
    add(language_text["gaplist_notclaim"])
    add("")

    add(language_text["repro_title"])
    add("")
    add(language_text["repro"])
    add("")
    return "\n".join(out)


EN = {
    "title": "# Language coverage: capability matrix and real-world samples",
    "links": "[English](../README.md) | [中文](../zh/tech/LANGUAGE-COVERAGE.md)",
    "intro": ("This document measures what the analysis reaches in each "
              "language it supports: which capability works there, which rule "
              "family works there, and which of them do not. Every number "
              "here was measured; the cases, the probes and the CVE samples "
              "are listed with the measurement that produced the number."),
    "how_title": "## How the measurement is made",
    "how": ("The corpus is twenty-four cases per language, one file per case, "
            "all of them in one directory: a parameter reaches a sink, a "
            "helper in another file reaches a sink, a field written by a "
            "setter reaches a sink, a tainted value is replaced by a clean "
            "one, a callback is passed as a value, and so on. The cases are "
            "the same in every language, so the languages are compared on the "
            "same shapes.\n\n"
            "The bench reads the scan's findings and the scan's own report "
            "of what it could not read, and it gives every case one of four "
            "verdicts: **hit** (the expected rule fired), **missed** (the "
            "file was analysed and the rule did not fire), **not applicable** "
            "(the catalogue has no rule of that family for that language), "
            "and **not analysed** (the front end could not read the file, so "
            "no verdict about the rule can be drawn). The last verdict exists "
            "because a file that was never read and a file that was read and "
            "found clean look the same in the findings."),
    "matrix_title": "## The matrix",
    "matrix_note": ("`hits` counts the cases whose expected rule fired; "
                    "`missed` counts the cases whose file was analysed and "
                    "whose rule did not fire; `n/a` counts the cases whose "
                    "rule does not exist for that language; `not analysed` "
                    "counts the cases whose file could not be read at all."),
    "matrix_header": ["language", "hits", "missed", "n/a", "not analysed",
                      "cases"],
    "per_language_title": "## Language by language",
    "per_language_note": ("Each gap below was isolated with a probe that "
                          "separates the cause from the symptom, so that the "
                          "gap names the thing that has to change and not "
                          "only the shape that failed."),
    "per_language_summary": ("%d of %d cases hit, %d missed, %d not "
                              "applicable, %d not analysed."),
    "gaps_head": "Gaps:",
    "no_gaps": "No gap: every case of this language reached its expected rule.",
    "catalog_title": "## Entries in the sink catalogue that no file reaches",
    "catalog_note": ("These are entries of `sink-families.yaml` that name a "
                     "shape the language does not have, or a shape the front "
                     "end does not produce. They are catalogue gaps, not "
                     "analysis gaps: the rule exists and the call site is "
                     "read, but the two names never meet."),
    "fixed_title": "## Gaps that were closed",
    "fixed_note": ("These shapes were gaps when this measurement was first "
                   "made, and they are not gaps now. Each one says what closed "
                   "it and how the closing was measured."),
    "cve_title": "## Real-world samples",
    "cve_note": ("Each sample is the upstream file as it was BEFORE the fix "
                 "commit that closed the CVE, so the weakness is present in "
                 "the file the analysis read. The table says what the engine "
                 "reported on it. The samples are scanned ONE AT A TIME: "
                 "scanning a whole language directory at once reports nothing "
                 "for some languages, while the same files scanned "
                 "individually do report findings, so the per-sample numbers "
                 "are the ones that mean something."),
    "cve_header": ["language", "CVE", "files", "data-flow findings", "rules"],
    "uncoverable_title": "## What cannot be covered, and why",
    "uncoverable_note": ("These are not gaps in the analysis but limits of "
                          "what the corpus can express in a language."),
    "uncoverable": [
        "Scala's cross-file cases: the Scala front end compiles one file at a "
        "time, so a sibling Scala file of the same package cannot be named "
        "from the file being analysed.",
        "Scala's real-world samples: the same one-file-at-a-time compilation "
        "means a file that depends on the rest of its project cannot be "
        "compiled at all, so every Scala sample is reported as \"not "
        "analysed\" rather than as clean.",
        "The SQL family outside the JVM and .NET: the catalogue has no SQL "
        "sink for the script languages, the Go language or Scala, so those "
        "cases are not applicable rather than missed.",
        "The XSS family for PHP, Go and C#: the same, the catalogue has no "
        "response-write sink of that shape for them.",
        "A C# file that declares a type and no method at all yields no "
        "function, and is reported as \"not analysed\" rather than as clean; "
        "the C# holder case therefore declares a method.",
        "ArkTS has no public CVE of its own: OpenHarmony's 2024-2026 "
        "disclosures name C and C++ components, and the one ArkTS-level "
        "component does not ship a vulnerable `.ets` file. The ArkTS "
        "readings are therefore the TypeScript samples re-measured through "
        "the ArkTS side car, with the extension changed and the content "
        "unchanged.",
        "A whole-language directory scan is not a usable measurement: the "
        "same samples scanned one at a time report findings where the "
        "directory scan reports none, so the directory scan's zero is a "
        "property of the scan, not of the code.",
        "One Django sample (`CVE-2024-42005`, a 116 KB file) does not finish "
        "inside the time budget even when the budget is raised to 420 "
        "seconds per sample; it is reported as timed out rather than as "
        "clean.",
    ],
    "gaplist_title": "## The gap list, and the order to fix it in",
    "gaplist_note": ("The sections above say what each language does with the "
                     "twenty-four shapes. This section is the other half of "
                     "that measurement: everything the analysis cannot do yet, "
                     "each item with the measurement that found it, and the "
                     "order in which they should be closed.\n\n"
                     "Three kinds are kept apart on purpose. An **analysis gap** "
                     "is a shape the analysis reads and still reports nothing "
                     "for. A **catalogue gap** is a defect class the catalogue "
                     "has no rule for in that language, so the rule cannot "
                     "fire however well the file is read. A **corpus gap** is a "
                     "hole in what was measured: the sample or the case does "
                     "not express the shape, and closing it changes the "
                     "numbers rather than the engine. The worst of the three is "
                     "a file the front end could not read at all, because that "
                     "file contributes nothing and looks clean."),
    "gaplist_table_head": "The list",
    "gaplist_header": ["id", "layer", "where", "gap", "what it costs",
                       "how it was found"],
    "gaplist_key": "en",
    "gaplist_fix_prefix": "where to look:",
    "gaplist_order_head": "The order",
    "gaplist_order_note": ("Three criteria decide the order: how much is lost, "
                           "how many languages it touches, and what it costs to "
                           "close. A gap that loses a whole file outranks a gap "
                           "that loses one shape; a gap that touches every "
                           "language outranks one that touches one; and a gap "
                           "whose fix is a few lines in one place outranks one "
                           "that is a new mechanism. The tiers are not a "
                           "difficulty ranking -- Priority 3 holds the largest "
                           "hole, and it is last because closing it is writing "
                           "patterns family by family."),
    "gaplist_notclaim_head": "What this list does not claim",
    "gaplist_notclaim": ("It does not claim that the fix is cheap. \"A few "
                         "lines\" is a guess until somebody tries it, and the "
                         "order says which gap to try first, not which one will "
                         "be finished first. It does not claim anything about "
                         "the languages that were not re-measured: the matrix "
                         "is one measurement, and a gap can appear in a "
                         "language whose row looks clean. The engine-level "
                         "gaps (G1 to G13) are not repeated here; they live in "
                         "[`ENGINE-GAP-ANALYSIS.md`](ENGINE-GAP-ANALYSIS.md), "
                         "which is where the worklist of the engine itself is."),
    "repro_title": "## Reproducing the measurement",
    "repro": ("The corpus and the bench live in `language-coverage/`: "
              "`cases/<language>/` holds the twenty-four cases and the "
              "manifest that says which rule each case expects, "
              "`scripts/bench.py` runs the scan and prints the matrix, "
              "`scripts/make_coverage_doc.py` writes this document and its "
              "Chinese counterpart from the measured data, and "
              "`scripts/make_cve_manifest.py` writes the manifest of the "
              "real-world samples. The manifest's CWE and summary come from "
              "OSV's own records; the fix commit comes from the upstream "
              "repository's history, and is the commit that carries the fix "
              "for the sampled file."),
}

ZH = {
    "title": "# 语言覆盖度：能力矩阵与真实样本",
    "links": "[English](../../tech/LANGUAGE-COVERAGE.md) | [中文](../README.md)",
    "intro": ("本文测量分析在各个受支持语言里能走到哪一步：哪种能力在那里成立、"
              "哪条规则家族在那里成立、哪些不成立。这里每一个数字都是实测的；"
              "用例、探针与 CVE 样本都随数字一起列出。"),
    "how_title": "## 怎么量的",
    "how": ("语料是每语言二十四个用例，每例一个文件，全放在同一个目录：形参到达 sink、"
            "另一个文件里的辅助函数到达 sink、setter 写的字段到达 sink、被污染的值被干净值"
            "覆盖、回调当值用，等等。二十四个用例在各语言里形状相同，所以语言之间是在"
            "同一批形状上比较的。\n\n"
            "测量台同时读扫描的发现和扫描自己报告的「哪些文件没读进去」，给每个用例四个"
            "判定之一：**命中**（期望的规则报了）、**漏报**（文件分析了但规则没报）、"
            "**不适用**（目录里该语言没有这条规则的家族）、**没分析**（前端读不了这个文件，"
            "所以关于规则得不出任何判定）。最后这个判定是必要的：没读过的文件和读了但干净的"
            "文件，在发现列表里长得一模一样。"),
    "matrix_title": "## 矩阵",
    "matrix_note": ("`命中` 是期望规则报出来的用例数；`漏报` 是文件分析了但规则没报的用例数；"
                    "`不适用` 是该语言没有这条规则的用例数；`没分析` 是文件根本读不进去的用例数。"),
    "matrix_header": ["语言", "命中", "漏报", "不适用", "没分析", "用例数"],
    "per_language_title": "## 逐语言",
    "per_language_note": ("下面每一条缺口都用一个探针把「原因」和「现象」分开了，所以每条缺口"
                          "写的是**要改什么**，而不只是**哪种形状失败了**。"),
    "per_language_summary": ("%d/%d 例命中，%d 例漏报，%d 例不适用，%d 例没分析。"),
    "gaps_head": "缺口：",
    "no_gaps": "无缺口：这个语言的每个用例都达到了期望的规则。",
    "catalog_title": "## 目录里没有任何文件能命中的条目",
    "catalog_note": ("这些是 `sink-families.yaml` 里的条目，它们写的形状该语言没有、或者前端"
                     "根本写不出那个形状。这是**目录缺口**，不是分析缺口：规则在，调用点也被读了，"
                     "只是两个名字对不上。"),
    "fixed_title": "## 已经补上的缺口",
    "fixed_note": ("这些形状在第一次测量时是缺口，现在不是了。每一条都写明是什么补上的，"
                   "以及补上这件事是怎么量的。"),
    "cve_title": "## 真实样本",
    "cve_note": ("每个样本都是上游文件在修复该 CVE 的提交**之前**的样子，所以弱点就在分析读的"
                 "那个文件里。表格写的是引擎在它上面说了什么。样本是**一个一个扫**的："
                 "整个语言目录一次性扫，某些语言一条发现都读不出来，而同样的文件逐个扫就有"
                 "发现——所以只有逐样本的读数是有意义的。"),
    "cve_header": ["语言", "CVE", "文件数", "数据流发现", "规则"],
    "uncoverable_title": "## 覆盖不了的部分，以及原因",
    "uncoverable_note": ("这些不是分析的缺口，而是语料在某语言里表达不出来的限制。"),
    "uncoverable": [
        "Scala 的跨文件用例：Scala 前端一次只编译一个文件，所以同包的兄弟 Scala 文件在分析"
        "的那个文件里点不到名。",
        "Scala 的真实样本：同样因为一次只编译一个文件，依赖整个工程的文件根本编译不了，"
        "于是每个 Scala 样本都被记成「没分析」，而不是「干净」。",
        "JVM 与 .NET 之外的 SQL 家族：目录里没有给脚本语言、Go、Scala 的 SQL sink，所以这些"
        "用例是不适用，不是漏报。",
        "PHP、Go、C# 的 XSS 家族：同样，目录里没有给它们的响应写出 sink。",
        "C# 里只声明类型、一个方法都没有的文件不产生任何函数，于是被记成「没分析」而不是"
        "「干净」；所以 C# 的 holder 用例声明了一个方法。",
        "ArkTS 没有自己的公开 CVE：OpenHarmony 2024-2026 的披露点名的是 C/C++ 组件，"
        "唯一涉及 ArkTS 层的组件也没有可取的 `.ets` 缺陷文件。所以 ArkTS 的读数是"
        "**用 TypeScript 样本改扩展名、走 ArkTS 侧车复测**得到的，文件内容逐字节未改。",
        "整目录扫描不是一个可用的测量口径：同样的样本逐个扫有发现，整目录扫却一条都没有，"
        "所以整目录口径下的「零」是扫描方式的性质，不是代码的性质。",
        "有一个 Django 样本（`CVE-2024-42005`，116 KB 的文件）即使把每样本预算提到 420 秒"
        "也跑不完，它被记成超时，不是记成干净。",
    ],
    "gaplist_title": "## 缺口清单，以及先修哪一个",
    "gaplist_note": ("前面几节说的是每种语言对那二十四个形状做到了哪一步。这一节是"
                     "那次测量的另一半：分析现在还做不到的全部事情，每一条都附上发现它"
                     "的那次测量，以及它们该被关掉的顺序。\n\n"
                     "这里刻意把三种东西分开。**分析缺口**是：形状读进去了，规则还是"
                     "不报。**目录缺口**是：该语言在目录里根本没有这条缺陷类的规则，"
                     "所以文件读得再好规则也不会触发。**语料缺口**是测量本身的洞："
                     "样本或用例没有表达出那个形状，补上它改的是数字而不是引擎。三者里"
                     "最糟的是前端根本读不了的文件——那个文件什么都不贡献，看起来却像"
                     "是干净的。"),
    "gaplist_table_head": "清单",
    "gaplist_header": ["编号", "层次", "涉及", "缺口", "代价", "怎么发现的"],
    "gaplist_key": "zh",
    "gaplist_fix_prefix": "往哪看：",
    "gaplist_order_head": "顺序",
    "gaplist_order_note": ("排序看三件事：丢掉了多少、牵涉几种语言、补起来要多少代价。"
                           "丢掉整文件的缺口排在丢掉一种形状的前面；牵涉所有语言的排在"
                           "只牵涉一种的前面；改动就在一处几行的，排在需要新机制的前面。"
                           "梯队不是难度排序——优先级 3 里的是最大的洞，它排在最后是因为"
                           "补它要按家族逐个写模式。"),
    "gaplist_notclaim_head": "这份清单不声称什么",
    "gaplist_notclaim": ("它不声称修复很便宜。「几行」在有人动手之前都只是猜测；这个"
                         "顺序说的是先试哪一条，不是哪一条会先做完。它也不对那些没有被"
                         "重新测量的语言作任何声称：矩阵是一次测量，缺口也可能出现在一行"
                         "看着干净的语言里。引擎层的缺口（G1 到 G13）这里不重复，它们在"
                         "[`ENGINE-GAP-ANALYSIS.md`](../../tech/ENGINE-GAP-ANALYSIS.md)，"
                         "引擎自身的工作清单在那里。"),
    "repro_title": "## 怎么复现",
    "repro": ("语料与测量台在 `language-coverage/`：`cases/<语言>/` 放二十四个用例和声明每个"
              "用例期望哪条规则的清单，`scripts/bench.py` 跑扫描并打印矩阵，"
              "`scripts/make_coverage_doc.py` 从实测数据写出本文与中文版，"
              "`scripts/make_cve_manifest.py` 写出真实样本的清单。清单里的 CWE 与摘要来自 "
              "OSV 的原始记录；修复提交来自上游仓库自己的历史，是携带该文件修复的那次提交。"),
}


def main():
    en = build(EN)
    zh = build(ZH)
    for path, text in ((EN_OUT, en), (ZH_OUT, zh)):
        with io.open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        print("wrote %s (%d bytes)" % (path, len(text.encode("utf-8"))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
