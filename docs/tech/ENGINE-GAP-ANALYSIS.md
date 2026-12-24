# Engine Gap Analysis: What We Still Lack, and the Worklist

[English](../README.md) | [中文](../zh/tech/ENGINE-GAP-ANALYSIS.md)

> Status: measured audit of the engine as it stands
> Scope: the data-flow engine's **precision and completeness** — not the rule catalogue's breadth
> Method: every claim below is a **measured** property of this repository, cited to `file:line`.

---

## 0. Conclusion First

**The rule catalogue is not the bottleneck. The engine's precision is.**

Two measurements settle this:

| Measurement | Value | Meaning |
|---|---|---|
| Sink families in the runtime catalogue | 67 | 56 sink families + 11 source families |
| Pattern entries | 4 110 | with 3 587 explicit argument-position declarations |
| Taint rules bound by shipped checkers | 73 | each binding a family and a CWE |
| **Precision features declared in configuration but never consumed** | **6** | see §1 |

The last row is the finding that matters. The engine **declares** path sensitivity, k-CFA context
depth, summary-cache bounds and reverse-walk depth in its configuration, and **no analysis code
reads any of them**. A user who sets `path_sensitivity: full` and reads the comment describing
three precision tiers is describing an engine that does not have them.

That is worse than a missing feature. A missing feature is a known boundary; a declared-but-inert
knob is a false promise, and it is the kind of gap that survives for years because nothing fails
when it is wrong.

**The worklist below is ordered by "how much precision per unit of work".** Items 1–4 are
deliberately cheap; item 5 is the expensive one and is broken into stages.

---

## 1. The inert configuration: declared but never consumed

Each row was verified by grepping every `src/main` consumer in the repository. "Consumers" means
a call site that reaches analysis behaviour, not a field that is stored and read back.

| # | Declared at | Claimed meaning | Actual consumers | Status |
|---|---|---|---|---|
| 1 | `plumb-dfa/src/main/resources/tuning.yaml:28` | `full` / `windowed` / `none` path condition | **0** | **inert** |
| 2 | `plumb-dfa/src/main/resources/tuning.yaml:14` | k-CFA depth (0/1/2/3) | **0** | **inert** |
| 3 | `plumb-dfa/src/main/resources/tuning.yaml:16` | summary cache size | **0** | **inert** |
| 4 | `plumb-dfa/src/main/resources/tuning.yaml:17` | reverse-walk depth | **0** | **inert** — the class it names does not exist |
| 5 | `plumb-dfa/src/main/resources/checkers.yaml` (per checker) | per-checker context depth | **0** | **inert** |
| 6 | `plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/taint/TaintedCheckerBase.java:4123` | path condition for a sink | declaration + 2 call sites, **0 overrides** | **never fed** |

Row 6 is the sharpest one. The hook is complete and correct: `composePathCondition`
(`TaintedCheckerBase.java:607`) merges the local predicate with callee-supplied fragments, the
bridge is consulted at `TaintedCheckerBase.java:3973`, and an `UNSAT` verdict suppresses the
finding. **The entire machinery is present and the input is always `null`.**

Consequence: the solver is reachable for exactly **one** family of checkers — the boundary
checkers, which build their own conjunction (`checkers/boundary/BoundaryConstraintChecker.java:1344`).
The 55 taint rules, which are where the false positives actually live, **never consult the
solver at all**.

### 1.1 Two more dead structures in the same shape

Both of these were dead structures at the time this section was written, and both are now wired
(§2.3 for the points-to operation, §2.4 for the access-path store). They are kept here because the
shape they had is the point: **a declared capability with no producer reads exactly like a working
one.**

- `plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/taint/AccessPathTaintStore.java` — a path-keyed taint
  store for `TacAccessPath` (`plumb-tac/src/main/java/io/github/maijunsec/plumb/tac/ir/TacAccessPath.java`).
  It had **zero consumers outside its own file**, and the chain was broken at **both** ends: a
  whole-tree count of `TacAccessPath` outside its own definition found only this store and the
  IR's own test — **no engine code constructed a path at all**. So it was not a store waiting for
  a reader; it was a store and a vocabulary waiting for a **producer**. §2.4 adds both.
- `plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/summary/Operation.java:383` —
  `PointsToPropagate(allocSites)`. **Zero producers, zero consumers.** The points-to solver
  computes heap objects, and the heap model never reaches the taint lattice. §2.3 connects it.

### 1.2 The honest boundary of the current analysis

Stated plainly, so nothing downstream has to guess:

- The analysis is **flow-sensitive** — instructions are visited in BB-RPO order, forward inside a
  block (`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/engine/DfaEngine.java:94`).
- The analysis is **not path-sensitive** — there is no CFG join and no lattice meet. One forward
  pass per function (`DfaEngine.java:1739-1744`), a flat fact map, no re-iteration.
- The analysis is **call-string context-sensitive at the call site, and context-free inside the
  callee** — the callee's own facts are computed once and keyed by plain signature
  (`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/summary/FunctionSummaryCache.java:77`); the caller's side
  projects those facts through the call site's parameter binding, keyed by
  `SummaryKey(signature, callString)` (`FunctionSummaryCache.java:90`). The call string is the
  caller's signature and the instruction's index inside the caller, so two call sites of one callee
  no longer share one answer — see [§2.2a](#22a-g8-the-summary-is-only-true-relative-to-the-call-site).
- The analysis is **object-sensitive for FIELD taint, and not for scalar taint** — a field's taint is
  recorded under the receiving object's allocation identity (`AccessPathTaintStore`,
  `TaintedCheckerBase.java:3166`), so a field written on one instance is not read back on another.
  Scalar taint is still attached to a `TacVar`, never to an allocation site, and the points-to
  solver's results reach the taint lattice only through the two chains in §2.3 and §2.4 — never as
  a direct sharpening of a scalar.

---

## 2. The optimisation worklist

Every item states the **acceptance test** that closes it. An item is only closed when a test
fails before the change and passes after.

### Tier 1 — cheap, and they remove false promises

| ID | Work | Acceptance | Status |
|---|---|---|---|
| **G1** | Make `path_sensitivity` mean something: it gates the source-to-sink reachability check. `none` disables it, `full` enables it. | A test with `path_sensitivity: none` reports a finding that `full` suppresses. | **done** |
| **G2** | Enforce `summary_cache_size`: the cache refuses a summary beyond the bound and says so, instead of growing without limit. | A test that fills the cache past the bound observes the refusal and its count. | **done** |
| **G3** | Enforce `context_depth`: zero switches the cross-function summary folding off, so the analysis stays inside one function. | A test observes a cross-function flow reported at depth 1 and absent at depth 0. | **done** |
| **G4** | Stop claiming a `reverse_walk_max_depth` that nothing reads. | The configuration file no longer names a class that does not exist. | **done** |
| **G5** | Report the summary cache's hit/miss ratio and the refusal count in the analysis summary. | The report contains the number. | **done** |

G1–G4 are not features. They are the removal of a lie. **They are listed first because a tool
that says "path sensitivity: full" and then behaves as "none" will lose a user's trust in every
other number it prints.**

G3 is deliberately narrower than the name suggests, and the configuration file says so. The
engine's summary is itself a fold -- a function's summary holds the facts its own callees
contributed -- so a chain of calls accumulates into one summary and the depth of the chain is
not separately bounded. The setting therefore distinguishes "no cross-function analysis" from
"there is cross-function analysis". It does not yet distinguish a k-CFA depth, which is G8.

### G5 is a counter nobody read

The cache's `hits()` / `misses()` counters have existed since the cache was written, and the
cache's own javadoc said "the post-run log reads these via `hits()` / `misses()`". No call
site existed. The counters were maintained, correct, and invisible -- so a reader of the log
could not tell whether the cross-function analysis was earning its cost.

The run log now carries the ratio:

```
Summary cache: 3 hits, 18 misses (14% hit rate), 8 entries, capacity 1000
```

The ratio is LOGGED rather than RECORDED as a budget exhaustion, because a low hit rate is
not an error -- it is the cost of the analysis. A run that never consulted the cache says
`Summary cache: not used (0 lookups)` rather than printing a `0/0` ratio.

### Tier 2 — the precision the rules actually need

| ID | Work | Acceptance | Status |
|---|---|---|---|
| **G6** | Make the reachability check reachable for every rule: collect the function's guard facts once, and decide unreachability from them. | A source whose guards contradict each other does not reach the sink; the same code without the contradiction still reports. | **done, differently** |
| **G7** | Feed the solver a **path condition composed of the guards along the actual path**, not a per-sink predicate. | A finding is suppressed only when the conjunction of the path's guards is `UNSAT`. | **done** |
| **G8** | Make the summary cache **call-string aware** when the call-graph strategy is `1cfa` or `2cfa`, so the k-CFA depth knob becomes real. | Two call sites of one callee with different arguments produce different summaries. | **done, differently** |
| **G9** | Wire the points-to solver into the taint lattice, so `Operation.PointsToPropagate` has a producer and a consumer. | Taint on two distinct instances of one class no longer merges. | **done** |
| **G10** | Give the access-path store a producer and a consumer, so a field's taint belongs to an OBJECT rather than to a variable name. | A field written on one object is not read back on another. | **done** |

### 2.1 G6 was implemented differently, and the reason is worth keeping

The plan was: give the taint base class a guard tracker, implement `pathConditionForSink` in the
base class, and let the solver decide whether the path is reachable. The mechanism is now in
place and it works -- but **the decision is made arithmetically, not by the solver**, and that
is not a stylistic choice.

**Both solver bridges answer SAT for a variable they cannot bind.** That is their designed
behaviour: the bridges are false-positive filters, and "the path might be reachable" is the
conservative answer. A question about whether some value satisfies two contradictory bounds is
not that question -- it is a question about arithmetic, and arithmetic answers it exactly.
So the contradiction is decided where the answer is exact, and the solver is left for the
predicates it can actually evaluate.

The consequences worth knowing:

- The check works **without** the solver, so it does not depend on the native library being
  present. A run on a machine where Z3 could not load still filters the contradictions.
- The filter is **narrow on purpose**. Only the SOURCE variable's guards are consulted, because
  a guard on another variable says nothing about whether this source reaches the sink, and two
  guards recorded at different points in the function are not both in force at the sink. Both
  restrictions exist so the check cannot suppress a finding that is real.
- The guard facts are collected **once per function** by the engine, not once per checker. A
  guard is a fact about the function; deriving it per checker is how two checkers end up
  disagreeing about whether a value was guarded.

The remaining solver-shaped work is G7: a path condition over several variables at once, which
needs the solver to reason about a conjunction rather than about one variable's bounds.

### 2.2 G7 removes a FALSE NEGATIVE, it is not a missing feature

G7 asks for "a path condition composed of the guards along the actual path". Reading the
**function's whole guard set** -- the union of every guard the function ever pushed -- and
treating the contradictory pairs in it as a contradiction on the path is unsound, and the
unsoundness costs a **finding**.

```java
int n = Integer.parseInt(s);
if (n > 5) { System.out.println("big"); }   // guard: n > 5
if (n < 3) { System.out.println("small"); } // guard: n < 3
new ByteArrayOutputStream(n);               // the sink
```

The two guards contradict each other, but the path to the sink does not require **both** of them.
The allocation is reached with `n = 1`. Reading the union produced the condition
`n > 5 && n < 3`, which is unsatisfiable, so the finding was suppressed — and the scan reported a
clean program for code that allocates an attacker-sized buffer.

The `GuardTracker`'s active stack was already path-scoped: a guard is pushed on its `BRANCH` and
popped at the end of its block. So the guards genuinely in force at an instruction are exactly the
ones its path establishes. The fix records that stack's contents at each instruction position,
and a sink now asks "what was in force **here**?":

| | Guards in force at the sink |
|---|---|
| sequential ifs (the shape above) | **none** — both if-blocks have ended, so the finding stands |
| nested ifs | **both** — reaching the sink requires both, so it is unsatisfiable and the finding is suppressed |

The engine now records the instruction's index per thread (`AnalysisContext.currentInstructionIndex`),
and the guard pre-pass snapshots the active stack at each position (`GuardTracker.recordPosition`).

**What this changed about the test suite.** The `PathConditionVerificationTest` fixture is the
NESTED shape — the one that actually expresses "both guards are required" — and the SEQUENTIAL
shape is kept as the **negative** case, asserting that the finding is NOT suppressed. The
sequential shape is reachable (the allocation is reached with `n = 1`), so suppressing a finding
there would be a false NEGATIVE.

> **A filter that suppresses everything passes a test that only checks that a finding disappeared.**
> The negative case is the one that makes the positive case mean something, and here the negative
> case was the one that was wrong.

### 2.2a G8: the summary is only true relative to the call site

The plan was: key the summary cache by `(signature, call string)` when the call-graph strategy is
`1cfa` or `2cfa`. The mechanism is in place and it works -- but **the context sensitivity is on the
caller's side, not the callee's**, and the call string does not come from the call graph.

**The shape of the problem.** A summary says "this function propagates its parameters' taint to its
return value". That is a statement about the function GIVEN which of its parameters were tainted. A
helper called once with attacker input and once with a constant does not return tainted data at both
call sites -- it returns tainted data at one of them. With one shared summary per function, the two
call sites share the union, so the constant call inherits the tainted call's taint and the sink fires
on a value that never was tainted.

**What was built.** The summary is still built ONCE from the callee's body -- the
summary-building method is not re-run per call site, and the callee's own facts stay
context-free. What is context-sensitive is the CALLER's side: the summary is **projected through
the call site's parameter binding** -- "which argument was tainted, and which formal parameter does
it bind to" -- and the projection keeps only the formal parameters this call site actually feeds
with taint.

| Piece | What it is |
|---|---|
| `SummaryKey` | The identity of a summary entry: the callee's signature **and** the call context |
| `CallSiteBinding` | The caller's statement about one call: which arguments were tainted, and which formal each binds to |
| `FunctionSummary.returnTaintCauses()` | The formal parameters the return value's taint flows through |
| `FunctionSummary.projectThrough(binding)` | The projection: keep only the facts reachable through that binding |

**Why the call string does not come from the call graph.** The call graph's
`CallSite.callerInstructionIndex` is `-1` in six of the nine places a call site is constructed --
including every strategy named `1cfa` and `2cfa`, which are the ones a reader would most expect to
carry a call site. The instruction index, by contrast, is recorded by the engine before each
instruction is analysed (`AnalysisContext.currentInstructionIndex`), so it is available wherever the
analysis actually is. The call string is the caller's signature and that index, joined by `#` --
the format `PointsToSolver` already builds for its own contexts, so the engine's two
context-sensitive mechanisms speak the same vocabulary.

**Why the projection can only remove taint.** It is a subset operation, and a lookup that finds no
projection falls back to the context-free summary. So a context-sensitive lookup finds strictly LESS
than a context-insensitive one, never more, and never nothing when the context-free one had
something. That is what makes it safe to enable: it cannot introduce a false negative.

**Why the contextual entries live in their own map.** Merging them into the context-free map would
let a context-free lookup return a projection -- and a projection is missing the operations that
call site could not reach, so returning one as if it were the whole summary would under-report. For
the same reason, a projection is dropped when the summary it was derived from is replaced or merged:
a stale projection is a silent under-report, which is the one failure mode a context-sensitive layer
must not have.

**What it does NOT do.** The `context_depth` setting is still not k-CFA depth -- it distinguishes "no
cross-function analysis" from "there is cross-function analysis", as G3 says. The call string is
one call site deep (1-CFA), not a bounded k-call-string prefix, and the projection applies to the
taint-propagation path only.

### 2.3 G9 was a record with no producer and no consumer

`Operation.PointsToPropagate(Set<String> allocSites)` was declared, documented, and referenced by
nothing. The points-to solver knew which objects a method returns — but that knowledge stayed
inside the solver: the summary carried nothing about it, and no consumer read it.

The chain now has all three links:

| Link | Where |
|---|---|
| The solver knows what a method returns | `PointsToSolver.returnObjectsOf(signature)` |
| The summary carries it | `DfaEngine.attachReturnPointsTo` → `Operation.PointsToPropagate` in `returnOps` |
| The caller's destination inherits it | `TaintedCheckerBase.applyReturnPointsTo` → `PointsToSolver.addPointsTo` |

The operation carries the alloc sites as **labels** (`site.type@context`), because an
`Operation` is a value type and must not embed the solver's internals. The consumer reconstructs
the solver's own `Obj` identities from those labels rather than inventing a parallel set — and a
label that names no known object is treated as **stale** and recorded as nothing, because
recording a stale identity as a fresh allocation would be worse than recording none.

The union over the method's contexts is the sound over-approximation: a caller does not know
which context it will run in, so it must be able to receive any of the objects the method may
return. The union can name an object the caller's particular context would not receive, but it
never omits one it would.

**What it buys.** Two instances of one class become separable: the caller's destination inherits
the *callee's* allocation rather than merging with every other allocation of that type.

**How we know the chain is connected.** Three links can each be present and still not connected:
a producer that computes the right answer, a carrier that never receives it, and a consumer that
never looks. The unit tests for the three links call the solver directly, which proves each piece
works and proves nothing about the wiring.

`PointsToSummaryWiringTest` therefore reads the summary **out of the engine's own published cache**
(`FindingReporter.context()` → `AnalysisContext.summaryCache()`) after a real scan, and asserts
that some summary carries a `PointsToPropagate` operation. It reads the engine's copy rather than
rebuilding one, because rebuilding it would test the test's own copy of the logic.

The test was run against a deliberately broken engine — the producer line commented out — and it
failed on exactly that assertion. A wiring test that passes against a disconnected implementation
is worse than no wiring test, because it certifies the disconnection.

> **A working part that is connected to nothing looks exactly like a working part.**
> The only thing that distinguishes them is a test that reads the connection from the far end.

### Tier 3 — the expressiveness ceiling

The IR has 22 opcodes (`plumb-tac/src/main/java/io/github/maijunsec/plumb/tac/ir/TacInstruction.java:44`). It has
no loop, no switch, no lambda, no concurrency and no dynamic-dispatch opcode. That is not a defect
in itself — the frontend degrades those constructs into branches and calls, which is the intended
design. It matters because **the three precision tiers of Tier 2 are all bounded by it**:

| Missing in IR | Blocks |
|---|---|
| loop-carried induction variable | loop-sensitive taint |
| dynamic dispatch marker | receiver-type-sensitive sink matching |
| explicit capture / write-back | closure state propagation |

### 2.4 G10 was broken at both ends, and the fix needed a producer

`AccessPathTaintStore` was a complete, well-designed class with **zero consumers**, and the
access-path vocabulary was never constructed by anything: the whole-tree count of `TacAccessPath`
outside its own definition was the store and the IR's own test.

G9 landed the object identity a path could point at, so the remaining work was to build the paths.
`AccessPathBuilder` does that: it asks the points-to solver which objects a receiver may hold, and
roots each path at the object's **allocation identity** rather than at the receiver's name. The
engine now records a field write under that identity and reads it back by the same identity.

| Link | Where |
|---|---|
| The receiver resolves to objects | `AccessPathBuilder.fieldPaths` → `PointsToSolver.pointsToAcrossContexts` |
| The write is recorded at the location | `TaintedCheckerBase.recordAccessPathFieldWrite` |
| The read finds it | `TaintedCheckerBase.readAccessPathField` |

**The path's root is the allocation identity, and that is the whole point.** A variable name
cannot distinguish two objects: the same name is reused for different objects across a function,
and a different name may hold the same object. The allocation site can.

**What it buys.** Two objects of one class become two locations: a field written on one is not
read back on the other. The test that pins this is
`AccessPathLocalObjectsTest`, and its negative case is the one that matters — with the
location-sensitive read disconnected, the SAME-object case loses its finding, so the path is
demonstrably doing the work rather than decorating it.

**A measurement that changed the plan.** The cross-CALLER case does **not** get separated, and the
reason is not the field tracker. The engine marks **every method parameter as a tainted source**
(`TaintedCheckerBase.initFunction`), and a field read through a tainted receiver propagates that
taint to the field. So a helper that receives an object reports a finding on that object's fields
whatever was written to them.

That rule is conservative in the right direction for a scanner — a parameter is the most common way
untrusted data enters a program — and it is a **different question** from field sensitivity. The
two are easy to confuse, because both are about "whose taint is this". `AccessPathParameterIsASourceTest`
records which rule produced a helper's finding so that the next reader of it is not misled.

> **A precision feature cannot be measured by a test whose premise is another rule's behaviour.**
> The first cross-caller test asserted that two callers' objects are separated, and it failed — not
> because the field tracker merges them, but because the parameter was already a source. The fix
> was to correct the test's premise, not to change the parameter rule.

### 2.4a G13: a black box is not one thing, and only one of the two kinds loses findings

The engine has **two** different kinds of "I cannot see inside this", and their soundness is
opposite. Measured over a side car's real wire protocol:

| Kind | What the engine sees | How it is treated | Findings lost? |
|---|---|---|---|
| **a call with no body** -- a library function | the call, with a signature | `UNINTERPRETED`: the call is assumed to preserve its arguments' taint, its result is assumed tainted when any argument is, and the call itself is checked as a sink | **no** |
| **a value the front end could not model** -- a function value, a generator | a `HAVOC` temporary, and **no function at all** | `HAVOC`: the destination is left untracked, on purpose | **yes** |

**The first kind is sound, and it is worth being explicit about why.** An unknown callee is
assumed to pass its input through (`LanguageSemantics.preservesTaint` returns `true` for an
unknown callee, `plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/semantics/LanguageSemantics.java:290-310`),
because assuming it does not drops taint at every API boundary, and a dropped taint is a
missed vulnerability (`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/taint/TaintedCheckerBase.java:1256-1287`).

**The second kind is not sound, and the reason is stronger than "the value is unknown".** The
body of the function is **absent from the IR**: there is no function to analyse, so a sink
inside it is not an unknown taint, it is an instruction that is never analysed. Measured over
the Python side car:

| Shape | Sink in the IR? | The captured value in scope? | Verdict |
|---|---|---|---|
| the sink called in the body | yes -- a `CALL os.system/1` | yes, a local of the function | reported |
| the sink inside a `lambda` | yes -- the body becomes a function of its own | **yes** -- the captured names are its leading parameters | **reported** |
| the sink inside a `def` nested in the function | yes -- a function of its own is emitted | **yes** -- the captured names are its leading parameters | **reported** |
| the sink inside a generator (`yield`) | yes -- the value the generator yields is evaluated in the generator's own stream | **yes** -- the captured names are its leading parameters | **reported** |

**All four shapes are fixed, and the fix is measured.** The Python side car now lowers a nested
function's captures as its **leading parameters** and passes them at the call site
(`plumb-frontend/python-sidecar/src/plumb_translator.py:397`, `:678`, `:1988`), lowers a lambda's
body into a function of its own with the same shape
(`plumb-frontend/python-sidecar/src/plumb_translator.py:557`, `:601`), and evaluates the value a
generator yields in the generator's own stream
(`plumb-frontend/python-sidecar/src/plumb_translator.py:1387-1399`). The probe over the same wire
protocol reports **no shape that loses the finding**.

The value a lambda is held in is still an unknown value -- the IR cannot hold a function value --
so the side car says so: `SOURCE_LOWERED` for the lambda's VALUE
(`plumb-frontend/python-sidecar/src/plumb_translator.py:1371-1382`). The body, which is where the
finding is, is analysed.

**What the fix buys, measured end to end.** A sink inside a closure, scanned with the command
injection rule, over five shapes:

| Shape | Before | After |
|---|---|---|
| the sink called in the body | 1 finding, `param:request` | 1 finding, `param:request` |
| the sink inside a closure that captures a tainted value | **no finding** | 1 finding, `param:request` |
| the sink inside a closure that captures a clean value | no finding | 1 finding, `param:value` |
| the sink inside a closure that is never called | no finding | 1 finding, `param:value` |
| the sink inside a generator that captures a tainted value | **no finding** | 1 finding, `param:request` |
| the sink inside a lambda that captures a tainted value | **no finding** | 1 finding, `param:request` |

The origin in the label is the point. The closure that IS called reports the caller's origin
(`param:request`), because the call site passes the captured value; the closure that is never
called reports its own parameter (`param:value`), because there is no call site to pass it.

**The price, stated plainly.** A parameter is a source, so a capture is analysed as untrusted even
where the enclosing scope holds something clean: the third row above is a **false positive**, and
it is the same price the Go front end already pays for a closure. The alternative is the first
column of that table -- the sink is invisible, and an invisible sink is not a finding a report can
be wrong about.

**The IR has no way to say "a function value".** `TacOperand` is sealed and permits only a
variable and a constant (`plumb-tac/src/main/java/io/github/maijunsec/plumb/tac/ir/TacOperand.java:34-35`), so a
function value can exist only as a variable that holds a name, and the name is all that is kept.

**The fix has two working recipes in this repository already.**

| Language | Recipe | Where |
|---|---|---|
| Go | the closure's body becomes a function of its own, the **captured variables become its leading parameters**, and the call site passes them | `plumb-frontend/go-sidecar/translator.go:396-407`, `:466-471`, `:852-862`, `:2811-2824` |
| Java (source front end) | the lambda's body becomes the synthetic function `lambda$N`, and the variable is bound to the lambda's signature, so the engine follows `f.apply(...)` into the body | `plumb-tac/src/main/java/io/github/maijunsec/plumb/tac/translate/ExpressionTranslator.java:1623`, `.../StatementTranslator.java:321`, `.../TacTranslator.java:218-229` |

**The leading-parameter form is not only about passing arguments at the call site: it makes the
captured value a parameter of the closure, and a parameter is a source** (every parameter is
marked as a source, `plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/taint/TaintedCheckerBase.java:985`).
The closure body is therefore analysed with the captured value already tainted -- structurally
unable to lose the finding -- and where the call site is visible the same shape gives the
precise path.

**What the worklist item is.**

| ID | Work | How to prove it | Status |
|---|---|---|---|
| **G13** | Lower a function value the way Go and Java do: the body becomes a function of its own and the captured variables become its leading parameters, in every front end that can express it. | A sink inside a lambda, inside a nested `def` and inside a generator is reported, and the captured value reaches it. | **partly done** |

**What is done and what is not.** The Python side car is done: a nested `def`, a lambda and a
generator are lowered with their captures as leading parameters, and the call site passes them --
including the call of a variable that holds a lambda, which is what the Go side car does. The
TypeScript and the ArkTS side cars lower a closure held in a variable the same way, and they lower
a **nested function declaration** the same way too: the values it reads from the function around it
are its leading parameters, and the call that reaches it hands them over. What is left is a function
used as a **value** -- an argument, an element of an array -- in the TypeScript, ArkTS and PHP side
cars, which still lower it to a `HAVOC`.

**How to measure it.**

```bash
# a sink in four shapes, over the side car's real wire protocol
python scripts/probe_function_values.py

# the same claim end to end: the FINDING is produced, not just the shape
mvn -pl plumb-dfa test -Dtest=ScriptSinkFamilyEndToEndTest
```

**The other half of the trust question.** A scan cannot be judged by its findings alone; it has
to say how much of the program it actually saw. The report now carries the number of call sites
that were analysed with a body, the number that were named by a rule, and the number that were
neither -- the last one is the honest black-box rate.
| **T1** | Carry the TYPE of each value in the data flow, and let a sink family declare the type its argument must have (`expects_type`). | A tainted value the program declared to be a number does not reach a sink that needs a string; a tainted string and a tainted value of unknown type still do. | **done** |
| **T3** | Carry the type a CALL produces: the front end writes the type of a call it can see into the TAC, and the engine resolves the calls it cannot see to the declaration and reads the type from there. | A tainted value the program says is a number does not reach a sink that needs a string, whether the number comes out of a function that declares it returns one or out of a function in ANOTHER module. | **done** |
| **T4** | Report how much of the analysed code the engine actually modelled: the call sites that had a body, the ones a rule named, and the ones that had neither. | A scan says how many of its call sites had no model, beside the findings it produced. | **done** |

### Tier 4 — declared as absent, and that is the right call for now

### 2.4b T1: the types were empty because nothing carried them, not because they were lost

The complaint behind this item is that the TAC leaves the types empty. That is true of the
FUNCTION SIGNATURE and of the analysis, and false of the IR: the operands carry their types, and
the front ends fill them in. What was missing was the channel that brings them into the analysis.

**What the IR already has.** Every operand carries a type: `TacVar.type()` and `Const.type()`
return it, a literal's own type is what makes `x = 42` say "x is an int" even though nothing
declared it, and a declared type is there too -- a Python annotation reaches the destination of
the assignment, so `n: int = request["n"]` puts an `INT` on `n` in the IR. Verified by dumping
the IR the Python side car actually sends.

**What was missing.** Two things. The data flow did not carry the type of a value, so nothing
could ask about it; and a sink family could not say what type its argument has to be, so there
was no question to ask.

**What is done.** The engine carries the type of each value in the current function (`TypeEnv`),
and a family may declare the type its argument must have (`expects_type`). The gate fires only
when EVERY type the value may hold is incompatible with the expected one, and it never fires on
a value whose type nothing is known about. The types a variable may hold are the UNION over the
whole function, not what the walk happened to meet first: a value that is an int on one path and
a string on another keeps its finding.

**What the gate is worth.** It removes the findings where the program itself says the value is
not the text the vulnerability needs -- a number reaching a command line. It did NOT remove the
case where the program CONVERTS the input first, because the return type of a conversion
(`int(user_input)`) was not modelled; that is item T3 below, and it is the one that decides
whether this gate has teeth in the languages that need it.

**Measured.** The gate changes nothing on statically typed code, and the reason is the type
system rather than the analysis: a number is not a string, so a compiler that checks the types
already rejects the case the gate would suppress. `scripts/measure_type_gate.py` scans a corpus
twice -- once with the catalogue's type declarations and once without them -- and reports the
difference; the difference is empty. The language that needs the gate is the dynamically typed
one, and there the Python cases are where it acts.

**The honest limit.** The gate reads what the program DECLARED. A dynamically typed program that
lies about its annotation -- `n: int = "hello"` -- gets its finding suppressed. A statically typed
one cannot lie: the compiler rejects the program.

### 2.4c T3: the type of a call's result was nowhere, because a result is not a thing the IR could type

The T1 item left one hole, and it is the hole that decides whether the gate has teeth: the value
that reaches a sink is very often the RESULT of a call, and the result had no type. `int(user_input)`
is an int whatever the request holds, and `to_int(user_input)` is an int when the function says so,
but the analysis could read neither.

**What the IR already has.** Two places, both empty. The destination of a CALL is an operand, and an
operand carries a type (`TacVar.type()`), so the IR had a place to put the answer. And a function
carries the type it returns (`TacFunction.returnType()`), so the program had a place to read it from.
What was missing was that nobody filled the first in and nobody read the second.

**Where the answer comes from, and who has it.** The type of a call's result is a property of the
CALLEE's declaration, so there are two cases and they have different owners:

- the front end can see the callee: a built-in function (`int`, `len`, `str`) and a function of the
  same module. The front end writes the type into the destination of the call;
- the front end cannot see the callee: a function of ANOTHER module. The front ends lower one file
  at a time, so they cannot know what another file declares; the engine has the whole program, and
  it resolves the call to the declaration.

**What is done.** The Python side car writes the type of a built-in call and of a call of the
module's own function into the destination, and it publishes each function's declared return type on
the wire. The engine builds an index of the program's callees (`CalleeReturnTypes`) and reads the
type from the callee's declaration when a call resolves to it.

**The index has a rule of its own.** The IR names a callee by `owner.method/arity`, so two overloads
of one method share a key, and two classes may declare a method of the same name. A key whose
candidates DISAGREE about what they return is not evidence of anything: the call site cannot tell
which one it called. Such a key is dropped, and the value stays untyped.

**What it is worth.** A tainted value the program says is a number no longer reaches a sink that
needs a string, when the number comes out of a call -- a function that declares it returns an int, or
a function in another module that does. The gate's rule did not change; the data flow now has one
more fact to give it.

**Three things this item did NOT do.**

1. It does not use the callee's PARAMETER types. The IR carries them
   (`TacInstruction.calleeParamTypes`), the Java front end and the bytecode lane fill them in, and
   nothing reads them. Using them to type a caller's argument would say "the argument has the type
   the callee declares", which in a statically typed language the compiler already guarantees and in
   a dynamically typed one the runtime does not enforce. The field's real use is telling two
   OVERLOADS apart in a rule, not typing a value.
2. The built-in table only lists the functions whose result is the same type for every argument.
   `abs` is not in it: `abs(3)` is an int and `abs(3.5)` is a float, and a table that had to pick
   one of them would be wrong half the time. A function that is missing has an untyped result, which
   is the safe way to be wrong.
3. It does not change the TAINT of a call's result, which is a separate question. The engine carries
   a call's taint when the callee has a summary or when the language's table says the call preserves
   it; a resolved call to a library function that is in neither -- `json.dumps(user_input)` in
   Python -- drops the taint at the call, and the value that comes out is not reported. That is a
   false negative, and it is the next thing to look at.

**The honest limit.** The type of a call is the type its declaration claims. A dynamically typed
program that lies -- a function annotated `-> int` that returns a string -- gets its finding
suppressed. That is the same trust the variable annotation already asks for, and a statically typed
program cannot lie: the compiler rejects the program.

| ID | Work | Rationale |
|---|---|---|
| **G11** | Per-language `TaintBehaviour.PRODUCES_TAINT` and `BLACK_BOX` | Both enum constants exist and **no table populates them**. The registry now covers Java, Kotlin, Scala and C# (`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/semantics/LanguageSemanticsRegistry.java:79-82`); only Groovy and `UNKNOWN` get the empty table. |
| **G12** | A `ReverseTaintWalker` | Named in configuration, does not exist. G4 removes the name; if the technique is wanted later, it comes back as a real class. |

### 2.5 G11 is inert at BOTH ends, and populating the tables alone would change nothing

The gap is usually described as "no table populates `PRODUCES_TAINT` or `BLACK_BOX`". That is true,
and it is the smaller half of it.

**The accessors have no consumer either.** `LanguageSemantics.producesTaint` and
`LanguageSemantics.isBlackBox` are called from nowhere outside their own file — the only caller is
the registry's own self-test (`LanguageSemanticsTest.java:354`). So even a fully populated table
would change no analysis result: the engine would look up the behaviour and nothing would read the
answer.

**What the engine does instead.** The only behaviour the engine actually consults is
`preservesTaint` (`TaintedCheckerBase.java:1176`), and it consults it on the `UNINTERPRETED`
branch. `UNKNOWN` and `PRESERVES` both return `true` there, so a call with no table entry and a
call that is known to preserve its arguments' taint are treated identically. That is the safe
default, and it is why the missing tables have not produced visible noise.

**So the work is two halves, and the second half is the one that matters.** Populating the tables
is the cheap half. The other half is deciding what each behaviour means for the engine:

- `PRODUCES_TAINT` says the result may be tainted **regardless of the arguments** — a clock read, a
  random generator. The engine's notion of tainted is "attacker-controlled", and this behaviour
  means "not attacker-controlled, but not clean either". Marking such a result tainted would make
  every rule fire on it, which is a different rule (a "weak random" rule, say) and not a taint
  rule.
- `BLACK_BOX` says the engine does not model the call. The javadoc already names the intended
  representation -- an `UNINTERPRETED` instruction rather than a plain `CALL`, so the "I do not know
  this" is recorded in the IR instead of being implied by the absence of a summary. That is a
  **frontend** decision, and it is the one place the behaviour would actually bite.

**Why this is not a quick win.** Both behaviours need a semantic decision about what they mean for
the engine, and a table without a consumer is exactly the shape this document was written to
identify. Adding the entries and leaving the accessors unread would turn one inert mechanism into
two.

---

## 3. Where the three languages stand against the benchmark

This section answers a narrower question than §2: **is the language channel the reason we report
fewer findings, or is it the engine?** The answer was measured, not assumed.

### 3.1 What the language channel already does

- The IR layer is language-agnostic: `plumb-tac/src/main/java/io/github/maijunsec/plumb/tac/ir/` contains no
  reference to a language-specific API.
- The rule layer is language-agnostic: `TaintRule` carries an optional `languages` set, and the
  same family serves all three languages unless a `by_language` block narrows it.
- The sink catalogue has 26 `by_language` blocks, so the language difference is expressed in
  configuration rather than in code.

### 3.2 The language-specific gaps that remain

| Gap | Where it shows | Consequence |
|---|---|---|
| Scala closure captured mutable state is not written back to the caller | `plumb-frontend/src/main/java/io/github/maijunsec/plumb/tac/frontend/scala/ScalaTacTranslator.java` | A closure's write to a captured `var` is lost; the caller reads a stale value. Silent, so it produces a wrong "clean" conclusion rather than a warning. |
| Scala `for` comprehensions lower into an anonymous function | same file | The accumulator's value at the call site does not reflect the loop body's effect. |
| Kotlin `is`-pattern branches | `plumb-frontend/src/main/java/io/github/maijunsec/plumb/tac/frontend/kotlin/KotlinTacTranslator.java` | Now **reported** as a lowering gap rather than silently skipped — it was made explicit, not made correct. |
| Java switch guards, enum constant body overrides | `plumb-tac/src/main/java/io/github/maijunsec/plumb/tac/translate/` | Still silent. |

The contract for all of these is `docs/tech/TAC-COVERAGE.md`: **a gap is either lowered correctly,
or reported as a `FunctionProblem`, or it is a defect.** A silent gap that produces a wrong
answer is the only unacceptable outcome.

### 3.3 The engine gaps apply to all three languages equally

This is the important structural point. The items in §2 are **not** Kotlin-specific or
Scala-specific. A Kotlin file and a Java file with the same shape get the same precision, because
they reach the same `TaintedCheckerBase`. Fixing the engine fixes all three languages at once.

**This is why §2 is ordered before §3.** Optimising the language frontends while the engine
declares precision it does not have would multiply a false promise by three.

---

## 4. How to verify a claim in this document

Every number here is measured from the repository, not estimated:

```bash
# the rule and checker counts
python scripts/check_doc_claims.py

# the catalogue's shape (families, patterns, argument positions)
python scripts/capability_baseline.py --check

# the source-side coverage contract
python scripts/check_all.py

# what a function value costs the analysis: the shapes that lose a finding
python scripts/probe_function_values.py
```

A reviewer who disagrees with a row should be able to reproduce the grep that shows it is inert.
The `Consumers` column is a claim about **absence**, and absence is only credible when it is
searchable — so each inert row names the file whose field or hook was checked.

---

## 5. Appendix: the raw measurements

| Measurement | Value | How measured |
|---|---|---|
| TAC opcodes | 22 | `TacInstruction.Kind` enum constants |
| Sink families | 67 | runtime `sink-families.yaml` (56 sink + 11 source) |
| Pattern entries | 4 110 | runtime `sink-families.yaml` |
| Explicit `arg_index` declarations | 3 587 | runtime `sink-families.yaml` |
| `by_language` blocks | 149 | runtime `sink-families.yaml` |
| Taint rules bound by shipped checkers | 73 | distinct non-abstract `TaintedCheckerBase` subclasses |
| `TaintBehaviour.PRODUCES_TAINT` entries | 0 | language-semantics registry |
| `TaintBehaviour.BLACK_BOX` entries | 0 | language-semantics registry |
| `producesTaint` / `isBlackBox` production consumers | 0 / 0 | whole-tree grep outside their own file |
| Languages with a populated semantics table | 4 | Java, Kotlin, Scala, C# (`LanguageSemanticsRegistry.java:79-82`) |
| Context-free summary cache read sites | 9 | whole-tree grep, 6 of them in the taint path |
| Context-sensitive projection read sites | 1 | `TaintedCheckerBase.java:4812` |
| `AccessPathTaintStore` consumer files / call sites | 1 / 3 | whole-tree grep; the file is `TaintedCheckerBase` |
| `PointsToPropagate` producers / consumers | 1 / 2 | whole-tree grep |
| `pathConditionForSink` overrides | 0 | whole-tree grep |
