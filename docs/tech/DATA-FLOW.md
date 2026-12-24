# Dataflow Analysis (plumb-dfa)

[English](../README.md) | [中文](../zh/tech/DATA-FLOW.md)

This document describes the actual implementation of `plumb-dfa`. Everything here was checked against the source code; every class name mentioned in the text can be found under
`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/`, and references use the format `file:line`.

The engine is neither IFDS nor a tabulation solver; it is a per-checker forward dataflow engine,
paired with an independent points-to solver and a Z3 false-positive filter that is only enabled in specific checks.

---

## 1. Engine skeleton

### 1.1 Entry point and the two phases

The entry point is `DfaEngine` (`engine/DfaEngine.java`), with three run modes exposed:

| Method | Purpose |
| --- | --- |
| `run(TacProgram)` (`:525`) | Single program |
| `runSequential(TacProgram)` (`:2628`) | Single-threaded |
| `runParallel(TacProgram, int)` (`:2588`) | Top-level worklist parallelism |
| `runWithGlobalStore(List<TacProgram>, int)` (`:553`) | Cross-file global store (the CLI default strategy `global`) |

All modes eventually go through the same skeleton. The real scheduling happens in `runWorklist` (`:2693`):

```
initEngine(ctx)              // once for all checkers
warmUpMethodSummaries(...)   // path-insensitive, syntax-level summary warm-up
computeParamOrigins(...)     // cross-function parameter origin labels, propagated to the fixpoint
solvePointsTo(...)           // whole-program points-to, solved once
  ↓
each function (queued only when its dependency count reaches zero):
  analyseOneFunction(ctx, fn)      // forward instruction traversal
  summariseOneFunction(ctx, fn)    // collect summaries into the shared cache
  ↓
finish(ctx)
```

### 1.2 What "backward flow-insensitive + forward flow-sensitive" actually corresponds to

This is the place where documentation most easily goes wrong, so it is checked against the code item by item:

| Claim | Corresponding code | Accurate? |
| --- | --- | --- |
| Backward, flow-insensitive pre-analysis | `warmUpMethodSummaries` (`:1146`) → `MethodSummaryBuilder.build` | **Partially accurate**. It is a single linear IR scan that classifies the return shape and collects side effects, with **no dataflow solving**. It is a path-insensitive syntactic summary, not a backward flow analysis. |
| Forward, flow-sensitive instruction traversal | `analyseOneFunction` (`:2846`), traversing in `bbRpoOrder(fn)` order | **Accurate**. Every checker maintains its own forward lattice (taint / nullable / interval) and propagates it over the instructions. |
| Points-to is an independent pre-solve | `solvePointsTo` (`:1207`) | **Accurate**. One whole-program solve; the result hangs off `AnalysisContext`, and all checkers share the same fixpoint. |

**Key fact: the engine does not have "a backward pass followed by a separate forward pass".** There is only one
forward traversal; the summaries are a product of that traversal, not the input of another analysis pass.

### 1.3 Instruction order: BB-RPO, forward within a block

`bbRpoOrder(TacFunction)` (`:3280`):

- Basic blocks are ordered in **reverse post-order** (reverse the DFS post-order, `:1347-1350`)
- The instructions inside a block keep their **original forward order** (`:1358-1363`)

Why the block is not reversed: every checker in the engine is a forward lattice, and reversing a block would put the use before the def, breaking propagation outright.
(The `DfaEngine` class comment once claimed "BB-RPO + intra-block reverse", which does not match the implementation and has been corrected.)

### 1.4 Checker SPI

`DfaChecker` (`engine/DfaChecker.java`):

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

**The summary contract**: defects found inside a function body are reported directly through `ctx.reporter().report(...)` and **do not go into the summary**;
only "what the caller needs to know" goes into `FunctionSummary`, merged by `FunctionSummary.merge` into
`ctx.summaryCache()` and indexed by the function signature. On the caller side, when a CALL is encountered, `SummaryApplier.apply` consumes it.

---

## 2. The fact domain

The `Fact` in `fact/Fact.java` is the quadruple `(FactKind, operand, value, defining instruction)`.

`FactKind.Trait` is **not a mechanism the engine executes, but a declaration of intent**. No production code reads a trait:
`FactKind.has(Trait)` exists, but only tests call it; the engine never does. The actual propagation of a fact is implemented
by **the checker that owns it** — taint propagation happens directly in `taint/TaintedCheckerBase.propagateMOVE(...)`,
independently of traits. `plumb-dfa/src/test/java/io/github/maijunsec/plumb/dfa/fact/FactTraitSemanticsTest.java`
pins this fact down: it asserts that no `.has(...Trait...)` call exists in the production code.

> Why this is worth spelling out: `PROPAGATED_BY_DECL` reads like a switch — with it, the engine should copy the fact from
> the definition to all uses. That is not what happens. Keeping the traits is justified (they keep the catalogue readable,
> and they are the input for future trait-driven propagation), but they **are not a mechanism today**.

`BuiltinFactKinds.registryWithBuiltins()` registers **15** built-in kinds
(`BuiltinFactKinds.java:226-321`):

| kind name | Constant | Location | Declared traits |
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

**These are two different catalogues, not one**: `io.github.maijunsec.plumb.dfa.config.ConfigLoader.parseFactKinds`
(`plumb-dfa/src/main/java/io/github/maijunsec/plumb/dfa/config/ConfigLoader.java:948-986`) first puts these 15 built-in kinds into the registry, then overwrites or
appends them with the **12** entries of `fact-kinds.yaml` — the YAML entries use a different naming scheme
(`UntrustedSource`, `MayBeNull`, `Freed`, etc.). The two naming spaces differ but they **land in the same registry**,
so the effective number of fact kinds is 27. `capability_baseline` measures the two catalogues separately
(`builtin:` / `yaml:` prefixes), and missing either one is rejected.

> Note that there are two `ConfigLoader`s: the one in `plumb-main` reads the scan configuration (YAML `inputs:` / `checks:`),
> while the one in `plumb-dfa` reads the engine configuration (`sink-families.yaml` / `fact-kinds.yaml` / `checkers.yaml`).
> The fact kinds belong to the latter.

**Important distinction**: the fact domain is not "one fact kind per analysis category". In fact only taint / sensitive
have source-like kinds; boundary, points-to and control-flow **have no corresponding fact kind** — they are computed by
their own independent mechanisms (see below).

---

## 3. The four analysis categories

### 3.1 Taint analysis (taint)

**Driver class**: `taint/TaintedCheckerBase.java` (note that it lives in the `dfa/taint/` package, not in
`dfa/checkers/taint/`). It **is both the abstract base class and the propagation engine** — which differs from the
"a subclass needs only a few lines" impression the documentation gives: the concrete subclasses under
`checkers/taint/` override `checkInstruction` in bulk (there are 75 `extends TaintedCheckerBase` in the whole
repository, the other two being `BoundaryConstraintChecker` and the base class itself).

- State: `taintedVars: Map<TacVar, String>` (`:290`) and `taintPaths` (`:931`)
- Propagation: `propagateMOVE` (`:3378`) and friends, dispatched by instruction kind
- Sink decision: looks up `SinkFamilyRegistry` by `sinkFamilyKey` (`config/SinkFamilyRegistry.java:22`, in the
  `io.github.maijunsec.plumb.dfa.config` package), **not** an IFDS framework
- Cross-function: `FunctionSummary` + `Operation.TaintPropagate`

**Where the source / sink / sanitizer tables live**: there is no `TaintCatalog`. There are in fact two registries:
`TaintRuleRegistry` (`taint/TaintRuleRegistry.java:27`, indexed by rule id and sink family) and
`SinkFamilyRegistry` (`:22`, with a `lookupAll` cache).

**The shape of a sink pattern name**: a TAC callee signature is only fully qualified when the symbol resolver can
resolve the receiver type (`java.sql.Statement.executeQuery/1`); when it cannot, the simple
name is kept (`JdbcTemplate.query/2`) — when scanning a project without the dependency jars, all third-party types
take this path. `SinkPattern` therefore derives mechanically, in addition to the strict form, a **prefix-optional** variant
(`SinkFamily.SinkPattern.relaxedForm`):

```
^org\.springframework\.jdbc\.core\.JdbcTemplate\.query(/\d+)?
        ↓
^(?:[\w.]+\.)?JdbcTemplate\.query\b(/\d+)?
```

The variant is only enabled when the receiver is a simple name, and it only relaxes the package prefix: the class name
and the method name must still match exactly, and the method name is followed by a word boundary `\b`, so `JdbcTemplate.query`
does not also match `queryForList`. Without this variant, every framework sink would silently fail to match. See
[the rule authoring guide](../rules/RULE-AUTHORING.md#133-adding-a-new-taint-rule) for the details.

The variant is **not consulted in a script language**. Its premise is a symbol resolver that failed, and a script language
has no such resolver: its receiver is a global binding or a module namespace (`http.get/1`, `net.connect/2`), and that name
IS the identity of the callee. Asking it there would claim a script's `new URL(userInput)` for Java's `java.net.URL`
constructor.

### 3.1.0b A mitigation can be a fact about the SINK's receiver

Not every mitigation is a value-narrowing operation on the tainted value. Some are facts about the **object the sink is
called on**, and the sink check has to consult them.

The JEP-290 `ObjectInputFilter` is the case in point. `UnsafeDeserializationChecker` names `ObjectInputFilter` and
`resolveClass` as sanitizers it must honour, and for a long time nothing implemented that. The filter is not a
narrowing of the tainted bytes -- it is a property of the **stream**, and the same bytes are safe through a filtered
stream and unsafe through an unfiltered one. So:

- The tracker (`taint/DeserializationFilterTracker.java`) records, per stream variable, whether that stream carries a
  filter which can **reject**.
- The sink check asks about the **receiver** it is about to report on.
- It restricts only when it can reject. A PATTERN filter restricts when its pattern ends in `!*`; a pattern without it
  allows every class it does not mention, so it restricts nothing. A LAMBDA filter restricts when its body can return
  `REJECTED`; a body that only ever returns `ALLOWED` or `UNDECIDED` is the partial mitigation and the finding stands.
- It is **scoped to the deserialization family**. A filter says "these classes may be reconstructed"; it says nothing
  about a log entry, a command line, or a SQL statement.

The tracker's per-function state is cleared at each function boundary, but the lambda bodies are indexed once per program
in `initEngine()` — before any function is visited, because the sink check asks the question *while* the instruction walk
is still running.

### 3.1.1 Framework entry points: the source is not a call, but a parameter annotation
A scanner that only knows `HttpServletRequest.getParameter(...)` sees **no source at all** in Spring code —
the framework binds request values to method parameters **by annotation**, and there is no request object in the controller body:

```java
@GetMapping("/orders")
public void search(@RequestParam("customer") String customer) {
  repository.findByCustomer(customer);   // the value comes from the HTTP request
}
```

So the source is a **parameter annotation**, and the IR already records those
(`TacFunction.paramAnnotations()`).

There is only one annotation catalogue: `io.github.maijunsec.plumb.rules.framework.FrameworkInputAnnotations` in `plumb-rules`,
with **30** binding annotations covering 5 frameworks:

| Framework | Annotations |
| --- | --- |
| Spring MVC / Spring Data | `RequestParam` `PathVariable` `RequestBody` `RequestHeader` `RequestAttribute` `CookieValue` `RequestPart` `ModelAttribute` `SessionAttribute` `MatrixVariable` |
| JAX-RS / Jakarta REST | `QueryParam` `PathParam` `HeaderParam` `CookieParam` `FormParam` `BeanParam` `MatrixParam` |
| Quarkus REST | `RestPath` `RestQuery` `RestHeader` `RestCookie` `RestForm` `RestMatrix` `RestBeanParam` |
| Micronaut | `Body` `Header` `QueryValue` `Part` `RequestBean` |
| Jakarta Servlet | `WebParam` |

The source of the catalogue is `scripts/framework_input_annotations.py` (each name records the framework documentation it was
checked against), and the Java side is generated by `scripts/gen_framework_annotations.py`.

**Why there must be only one**: the taint engine (which decides where the taint flow starts) and the AST input-validation
checkers (which decide whether the value has to be validated) must have the same understanding of "what is user input".
If the catalogue has names that only one of the two layers recognises, or if the two layers each keep their own copy,
the trust boundary becomes asymmetric — one layer treats the value as attacker-controlled, the other treats it as
trusted by default. `scripts/check_framework_annotations.py` guards this invariant: every name in the catalogue
must be recognised by both layers.

**The trust boundary is determined by the binding annotation, not by the endpoint annotation**: the endpoint annotations
of JAX-RS and Quarkus REST have the **same names** (`@Path` `@GET` `@POST` …), so the endpoint annotations alone cannot tell them
apart; but the binding annotations differ (`@QueryParam` vs `@RestQuery`), and that is exactly what belongs in the report.
So the taint label has the form `param:customer@spring-mvc:RequestParam` — the `param:` prefix stays unchanged (dozens of
`startsWith("param:")` checks depend on it), and the framework qualifier is a **suffix**.

### 3.1.2 Request beans: the source is neither a call nor a parameter annotation, but a field declaration

A **container annotation** (`@RestBeanParam` `@BeanParam` `@RequestBean`) binds not a single value but a
**group** of values: the framework binds the request values to the **fields** of the bean, so the binding annotation is on
the field, not on the parameter.

```java
public class Parameters {
  @RestQuery("customer")     // the binding annotation is here
  public String customer;
}

public void search(@RestBeanParam Parameters params) {
  repository.findByCustomer(params.customer);   // the value enters here
}
```

The difficulty is **how to find that field**. The bean class has no methods and no initializers, so it **produces no
functions at all** in the IR — `TacFunction.fieldAnnotations()` can only describe the fields of "the class that declares
that function", and a class without functions has no field annotations, so `@RestQuery` is **completely invisible** to the
whole engine: a value reaching a SQL sink has no framework origin to record.

The fix has two layers:

- **TAC**: `TacProgram.classFieldAnnotations()` records the field annotations of **every** declared class, regardless of
  whether that class has functions; `MergedProgram` aggregates them across compilation units (like `classToParent`).
- **DFA**: `FrameworkFieldBindings` resolves at `FIELDLOAD`: the receiver's **type** decides which class's
  fields to look at, the **field name** decides which field, and the **binding annotation** on the field decides the origin and the framework.

So the label is `param:params.customer@quarkus-rest:RestQuery` — the name is a **qualified field
expression**, because the reader needs to know which field of which bean it is.

**The container parameter itself is a "carrier", not a source**: its label is `param:params@carrier`. A field that the
framework **did not** bind must not be reported as a framework entry point — that would be a false declaration, because no
annotation ever bound it. This model **suppresses no finding**: the carrier is still tainted, so values derived from a request
bean still reach the sink and are still reported.

### 3.1.3 The keyed namespace: a map access is a path with a key in it

In Java a subscript is an **array position**: `a[0]` and `a[1]` are different locations, and the index is
an integer. In JavaScript, Python and PHP a subscript names an **entry of a namespace**, and the key is a
**string**: `obj[k]`, `d[k]`, `$a[$k]`. In JavaScript the two spellings are even the same thing -- `obj.userId`
and `obj["userId"]` are one location, and `arr[0]` is `arr["0"]`.

The access-path vocabulary has the form this needs: `TacAccessPath.MapKey` names one entry,
`TacAccessPath.LazyMapKey` names one entry whose key the analysis could not resolve, and
`TacAccessPath.MapKeySet` names every entry. The rule that makes the namespace work is that **an
unresolved key stands for every key, in both directions**:

- a read through a key the analysis cannot resolve may land on any entry, so it sees a write to a named
  entry;
- a write through a key the analysis cannot resolve may have landed on any entry, so a later read of a
  named entry sees it.

Two *different* named entries never cover each other -- `obj.userId` and `obj.role` are two locations --
and a field never covers a map entry. Python has an attribute namespace and an item namespace, and PHP
has a property namespace and an array namespace; those are different locations of the same object, so the
path vocabulary keeps them apart (`Reference` versus `MapKey`).

**Where the pieces live.**

| Piece | Where |
| --- | --- |
| which languages have keyed subscripts | `SourceLanguage.hasKeyedContainers()` |
| the key's shape | `AccessPathBuilder.keySelector(...)` |
| the location of an entry | `AccessPathBuilder.mapPaths(...)` |
| the matching rule | `TacAccessPath.coversLocation(...)`, consulted by `AccessPathTaintStore.read(...)` |
| the read and the write | `TaintedCheckerBase.readKeyedEntry(...)`, `TaintedCheckerBase.recordKeyedStore(...)` |

**Two roots, and the asymmetry between them.** A write is recorded under the receiver's **object
identity** when the points-to solver can resolve it, and under the receiver's **variable** as well, so a
later read that cannot resolve the object either still finds it. A read consults the object identity when
it has one, and the variable **only** when it does not: the variable root survives a reassignment, so
falling back to it for a receiver the engine *can* resolve would report a stale taint as a fresh one.

**The variable root is scoped to the file that holds the variable.** A bare variable name is not a
location in a program: `t_t8` is a per-file counter, so every file of a directory has one, and `slot` is
a parameter of every method that takes one. The store that holds these roots is program-wide -- one slot
per location, shared by every function of the run -- so an unscoped root would merge every file's `slot`
into one slot, and the write one file makes would be read back by another. The root therefore carries the
path of the file the variable lives in: a source belongs to the file that read it, while two functions of
ONE file may still be talking about the same object -- that is the file's own business. When the file is
not known, the enclosing function's merged-program key (`enclosingClass :: signature`) is used instead,
which is stricter, so what cannot be told apart is kept apart rather than merged. The object identity is
unaffected: it names an allocation site, and an allocation site is already one program location.

**What a front end has to emit.** A property access is a subscript, so it is an `ARRAYLOAD` / `ARRAYSTORE`
whose index operand is the key -- a string constant for a name the front end knows, a variable for one it
does not. The languages whose subscripts are array positions keep the array tracker's semantics, which is
why the answer to "is this a keyed namespace" follows the language rather than the opcode.

**Where a container's entries live.** The points-to solver keeps a container's entries in cells, and a
cell's identity is the pair (object, key). A key the analysis can resolve names ONE cell; a key it
cannot stands for the container's catch-all cell. The KEY's shape decides what kind of cell it is: a
string constant names an ENTRY and an integer constant names a POSITION. The two are different
locations, and reading every string key as the position zero gave every member of one object the
same slot -- a value written into one of them reached the others. A write through an unresolved key
populates the array's catch-all cell as well, because a push does not say which index it will
occupy, and a read of a KNOWN index has to see whatever an unknown-index write could have stored. The
script languages' own container types are part of that model: `Array.push` in TypeScript and
`list.append` in Python are container operations, and without them a value pushed into a list was
invisible to the read that fetched it back out.

**A key that names an entry is not a position, and the RULE says so too.** The points-to solver draws the
line between the two kinds of key; the rule that reports an unchecked INDEX has to draw it as well.
`dfa-taint-unchecked-array-index` fires when a value that came from outside the program is used as an
index -- and a string key is not an index. In Python a list is indexed by integers, so a string key is
either a mapping's key or a TypeError, and neither of those is an index that can leave the array.

The rule asks the KEY, and the key is a NAME the program bound to a value: `key = input()`. So the front
end has to say what the name holds -- and the Python front end already knew. The call's result was typed
a string; the NAME did not carry the type over. The name was UNKNOWN, the rule could not say anything
about it, and it reported a mapping's entry as an unchecked array index. The front end now records the
type of a name that is bound to the RESULT of a call, taking the answer from the call's own lowering --
which is the place that decided WHICH function was called, so a name the module imports is not mistaken
for the builtin of the same name.

The rule is asked in Python only, because the other languages disagree: in JavaScript `arr["0"]` IS
`arr[0]`, so a string key can name a position there.

**The CONTAINER's kind decides, and the key's kind cannot.** A string key names an entry, but that
was only half the answer: an INTEGER key names an entry of a dictionary just as well as a string one
does. What tells a mapping from a sequence is the CONTAINER -- a list is indexed by position, a
dictionary is not -- so the container's kind is the fact the rule needs, and the front end has to
say it.

The TAC has no MAPPING kind, and adding one would mean changing the wire protocol and every side
car. A dictionary is a CLASS instead: a reference to an object, and not an array. That is what a
dictionary IS, and it is the kind the rule reads. The Python front end records that kind -- for a
dictionary literal and for the result of `dict()` -- and the rule asks the container: in Python only
a SEQUENCE is indexed by position (a list, a tuple, a text, a bytes object), while a MAPPING names
an entry, so there is no position that can leave it.

**A SET has no subscript at all.** A set is neither a mapping nor a sequence: it has no
`__getitem__`, so `items[index]` is a TypeError and not an index that can leave anything. The front
end records a set's kind as the kind of an OBJECT -- the same kind a dictionary carries, and for the
same reason: the container is not indexed by position. So the rule asks the container and finds that
there is no position to leave. The set the constructor makes, the set literal and the frozen set are
all read that way, and CWE-129 says nothing about any of them.

**What this does NOT claim.** A key whose kind the analysis cannot work out is still a position: the
rule cannot rule out that it is an integer, and a position it cannot rule out is a position. A
container whose kind the analysis cannot work out is a sequence for the same reason: UNKNOWN is not
"known not to be a sequence". A text IS a sequence, and it is still indexed by position. And the
question is asked in Python only: in JavaScript an array is an object with numeric property names,
so there `arr["0"]` really is `arr[0]`.

**Where it is pinned.** `DictKeyIsNotAnIndexTest` (in `plumb-dfa`) pins the claim over six shapes: the
dictionary written with a string key, the dictionary read with one, the list written with a string key,
the list written with an INTEGER key, the key whose kind the analysis cannot work out, and the Java
array. The first three are silent and the last three are not. `DictKeyE2ETest` (in `plumb-main`) runs
the same claim as a real scan, in Python and in TypeScript.

`MappingIsNotASequenceTest` (in `plumb-dfa`) pins the container's half over seven shapes: the
dictionary written with an INTEGER key, the one the constructor makes, the one read instead of
written, the list written with an INTEGER key, the container whose kind cannot be worked out, the
text, and the Java array. The first three are silent and the last four are not.
`MappingIsNotASequenceE2ETest` (in `plumb-main`) runs the same claim as a real scan, in Python and
in TypeScript.

### 3.1.4 What a checker may read as a proof

A sink check does not ask one question. It asks the question the FAMILY declares, and the engine has a
few answers it can give. This section says which answers exist, and where each one comes from.

**The passthrough tables: a value BUILT from a tainted value keeps the taint.**

| Table | Shape | Where |
| --- | --- | --- |
| receiver | the RECEIVER's taint reaches the result (`url.getHost()`) | `config/ReceiverPassthrough.java`, `resources/receiver-passthrough.yaml` |
| argument | an ARGUMENT's taint reaches the result (`URI.create(url)`) | `config/ArgumentPassthrough.java`, `resources/argument-passthrough.yaml` |

Both tables are opt-in per callee and per language, and both are consulted only where the engine has no
summary for the callee. A callee that no table names produces a CLEAN result: the engine does not
assume that an unknown call carries its argument's taint through, because that assumption would taint
the result of every call in the program.

The tables are also where the **shape of a library's own vocabulary** is written down. `java.net.URI`
is not a URL as far as the engine is concerned -- it is a JDK type whose `getHost` method returns a
host, and the only way the engine learns that is a table entry. Without the entries, a URL parsed into
an object was a clean object and the host read out of it was a clean string, and both facts were
silent: the taint simply stopped, and the request built from them looked like it was built from a
constant.

**A BOX around a value carries that value's taint.** `Optional` is a box: the factory puts a value
in, and the accessor takes it out. Both halves are table entries, and both halves are needed --
the factory without the accessor leaves a tainted box whose contents nobody can see, and the
accessor without the factory reads a clean box and finds nothing in it.

The accessor has to be the one that reads the box. `orElse` returns what the box holds when it
holds something, so the box's taint is the reader's taint. `orElseGet` is deliberately NOT an
entry: it returns the SUPPLIER's value when the box is empty, and that value never came out of
the box -- a box that holds the caller's value says nothing about the supplier's value.

**A box has to be RECOGNIZED as a box, and that takes a type.** An accessor is named after the
type of the thing it is called on: `optional.orElse("")` is `java.util.Optional.orElse/1` only
when the engine knows the box is an `Optional`. That type comes from the symbol solver, and the
symbol solver types a call by typing its ARGUMENTS -- so a call whose argument it cannot type
(`Optional.ofNullable(request.getParameter("x"))`, where the servlet API is not on the
classpath) is untyped as a whole, the box's accessor is emitted with a `scope` receiver, and no
rule can match it. A small table of KNOWN FACTORIES answers that: the factory's own class and
name say what it makes, and that is true whatever the argument was. The table is keyed by BOTH,
because a factory's name alone does not say it -- `of` is a factory for a box, for a list and for
a map alike.

**The guard model: a program that CHECKED a value proves something about it.**

`taint/RegexGuardTracker.java` reads a regular-expression check and turns it into a
`CharsetRestriction` on the value it tested. Four matcher shapes are read:

| Language | The call | Where the pattern is | Where the value is |
| --- | --- | --- | --- |
| PHP | `preg_match(P, S)` | argument 0 | argument 1 |
| Python | `re.fullmatch(P, S)` and its two siblings | argument 0 | argument 1 |
| JavaScript / TypeScript | `/P/.test(S)` | the RECEIVER | argument 0 |
| Java | `String.matches(P)` | argument 0 | the RECEIVER |

Java's is a FULL match: the pattern is anchored at both ends whether it says so or not, so the engine
reads an unanchored pattern as if it were anchored (`RegexGuardTracker.restrictionOfJavaMatch`). The
proof is established on the path the guard LET THROUGH, and the block the guard rejected is recorded
so that a sink there keeps its finding: that block is where the value is still whatever the client
sent.

**A family may ask a question of its own.** `TaintedCheckerBase.asksAboutValidation` lets the
trust-boundary family read a bound as a VALIDATION. `TaintedCheckerBase.asksAboutDestination` lets a
family read a proof about the DESTINATION of a request.

**The characters an attack needs are asked of the SINK, not only of the family.**

A character bound answers "can this attack still be written down with this value". Which characters
are needed depends on the CONTEXT the sink receives the value in, and a family does not have one
context: the XSS family holds the HTML response builders AND the JSON, CSV and socket writers, and a
CSV cell is opened by `=`, `+`, `-` or `@` -- characters that no HTML context needs. A bound declared
for the family would then suppress the finding on the sinks whose context it does not describe, and
that is a false negative.

So the context is declared on the sink ENTRY, in `sink-families.yaml`:

```yaml
- pattern: '^django\.http\.HttpResponse\b(/\d+)?'
  arg_index: 0
  breakout: html
```

`config/BreakoutContext.java` owns the contexts and the characters that belong to each of them; the
catalogue names the context, not the characters. An entry that names no context keeps its finding,
because the engine has no proof to offer there. When two matching entries name DIFFERENT contexts, the
engine is told nothing for the same reason: it cannot tell which of them describes the sink, and
guessing would be a false negative dressed up as a bound.

`SinkFamily.breakoutFor` asks this of the entries that MATCH the callee, and it uses the same matcher
as the argument positions (`SinkFamily.matches`), so the context and the position always come from
the same entries.

**The destination proof: a host that was checked against an allow-list.**

The other families ask "can the attack still be expressed with this value", and a character bound
answers it. The SSRF family asks something else: "does the server end up reaching where the caller
said". A character bound does not answer it -- `api.svc.local` passes every character test and is
still a destination the caller chose.

The open-redirect family asks the same question in another shape: an open redirect and an SSRF are
two faces of one risk -- the caller decides which host the server, here the browser, ends up at. So
both families read the same proof, and the sink catalogues that name them are `ssrf.sinks` and
`open-redirect.sinks`.

What answers it is a proof about the host. The engine records which taint source each **host** came
from (`TaintedCheckerBase.recordHostExtraction`), a guard that enumerates a host marks that source's
host as validated, and the sink check asks whether the value it is about to report on came from a
source whose host was validated.

The proof is held against the SOURCE rather than against the variable the guard named, because the
two are not the same variable: a program that validates `host` may well open the socket towards
`url`, or towards a second copy of the host read out of the same URL. What says the two are the same
value is where they came from.

**The constructor path asks the same questions as the call path.** A `NEW` instruction is a sink like
any other call, and its check reads the same facts: the type gate, the domain gate, the neutralization
and the reachability question. The neutralization question used to be asked only on the call path, so
a constructor reported findings the engine had already proved were wrong.

### 3.2 Boundary analysis (boundary)

`checkers/boundary/`, all extending `BoundaryConstraintChecker`. Each subclass writes the arithmetic predicate
as a string and hands it to Z3:

| checker | Detects | Predicate |
| --- | --- | --- |
| `ArrayBoundsConstraintChecker` | Array out of bounds | `idx < 0`, `idx >= length` |
| `DivZeroConstraintChecker` | Division by zero | `rhs == 0` |
| `OverflowConstraintChecker` | Overflow | `sinkPredicate` |
| `UnderflowConstraintChecker` | Underflow | `result < typeR.lo` |

The implementation class of the interval abstraction is `checkers/boundary/Range.java` (**not** `Interval` — that class does not exist),
and the `Range` with a method length threshold is defined at `:56`.

The array-bounds rule asks **two** questions, and they are about two different values.

The first -- "can the index be negative?" -- is a question about the INDEX, and the interval lattice
answers it. The second -- "can the index reach past the end?" -- is a question about the ARRAY, and
the index's range cannot answer it: an index of 4 into a four-element array is out of bounds even
though 4 is perfectly non-negative.

**A comparison with a constant does not make the interval wider.** The lattice narrows a guard by
JOINING, and a join keeps the WIDER of the two intervals. The interval a comparison implies has two
ends, and only one of them is a fact: `index < 3` says the index is at most 2, and the other end is
the type's minimum, which the comparison says nothing about. Joining that end in dragged the type's
minimum into the live range, and the live range stopped saying that a counter which starts at 0
cannot be negative. The rule that asks "can this index be negative?" then fired on

```java
for (int index = 0; index < 3; index++) {
    data[index] = 1;               // reported as (index < 0)
}
```

while the same program with the redundant guard written out -- `if (index >= 0)` -- was silent. So
the interval a comparison implies takes the end the comparison STATES and the end the variable has
been ASSIGNED -- the range of values the program has actually put into it. What the comparison adds
is then exactly what it says. The bound the loop states is about the TOP of the counter's range, and
it must not cost the BOTTOM of it. A parameter has been assigned nothing, so its end stays the
type's, and the comparison says nothing about that end either.

So `ArrayBoundsConstraintChecker` keeps the length itself. The allocation gives the length to the
variable it fills (`new int[4]`), a copy of the array carries the length with it
(`int[] alias = data;`), and a variable that is given something else loses it. The rule then asks
whether the index can reach that length, and it asks it of the value the program holds AT THE
ACCESS -- the value the reaching writes agree on. When the writes disagree, the rule falls back to
the index's ASSIGNED range -- the join of every value the index was given -- and fires when the
index's largest possible value reaches the length.

**The length is a NUMBER the program compares with.** A loop that counts to the length of an array
-- `for (int i = 0; i < items.length; i++)` -- compares with a number on every step, and a number
the analysis knows is what the comparison can narrow the counter with. The length was known to the
checker that tracks the lengths of arrays, and it stopped there: it never reached the interval
lattice, so the comparison could not narrow anything, the loop's bound was a number nobody had,
and the index that leaves the array on the last step was not reported.

```java
int[] items = new int[4];
for (int i = 0; i < items.length; i++) {
    items[i + 1] = 9;            // reported as (t_t3 >= 4)
}
```

The length reaches the lattice through a HOOK. The base class asks its subclasses what an
instruction returns, and the checker that tracks the lengths answers for the two ways a program
asks for one: the CALL (`len(items)`) and the read of the member (`items.length`). A checker that
does not track the lengths answers nothing, and the length stays unknown -- and then the rule that
asks "can this index reach the end?" says nothing either.

A length in a VARIABLE is the same length, because the value is copied like any other value:
`int n = items.length;` puts the number into `n`, and a loop that counts to `n` is bounded the
same way.

**The counter of a loop is bounded by the loop's OWN condition.** The counter is raised AFTER the
access that uses it, and the engine walks every block once, so the values the counter was assigned do
not say how far it counted -- they say it started at zero. The loop's condition says the rest: the
counter walks up to the bound, so the bound IS a value the counter takes.

```java
int[] small = new int[2];
for (int i = 0; i < 4; i++) {
    small[i] = 9;                // reported as (i >= 2)
}
```

**Why the condition and not a guard.** A guard states an upper bound, and an upper bound is not a
value the program reaches: `int i = 5; if (i < 10) { arr[i] = 1; }` says the index is at most 9, and
the index is 5. The loop's condition is different -- the counter walks up to the bound, so the bound
is reached. The bound therefore comes from the LOOP, and the rule reads it off the loop's own
condition.

**How the loop is found.** A loop is a BACK EDGE: a jump whose target is a block above the jump. The
natural loop is the head plus the blocks that reach the tail without passing through the head. The
loop's TEST is the branch whose two arms are on different sides of that set -- a branch inside the
body has both arms inside it, and the branch that ends the loop has one arm outside. The comparison
may sit in the block BEFORE the branch (the front end puts the comparison after the label and the
branch after the comparison), so it is looked up backwards from the branch. `LT` gives a bound the
counter does not reach, `LE` gives one it does, and any other comparison gives no bound.

The rule asks for the LARGEST of the two upper ends it has -- the end of the range the index was
assigned, and the loop's bound. Both are upper bounds on the value the index holds at the access,
so the larger is the one that cannot be too small; the smaller would trust a bound the program never
reached.

**What this does NOT claim.** The bound is a bound on the variable the loop's condition COMPARES, so
a loop whose condition compares something else says nothing about the index. A counter that counts
DOWN is not bounded this way -- `for (int i = 3; i >= 0; i--)` has no upper bound in its condition.
The bound says nothing about an index that comes from elsewhere: `items[other]` inside the loop is
still reported as possibly negative. And where two loops bound the same variable, the TIGHTER bound
wins, because both hold at once.

**Python counts a negative index from the END.** `items[-1]` is the last element of a list, and it
is legal; `items[-5]` of a four-element list is an `IndexError`. The lower bound of a Python index
is therefore minus the LENGTH, not zero: the rule asks `(index < -length)` where it knows the
length, and it says nothing where it does not -- a dictionary, a list read from a file, a
parameter, none of which the analysis can work out the length of. A rule that cannot say something
does not report it. Java and TypeScript keep the bound at zero, because a negative index is an
error there.

**A place holds the array, and the length travels with it.** A write of an array into a place puts
the length into the place (`holder.data = new int[4]`), and a read of that place takes it out again
(`holder.data[index]`). The length is still the FUNCTION's: a place filled by another method has no
length here, because the array in it was allocated somewhere this function has not seen.

**A place is a PATH, and not a receiver and a field.** The front end does not name a place the way
the program does. It reads `outer.inner` into a TEMPORARY, and it reads it into a DIFFERENT temporary
each time -- so the write of `outer.inner.data` and the read of it land in two variables that share
nothing but the name of a temporary. A place keyed by the receiver's variable name therefore sees two
places where the program has one, and the length does not travel. A place keyed by the PATH --
`outer.inner.data` -- is one place, and the length travels. The path is built from the reads that
produced the receiver, so a chain of reads of any depth ends at the same place:

```java
outer.inner.data = new int[4];   // the path outer.inner.data holds the length 4
outer.inner.data[index] = 1;     // the same path, and the index reaches the length
```

Writing a place forgets the places UNDER it: the middle field of the example above now holds another
object, and the length that belonged to the old object's member is a fact about an array that is no
longer there.

**The length is a VALUE the program can use.** `int n = data.length;` is ordinary code, and when `n`
is used as an index the rule has two questions to ask about it. The first is whether it can be
NEGATIVE: the length of an array never is, so "the index may be negative" is a finding about a number
that cannot be negative. The second is whether it can REACH the end of the array it indexes: when the
number is known, it is the number the array was allocated with.

```java
int[] a = new int[4];
int n = a.length;   // n is the length of a: it is 4, and it is never negative
int[] b = new int[4];
b[n] = 1;           // one past the end of b -- reported as (n >= 4)
```

**The FACT and the VALUE are kept apart.** A length is never negative even when its NUMBER is not
known: an array that arrived as a parameter has no length here, but the value that was read out of it
is still a length. So the rule keeps two facts about a variable -- that it HOLDS a length, and what
that length IS -- and the first one does not wait for the second.

**The length travels through a PLACE as well.** A place can hold a length the way a variable can:
`n = data.length` puts one into the place, and the read of the place takes it out again. A name the
module SHARES with a function of its own lives in the SCOPE OBJECT, so the store and the read are a
place and not a variable -- and a length tracked per variable alone stops at the store, and the rule
goes on saying "the index may be negative" about a length.

**The length is read three ways.** Java reads the member "length" on the array (a FIELDLOAD whose
field is "length"), the side cars read the attribute of the same name in the receiver's namespace (an
ARRAYLOAD whose key is the name "length"), and Python and PHP have no member to read at all: they
ask for it with a CALL -- `len(data)` and `count($data)`. A member called "length" on something that
is not an array is not a length, so the receiver's type is asked before the name is accepted.

**A call that asks for a length.** Python's builtin is named by its owner: `builtins.len/1` says the
name is the builtin's and not the program's own function. PHP has no such owner -- `count` is a
global function -- so the evidence is the call itself: a call of `count` that the file does not
declare is an UNINTERPRETED call, and the one the engine could not see into is the builtin. A call
the file DOES declare is the program's own function, and a method that happens to be named `count` is
not the builtin either.

**The length is NOT put into the range lattice.** The lattice that tracks the index's interval
narrows a guard by JOINING, and a join is a union: a guard that narrows an interval to [0, 4] makes
it [0, MAX] again. A length in that lattice would therefore widen every interval it touched, and
`for (int i = 0; i < data.length; i++)` would turn into a fresh "the index may be negative". The rule
keeps the length OUT of the lattice and asks about it itself. What that costs: the length does not
combine with arithmetic (`data.length + 1` is still unknown), and a guard written as
`i < data.length` is not narrowed -- it says nothing, as it did before.

**The length crosses the call, and the question is asked at the call.** The two halves of the
out-of-bounds question live on opposite sides of a call: the CALLEE knows which index it uses, and
the CALLER knows how long the array it passes is. Neither side knows both, so one side has to tell
the other. The callee publishes the index it uses on each parameter's array
(`Operation.ArrayIndexUse`), and the caller compares it with the length of the array it passes:

```java
static void write(int[] data) { data[4] = 0; }   // publishes "parameter 0 is indexed with 4"
write(new int[4]);                              // the length is 4 here, and 4 >= 4
```

The finding is reported at the CALL, because that is where both halves are known. A callee whose
index nobody can bound publishes nothing -- "the index may be anything" says nothing about how long
the array has to be -- and a caller whose array has no known length gets no finding.

**The length is a fact about ONE allocation.** A variable that holds two arrays of two lengths
(`flag ? new int[1] : new int[9]`) has no length at all: the length the walk saw last is a fact
about one of the two arrays, and the program may hold the other one. The length therefore survives
only while every assignment to the variable agrees on it.

**A place has two spellings, one per front end.** Java's front end writes an attribute as a
FIELDSTORE and reads it as a FIELDLOAD, so the place is the receiver's PATH extended by the field's
name. The side cars keep an attribute in the receiver's NAMESPACE and address it by name -- an
ARRAYSTORE and an ARRAYLOAD whose index is the attribute's NAME -- so the place is the receiver's
PATH extended by that name. The same program is therefore a field in one language and a keyed access
in another, and a tracker that knows only one of them is silent in the other.

**The value AT THE ACCESS, and not the join of every value the index was given.** The upper bound
asks one question -- can the index reach past the end? -- and it asks it of the value the program
holds where the access is. The engine knows that value when every write that reaches the access put
the same constant there, and the rule asks for it first: `index = 7; index = 2;` leaves the index at
2 at the access, and the 7 is a value the program no longer has. The join of every value the index
was given is the FALLBACK, not the answer: it is the join over TIME, and it carries the values that
were overwritten. When the writes disagree -- two arms that write two different indexes -- the value
is not known and the join decides, because on the path where the index is the larger one the access
really is past the end.

**A condition the program has already decided decides its arm.** A branch on a comparison the
program has decided keeps only the arm that can run, and a branch on a CONJUNCTION of comparisons is
decided the same way: `index >= 0 && index < 4` is false when either half is false, so with an
index of 7 the arm cannot run -- and the access inside it is not a finding. The reader used to look
for a comparison and stop there, so a compound condition left its arm alive in the analysis and the
code that cannot run was still reported.

**A name the MODULE keeps to itself is a variable, and a guard on it reaches its use.** Python's
module level is a scope like any other, and a name bound there is a global: a function of the module
may read it. The side car therefore keeps such a name in the module's scope object -- a SLOT -- so
that the function can read it, and reading a slot produces a FRESH TEMPORARY every time. At the
module level that made the guard and the use of the name two different variables, so a guard the
program had written (`if index >= 0:`) said nothing about the index that followed it, and the rule
reported an index the program had already proved to be in range. The same held for the chained
comparison Python writes as one guard (`if 0 <= index < len(items):`).

The slot exists for the names an inner scope TOUCHES: a function that reads the name as a global, a
class body that reads it, a function that writes it by `global`. A name that no inner scope touches
is the module's own local variable, and it is held in a variable -- so the guard and the use name
the SAME variable, and the guard reaches the use. The rule for a slot is therefore: a name is a slot
when something around it can see it, and a plain variable when nothing can.

The join is the fallback, and not the live range: the live range is narrowed in place by the guards,
so `if (data >= 0)` leaves it at `[0, MAX]`, and a rule that read the largest value of that would
report the very guard the programmer wrote to keep the index in range. The guards are not
assignments, so they do not narrow the join.

Two things the rule deliberately does NOT say:

- **An array whose length is not known gets no upper bound at all.** An array in a place that
  another function filled has no length here, and neither has an array of two possible lengths. The
  rule cannot claim an index is out of bounds when it does not know how long the array is. An array
  that arrives as a PARAMETER is the one case that has an answer, and the answer is asked at the
  call: the caller knows the length.
- **The root is part of the path.** Two objects with two different lengths in the same member do not
  share one, and a receiver that is reassigned forgets the lengths of the places it used to hold: the
  same name can name a different object later on, and the length that belonged to the old one is a
  fact about an array that is no longer there.
- **An index nobody can bound says nothing about the upper bound.** The rule compares a number with
  the length, and an index with no number cannot be compared. That is the taint rule's business --
  `dfa-taint-unchecked-array-index` is the rule that says "this index came from outside".

**Where it is pinned.** `ArrayBoundsUpperBoundTest` (in `plumb-dfa`) pins the allocation and the
copy, and `ArrayBoundsFieldLengthTest` pins the Java spelling of a place: one case says the array's
length reaches the reader through the field, one says the field of `this` does too, and the controls
say that an index inside the array is silent, that two objects with two lengths do not share one,
that a receiver which was reassigned forgets its fields, and that a field filled by another method
has no length here. `AttributeArrayLengthE2ETest` (in `plumb-main`) runs the real scan over the other
spelling: one program per side car language, each with the array in an attribute and the index
reaching past the end, and the control beside it with an index that stays inside.
`ArrayBoundsDecidedConditionTest` (in `plumb-dfa`) pins the two shapes the value at the access
settles: a compound condition that cannot hold leaves its arm unreported, and an index that was
overwritten before the access is not reported either. Its controls say that the index which really
is past the end is still reported, that two arms writing different indexes are still reported, and
that a guard on one side only does not make the other side safe. `DecidedConditionE2ETest` (in
`plumb-main`) runs the same claim as a real scan, in four languages.
`ArrayBoundsLoopGuardTest` (in `plumb-dfa`) pins the counter of a loop: a counter bounded by a
constant is not reported for the lower bound, and the same program with the guard written out agrees.
Its controls say that an index which comes from outside the program is still reported, that a
counter which really does count below zero is still reported, that a counter counting down to zero
is not reported, and that a guard on another variable does not silence the index.
`PythonNegativeIndexE2ETest` (in `plumb-main`) pins the Python lower bound: a negative index
inside the sequence is not reported, an index below minus the length is, an index the program does
not know is still reported, a dictionary's key is not a position, and the same program in Java is
still reported.
`ArrayBoundsCrossFunctionTest` (in `plumb-dfa`) pins the length that crosses a call: the index
that reaches the length of the array the caller passes is reported AT THE CALL, the index that
stays inside is not, the receiver slot of an instance method does not shift the argument, a
callee nobody calls is silent, a caller that does not know the length is silent, a copy of the
parameter's array is the same array, and a variable that holds two arrays of two lengths has no
length at all.
`LoopBoundFromLengthTest` (in `plumb-dfa`) pins the loop whose bound is the LENGTH of an array:
the index that leaves the array on the last step is reported, the index that IS the counter is
not, the length in a variable is the same length, the constant bound that already worked still
fires, and the length of an array this function did not allocate says nothing.
`LoopBoundLengthE2ETest` (in `plumb-main`) runs the same claim as a real scan, in Python, Java
and TypeScript.
`LoopCounterBoundTest` (in `plumb-dfa`) pins the loop whose counter IS the index: the counter that
counts to the length of another array and writes into a shorter one is reported, the one that
counts to a constant longer than the array is reported, the one that counts to the length of the
array it writes into is silent (the silence is the point), the one that counts DOWN is silent, a
bound below the length is silent, and an index that comes from outside the program is still
reported. `LoopCounterBoundE2ETest` (in `plumb-main`) runs the same claim as a real scan, in
Python, Java and TypeScript, and keeps the Python case as the control that shows the shape was
the shape and not the language.
`ArrayBoundsNestedFieldLengthTest` (in `plumb-dfa`) pins the NESTED place: the array is put in
`outer.inner.data` and read back, and the length reaches the reader; the chain is three deep and
the length still reaches; and the controls say that an index inside the array is silent, that two
objects with two lengths do not share one, that a replaced middle field forgets its members, that a
reassigned root forgets its places, and that a nested field filled by another method has no length
here. `NestedAttributeArrayLengthE2ETest` (in `plumb-main`) runs the same claim as a real scan, in
the four side car languages.
`ArrayBoundsLengthValueTest` (in `plumb-dfa`) pins the length AS A VALUE: an index that is the length
of a four-element array and reaches the end of a four-element array is reported on the UPPER bound;
the same index inside a ten-element array is silent; the length of an array in a field is known; a
copy of the length is the length; a length put in a field and read back out of it is the length; and
the length of an array that arrived as a parameter is unknown -- the rule then says nothing about the
upper bound, because it does not know the number, and it still says nothing about the lower bound,
because a length it cannot number is never negative.
`ArrayLengthValueE2ETest` (in `plumb-main`) runs the same claim as a real scan, in the four side car
languages -- and in Python it runs it twice, once inside a class and once at the MODULE level, where
the names are the module's own -- and adds the control: a `count` of the program's own is
not the builtin's length.
`PythonScopeSlotLoweringTest` (in `plumb-frontend`) pins the SHAPE of the module's scope: a name
that no inner scope touches is held in a variable, the guard on it and the use of it name that same
variable, and a name a function of the module reads is still a slot -- so the value still crosses
into the function. `PythonModuleScopeE2ETest` (in `plumb-main`) runs the same claim as a real scan:
a guard on a module-level name reaches the index, a chained comparison reaches it too, an index with
no guard at all is still reported, and a name a function reads still carries its value into the
function.

### 3.3 Points-to analysis (points-to)

`points/PointsToSolver.java`. The source explicitly declares this to be a **constraint propagation solver, not a tabulation solver**
(`:38-40`), with the structure referencing Qilin (`:36`).

- **Heap abstraction**: field-sensitive `(receiver, name)` (`:173`), array cells (`:176`), and separate
  Map/List `containerCells` (`:141`)
- **Context-sensitive**: `AbstractObject.Policy` has three levels, the default being **`CALL_SITE` (1-CFA)**
  (`points/AbstractObject.java:309`), overridable through `TuningConfig.effectivePointsToPolicy()`
- **Call binding**: a call's receiver is bound to the callee's receiver variable -- `this`, a LOCAL in
  TypeScript, JavaScript, Java and PHP, and `self`, the first PARAMETER in Python -- so a method knows
  which object it was called on, and two objects of one class are two locations rather than one
- **Construction binding**: a `NEW` binds the object it allocates to the receiver variable of the class's
  initialiser -- the constructor the program wrote, or the synthetic one a front end writes for a class that
  declares none -- so the members the initialiser writes belong to the object the allocating code holds.
  Without it, a field written in a constructor was written on an object nobody has, and a member of that
  member was not a location. The binding is made only where the initialiser takes no argument of its own:
  an initialiser that is HANDED an argument by the caller is a handover the engine does not model yet, and
  binding the receiver there would make the initialiser's parameter -- which the engine treats as a trust
  boundary -- the origin of every read of a member the field wrote, so a member holding a constant would be
  reported
- **No use of Z3**: there is no solver reference anywhere under `points/`; Z3 only appears in the path conditions of `solver/`
- Solved once (`DfaEngine.solvePointsTo`, `:1207`); on failure it degrades to "no alias information" rather than crashing

### 3.4 Control-flow checks (controlflow)

There are 17 classes under `checkers/controlflow/`, and they **all directly `implements DfaChecker`, with no common base class**:
`DeadlockChecker`, `CollectionSelfReferenceChecker`, `IteratorConcurrentModificationChecker`,
`ServletAtomicityDfaChecker`, `XxeChecker`, `EqualsCalledOnNullChecker`, `OffByOneChecker`,
`MissingCryptoInitChecker`, `TryCatchFinallyChecker`, `UnlockNotLockedChecker`,
`OrmUnnecessaryGetDfaChecker`, `SingletonRaceDfaChecker`, `OrmLostUpdateDfaChecker`,
`CompareWithSelfChecker`, `OrmLoadNullCheckDfaChecker`, `UncaughtExceptionPropagator`,
`DeferredReleaseInLoopChecker`.

They are 17 independent TAC pattern checkers that merely share a package name; they are **not** some unified dataflow analysis.

---

## 4. Nullability: a three-valued fact domain

`AnalysisContext.mayBeNull(...)` (`engine/AnalysisContext.java:802`) is a **forward to the points-to
solver** and stores no facts itself. The five channels are private fields of `PointsToSolver`:

- `nullFields` `:173`
- `nullArrayCells` `:176`
- `nullContainerCells` `:179`
- `nullReturns` `:182`
- `nullVars` `:185`

**Three-valued semantics** (`PointsToSolver.java:115-132` explains why null cannot be modelled as an `Obj` sentinel: all
nulls would alias each other and pollute `mayAlias`):

| objects | null fact | Conclusion |
| --- | --- | --- |
| Non-empty | Absent | Definitely an object |
| Empty | Present | Definitely null |
| Empty | Absent | **Unknown** (never equal to null) |

⚠️ `AnalysisContext.java:802-806` — its javadoc explicitly warns: `mayBeNull == false` is **not** a proof of non-null
(unmodelled writes leave no trace). This is the same invariant as "an empty set does not prove safety".

---

## 5. Z3: false-positive filtering only

Z3 has exactly **three** call sites in the whole engine, all of them in `TaintedCheckerBase.java`:
`TaintedCheckerBase.java:5561` on the sink reporting path, and `TaintedCheckerBase.java:5881` and
`TaintedCheckerBase.java:5889` at a call site.

The reachability check happens in **one** place, `TaintedCheckerBase.isPathSuppressed`, on the sink
reporting path. Both sink paths go through it: the CALL path and the constructor path
(`checkSinkAtNew`), because a constructor is a sink like any other call.

It answers the question in two steps, and the order matters:

```java
// 1. The arithmetic contradiction. Decided here, where the answer is exact.
if (sourceHasContradictoryGuards(av, ctx)) return true;

// 2. The solver, for a predicate a subclass supplied.
String composed = composePathCondition(pathConditionForSink(av, family, ins, ctx));
if (!composed.isEmpty()) {
    SolverZ3Bridge.Result r = solverBridge.check(composed, Map.of());
    if (r == SolverZ3Bridge.Result.UNSAT) return true;   // suppress
}
```

**The contradiction is decided arithmetically, not by the solver.** Both bridges treat a variable
they cannot bind as free and answer SAT, which is the conservative answer they are designed to
give: "the path might be reachable". A contradiction between two bounds is a statement about
arithmetic, and arithmetic decides it exactly -- no quantifier over the variable's possible values
is needed. Two bounds on the same variable that no value satisfies both (`n > 5` and `n < 3`)
mean the source cannot hold such a value, so it cannot reach the sink.

Only the **source variable's** guards are consulted. A guard on another variable says nothing
about whether this source reaches the sink, and two guards recorded at different points in the
function are not both in force at the sink. Both restrictions exist so that the check cannot
suppress a finding that is real.

### 5.1 The cross-function check: a callee's PRECONDITION

The two call sites at `:5726` and `:5734` answer a different question: **can the call at this
instruction complete normally?** They are the only place where a contradiction across a function
boundary is possible at all, and the reason is worth stating precisely.

A callee can publish facts about its own variables -- the guards it holds, the conditions its
return value satisfies. Those facts are about **the callee's variables, at the callee's exit**,
while the caller's guards are about **the caller's source variable, at the caller's sink**.
Conjoining them is a statement about two different variables at two different points, so it is not
a contradiction even when the solver says UNSAT: it would be a coincidence of names. That is why
the mechanism existed and never fired -- not a missing line, a shape that cannot contradict.

The one cross-function fact that CAN contradict the caller's guards is a **precondition**: the
callee says "this argument has to satisfy P, or the call throws".

```java
static String check(String s, int lim) {
  if (lim <= 0) {
    throw new IllegalArgumentException("limit must be positive");
  }
  return s;
}
```

The callee publishes the requirement by recording the **negation of the guard in force at each
guarded throw** (`recordFormalPreconditions`), against the formal parameter it constrains. The
caller then, at the call site (`callCannotCompleteNormally`):

1. instantiates the precondition on the argument **this call** passes -- the callee's formal name
   is replaced by the caller's variable name, so the two sides are the same variable;
2. conjoins it with the caller's own guards on that argument, taken from the **path-scoped** set
   (the guards in force at the call, not the function-wide union -- see below);
3. asks the solver, and also asks the arithmetic contradiction check, because the pure-Java
   fallback bridge treats an unbound variable as free and can never decide this;
4. concludes: the callee throws here, so the call never returns.

A call that never returns does not assign its destination and does not write into the caller's
variables. So nothing the callee returns reaches the caller's sink, and the taint does not travel
through the call. `Operation.SolverZ3Precondition` carries the condition in two forms: the
predicate string for the solver, and the structured comparisons for the arithmetic check.

The precondition is a **necessary** condition, so leaving a throw out can only make it weaker.
Two further restrictions keep the check from suppressing a real finding:

- Only **guarded** throws count. An unconditional throw is a different and stronger statement
  ("this function never completes normally"), and it is left to the conservative reading.
- Several preconditions for one formal are **alternatives**, not a conjunction: the summary cache
  merges same-signature functions by set union, and a codebase has many functions that share one
  signature. The call completes normally when ANY of the variants does, so the disjunction is the
  sound reading and a vacuous one is refused.

- `pathConditionForSink` (`:8021`) has a base-class implementation: the conflicting pair as a
  predicate, so the reader of a finding can see why it was suppressed. A subclass may override it
  with a predicate the solver can evaluate.
- The semantics are unambiguous: the check is **only used to suppress false positives, never to
  discover defects** (`:3955`)
- The call chain: `CachedZ3Bridge` (LRU of 4096 entries, `solver/CachedZ3Bridge.java:51`) →
  `Z3Bridge` (native Z3, falling back to `LocalSolverBridge` on failure)
- `StructuralImply` (`solver/StructuralImply.java:54`) is a cheap first-level decision that comes before SMT
  (`x >= N` implies `x != 0` and the like, `PathCondition.java:157`)

**`path_sensitivity` is a real switch.** `none` turns the whole check off and every finding
fires; the other modes turn it on. The engine also skips collecting the guards when the check is
off, because the collection is real work per instruction. An unrecognised value is treated as
`full`, so a typo in a configuration file keeps the filter rather than silently dropping it.

### 5.2 PathCondition and GuardTracker are two different things

| | PathCondition | GuardTracker |
| --- | --- | --- |
| Location | `solver/PathCondition.java:157` | `taint/GuardTracker.java:51` |
| Shape | A **list of predicate strings** in a mini-DSL | A **structured guard stack**, one per function |
| Lifetime | Accumulated along the path | Reset per function (`:48-49`) |
| Uses Z3 | Two-level decision through `GuardStore` | **Does not reference Z3 at all** |

The only point where the two meet is one-directional: the checker reads the structured guards from `GuardTracker`, then
**stringifies** them into the `GuardStore` (for example `DivByZeroChecker.java:203-207`), and records
`Operation.SolverZ3Predicate` in the summary.

Z3 is provided by `tools.aqua:z3-turnkey`, which automatically downloads the native library for the platform.

### 5.3 The native library's temporary directory does not accumulate

`tools.aqua:z3-turnkey` does not download anything at run time: it **vendors** the platform's shared
libraries, and its loader unpacks them into a fresh temporary directory -- about 18 MB -- and loads
them from there. The loader registers the directory and its files with `File.deleteOnExit()`.

**Why the directories are not removed.** A loaded shared library cannot be deleted on Windows: the
process holds the file open, so the exit-time deletion fails, and the loader's exit hook does not
report the failure. So every process that touches Z3 leaves one directory behind, and the count
follows the number of PROCESSES, not the number of solver calls -- measured: six solver calls
produce one directory, and a corpus run forks one JVM per driver, so a run leaves one directory per
driver (13 to 14 per run, about 250 MB; 134 directories and 2.3 GB had accumulated on one machine).

**Why there is no switch to turn.** The loader's `getTemporaryLibraryDir` calls
`Files.createTempDirectory("turnkey", ...)` with no property to redirect it, and the native class's
static initializer calls `TurnKey.load` unconditionally -- there is no "try the system library
first" branch to fall into. The only place the directories can be cleaned up is the scanner's own.

**What the cleanup does.** `Z3NativeLibraryCleaner.clean()` runs before the library is loaded, once
per process. Two rules decide which directories are leftovers:

| Rule | What it decides |
| --- | --- |
| the shape | the directory is the loader's only if it holds the library the loader unpacked -- the name alone is a convention any program may follow |
| the age | the directory was on disk before this process started, with a margin wide enough to cover the loader's unpack-to-load window |

The removal stops at the first file it cannot delete: a file in use means the directory belongs to a
live process, and taking the rest of that directory away would take files that process may still
need.

**Why it runs before the library is loaded.** The loader creates the directory it unpacks into when
the library is first used. Running the cleanup before that moment means the directory this process
is about to create cannot be one of the candidates -- not by a rule about ages, but by there being
nothing there yet.

**Why it runs once per process.** Listing the temporary directory costs about 20 ms on a machine
with a few thousand entries in it, and the solver asks its questions one at a time, so a cleanup
per question would be a cleanup per question for nothing: the leftovers it removes are the ones a
PREVIOUS process left, and they are all gone after the first pass.

**What it does not fix.** The process's own directory stays until a later run removes it: the
loaded library is locked, so no process can remove the one it is using.

**Where it is pinned.** `Z3NativeLibraryCleanerTest` (in `plumb-dfa`) looks at the directories
themselves -- a witness that only checked the solver's ANSWERS would pass on a machine with
nothing to clean, because the answers are the same whether the directories are there or not. The
witness plants directories of the loader's shape and says what happens to each of them.

---

## 6. Call graph

`cg/CallGraphStrategyFactory.create` (`:36-70`) actually supports:

| Name | Implementation |
| --- | --- |
| `cha` | `ChaCallGraphStrategy` |
| `rta` | `RtaCallGraphStrategy` |
| `vta` | `VtaCallGraphStrategy` |
| `1cfa` | `OneCfaCallGraphStrategy` |
| `2cfa` | `TwoCfaCallGraphStrategy` |
| `stub` | `StubCallGraphStrategy` |
| `cached:<name>:<path>` | `CachedCallGraphStrategy` |

The cross-TU `createCrossTu` (`:110-112`) only supports `global` → `GlobalCallGraphStrategy` (**the CLI
default**) and the cached variant.

⚠️ **Earlier documentation claimed that `0-CFA` exists; it does not exist in the code**, and an unknown name throws immediately
(`:64-68`) — it is not "missing from the documentation", it is "not selectable".

Note also: the `1cfa` here is a **call graph** strategy, and it is a separate switch from the `CALL_SITE` policy of the
points-to analysis in §3.3.

### 6.1 The context depth is a budget of call edges

`context_depth` (`tuning.yaml`, default `2`) says **how many call edges the engine may cross between the
analysed function and the origin of a taint**. It used to be an on/off switch: every value above zero
behaved the same way, so a user who measured depth `1` and depth `2` measured the same analysis twice and
concluded the setting did nothing.

| Depth | What may reach the analysed function's sink |
| --- | --- |
| `0` | nothing from another function — every finding is inside one function |
| `1` | a taint whose origin is in a direct callee |
| `2` | a taint whose origin is in a callee of a callee |
| `3` | a taint whose origin is three call edges away |

The mechanism, in five parts:

- **The summary carries the depth.** Every summary records the **fold depth** of the taint it hands out
  (`FunctionSummary.foldDepth()`): the number of call edges that taint has ALREADY crossed by the time
  it lands in the caller's hands. A function that read the source itself hands over a taint that has
  crossed one edge; a function that got the taint from its own callee hands over one that has crossed
  two.
- **The caller's own taint is charged nothing.** A taint that is a **formal's** taint — the caller's
  own value coming back through a parameter — never left the caller's frame, so it crossed no edge and
  the summary records `0`. A chain that passes the caller's own argument down three calls and back is
  found at depth `1`; charging it for the calls it travelled through would turn the budget into a false
  negative on the most common shape there is.
- **The caller pays what the summary says.** The fold happens only while
  `callee.foldDepth() <= context_depth` (`TaintedCheckerBase.java:6085`).
- **The depth is tracked per taint LABEL, not per variable.** A label names one taint fact and therefore
  one provenance; a variable that copies another variable's taint keeps the label, and with it the depth,
  so the copies need no bookkeeping at all — and a copy that cannot be missed cannot be miscounted.
- **A cut-off fold is a budget exhaustion, not a finding.** It is recorded on
  `AnalysisBudget.Dimension.CONTEXT_DEPTH`, which says "the findings are a subset of what a deeper budget
  would have found" — the same channel as a summary-cache refusal or a per-function timeout.

⚠️ **The budget grades the summary fold**, which is the channel that carries the taint's provenance. The
program-wide field view (`crossFnClassFieldTaint`, `accessPathTaintStore`) has no call-graph distance to
grade: at depth `0` a write made by another function is refused (a foreign write may not be consumed
inside one function), but at depth `1` and above that view is not graded further.

⚠️ **The per-checker `context_depth` in `checkers.yaml` is not read by any analysis code.** The effective
depth comes from `tuning.yaml`; `CheckerConfig.contextDepth()` has no caller. The two knobs therefore
cannot disagree today — because only one of them exists.

### 6.2 The arity separator of a callee signature is the last slash

A callee is spelled `<qualified name>/<arity>`: `Console.log/1`, `demo.ShapeScoped.run/2`. The arity
is a number appended at the end, so the separator is the **last** slash — and that is the convention
the repository's own code already follows (`CalleeKeyNormalizer`, `PointsToSolver`, `SinkFamily`,
`LanguageSemantics`).

**Why the qualified name may hold a slash of its own.** The script front ends spell a module as the
file's path under the scan root, so a file in a subdirectory has a module name that holds a slash:
`ts/Helper`. A function in that file is `ts/Helper.run`, and its call signature `ts/Helper.run/1`
holds **two** slashes. Only the last one separates the name from the arity.

**What a cut at the first slash costs.** The engine looks a call up twice: by the name and arity of
the **declaration** (`DfaEngine.nameArity` takes the segment after the last dot) and by the name and
arity of the **call** (`DfaEngine.nameArityOfCall`). When the two spellings disagree, the call
resolves to nothing — and a call that resolves to nothing is invisible to every contract that
depends on one:

| Contract | What it asks the call sites |
| --- | --- |
| the parameter-cleanliness contract | "does EVERY call site pass a value the analysis can prove clean?" |
| the content contract | "does every call site pass a container whose contents are provably clean?" |
| the parameter-origin map | "which origin does this parameter receive?" |

With the call unresolved, all three answer "unknown", the parameter stays a **trust boundary**, and
a member holding a constant is reported as tainted — with the parameter named as the origin. The
finding is a false positive produced by a missing edge, in a program that logs a literal.

**The rule.** Every parser that reads a callee signature splits it at the **last** slash.
`DfaEngine.nameArityOfCall` and `DfaEngine.qualifierOf` are the two that decide whether a call
resolves at all; the rest read the owner and the method name out of the same spelling. The rule
was implemented fifteen times, so it is now implemented once — see §6.4.

### 6.3 The directory layout does not change what the analysis finds

The rule above has a consequence that is worth stating on its own, because it is the only claim
that covers **every** contract at once: **the same program has to give the same findings wherever
it sits in the tree.**

A contract that reads a callee signature does not know whether the owner it holds is a package, a
class, or a path. The script front ends make it a path — `ts/Helper` — and a contract that cuts
the signature at the wrong slash then answers about a name the program never wrote. The layout is
the input that turns that mistake from a wrong answer into a right one, so the layout is what a
test has to vary.

**What the property is.** Scan the program twice — once at the root of the scan, once in a
subdirectory — and compare the two finding sets. They have to be equal. The flat scan is the
control: a rule that reported everything would satisfy "the subdirectory scan finds something", and
would be just as wrong as the defect. Equality is the claim, and the answer may be a finding or
silence, because a layout that turns silence into a finding is the same defect with the other sign.

**Where it is pinned.** `LayoutEquivalenceE2ETest` (in `plumb-main`) states it over seven shapes,
each of which reaches a different contract: a member of a member (the parameter-cleanliness
contract), an accumulator (the accumulator catalogue), a numeric parse (the numeric-parser
catalogue), a quoted literal and a doubled quote (the literal-context tracker), an exception message
(the throwable-message recognition), and a call across a function boundary (the summary and the call
graph). The corpus carries the same property: the cases of category 12 live under `src/ts`, so
their module names hold a slash already.

**Why it is a property and not a list of shapes.** The defect was never one rule getting one shape
wrong. Every contract that reads a callee signature reads it in its own file, and a fix in one of
them leaves the others answering differently. A claim about one shape cannot see that; a claim about
the layout can.

### 6.4 A callee signature is parsed in one place

The rule above was implemented **fifteen** times, each time in the contract that happened to need
it, and each of those copies was a place where the signature could be cut at the wrong slash. All
fifteen were: the arity separator is the last slash, and every one of those copies cut at the first.

The parse now lives in **one** place. `CalleeKeyNormalizer.splitCalleeKey` cuts the signature and
returns a `CalleeKeyParts`, and every contract that reads a callee signature reads that value.
There are 36 such reads in the engine, spread over 20 files.

**What the parts are.** The signature is cut at its **last** slash — the qualified name and the
arity — and the qualified name is then cut at its **last** dot — the owner and the method name. The
qualified name itself is carried as the signature spells it, because a cut can lose text: for a
qualified name that starts with a dot the owner is empty and the method is the rest, so the two
together are not the name.

**What the parts answer.** Three questions, and they are three questions:

| Question | Answer |
| --- | --- |
| does the signature carry an arity? | `CalleeKeyParts.hasArity` |
| does the qualified name hold a dot at all? | `CalleeKeyParts.hasOwner` |
| what is the owner — and may it be empty? | `CalleeKeyParts.owner` |

`hasOwner` and `owner` are different questions on purpose. A qualified name that holds no dot names
no owner at all; a name whose dot comes **first** has an owner, and that owner is empty. A contract
that guards on the first question must not be answered with the second.

**Where it is pinned.** `CalleeKeyPartsTest` (in `plumb-tac`) states the cut over the shapes that
have no other witness: an owner that holds a slash, a JVM internal owner, a name that names no
owner, a signature that carries no arity, a name whose dot comes first, and an arity that is not a
number. The contract-level witnesses (`CalleeAritySeparatorTest`, `CalleeSignatureSlashTest`,
`SummaryKeySlashTest`, `CalleeResolutionSlashTest`) and the end-to-end one (`LayoutEquivalenceE2ETest`)
pin the same cut from the outside.

**What is not in it.** The reads that are not copies of this parse stay where they are: PHP's
backslash separator, the scope separator of C++, the computed-property bracket form, and the
constructor suffix. They are a different rule, not a second copy of this one, and folding them in
would have made the shared parse answer a question it does not have. The owner separator now has a
reader of its own — see 6.6 — and the backslash and the scope are the next ones to move onto it.

**Why the rollback matrix collapsed.** The matrix for the previous round had four legs, because the
cut lived in four places. It has one now: reverting the single line that picks the separator turns
every witness that pins the cut **red** at once, and restoring it turns them green again.

---

### 6.5 Every read of a callee signature has a witness of its own

Section 6.4 says the parse lives in one place. It does not say that a read which was folded into it
can be **broken** — that a later edit to one of them would be noticed. The rollback matrix answered
that question, and the answer was no: of the ten reads the previous round folded in, none had a
witness of its own. They were held in place by the corpus and by nothing else.

A read no unit test reaches is a read a later edit can break without any test noticing. So the ten
were given witnesses — but only after measuring which of them *can* be witnessed, because a witness
that cannot fail is not a witness.

**How the question was measured.** The same question was asked twice of every read: once with the
shared parse as it is, and once with it cut at the **first** slash — the defect this whole line of
work is about. The two answers were diffed. A read whose answer does not change under the defect
cannot be witnessed by that defect, and that is a fact about the read rather than a gap in the
measurement.

**What the measurement says.** Nine of the ten answers change. One does not.

| The read | The answer changes? | What it answers |
| --- | --- | --- |
| `SinkFamily.moduleStripped` | yes | the class name left once the module is dropped |
| `SinkFamily.SinkPattern.receiverTypeOf` | yes | the receiver type of the signature |
| `SinkFamily.hasSimpleNameReceiver` | yes | whether the receiver is a simple name |
| `PointsToSolver.bareName` | yes | the method name of a container call |
| `PointsToSolver.resolveCallee` | yes | the declaration a call reaches |
| `PointsToSolver.constructedClassName` | yes | the class a constructor builds |
| `UncontrolledRecursionChecker.isSelfRecursion` | yes | whether a call re-enters its own method |
| `DeferredReleaseInLoopChecker.isRelease` | yes | whether a call releases something |
| `LanguageSemantics.methodNameOf` | yes | the method name of a callee |
| `ReturnsItsArgument.argumentIndex` | **no** | which argument a call hands back |

**The one that cannot be witnessed.** `ReturnsItsArgument`'s table holds the engine's own callee
names without an arity — `Object.freeze`, `Object.seal` — and none of them holds a slash. The read
strips an arity off the end and looks the rest up, so a signature whose qualified name holds a slash
can only produce a key the table does not have. The answer is the same under both cuts for every
signature tried, which makes this read **not observable**: no honest witness can be written for it.
It is recorded here as a known limit rather than dressed up as a covered case.

**The shapes that hold a slash.** Two front ends put a slash of their own in front of the class name:

- a **script** front end names the class behind the directory the file lives in, so a call inside a
  module reads `modA/store.UserStore.run/1`;
- a **Go** type is named `import/path.Name`, so a package-level function in a nested package reads
  `database/sql.Open/1` and a method of `*sql.DB` reads `database/sql.DB.Close/0`.

Both hold **two** slashes, and the arity separator is the last one. This is not a corner case: the
sink catalogue has a row for `^database/sql\.Open(/\d+)?`, for `^os/exec\.Command(/\d+)?` and for
`^net/http\.SetCookie(/\d+)?` among others — patterns whose owner *is* a slash-bearing path.

**The defect the first witness found.** The first of the new witnesses failed on its first run.
`SinkFamily.moduleStripped` had been rewritten in the previous round to read the class and the method
off the shared parse, and the rewrite dropped the dot between them: it produced `UserStorerun/1`, a
signature that names nothing. The previous round's corpus could not see it — the shape needs a
module-qualified receiver *and* a pattern that names the class by its simple name, and the corpus has
no such case — and neither could its witnesses, because they did not cover that read. That is what a
read without a witness looks like from the outside: the round that introduced the defect was green.

**What each new witness pins.**

| The witness | The read it pins |
| --- | --- |
| `SinkFamilyModuleReceiverTest` | a module-qualified receiver still matches the family that names the class |
| `SinkFamilyReceiverTypeTest` | the receiver type is read whole |
| `PointsToSolverCalleeKeySlashTest` | a call resolves, a constructor names its class, a container keeps its bare name |
| `DeferredReleaseInLoopSlashTest` | a release is found by its method name |
| `UncontrolledRecursionSlashTest` | a self-call is recognised under an owner that holds a slash |
| `LanguageSemanticsSlashTest` | the method name is read from the qualified name |

Six helpers became package-private for this: `SinkFamily.SinkPattern.receiverTypeOf`,
`SinkFamily.hasSimpleNameReceiver`, `PointsToSolver.bareName`, `PointsToSolver.resolveCallee`,
`PointsToSolver.constructedClassName` and `DeferredReleaseInLoopChecker.isRelease`. The codebase
already reads helpers this way when a test needs them — `UncontrolledRecursionChecker.isSelfRecursion`
and `LanguageSemantics.methodNameOf` are package-private for exactly this reason.

**Where the answer changes but the behaviour does not.** Three of the nine: `receiverTypeOf`,
`hasSimpleNameReceiver` and `bareName`. Their answers change under the defect, and their consumers
mask the difference. The bare-class pattern compares the receiver type with a *simple* name, and
neither `null` nor a module-qualified owner is one. The relaxed-variant gate matters only where a
front end could not resolve the receiver, and the slash-bearing owners that would change its answer
are matched by the strict form anyway. The bare name is switched on, and the wrong value is the
owner's first path segment, which matches none of the container operation names the rule knows.
Their witnesses therefore pin the **reading**, not an end-to-end behaviour — and saying so is the
point.

**What this machine cannot measure.** The Go sidecar is what emits the deferred call that
`DeferredReleaseInLoopChecker` reads, and it does emit it: the `defer` statement is lowered with
`Effect: "DEFERRED"`. What this machine cannot do is run it, so the Go corpus and the Go front end
remain unmeasured here. The Go *shapes* are measured — they are in the witnesses above — but a Go
program has not been scanned in this round.

---

### 6.6 The owner separator has a reader of its own

Section 6.4 put the **arity** separator in one place. The **owner** separator was still cut wherever
a contract needed it, and five of the control-flow checkers carried the same copy of that cut —
byte for byte, with the javadoc pointing at each other.

**Why it is a second reader and not the first one.** `splitCalleeKey` answers "where does the
qualified name end and the arity begin", and the qualified name it returns is cut at a **dot**. That
is the shape most front ends emit, but it is not the only one: the bytecode front end spells a class
and a member with a hash (`pkg.Class#run`), PHP spells a namespace with a backslash, and C++ spells a
scope with two colons. Those are a **different rule** — the separator is not a dot — and folding them
into the one reader would have made it answer a question it does not have.

So the separator is a **parameter**: `CalleeKeyNormalizer.splitOwnerMethod(sig, ".", "#")` and
`CalleeKeyNormalizer.methodNameOf(sig, ".", "#")`. The rule is the same everywhere — the owner ends at
the **last** separator, the method name is what follows it, and the arity is cut at the **last slash**,
the same separator `splitCalleeKey` uses.

**What changed.** The five copies of the control-flow cut are gone, and with them the two inline reads
that did the same thing by hand — `NullDerefChecker`'s name heuristic and
`UncontrolledRecursionChecker`'s self-call comparison. Seven places now go through one reader.

**What did not change, and the two exceptions.** The copies agreed with each other, so this is a
consolidation and not a behaviour change — with two exceptions, both in shapes that do not occur, and
both measured:

| Shape | Before | After | Why |
| --- | --- | --- | --- |
| `modA/UserStore/1` — a module path with no method | `modA` | `modA/UserStore` | the old answer read the module path as the method name |
| a null signature | an NPE in one of the five | `null` in all five | the other two already answered `null` |

**What is still separate.** The Jimple **paren** form (`pkg.Class#run(int):void`) is read by four ORM
and servlet checkers. The paren form is a *declaration's* signature rather than a call's, and
`canonicalCalleeKey` owns that shape. The PHP backslash and the C++ scope are a language's own owner
separator and the reader takes them as parameters, so they moved onto the reader in section 6.7.

**Where it is pinned.** `CalleeOwnerMethodTest` (in `plumb-tac`) states the cut over the shapes that
have no other witness: a dot owner, a hash owner, a name that owns nothing, a module path, a Go package
path, a nested class, a separator set that does not include the one the signature uses, a signature
without an arity, and a signature that names nothing. `OwnerSeparatorMethodNameTest` (in `plumb-dfa`)
pins the five checkers against the one reader.

**Why the matrix has two legs.** The reader can be broken two ways, and the witnesses have to catch
both: the arity cut at the **first** slash — the defect section 6.2 is about — and the owner separator
cut at the **first** occurrence. Each leg turns its own witnesses red. A third leg — the
multi-character rule dropped — belongs to section 6.7, which is where that rule comes from.

---

### 6.7 The owner separator has a rule about separators that are names

Section 6.6 gave the owner separator a reader of its own. Three contracts still cut the qualified
name by hand — the taint engine's method-name read, the semantics table's read, and the guard
tracker's owner read. They ask three different questions, and they cut the same way.

**Why the reader needed one more rule.** Scala spells its collection operators `owner.::`, and there
the double colon IS the method's name — there is no name behind it. A reader that cuts at the double
colon anyway answers with an empty name, and then the contract it feeds asks about a method the
program never wrote. So the shared reader now says it plainly: a separator of **more than one
character** does not separate when nothing follows it, and the separator before it does. A separator
of **one character** still separates when it ends the qualified name, so a qualified name that ends
in a dot answers with an empty method name — the same answer it gave before.

**What the three readers ask, and why they disagree on purpose.** The separators are a parameter, and
each reader passes the ones its own question needs:

| Reader | Separators | The question it asks |
| --- | --- | --- |
| `TaintedCheckerBase.methodNameOf` | `.`, `\`, `::` | "is this a **method** named trim?" — the answer is the last segment of the key whatever qualified it |
| `LanguageSemantics.methodNameOf` | `.`, `\` | "is this the **global function** trim?" — the answer is about the whole qualified name |
| `RegexGuardTracker.guardMatchOf` | `.`, `\` | "is this one of the standard library's own matchers?" — the owner has to be the module's own |

The semantics table leaves the double colon alone on purpose: `\PDO::trim/1` is a PHP **method** that
happens to be called trim, and a method must not inherit the semantics of the global function with
the same name.

**What did not change.** The three readers were compared with the shared reader over twenty-three
shapes — the ordinary ones, a PHP method, a namespaced global function, a Python module, a Java
class, a Scala operator, and the shapes where a separator ends the qualified name. The answers are
the same on every one of them.

The one place the shared reader and the copies disagree is a null signature: the reader answers
`null`, and the taint engine's read used to answer an empty string. The two copies keep their own
null guard, so their answers do not change — the disagreement stays inside the reader.

**What the measurement decided.** Two candidate rules were measured against the copies they would
replace, and the difference between them is not a matter of taste:

| Candidate | Rule | Verdict |
| --- | --- | --- |
| plain | the owner ends at the last separator | wrong on `owner.::` — answers with an empty name |
| named | a separator separates only when a name follows it | wrong on `owner.` — answers with the whole qualified name |
| **multi** | a separator of more than one character does not separate when nothing follows it | **the answers match the copies on every shape** |

**Where it is pinned.** `CalleeOwnerMethodTest` (in `plumb-tac`) states the rule over the shapes that
have no other witness: a double colon that ends the qualified name, a PHP method, a PHP namespace.
`OwnerSeparatorFamilyTest` (in `plumb-dfa`) pins the taint engine's read and the guard tracker's
read, and `LanguageSemanticsOwnerSeparatorTest` (in `plumb-dfa`) pins the semantics table's read —
including the double colon it deliberately does not cut at.

**Why the matrix has a third leg.** The reader can now be broken three ways: the arity cut at the
first slash, the owner separator cut at the first occurrence, and the multi-character rule dropped
— which is what makes `owner.::` answer with an empty name again. Each leg turns its own witnesses
red.

---

### 6.8 Four checkers read a shape that no front end emits

Four DFA checkers — `OrmUnnecessaryGetDfaChecker`, `OrmLoadNullCheckDfaChecker`,
`OrmLostUpdateDfaChecker` and `ServletAtomicityDfaChecker` — cut the method name out of a callee
signature by hand. They looked for a hash and a parameter list: `pkg.Class#run(int):void`.

**No front end emits that shape.** The lanes that reach the engine write:

| Lane | Shape it writes | Where it is written |
| --- | --- | --- |
| Java source | `pkg.Class.method/1` | `TacTranslator.methodSig` |
| Bytecode call site | `pkg.Class.method/1` | `JimpleOperandConverter.calleeSigOf` |
| Bytecode declaration | `pkg.Class.method(int)` | `JimpleToTacConverter` |
| Script side cars | `owner.method/arity` | `translator.mjs` |

The one callee signature in the repository that carries a hash is a hard-coded literal in the
bytecode lane — `java.lang.reflect.Array#length/0` — and it carries a slash, not a parameter
list. A shape that nothing produces is a shape that matches nothing, so these four checkers could
never fire.

**What the measurement said.** Four probes, each a textbook example of the defect the checker is
named after, scanned with the engine: **zero findings, all four**. The same files produced
findings from other rules, so the scan had run.

**What the fix had to contain.** The method name is read with the shared reader now, which cuts at
the dot and at the hash. But the method name was not the only thing wrong: three of the four
checkers also read the IR in a shape the front end does not produce.

| Shape | What the checker read | What the IR holds |
| --- | --- | --- |
| the receiver | `args[0]` is the receiver, so the servlet's attribute name was read off the receiver slot | the receiver sits in `args[0]`, the first user argument in `args[1]` |
| the allocation | a constructor is a call | `new User()` is a `NEW` instruction whose callee signature is `User.<init>/0` |
| the comparison | `u == null` is a branch | `u == null` is a `BINOP` instruction; the branch tests its result |
| the alias | the value binds the variable directly | the value lands on a temporary, and a `MOVE` carries it to the variable |
| the property | a property read is a field load | in PHP a property read is a container access — an `ARRAYLOAD` whose key is the property name |

**The separators the rules cut at.** A front end spells "the class and the member" in more than one
way: the JVM writes a dot, the bytecode lane writes a hash, and PHP writes `owner::member` with the
namespace behind a backslash. The reader takes its separators as parameters, so a rule that has to
recognise a call in **any** language is handed the reader that knows all four — the dot, the hash,
the namespace backslash and the double colon. The ORM rules are such a rule: they ask "is this an
ORM accessor" of a call that may come from any front end. Before that they were handed the dot and
the hash only, so a PHP call was never readable and the rules could not speak about PHP at all.

The double colon keeps the rule it has always had: a separator longer than one character does not
separate when nothing follows it, so Scala's `owner.::` still answers with a method named `::`.

**What firing revealed.** The corpus never asked for these rules — the runner passes `--rule` for
the rules its cases are about — so the corpus reading says nothing about them either way. Scanning
the corpus's own Java sources with only these four rules switched on says this — and this is the
reading **before** the ORM evidence gate that the rest of this section describes, because the
point of the table is what the rules said as soon as they could read a shape at all:

| Rule | Findings | What they are |
| --- | --- | --- |
| `orm-unnecessary-get-dfa` | 21 | every one of them a `java.util.Map.get` or a `java.util.List.get` whose result is unused |
| `orm-lost-update-dfa` | 17 | every one of them a plain object the program allocates and writes a field of |
| `orm-load-null-check-dfa` | 0 | the corpus has no load call |
| `servlet-atomicity-dfa` | 0 | the rule is off by default |

With the gate in place the same scan says **0, 0, 0, 0**: every one of those 38 was a collection
or a plain object, and the gate is what tells the two apart.

So the shape was the first defect and not the last one: **a method name is not an ORM.** A `Map`
has a `get`, a `List` has a `get`, a `Reader` has a `read`, and a program that never persists
anything has nothing to lose.

**What the languages said.** The rules are configured for `java, kotlin, scala`, but the mechanism
is not language-bound: the same read answers a TypeScript call, whose front end writes a dot.
PHP is where it did not answer at all — a PHP method call arrives as `owner::member`, and the
rules were handed a reader that knew the dot and the hash only. The method names the rules match
are a Java and Spring convention (`get`, `find`, `findById`, `load`, …), so on a language whose
ORM spells them differently — Doctrine's `findOneBy`, Python's `session.get` — the rules stay
silent. That is a limit of the name list, not of the reading.

The configuration said `java, kotlin, scala`, and a scan restricted to one language took it at
its word: the log reads `language filter: dropped the checker orm-unnecessary-get-dfa ([java,
kotlin, scala])`, and a PHP program with the defect reported nothing. The scope is `all` now,
because the mechanism has no language-specific part — the rule reads the callee's method name and
asks whether the owner is an ORM accessor.

**The ORM evidence.** What the DFA layer can see is two things, and neither is an annotation:

- The **owner** of the call — a type. A repository that extends `JpaRepository` is an ORM
  accessor because the program's class hierarchy says so; `java.util.Map` is not, whatever its
  name.
- The program's **own persistence calls**. A type the program persists somewhere is a type the
  program keeps as a record, and "this one was never persisted" is a statement about such a type.

The AST layer has the real answer — an `@Entity` annotation — and the AST rules use it. The DFA
layer's substitute is weaker, so it is used as a **filter**: a rule that cannot tell an ORM from a
collection stays silent rather than guessing. That trades recall for precision on purpose.

**What the evidence costs.** The limits are part of the contract, not a footnote:

| Shape | Visible? | Why |
| --- | --- | --- |
| a repository that extends a known ORM type | yes | the class hierarchy says so |
| a repository named `*Repository`, `*Dao` or `*DAO` | yes | the convention the frameworks use |
| a known ORM type by name (`org.hibernate.Session`, `javax.persistence.EntityManager`, `EntityManager`, `JpaRepository`…) | yes | the name is the type — except a bare `Session`, which is too common a name to accept on its own |
| an entity with a mapping annotation on a field | yes | the IR keeps the annotations of every declared field |
| an entity the program persists somewhere | yes | the program's own persist calls |
| an entity declared in another module and never persisted here | no | the DFA layer has no cross-module type table |
| a repository that extends nothing and is not named like one | no | nothing in the IR says it is an ORM |
| a class that both extends a base class and implements `JpaRepository` | no | the hierarchy table keeps one parent per class — the superclass is registered before the interfaces |

**Where it is pinned.** `OrmDfaCheckerMethodNameTest` (in `plumb-dfa`) runs six textbook examples
through the real Java front end and four counter-examples, and says what each checker fires on: a
repository by convention, a repository by hierarchy, a load whose null check is dead, an entity the
program persists elsewhere, an entity with a mapping annotation, and a servlet attribute read in
one method and written in another — against a `Map.get` that wastes no database hit, a
`Loader.load` that may well return null, an object the program never persists, and a find result
that IS read through a variable.

`OrmDfaCheckerPhpTest` (in `plumb-dfa`) runs the same claims through the **real PHP front end**,
because PHP is where the shapes differ: a method call arrives as `owner::member`, and a property
read is a container access rather than a field load. Its two counter-examples are the ones that
matter there — a find result whose property IS read has to stay quiet, and a transient entity the
program persists elsewhere has to be reported.

The source goes through the front end on purpose: a test that writes the TAC by hand proves the
checker against the TAC the test wrote down, and the defect was exactly that the engine never sees
the shape the checker read.

One more witness was hollow. `R812FollowupV2TraceVerificationTest` asserted its finding with a
condition that could only be false — the assertion never ran, so the case passed whatever the
engine did. It asserts unconditionally now.

**Why the matrix has a leg of its own.** The four checkers can be broken three ways: the shape
they read, the IR shapes they expect, and the ORM evidence they filter on. Each leg turns its own
witnesses red.

---

### 6.9 The ORM rules speak about each language's ORM

Section 6.8 gave the ORM rules a shape to read. The **names** they match were still a Java and
Spring convention, and the **calls** they could see were still only the ones the program resolves.

**What the measurement said.** A cross-language corpus -- one project root per language, each with
a repository-shaped accessor, a framework accessor, and a transient entity -- scanned with only
the three ORM rules on:

| Language | Before | After |
| --- | --- | --- |
| PHP | 0 | 4 |
| Python | 1 | 2 |
| TypeScript | 0 | 3 |
| ArkTS | 0 | 3 |
| Go | 0 | 1 |
| C# | 0 | 1 |
| **total** | **1** | **14** |

The Java corpus answers **0 before and 0 after**: with the ORM evidence gate in place there is
nothing in it for these rules to say, and the change did not make one up.

Two separate defects were behind the numbers that did not move.

**The first: the names are the names of an ORM.** Spring Data says `findById`, Doctrine says
`findOneBy`, TypeORM says `findOne`, SQLAlchemy's session says `get`. The rules knew only the
first, so on every other language they said nothing while the code they were written for was right
there. The names now live in `OrmVocabulary`, one table per language.

**The spelling is the language's too, down to the capital.** EF Core spells its read `Find` and
GORM spells its own `Find`, with a capital F, while the JVM's ORMs spell it in lower case. A table
that held only the lower-case spelling was silent on the two ecosystems that use the capital one --
and EF Core's `DbSet.Find(id)` and GORM's `db.Find(&users)` are the reads those programs make
most. Measured: on a C# program whose accessor is `Microsoft.EntityFrameworkCore.DbSet`, the call
carried the right owner and still said nothing, because the name was not in the table.

**Why the table is per language and not one big table.** A name like `find` is not an ORM name on
its own: a `List` has a `find`, a `Map` has a `get`. What makes a call an ORM call is the PAIR --
the name AND the owner -- and the owner is read separately by the evidence. Splitting the names
per language keeps each table to the spellings that language's ORMs actually use, which is what
makes the pair meaningful: on a PHP program `find` means Doctrine, and on a Java program it means
Spring Data.

**The second: the framework's accessor is a black box.** A framework accessor -- Doctrine's
`EntityManager`, SQLAlchemy's `Session`, TypeORM's `EntityManager` -- has its implementation in a
LIBRARY, not in the program being analysed. The front end cannot resolve it and lowers it as an
`UNINTERPRETED` rather than a `CALL`: the call's effect is unknown, but its NAME and its OWNER are
known. Those two are exactly what the ORM rules read, so a rule that only looked at `CALL` spoke
about the application's OWN repository classes and stayed silent about the ORM the application
actually queries -- which is the half that matters.

Reading a black box widens the set of calls the rules consider; it does not widen the set of calls
they fire on. The owner still has to be an ORM accessor by the shared evidence, and the method
name still has to be one the language's ORM uses. A `Map.get` on an unresolved map is a black-box
call with the name `get` and the owner `java.util.Map`, and the evidence says the owner is a
platform type -- so the rule stays quiet.

**The owner has to be recognisable in each language.** The evidence knows the ORM types by
qualified name (`Doctrine\ORM\EntityManager`, `sqlalchemy.orm.Session`,
`typeorm.EntityManager`, EF Core's persistence context) and by the repository
convention (`*Repository`, `*Dao`, `*DAO`). Two shapes needed a language of their own:

| Shape | Why it is per language |
| --- | --- |
| `Session` | SQLAlchemy's session in Python, and in Python it is almost always that; in PHP it is Laravel's and Symfony's HTTP session, and in Java it is a web session as often as it is Hibernate's |
| the platform prefixes | a collection type is never an ORM accessor, whatever its name -- and the collection types differ per language (`java.util.Map`, `builtins.dict`, `collections.OrderedDict`) |

The Python front end records the owner of a call as the bare class name -- a session imported
from `sqlalchemy.orm` is written `Session`, with no module in front of it -- so the qualified name
is never available there, and the language's own list is the only way the ORM's session can be
recognised.

**What the reading costs.** The null check on a load result is now read off the OPERAND rather
than off its printed form: a variable prints as its name and its type, a literal prints as its
value, and the IR knows which is which. The rule asks the IR.

**Where it is pinned.** `OrmVocabularyTest` (in `plumb-dfa`) pins the table itself, because the
table is the only place those names live: a table that lost a language's spellings would not fail
a rule test -- the rule test would keep passing on the language it happened to use. It says two
things about every name: it is a read in the language whose ORM spells it that way, and it is not
a read in a language whose ORM does not.

`OrmDfaCheckerCrossLanguageTest` (in `plumb-dfa`) runs a SQLAlchemy `session.get` and a TypeORM
`findOne` through the REAL front ends, with the negative half that matters -- a result whose
attribute IS read has to stay quiet.

**Why the matrix has two more legs.** The vocabulary and the black-box reading are separate
changes, and each has to be able to fail on its own: the vocabulary leg turns the per-language
witnesses red, and the black-box leg turns the framework-accessor witnesses red.

**The matrix found a hole in the witnesses, not in the change.** The first run of the black-box leg
came back GREEN -- turning the whole black-box reading off broke nothing. The reason: the first
three cross-language witnesses all used the program's OWN classes (`Session`, `UserRepository`),
which lower as resolved calls, so they never reached the black-box path at all. A witness that
cannot reach the code it is meant to pin is not a witness.

Two witnesses were added:

| Witness | The shape it reaches |
| --- | --- |
| a framework accessor the program cannot resolve | the owner's type is one the program does not declare, so the front end lowers the call as a black box |
| a session named in full | the annotation is a string, so the front end keeps the qualified name and the owner is the ORM's session rather than a bare name |

The first is the one the black-box leg turns red; the second shows the evidence recognises the
ORM's session by its qualified name and not only by its bare name.

### 6.10 A receiver the compiler cannot name is named by the annotation

The owner of a call is the receiver's type, and the TypeScript and ArkTS sidecars ask the compiler
for it: the receiver's type names the declaration, and the declaration's symbol knows the
namespaces it is written in.

**When the compiler has no name to give.** The receiver's class is often a FRAMEWORK's class --
from a package the project does not install, or does not resolve. Then the compiler's type of the
receiver is `any`, `any` has no name, and the call carries NO owner. A call key without an owner
addresses every method of that name in every class, so the catalogue cannot claim it and the
program scans clean. Measured: `this.em.find("User", id)` with `private em!: EntityManager`
produced the key `find/2` -- the method's name and nothing else -- and the ORM rules, which match
on the owner, never saw the call.

**What the source knows.** The program says what the receiver is: the field is written
`private em!: EntityManager`, and that annotation names the class. The declaration's own node
carries the annotation, so the sidecar falls back to it when the compiler has no name of its own
(`Translator.declaredTypeNameOfNode`).

**Why the fallback is the last resort.** The compiler's answer is the better one: it knows the
class as the program sees it, with the module the class lives in. And the primitive receiver's
answer comes first of all -- a `number` receiver belongs to `Number`, not to `number`.

**What it does not answer.** A field whose type says nothing -- `private em: any` -- still has no
owner: `any` names no class. The key stays `find/2`, and that is the honest answer.

**Python says it in the class body.** The Python sidecar already reads the type of a local variable
and of a parameter, so `session.get(User, 1)` in a function whose `session` parameter is annotated
had its owner. What was missing was the ATTRIBUTE: a method's receiver is often one of the class's
own -- `self.session.get(User, 1)` -- and an attribute's type is written in the class body, where
`def __init__(self, session: Session)` says what `self.session` is. The sidecar reads the class
body before it lowers the class's methods, and keeps the attribute's type under the class that owns
it, so two classes of the same name do not share their attributes.

**PHP says it in the class body too, and there the owner was wrong rather than missing.** A
method's receiver is often a property -- `$this->em->find('User', 1)` -- and PHP's sidecar already
had the right shape for it: it asks the receiver's type, and only falls back when it has none. But
it could not ask it for a property: a typed property (`private EntityManager $em;`) was not read at
all, and a property the constructor was handed (`$this->em = $em;`) was only known inside the
constructor. So the call's owner was **the class the code is written in** -- a wrong owner, which is
worse than a missing one: the key named a method of the application's own class. The sidecar now
reads the class body's property types before it lowers the class's members, and a property read
carries its type into the local variable it is copied to.

**And a class inherits its attributes and properties.** The table is keyed by the class that
DECLARES the attribute, so a subclass that reads an attribute its base class declares found
nothing: the attribute is not in the subclass's own body. That is a common shape -- an abstract
service that keeps the session, the entity manager or the repository in one place, and the concrete
services that extend it -- and it lost the owner in both languages. Measured: in Python the call
key was `<unknown>.get/2` where the base class said `Session`, and in PHP it was the class the code
was written in, where the base class said `EntityManager`.

So both sidecars now walk the base classes when they look an attribute up: the class itself first,
then the class it extends, and so on. That is the order the language resolves the name in, so a
subclass that redeclares the attribute shadows the base's. The walk is bounded by the classes the
module declares: a base class the program does not declare -- a framework's base class -- names no
identity, and the chain stops there.

**What the walk does not reach.** A base class in ANOTHER file is not visible: a sidecar translates
one file at a time, and the class it extends is a name in that file rather than a class it has read.
Measured: with the base class in a second file, Python still produced `<unknown>.get/2` and PHP
still produced the class the code was written in. The chain reaches a base class in the same file,
and no further.

**And a call produces the value the callee declares.** A session is very often made by a factory --
`session = make_session()` -- and the factory says what it returns: `def make_session() -> Session`.
The variable holds exactly that, so its type is known, and the call on the variable has an owner.
Before, the variable had no type at all: Python's key was `<unknown>.get/2`, and PHP's was the class
the code was written in -- which is worse than a missing owner.

So both sidecars read the declaration: the function's own `->` annotation, or a method's; in PHP the
method's declared return type. The declaration is the source's own statement about the result, and
a factory from another file or another module declares nothing this sidecar can see -- so the
variable stays untyped, and that is the honest answer.

**And the class that DECLARES the method may not be the class the code is written in.** A
service very often calls a method it does not declare itself: `self.make_session()` where the
base class declares it, or `$this->em()` where a TRAIT declares it -- PHP copies a trait's members
into the class that uses it, so a trait's members ARE the class's members. The declaration sits
under the class that declares it, so a lookup that stopped at the class the code is written in
found nothing -- and a call with no declared return type leaves its result untyped. Measured: in
Python the key was `<unknown>.get/2` where the base class said `Session`, and in PHP it was the
class the code is written in, where the trait said `EntityManager`.

So both sidecars walk what the file itself declares: the class first, then the traits it uses,
then the class it extends. The walk is a queue, so a class that uses two traits sees both. A
member the class declares itself wins over a trait's, and a trait's wins over the base class's --
the order PHP resolves the name in.

**The trait has the same limit as the base class.** A trait in another file is a name in that
file rather than a trait the sidecar has read, so the walk reaches what the file declares, and no
further.

**The receiver has to be known too.** A factory held in an attribute -- `self.factory.create()` --
is only reached when the attribute's type is known. In Python an assignment that BUILDS a class
says what the attribute is: `self.factory = Factory()` names the class, so no annotation is needed.

**The decorator is not the cause.** The symptom was first seen on a class carrying a decorator,
and the decorator was the wrong suspect: measured, the owner is lost the same way with and
without one. The trigger is the receiver's type being unnameable, which a decorated class merely
made more likely -- a framework's class is usually imported by a decorated service.

**Where it is pinned.** `TsUnresolvedTypeOwnerTest`, `ArktsUnresolvedTypeOwnerTest`,
`PythonUnresolvedTypeOwnerTest` and `PhpUnresolvedTypeOwnerTest` (in `plumb-frontend`) drive the
REAL sidecars: one says the annotation's name reaches the key, another says a receiver nothing
names still has no owner, and two more say the base class's own declaration reaches the key -- the
class that extends it and the class that extends nothing. `PythonCallResultTypeTest` and
`PhpCallResultTypeTest` drive the same sidecars for the call's RESULT: one says a variable bound
to a call holds the type the callee declares, and one says a call that declares nothing leaves the
variable untyped. `PhpInheritedTypeTest` and `PythonInheritedTypeTest` drive the same sidecars for
the class that DECLARES the member: one says a member a trait declares is the using class's
member, one says a member a base class declares is the subclass's member, and one says a member
nothing declares leaves the receiver untyped.

### 6.11 An iterator factory's result is not in doubt

The null-dereference rule rests on one premise: a value that came from a call may be absent, because
the callee is unknown and a caller cannot assume otherwise. That premise holds for every call but
the ones that MADE the value -- the iterator factory below, and the constructor of §6.18.

**The ITERATOR factory, whose result is present by construction.** An iterator is MADE by the call, not looked
up: `items.iterator()` hands back an iterator, and a method that returned nothing would not be an
iterator at all. The rule had no way to say so, so it applied its premise to the one value in the
loop that could not be absent. Measured on a Python corpus: the null-dereference findings landed on
the ITERATOR of two loops -- the two whose iterable's type the front end could not resolve -- and
not on the program.

**The names are the language's own.** IR-P requires a protocol's callee name to be a real method
name, so each front end writes the name its language uses: `iterator` in Java, C# and Go, `__iter__`
in Python, `GetEnumerator` in C#, `getIterator` in PHP, and the computed `Symbol.iterator` in
TypeScript and ArkTS. The engine already knows these names -- `TaintedCheckerBase.isIteratorFactory`
reads them -- so the exception comes from the protocol rather than from a guess.

**What it does not touch.** The CONTAINER is still in doubt. A loop over a value that came from a
call still reports the container: `items = lookup()` followed by `for item in items:` reports the
call's result, because the call's result may be absent, and that is the rule's premise. Only the
iterator the loop made out of the container is out of doubt.

**Where it is pinned.** `IteratorFactoryNullDerefTest` (in `plumb-dfa`) drives the rule over a Java
program: one case says an ordinary call's result is still reported, and one says an iterator factory
is not. `IteratorFactoryNullDerefE2ETest` (in `plumb-main`) runs the real scan over a Python file:
one case says the iterator an iteration protocol produced is not reported while the program's own
finding survives, and one says a call's result is still reported. `IteratorFactoryRecognitionTest`
(in `plumb-dfa`) pins the names themselves: one case per language's spelling, and one that says an
ordinary call is not a factory.

### 6.12 The receiver is not an argument, so it is not in the arity

A callee key names a callee by its owner, its name and the number of parameters it takes (§6.2). The
engine writes a function's SUMMARY under the key its DECLARATION gives it and reads it under the key the
CALL gives it, so the two ends of every lookup have to count parameters the same way — and the count that
decides it is the arity.

**What the receiver is.** A method is called ON something: an instance, or a class. That something is
written in the receiver slot of the call and it is not passed as an argument, so it is not one of the
parameters the call counts. Java's `this` is not a parameter, TypeScript's is not, PHP's `$this` is not a
declared parameter, and neither is Go's or C#'s.

**The one front end that counted it.** Python writes the receiver as the method's first parameter
(`def run(self)`), and the sidecar's signature listed it like any other parameter. The declaration wrote
`app.Only.run/1` while the call site wrote `Only.run/0`: the two ends of every method's key were one
apart. The table below is the whole shape, read off one Python file:

| Shape | The declaration writes | The call writes |
| --- | --- | --- |
| an instance method | `app.Holder.run/0` | `Holder.run/0` |
| an instance method with a parameter of its own | `app.Holder.run_with/1` | `Holder.run_with/1` |
| a static method | `app.Holder.make/1` | `Holder.make/1` |
| a class method | `app.Holder.build/1` | `Holder.build/1` |
| a function of the module | `app.make_value/1` | `app.make_value/1` |

**What that cost.** The lookup found nothing, and a lookup that finds nothing is not a wrong answer — it
is no answer. The method's own body was still scanned and its own findings still reported; what it
RETURNED never reached the caller. A method that handed back a value the program did not choose returned
it into a caller that could not see it, and every finding downstream of that call was missing. Measured
on a Python corpus: a method's tainted return reaching a command sink was not reported, while the same
shape written as a plain function was.

**The rule.** The declaration's arity counts the ARGUMENTS and not the receiver. The Python sidecar now
takes the receiver off the count when the function has one — `Translator.function_signature` asks
`has_receiver`, which tells an instance method, a class method and a static method apart — so its
declaration matches the call site's, as every other front end's already did.

**Why the fix is in the front end.** The engine must not guess which end of the key is the right one. A
key that differs by one is a key that finds nothing, and a rule that guessed would publish a summary
under a key nobody reads. So the front end that got the count wrong is the front end that has to fix it.

**What it does not change.** The method's own body is still analysed, and a method that returns a
constant the program wrote stays silent.

**Where it is pinned.** `PythonMethodArityTest` (in `plumb-frontend`) pins the two ends of the key: one
case says a method's declaration carries the arity its call uses, and the rest pin the boundaries — a
module function keeps its own count, a static method and a class method have no receiver to take off,
and a method's own parameter stays. `PythonMethodReturnTaintE2ETest` (in `plumb-main`) runs the real
scan over a Python file: one case says a method's tainted return reaches the sink at the call site, and
the controls say a method that returns a constant stays silent while a plain function's return still
reaches the sink.

### 6.13 A construction says what it builds

A call's key names the owner, the method and the arity (§6.2, §6.12). The owner is the receiver's
type, so a receiver with no type gives a call whose key names no class at all.

**What a key with no owner addresses.** Every method of that name and arity in every class. The
catalogue cannot claim such a key, and the summary cache cannot resolve it, because the two ends of
the lookup are spelled differently. The method is there all the time; the call simply does not name
it.

**The receiver's type is one question, and it has three answers.** The Python front end answers it in
one place -- `Translator.type_of_receiver` -- and the answers are: a NAME is a variable, so the type
is the one its binding carries; an ATTRIBUTE is a field, so the type is the one the class body gives
it; and a CONSTRUCTION is a new object, so the type is the class it was built from. The third was
missing, and it is the one that shows up most often: `Child().run()` is the same method as
`child.run()`.

**What it cost.** The method was analysed and its own findings were reported. What it RETURNED never
reached the caller, because the call that should have carried it had no owner to carry it under.

**The rule.** A receiver that is a construction names the class the module declares for it. A class
the module does not declare names nothing -- the front end knows no such class, and an owner it
cannot vouch for would be an owner that points at the wrong method. The result of a FUNCTION is not a
construction either: the front end cannot know what a function returns.

| Receiver | The owner it names |
| --- | --- |
| `child.run()`, where `child = Child()` | `Child` |
| `Child().run()` | `Child` |
| `Unknown().run()`, a class the module does not declare | none |
| `helper().run()`, where `helper` is a function of the module | none |

**Where it is pinned.** `PythonReceiverTypeTest` (in `plumb-frontend`) pins the owner the front end
writes: one case says a construction names its class, one says a variable keeps naming the class it
holds, and the boundaries say that a class the module does not declare and the result of a function
both name no owner. `PythonConstructorReceiverE2ETest` (in `plumb-main`) runs the real scan over a
Python file: one case says a method called on a construction reaches the sink, and the controls say
that a method returning a constant stays silent while the same method reached through a variable
still reaches the sink.

### 6.14 A call may run the subclass's method

A call's key names the receiver's STATIC type (§6.2, §6.12). The body that runs, though, is the one
the OBJECT's class declares.

**What the lookup answered.** The engine writes a summary under the class that DECLARES the method
and reads it under the key the CALL gives it (§6.2). The call gives the static type, so the lookup
found the base class's summary and stopped there. A subclass that overrides the method runs its OWN
body: the value the caller receives is the subclass's, and the base class's summary says nothing
about it. The subclass's method was analysed and its own findings were reported; what it RETURNED
never reached the caller.

**Which classes may run the call.** The runtime type answers that. The points-to solver says which
object the receiver holds, and an object's class is fixed by the allocation that made it, so the
receiver's runtime type names the class whose method runs. When the runtime type is not known, every
subclass of the static type may run the call -- that is the CHA answer, and it is the same one the
call graph itself uses (§6.1).

**The hierarchy decides, not the name.** A class that INHERITS from the receiver's class may run the
call; a class that merely declares a method of the same name may not, because the call cannot reach
it. The class hierarchy is what tells the two apart, and it is the only thing that does.

**A static method is not overridden.** A call with no receiver -- a static method -- dispatches on
nothing, so a subclass's method of the same name contributes nothing to it.

**The rule.** The summary that answers a call is the union of the static type's summary and the
summaries of the classes that may run the call. The union is taken once, at the call site, and the
classes that may run the call are the receiver's runtime classes when the points-to solver knows
them, and the static type's subclasses when it does not.

| The receiver | The classes that may run the call |
| --- | --- |
| `base.run()`, where `base` holds a `Child` | `Child` |
| `base.run()`, where `base` holds a `Middle` | `Middle` |
| `base.run()`, where `base`'s type is not known | every subclass of the static type |
| `Holder.run(x)`, a static method | none |

**Where it is pinned.** `CalleeSummaryKeysVirtualLookupTest` (in `plumb-dfa`) pins the dispatch set:
one case says a subclass's summary answers a call on a subclass instance, one says the base class's
summary does not, one says an unknown runtime type lets every subclass answer it, and one says a
call with no receiver dispatches on nothing. `JavaVirtualDispatchE2ETest` (in `plumb-main`) runs the
real scan over a Java file: one case says the subclass's method is the one that runs, and the
controls say that a grandchild's method does not run for a middle-class object, that it does run
when the object IS the grandchild, and that a class which does not inherit is not part of the
dispatch.

**What it does not change.** The hierarchy the dispatch walks is the one the front end recorded. For
Java that is the type's own name and the class it extends, and the Java front end records it for the
nested types as well as the top-level ones.

### 6.15 A side car's class hierarchy reaches the same table

The dispatch of §6.14 walks a table of classes and their superclasses. For Java the front end fills
that table as it translates; for every other language the front end is a side car, and the table
stayed empty.

**What the side car already knew.** The wire protocol has a `types` channel: one entry per declared
type, with the type's own name and the name of the class it extends. The Python and PHP side cars
sent it; the TypeScript and ArkTS ones declared the channel in their capabilities and sent an empty
array, because their translators never collected the declarations. Nothing on the Java side read the
channel, so the declarations were read by nobody.

**The chain.** The mapper reads the channel and reduces both names to short names -- the table is
keyed by short class name, and a qualified name and a short name have to land on the same key. The
front end hands the hierarchy on together with the functions, and the program registers it: the same
table the Java front end fills, filled the same way.

**What it does not change.** The table belongs to one program, and a program is the set of files the
scan analysed: the merge aggregates each file's table, so a class declared in another file of the same
program is in it, and a call can dispatch to a subclass that lives in another file. A class the
program does not have -- a library, a dependency -- is not in the table, and the dispatch cannot reach
it. And a class that extends nothing contributes nothing: the table maps a subclass to its superclass,
and a class with no superclass has no entry in it.

| The language | Where the hierarchy comes from |
| --- | --- |
| Java | the front end, as it translates the file |
| Python, PHP | the side car's `types` channel |
| TypeScript, ArkTS | the side car's `types` channel, which the translators now fill |

**Where it is pinned.** `SidecarTacMapperClassParentsTest` (in `plumb-frontend`) pins the reader:
one case says a subclass is read as the child of the class it extends, one says a qualified name is
reduced to its short name, one says a class that extends nothing contributes nothing, and one says
a response without the channel gives an empty hierarchy. `PythonVirtualDispatchE2ETest` (in
`plumb-main`) runs the real scan over a Python file: one case says the subclass's method is the one
that runs, and the controls say that a subclass which inherits the method does not change the
answer, and that a class which does not inherit is not part of the dispatch.

### 6.16 A class that implements an interface is BELOW that interface

**The table has three views.** The parent slot holds ONE supertype per class -- the class it extends
-- and it is the one the upward walks asked for first (§6.17). The children table holds every edge
in the DOWNWARD direction: for each class, the classes below it. The edge set holds every edge in
the UPWARD direction: for each class, the supertypes it was declared to have.

**Why the interface edge needs views of its own.** A class that extends a class AND implements an
interface has two supertypes and one slot. The slot keeps the superclass, because it is the more
meaningful of the two. The interface edge therefore exists only in the two edge views.

**Why the children table is the one the dispatch walks.** The dispatch asks which classes are BELOW
the class a call names (§6.14): a call through an interface runs the implementation, and the
implementation is below the interface. An edge that is not in the children table cannot be found by
that walk.

**The edge has to survive the merge.** The engine reads the MERGED program, and the merge copied
the parent slot alone. The interface edge is exactly the edge that does not win that slot, so the
merge dropped it -- and the dispatch, walking the merged view downward, found nothing below the
interface. The merge now copies every edge, and a program keeps them in `classEdges()`.

**The names have to be the names the summary cache uses.** The dispatch asks the cache about a class
the table named, and the cache is keyed by the IR's spelling of the class. The wire carries two
spellings -- the simple name and the qualified one -- and the table takes the qualified one,
reduced to its last dot-separated segment. For most languages the two reduce to the same string;
PHP's do not. A PHP class is `\Tainted` in the IR and `Tainted` in the wire's simple name, so the
table named a class the cache had never heard of, and the dispatch found nothing below it.

**The side cars report the relation already.** PHP sends its `implements` clause, Python its second
and later bases, TypeScript its `implements` clause -- in the same `types` channel that carries the
superclass (§6.15). Before this, the mapper read the superclass and ignored the rest.

**Where it is pinned.** `ClassHierarchyInterfaceEdgeTest` (in `plumb-tac`) claims that the
implementing class is a child of the interface, that the parent slot still names the superclass,
that every edge is kept, and that the MERGED program still holds the interface edge.
`InterfaceDispatchE2ETest` (in `plumb-main`) runs the whole shape end to end for Python, PHP and
TypeScript: a call through an interface reaches the implementation's body, and the taint the
implementation produces reaches the sink.

### 6.17 The hierarchy is a graph, and the upward walk follows the graph

**Two questions are answered by walking UP.** Which class DECLARES the method a call names -- the
lookup of §6.14 -- and whether the receiver may be an instance of the class the callee names --
the receiver check of §6.12. Both followed the parent slot, which holds ONE supertype per class,
so both followed a single chain.

**What a chain cannot reach.** A class that extends a class AND implements an interface has TWO
supertypes and one slot. The interface was on no chain, so the method the interface declares was
invisible to the lookup. The lookup then fell through to the bare key -- the key that names no
class at all, and the one whose owner is decided by which method the engine happened to write
first -- and the value the interface's method returned never reached the caller's sink.

**The walk follows the edges now.** The program already keeps every edge (§6.16), so the walks are
given the edge set and walk it: breadth-first, asking under EVERY supertype and following each of
them. The interface is reached, and so are the interface's own supertypes.

**The nearer supertype still wins.** The walk asks the class the child EXTENDS before the interface
it IMPLEMENTS, because that is the order the language itself resolves the method in: a class's own
inheritance beats the interface beside it.

**The calls without an edge set keep their answer.** The forms that take no edge set walk the chain
they always walked, so a caller that does not know about interfaces keeps its old answer.

**Where it is pinned.** `CalleeSummaryKeysGraphWalkTest` (in `plumb-dfa`) pins the walk: one case
says a class that extends a base and implements an interface is asked under both, one says a
caller with no edge set keeps the old chain, one says the interface's summary is the one that
answers the call, one says the base class's method wins over the interface's, and one says the
walk follows the interface's own supertypes. `InterfaceGraphDispatchE2ETest` (in `plumb-main`)
runs the real scan: the Java case says the interface's method is the one that runs when the
receiver's static type is the class, and the controls say that it also runs when the receiver is
the interface, that it runs when the class has no base class, that the base class's method wins
when the base implements the interface, and the Python cases say the same for a class whose second
base declares the method.

### 6.18 A call that makes an object cannot hand back an absent one

The null-dereference rule rests on one premise (§6.11): a value that came from a call may be absent,
because the callee is unknown and a caller cannot assume otherwise. That premise holds for every call
but the ones that MADE the value. §6.11 is one of those; this one is the other.

**The call that BUILDS.** `dict()` makes a dictionary and `list()` makes a list. The object is not
looked up, it is made -- the call that returns it is the call that created it, so there is nothing
that could have failed to be there. The rule had no way to say so, so it applied its premise to the
one value in the program that cannot be absent: the dictionary the program had just made was
reported as a value that might be null.

**The front end is the one that knows.** A call looks the same whatever it made, so the engine cannot
work this out on its own. The front end says so instead: an instruction may carry the class it built,
in its `ctorType` -- the field the `NEW` and the `THROW` instructions already use. No side car filled
that field in on a CALL before, so its meaning there was empty; the Python side car fills it in now,
and `Translator.constructed_type_of` asks whether the callee is a BUILT-IN TYPE and, when the result
is a REFERENCE, writes the class it built (`builtins.dict`, `builtins.list`) on the instruction.

**The engine reads the KIND, and not the field.** The wire has no `null` for a type it did not carry:
an instruction that says nothing about a class carries the UNKNOWN type, and UNKNOWN is not a class.
So `NullDerefFromReturnDfaChecker.constructsAnObject` asks for the kind. Asking whether the field is
there at all would have been wrong in the other direction -- it would have made every call's result out
of doubt, and the rule would have gone quiet on the findings it is there to report.

**What it does not touch.** A call whose result the front end could not place in a class keeps the
doubt: the value may still be absent, because the callee is still unknown. Only a call that named the
class it made is out of doubt, and it says so by naming it.

**The claim is about the BUILT-IN, and not about a name.** A module that declares a function of that
name -- `def dict()` -- and a scope that binds the name to a value of its own -- a local, a
parameter, an import -- both keep the doubt: the built-in is not the one being called, and a function
of the module's own makes whatever it likes.

**Where it is pinned.** `ConstructedObjectIsNotNullTest` (in `plumb-dfa`) pins the rule over six
shapes: the dictionary the constructor makes, the list it makes, the object used as a receiver, a
call the analysis knows nothing about, a call of a name the MODULE declares itself, and a Java
method's result. The first three are silent and the last three are not. `ConstructedObjectE2ETest`
(in `plumb-main`) runs the same claim as a real scan: the dictionary a Python program made is not
reported, while a call the analysis knows nothing about, a call of a name the module declares
itself, and a Java method's result still are.

### 6.19 The receiver of a black-box call is dereferenced by that call

The null-dereference rule checks the receiver of every call it can see inside: a receiver that may
be absent is reported. A call the engine cannot see inside is a BLACK BOX, and the rule stopped
there -- in a language the API catalogue does not cover, a black box was ignored completely, the
receiver included.

**What a black box is.** A call whose callee the front end could not resolve: a library call, a
call on a value whose type the program does not name. The side car lowers it as UNINTERPRETED, and
the engine sees a call with no body. The rule's RESULT premise for such a call comes from the
catalogue: a black-box result may be absent only when the catalogue names the call, in
`nullable-return.calls` or in `nullable-return.false-calls`.

**The RECEIVER's question is a different one.** The receiver is a value the ANALYSIS knows: a
variable it has already learned may be absent. A member call on it dereferences it -- in every
language here, because a member call reads a member of the receiver, and reading a member of
nothing is the failure. So that answer needs no API knowledge at all, and the catalogue has nothing
to say about it.

**What the change does.** The black-box path checks the receiver even where the catalogue is
silent. The receiver slot holds the OWNER's NAME for a call that has no receiver -- a free
function, a static call -- so a call that dereferences nothing has no receiver to report: the
receiver has to be a variable for there to be anything to dereference.

**What it does not change.** The RESULT's premise is untouched: a black-box result may be absent
only when the catalogue names the call, and a language the catalogue does not cover still has no
absent black-box results. Only the receiver is checked, and only when the analysis already knows it
may be absent -- a guard that proves the value is there still silences it.

**Where it is pinned.** `BlackBoxReceiverNullDerefTest` (in `plumb-dfa`) pins the rule over six
shapes: the member call on a value from a call, the argument of a free call, the guarded member
call, the receiver the program wrote, the receiver the program made, and the Java receiver that was
reported already. The first is reported and the rest are not. `BlackBoxReceiverNullDerefE2ETest`
(in `plumb-main`) runs the same claim as a real scan: the Python member call is reported, the free
call's argument is not, and the Java receiver still is.

### 6.20 A Python value type cannot be absent

The null-dereference-from-return rule doubts every value that arrives from a call: the callee is
unknown, and a caller cannot assume otherwise. In Python that premise is wrong for a value the
LANGUAGE says is a str or an int, because Python's `str`, `bytes`, `int`, `bool` and `float` are
VALUES -- `None` is a value of its own type, so a value of one of these kinds cannot be it. A list
is a value too.

**What the front end states.** The side car types the destination of a call: `input()` produces a
str, `int(x)` an int, `len(x)` an int, `sorted(xs)` a list. The kind is on the instruction, so the
engine reads it rather than guesses it.

**Why only the built-ins answer.** The type of a call of the PROGRAM's own function comes from an
annotation, and Python does not enforce its annotations: a function declared `-> str` may return
None all the same. The built-ins are the ones the language itself states, so only they answer for
their result. The owner tells the two apart, because a call of the program's own function is named
after the module it is declared in: `builtins.input/0` is a built-in, and `app.fetch/0` is the
program's own.

**What the change does.** The rule does not doubt the result of such a call, so a method call on it
is not reported: `text = input(); text.strip()` is a method call on a str, and there is nothing
absent about it.

**What it does not change.** The absent value itself is still reported -- `text = None;
text.strip()` is a dereference of nothing. A declared return type is still doubted, because the
program claims it and the language does not enforce it. A string in every other language is still a
reference and is still doubted: a Java String may be null.

**The built-in's answer is only read for the built-in.** A program can take a built-in's name: the
module may declare a function of that name, or the scope being lowered may bind it to a value of
its own -- a local, a parameter, an import. Python decides the scope of a name when the function is
compiled, so such a local shadows the built-in for the WHOLE body. The call is then a call of the
PROGRAM's own value, and what it returns is the program's business: `def input(): return None`
returns None, and the language's table of the built-in says nothing about it. So the side car does
not state a built-in's return type for a name the program binds itself, and the engine's doubt
stays where it was. The side car already took this view on the construction side -- it does not
name a built-in class for a shadowed name either -- so both sides of a built-in call now read the
program's own binding first.

**What it does not claim.** The side car states a built-in's type for a built-in and not for a
name the program binds, and it names such a call after the program's own value rather than after the
built-in it shadows -- so a call the program takes the name of never reaches this gate, and neither
the sink catalogue nor the source catalogue claims it. What is left is the front end's own
inference, which trusts annotations.

**Where it is pinned.** `PythonValueTypeIsNotNullTest` (in `plumb-dfa`) pins the rule over eight
shapes: the text a built-in returns, the number a built-in returns, the count a built-in returns,
the list a built-in returns, the absent value itself, a declared return type, a built-in the
program takes the name of, and a Java string from a call. The first four are silent and the last
four are reported. `PythonValueTypeIsNotNullE2ETest` (in `plumb-main`) runs the same claim as a
real scan: the text is silent, and the absent value and the shadowed built-in are reported.

### 6.21 A method of a Python value type returns a value

The null-dereference-from-return rule doubts every value that arrives from a call: the callee is
unknown, and a caller cannot assume otherwise. That premise is wrong for a method of one of
Python's VALUE types: no method of `str`, `bytes`, `int`, `bool` or `float` returns None, because
those types are VALUES and `None` is a value of its own type.

So `cleaned = text.strip()` hands back a str, `cleaned.upper()` dereferences a str, and there is
nothing absent about it.

**Three questions decide it.** The OWNER in the callee key says WHICH method this is: a method of
`str` is named after `str`, and a method of the program's own class is named after that class -- and
it may return anything, including None. The RECEIVER slot tells a METHOD call from a FREE one: a
free call passes the module it calls in that slot, and that is a CONSTANT, while a method call
passes the RECEIVER, and that is a VARIABLE. A free call of the program's own function may return
None too, so it keeps the doubt. The receiver's KIND is the third: it says what the front end made
of the value the method was called on, and a value type's kind is a value kind.

**The program may VETO the owner.** A program may take a built-in type's name for its own -- a
class called `str` -- and then the name means the PROGRAM's class and not the built-in type. The
owner alone cannot tell the two apart, because the front end spells the owner the way the source
spells it; so the engine asks the PROGRAM instead, and a class the program declares is the class its
own functions are declared in. The doubt then stays, because the program's method may return None.

**A protocol method is not one of these.** Python's own `__init__` returns None, and the protocol
methods are the ones that may: `text.__init__()` hands back None. So a method whose name begins with
two underscores keeps the doubt.

**What it does not change.** The absent value itself is still reported -- `text = None;
text.strip()` is a dereference of nothing. A free call of the program is still doubted, and so is a
method of the program's own class, a class named after a value type, and a method of a list. A
declared return type is still doubted, because the program claims it and the language does not
enforce it. A string in every other language is still a reference and is still doubted.

**What it does not claim.** The front end's kind of the receiver is trusted, so a program that
declares a value where it puts something else -- a parameter annotated `str` that holds another
object -- is taken at its word. That is the front end's own type inference, which trusts
annotations, and it is recorded as a known limit rather than papered over.

**Where it is pinned.** `PythonMethodOfAValueTypeTest` (in `plumb-dfa`) pins the rule over eight
shapes: the result of a method of a str, the absent value itself, a free call of the program, a
method of the program's own class, a class named after a value type, a method of a list, a declared
return type, and a Java string from a call. The first is silent and the rest are reported.
`PythonMethodOfAValueTypeE2ETest` (in `plumb-main`) runs the same claim as a real scan: the result
is silent, the absent value is reported, the class named after a value type is reported, and the
taint still flows through the method call.

### 6.22 A built-in the program owns is not the built-in the catalogue names

A call is resolved by NAME, so a program that takes a built-in's name for its own means something
else by it. Python decides the scope of a name when the function is compiled, so a local shadows
the built-in for the whole body, and a name the MODULE binds is a global that every function of the
module sees.

**What the defect was.** The front end named such a call after the built-in it shadowed:
`builtins.eval/1` for a program that declares its own `eval`. Two catalogues read that name. The
SINK catalogue claims `builtins.eval` and `builtins.exec`, so the program's own function was
reported as a code-injection sink. The SOURCE catalogue claims `builtins.input`, so the program's
own `input()` was reported as where the user's input comes from -- and everything the program did
with that value was reported as a flow the attacker controls.

**Who owns a name.** The front end knows what the module declares and what each scope binds, so it
can say who owns a name; the language's table of the built-ins says nothing about a name the program
took for its own. The program takes a built-in's name in four ways: it declares a function of that
name, it declares a class of that name, it binds the name to a value of its own, or the scope being
lowered binds it -- a local, a parameter, an import.

**What the front end does with such a call.** It is not named after the built-in. A call of a
function the module declares is named after the module (`app.eval/1`), and a call of a value the
program holds is a black box: the front end says so, because the engine cannot see inside it.

**What the engine does with it.** A black box's result may be absent only when the catalogue names
the call, and the catalogue cannot name this one: the front end names it after the program's own
value, so no pattern of the language's table matches it. But the premise here is not the language's
-- it is the program's own: a call of a name the program binds is a call of the program's own value,
and the program may return None from it. So the engine asks the program whether it binds that name,
and the doubt stays.

**What it does not change.** The built-in nobody took for its own is still named after it and still
carries the flow: `builtins.eval/1` is still a code-injection sink, and `builtins.input/0` is still
where the user's input comes from. A method of a value type keeps the name of the type it belongs
to (`str.strip/0`), because that name is the TYPE's and the program took no such name.

**Where it is pinned.** `PythonShadowedBuiltinNameTest` (in `plumb-frontend`) pins the naming over
six shapes: a function of the program that takes a built-in's name, the built-in itself, a local of
that name, a name the module binds, a method of a value type, and the notice the front end gives
when it cannot see inside the call. `PythonShadowedBuiltinSinkTest` (in `plumb-dfa`) pins the two
catalogues: the program's own `eval` is silent and the built-in `eval` is reported, and the
program's own `input` is silent and the built-in `input` still carries the flow.
`PythonShadowedBuiltinDoubtTest` (in `plumb-dfa`) pins the doubt: a local of the built-in's name
keeps it, a name the program binds nowhere does not, and the built-in nobody took for its own makes
an object.

### 6.23 The result of a call keeps its type

A call's key is named after the type that owns it: `str.strip/0` is a method of the string type, and
`os.path.join/2` is a function of a module. A key whose owner is the placeholder `<unknown>` names
nothing: it addresses every method of that name in every class, so no catalogue may claim it and the
summary cache cannot resolve it.

**What the defect was.** The front end knew the KIND of a call's result -- a str, an int, a bool, a
float -- but it did not write the NAME down, and it could not answer for a receiver that was itself a
call. So `len(text).bit_length()` was lowered as `<unknown>.bit_length/0`, and so was
`input().strip()`.

**What the front end does now.** A call's result carries the name of its type: the kind the lowering
worked out names it, and the language's table says what a built-in function returns whatever the
argument is -- `input()` is a str, `len()` is an int. The name is what the owner of the next call is
named after, so `len(text).bit_length()` is `int.bit_length/0` and `input().strip()` is `str.strip/0`.

**What it does not change.** A call of the program's own function may return anything, so the type of
its result stays unknown and the key stays a placeholder: `<unknown>.strip/0`. A name the program takes
for its own says nothing about what it returns either. A method of a value type still says nothing
about what IT returns, so a call on the result of a method is still a placeholder.

**Where it is pinned.** `PythonResultTypeOwnerTest` (in `plumb-frontend`) pins the four shapes: a
method called on the result of a built-in function, a name that holds such a result, the result of the
program's own call, and a built-in the program takes for its own.

### 6.24 A black box carries the taint that sits inside a container

**What the defect was.** A program that put the user's input into a list and joined the list into a
string was not reported: `exec(",".join([value]))` builds a string out of the user's data, and that
string is what reaches the sink. The taint stopped at the join.

**Why it stopped there.** The taint of a container lives in its ELEMENTS: the container itself is
clean, and the element holds the taint. A call the catalogue says passes its argument on asks the
container what it yields, and the taint crosses. A BLACK BOX asked a different question -- is the
argument ITSELF tainted -- and the answer was no. The same question asked twice, with two answers, is
how a taint stops at a call and a finding goes missing.

**What the engine does now.** Both paths ask the same question: does the argument carry the taint, or
does it hold something that does? A black box that receives a container of tainted data hands that
taint on, exactly as a resolved call does.

**What it does not change.** A container of clean data carries nothing, and the taint inside a
container is still found when the program reads an element out of it. The change can only ADD taint:
it never removes any.

**Where it is pinned.** `PythonContainerTaintTest` (in `plumb-dfa`) pins the black box, and the
controls: a container of clean values, the resolved call that already asked the right question, and
the element read out of a container without any call.

### 6.25 A nested function declaration hands over what it captures

**What the defect was.** A TypeScript or an ArkTS program that declared a function inside another
function, and read the outer function's value inside it, lost the finding:

```ts
export function nestedDecl(request: any): void {
  const value = request.cmd;
  function inner(): void { exec(value); }
  inner();
}
```

The sink was in the program -- `inner` is a function of its own -- but the value it read was not in
`inner`'s scope, so the taint could not reach it. **Measured: no finding.** The same program with
the nested function written as a closure held in a variable was reported.

**Why it stopped there.** The TAC has no nested function and no function value, so a nested function
becomes a function of its own, and the values it reads from the scope around it are CAPTURES. A
closure held in a variable already handed its captures over: the call passes them as the closure's
LEADING parameters. A nested function DECLARATION did not. It was lowered with no parameters at
all, and the name it read was a free variable in the TAC.

**What the front end does now.** The TypeScript and the ArkTS side cars ask the compiler which
names the nested declaration reads, keep the ones the function around it binds, and lower the
declaration with those names as its leading parameters. The call that reaches it hands them over, in
the same order, before the arguments the source wrote.

**What it does not change.** A function declared at the top level of the module is not a closure:
there is no scope to take a value from, and its parameters are the ones the source wrote. A name the
MODULE binds is not in scope inside the function that declares the nested one, so it is not handed
over. A capture that is CLEAN stays clean when the call reaches it: the call passes the value, and
the engine binds what the call passed.

**What it costs.** A nested function that is never called is analysed with its captured values as
parameters, and a parameter is a source -- so a CLEAN capture is reported there. That is the same
price a closure held in a variable already pays. A call made from a scope where the captured values
are not in scope cannot hand them over at all: that call becomes a black box, and the loss is
recorded as a `closure-out-of-scope` drop.

**Where it is pinned.** The TypeScript side car's own smoke test pins the shape, and the ArkTS one
pins the same shape in its own side car: the captured values are the leading parameters, the call
hands them over, the arity counts them, a module level function is not a closure, and the call from
outside the scope is a black box with a drop.

### 6.26 A `global` name is the module's name

**What the defect was.** A PHP program that put the user's input into a module level variable, and
read that variable inside a function that declared it `global`, was not reported:

```php
<?php
$value = $_GET["cmd"];

function reachesGlobal() {
    global $value;
    system($value);
}
```

The sink was in the program and the value was the user's. **Measured: no finding.** The same
program with the value handed to the function as an argument was reported.

**Why it stopped there.** PHP has one global scope per request, and the module's own code runs in
it. A function does NOT see it: a name the function reads is its own, unless a `global` statement
binds it -- and then it is the global scope's name. So the two names were two locations, and the
taint the module's write carried stopped at the module's own function. The side car recorded the
binding, and nothing consumed it: the TAC has no scope, so the name inside the function was a
local variable of that function, and nothing ever wrote it.

**What the front end does now.** The PHP side car reads the file before it lowers it, finds the
`global` statements, and gives the names they bind a home: the global scope. A name that lives in
a scope is a SLOT, and a slot is a field access on a synthetic owner whose type names the scope.
The module's write lands in the slot and the function's read comes out of it, so the engine's
cross function field tracker carries the value from one function to the other. The engine does not
change: the field tracker it already had is the fact that carries a value across a function
boundary.

**What it does not change.** A function that does NOT declare `global` keeps its own name: PHP
does not let a function see the module's variables, and neither does this. A module level name that
no function reaches for stays the module's own local variable -- it is not a slot, so a guard on
that value and the use of it stay one value and the guard still says something about the use. A
name in the global scope that holds a clean value stays clean.

**What it costs.** Nothing the probes could measure: the module's own flow through a name that is
also a slot -- plain, and guarded -- is reported exactly as it was before.

**Where it is pinned.** The PHP side car's own smoke test pins the shape: the module's write lands
in the scope, the function's read comes out of it, both name the same scope the same way, a name
no inner scope reaches for stays a plain variable, and a function that does not declare `global`
keeps its own name.

## 7. Number of rules

There are two different measures of "how many rules", and the early documentation mixed them up:

| Measure | Count | Source |
| --- | --- | --- |
| **The checkers actually configured in the engine** | **44 entries, 42 of them enabled** | `plumb-dfa/src/main/resources/checkers.yaml` |
| The `RuleRegistry` of `plumb-rules` | 85 | `plumb-rules/.../RuleRegistry.java` |

**[MEASURED]** The 44 entries of `checkers.yaml`: `DivideByZero`, `IntegerOverflow`,
`NullDereference`, `ResourceLeak`, `SensitiveDataLeak`, `UncheckedReturn`, `ConstantCondition`,
`OrmLoadNullCheckDfa`, `OrmUnnecessaryGetDfa`, `OrmLostUpdateDfa`, `SingletonRaceDfa`,
`ServletAtomicityDfa`, `BoundaryOverflow`, `BoundaryUnderflow`, `BoundaryDivZero`,
`BoundaryArrayBounds`, `RegexInjection`, `ServerSideTemplateInjection`, `HttpParameterPollution`,
`DangerousFileInclusion`, `NoSqlInjection`, `JsonInjection`, `XQueryInjection`, `XsltInjection`,
`XmlInjection`, `FilePermission`, `CodeInjection`, `CookieInjection`, `CredentialExposure`,
`DenialOfService`, `FormulaInjection`, `HeaderInjection`, `InsecureCommunication`,
`InsecureRandomFamily`, `LogInjectionFamily`, `PrivacyViolation`, `ResourceInjection`,
`SettingManipulation`, `Ssrf`, `Xxe`, `WeakCrypto`, `CleartextCredential`, `Cors`,
`ImplicitIntent`.

**[MEASURED]** Two of them are switched off in the file: `SingletonRaceDfa` and
`ServletAtomicityDfa`. So a run loads 42 checkers, and the number 16 that the early documentation
gave is the number of entries the file had when it was written.

⚠️ Many of the `io.github.maijunsec.plumb.dfa.checker.*` / `io.github.maijunsec.plumb.dfa.taint.*` class names registered in `RuleRegistry.java`
**do not exist** under `plumb-dfa` (for example `:1010` points at `io.github.maijunsec.plumb.dfa.taint.TaintAnalysis`);
that registry is clearly stale and **must not** be used to infer the total number of rules.

---

## 8. Concurrency model

| Stage | Parallel | Explanation |
| --- | --- | --- |
| Parsing (JavaParser) | Yes | At file level, threshold 800 files |
| Translation (AST → TAC) | Yes | In the same round as parsing |
| Style checks | Yes | AST visitor, no cross-file state |
| **DFA (`runParallel`)** | **Yes** | Top-level worklist: functions whose dependency count reaches zero enter `readyQ` (`:950-955`) |
| Report output | No | Single-file write |

The concurrency ceiling is controlled by `--max-parallelism` (default `nCPU - 1`, lower bound 1).

⚠️ Early documentation claimed "taint must be single-threaded and shares the summary cache across functions" — **that is outdated**. The engine has a parallel
worklist; the single-thread constraint only exists in `GuardStore` (which says so explicitly at `solver/GuardStore.java:20`).

---

## 9. Relationship to the on-disk cache

```
file ─parse+translate─▶ TacProgram ───[serialisable]───▶ cache/programs/<sha1>.tac
                          │
                          ▼
                     MergedProgram ──[serialisable]───▶ cache/merged.tac
                          │
                          ▼
                       DFA ────  cache/callgraph.tac  ────  (optional)
```

See [`CACHE.md`](./CACHE.md) for the details.

**Two version axes, not one.** The IR carries two version numbers, and they answer two different
questions:

| The version | The question it answers | Who has to move |
| --- | --- | --- |
| `IrSerializer.VERSION` | what shape of bytes does the on-disk IR cache hold? | nothing outside this build |
| `SidecarProtocol.IR_VERSION` | what shape of TAC does a side car emit? | every side car |

They used to be one number, and that was wrong in a way that only shows up later. A change to the
in-memory container -- keying a program's functions by their declaring class as well as their
signature -- had to bump the on-disk format, because a cache written before it holds a program in
which one of two same-named methods was never translated at all. Bumping the disk version also
bumped the wire version, and every side car -- which had emitted the very same TAC as before -- was
refused at the handshake. The whole scan then reported "no file could be parsed" instead of its
findings, and the refusal read like a broken side car rather than like a version number.
