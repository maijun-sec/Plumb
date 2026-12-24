/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.plumb.dfa.points;

import io.github.maijunsec.plumb.dfa.points.AbstractObject.AbstractArrayIndex;
import io.github.maijunsec.plumb.dfa.points.AbstractObject.AbstractField;
import io.github.maijunsec.plumb.dfa.points.AbstractObject.Context;
import io.github.maijunsec.plumb.dfa.points.AbstractObject.Obj;
import io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * A domain-sensitive points-to analysis for Java, built as shared DFA infrastructure rather than as
 * a rule.
 *
 * <h2>Why infrastructure</h2>
 *
 * <p>Alias information is not a finding; it is an input. Every checker that asks "is this the same
 * object I already validated?", "can this field be null?", or "does this write reach the reference
 * I sanitised?" needs the same answer. Keeping that in one place — {@link
 * io.github.maijunsec.plumb.dfa.engine.AnalysisContext#pointsTo()} — is what makes the answers
 * consistent. The previous arrangement attached a points-to map to a single checker ({@code
 * UseAfterFreeChecker}, since removed) so no other rule could consult it, and the map it used was
 * keyed by allocation site with no field or array path at all.
 *
 * <h2>Shape</h2>
 *
 * <p>Follows Qilin's structure (ECOOP'22): a pointer-assignment graph solved by an incremental
 * worklist, with the heap abstraction and the context-sensitivity policy as parameters rather than
 * hard-coded choices. The difference in scale is deliberate — Qilin runs on bytecode with IFDS/IDE;
 * Plumb has a {@link TacProgram} and a whole-program-per-file model, so this is a direct
 * constraint-propagation solver rather than a tabulation solver.
 *
 * <p>The propagation rules are the standard ones:
 *
 * <pre>
 *   NEW  / NEWARRAY : v = { alloc(v) }
 *   MOVE            : pts(v) ⊇ pts(v')          (copy propagation)
 *   FIELDSTORE      : for each o in pts(v) : field[o, f] ⊇ pts(src)
 *   FIELDLOAD       : for each o in pts(v) : pts(dest) ⊇ field[o, f]
 *   ARRAYSTORE      : for each o in pts(v) : arrayCell[o, i] ⊇ pts(src)
 *   ARRAYLOAD       : for each o in pts(v) : pts(dest) ⊇ arrayCell[o, i]
 *   CALL            : formal(actual) ⊇ pts(actual)          (parameters, both ways)
 *                     pts(dest)    ⊇ returnOf(callee)          (return values)
 *   RETURN          : returnOf(fn) ⊇ pts(v)
 * </pre>
 *
 * <p>Every rule is monotone and incremental: adding an object to a points-to set enqueues whatever
 * reads that set, so the solver reaches a fixpoint without rescanning.
 *
 * <h2>Context sensitivity</h2>
 *
 * <p>Under {@link Policy#CALL_SITE} and {@link Policy#OBJECT} each method is analysed once per
 * distinct context, and a local variable's key is qualified by that context. That is what keeps
 * {@code id()} called from two sites with two different receivers from having its locals merged.
 * The default is {@link Policy#CALL_SITE} (1-CFA over the heap), as decided by {@link
 * io.github.maijunsec.plumb.dfa.points.AbstractObject#defaultPolicy()} and overridable per run
 * through {@code TuningConfig.effectivePointsToPolicy()}. Precision can be lowered to {@link
 * Policy#CONTEXT_INSENSITIVE} per run once a caller wants the cheaper solve.
 *
 * <h2>Field sensitivity</h2>
 *
 * <p>A field is {@code (receiver, name)}, so {@code a.child} and {@code b.child} are distinct
 * whenever {@code a} and {@code b} are, and {@code a.child} and {@code a.name} are always distinct.
 * This is what lets "two roots holding different children" stay distinguished — the case a
 * field-insensitive analysis conflates and then over-reports on.
 */
public final class PointsToSolver {

  /**
   * Per-variable points-to set, qualified by context when the policy is context-sensitive.
   *
   * <p><b>This store is written from more than one thread.</b> The engine solves the points-to
   * analysis once, up front, on the analysis thread -- but the analysis phase itself runs on a pool
   * of workers, and a worker that reads a callee's summary writes the callee's objects onto the
   * caller's destination variable through {@link #addPointsTo}. So the store is shared, and it has
   * to tolerate concurrent writes.
   *
   * <p>It used to be a {@code LinkedHashMap} of {@code LinkedHashSet}s, and that was a real defect
   * rather than a theoretical one. A {@code HashMap} is not thread-safe: two workers inserting
   * different keys at the same time can corrupt the bucket table, and an entry can be lost
   * outright. A lost points-to entry is not a cosmetic difference -- it makes a variable look as if
   * it pointed at nothing, and the rules that ask "is this reference provably non-null?" then
   * answer from a fact set that is missing an object. Measured against a TypeScript corpus, the
   * parallel analysis produced 1165 findings on one run and 1524 on the next, against 1538 on every
   * sequential run, and the difference was entirely findings that the parallel runs LOST.
   *
   * <p>So the map is concurrent and the sets are concurrent key sets. The write is a UNION -- it
   * only ever grows a set -- so the order in which two workers add to the same key does not change
   * the answer, and a concurrent set gives the same final content whichever order the workers
   * finish in.
   */
  private final ConcurrentMap<VarKey, Set<Obj>> pts = new ConcurrentHashMap<>();

  /** {@code (receiver, field) -> objects}. */
  private final Map<AbstractField, Set<Obj>> fields = new LinkedHashMap<>();

  /** {@code (array, index) -> objects}. Index {@link AbstractArrayIndex#ANY} means "unknown". */
  private final Map<AbstractArrayIndex, Set<Obj>> arrayCells = new LinkedHashMap<>();

  /**
   * {@code (container object, key) -> objects}, for Map and List cells.
   *
   * <p>Separate from {@link #arrayCells} because a Java container is reached through a CALL, not
   * through an indexed instruction, so it needs its own accessor path rather than an overload of
   * the array one. Keeping them apart also keeps the array abstraction unchanged for real arrays.
   */
  private final Map<ContainerCell, Set<Obj>> containerCells = new LinkedHashMap<>();

  /**
   * Per-context points-to for a method's return value.
   *
   * <p>Keyed by (signature, context) rather than by signature alone: that is what lets one method
   * return a different object per caller under a context-sensitive policy. Keying by signature is
   * the single fact that made {@link Policy#CALL_SITE} inert -- every call site's destination was
   * seeded from one merged return set.
   */
  private final Map<ContextKey, Set<Obj>> returns = new LinkedHashMap<>();

  // ── the null direction ─────────────────────────────────────────────────────
  //
  // The five stores above answer "which objects". They cannot answer "which of these slots hold
  // NULL", because `Obj` is an allocation-site identity: two null references are not the same
  // object, and giving null an `Obj` would make every null in the program compare equal. That
  // single sentinel would then flow into `mayAlias` and into the guard-coverage test, where
  // `covered.containsAll(held)` would read "the guard covers this null" -- exactly the false
  // negative removed two rounds ago.
  //
  // So nullness is a SEPARATE channel, and every slot is tri-valued by construction:
  //
  //   objects non-empty, null not present   -> definitely an object
  //   objects empty,       null present     -> definitely null
  //   objects empty,       null absent      -> UNKNOWN (never "null")
  //
  // The third row is why `nullFields` cannot be collapsed into an empty-set signal: absence of a
  // fact must keep meaning "the analysis does not know", or every unmodelled field read in the
  // corpus would become a CWE-476 finding.

  /** {@code (receiver, field) -> "this slot was assigned the null literal"}. */
  private final java.util.Set<AbstractField> nullFields = new java.util.LinkedHashSet<>();

  /** {@code (array, index) -> "this cell was assigned the null literal"}. */
  private final java.util.Set<AbstractArrayIndex> nullArrayCells = new java.util.LinkedHashSet<>();

  /** {@code (container object, key) -> "this cell holds the null literal". */
  private final java.util.Set<ContainerCell> nullContainerCells = new java.util.LinkedHashSet<>();

  /** {@code (signature, context) -> "this method returns null on some path"}. */
  private final java.util.Set<ContextKey> nullReturns = new java.util.LinkedHashSet<>();

  /** Per-variable "assigned the null literal", mirroring {@link #pts} but for nullness. */
  private final java.util.Set<VarKey> nullVars = new java.util.LinkedHashSet<>();

  /**
   * Call sites that consume a (method, context) return value.
   *
   * <p>The reverse edge of {@link #returns}: when a return object is discovered, every call site
   * that invoked the method <em>in that context</em> must see it. Without this the return flow is
   * one-way and a value discovered after the call site was visited never reaches it.
   */
  private final Map<ContextKey, Set<VarKey>> returnReaders = new LinkedHashMap<>();

  /** (method, context) the caller discovered for each call site, so contexts are not rebuilt. */
  private final Set<String> contextEdgesRegistered = new LinkedHashSet<>();

  /** (method, context) pairs already seeded with their allocations, so seeding happens once. */
  private final Set<ContextKey> seededContexts = new LinkedHashSet<>();

  /** Function identity -> the contexts in which it has been (or must be) analysed. */
  private final Map<String, Set<Context>> methodContexts = new LinkedHashMap<>();

  /**
   * Every function seen, so the solver can iterate to a fixpoint without re-walking the program.
   *
   * <p><b>Keyed by the function's IDENTITY, not by its signature.</b> A JVM method's signature does
   * not name the class that declares it -- the class is the ENCLOSING class -- so two classes that
   * declare {@code run():void} are ONE entry in a table keyed by the signature, and the one that
   * was registered last wins. The facts of the other method then became unreachable: the solver
   * looked up the function, found the WRONG one, and asked it for the variables of the caller -- so
   * the caller's own locals had no facts, and a field path through them did not resolve.
   */
  private final Map<String, TacFunction> functions = new LinkedHashMap<>();

  /**
   * The bare signature -> the function's identity, for the signatures exactly ONE function carries.
   *
   * <p>This is the FALLBACK for a caller that asks by the bare signature. Such a caller cannot say
   * which of two same-named methods it means, so when two methods share the signature there is no
   * honest answer and the lookup finds nothing. Silence is recoverable; another method's facts are
   * not.
   */
  private final Map<String, String> identityBySignature = new LinkedHashMap<>();

  /**
   * {@code name/arity -> the function's identity}, so a CALL's {@code make/0} resolves to the
   * function declared as {@code make():Object}. Built during {@link #solve}.
   */
  private final Map<String, String> byNameArity = new LinkedHashMap<>();

  /**
   * {@code qualifiedName/arity -> declared signature}, where the qualified name is the signature
   * without its parameter list, and the arity is the number of arguments the call PASSES.
   *
   * <p><b>Why this table exists.</b> A CALL spells its callee in the IR's own way -- {@code
   * G1.Notice.setPayload/1} in TypeScript, {@code Notice.setPayload/1} in Java, {@code
   * Notice.set_payload/1} in Python -- while {@link #byNameArity} holds the BARE method name. The
   * two namespaces therefore never met: the lookup below asked for {@code G1.Notice.setPayload/1}
   * and the table held {@code setPayload/1}, so it found nothing.
   *
   * <p>The consequence was not a detail. The whole CALL binding -- the receiver's objects and the
   * arguments' -- never ran for a method call, so the receiver of a method call was never bound to
   * the callee's {@code this}. A callee could not say WHICH object it had been called on, so every
   * field of every instance of a class was one slot: two objects of one class shared their
   * properties, and the taint one of them held reached the other.
   *
   * <p>Every SUFFIX of the qualified name is a key, so a call that names the class by its simple
   * name finds the function whose class has that simple name -- which is what the Java and Python
   * frontends emit -- while a call that names the class in full finds it exactly.
   */
  private final Map<String, String> byQualifiedArity = new LinkedHashMap<>();

  /**
   * The receiver variable of a function, by identity.
   *
   * <p>The receiver is a LOCAL in some languages and a PARAMETER in others: TypeScript's and Java's
   * {@code this} is a local, while Python's {@code self} is the first parameter. Which one it is
   * decides where the caller's arguments land in the callee's formal list, so the answer is needed
   * before the arguments can be bound at all.
   */
  private final Map<String, TacOperand.TacVar> receiverVars = new LinkedHashMap<>();

  private final Policy policy;

  /** Parameters of a method, indexed positionally; the argument constraints target these. */
  private final Map<String, List<TacOperand.TacVar>> paramsByFunction = new LinkedHashMap<>();

  /** Sites known to allocate a resource, for consumers that care about that specifically. */
  private final Set<String> resourceAllocSites = new LinkedHashSet<>();

  /** Objects known to be released (close/dispose), kept separate from the alias answer. */
  private final Set<Obj> released = new LinkedHashSet<>();

  public PointsToSolver(Policy policy) {
    this.policy = policy == null ? Policy.CONTEXT_INSENSITIVE : policy;
  }

  public Policy policy() {
    return policy;
  }

  /**
   * A variable identity, optionally qualified by the context it was declared in.
   *
   * <p>The first component is the FUNCTION's IDENTITY (see {@link #identityOf}), not its signature:
   * two classes that declare a method of the same name hold DIFFERENT variables, and a table that
   * merged them merged two methods' facts into one.
   */
  public record VarKey(String function, String varName, Context context) {}

  /**
   * A method analysed under one specific context.
   *
   * <p>Needed as a map key for the return flow: two invocations of the same method under 1-CFA have
   * the same identity and different contexts, so the identity alone cannot address a return value.
   */
  private record ContextKey(String function, Context context) {}

  /**
   * A function's IDENTITY: the class that declares it and its signature.
   *
   * <p><b>Why the signature is not an identity.</b> A JVM method's signature does not name the
   * class that declares it -- the class is the ENCLOSING class -- so two classes that declare
   * {@code run():void} are ONE entry in a table keyed by the signature. The engine's per-function
   * tables are keyed by this instead, so the two methods keep their own facts.
   *
   * <p>The spelling is the merged program's own ({@code TacProgram.mergedKey}), so the per-file
   * view and the merged view address the same function the same way. One shape, one name.
   *
   * @param fn the function
   * @return the identity
   */
  public static String identityOf(TacFunction fn) {
    return io.github.maijunsec.plumb.tac.ir.TacProgram.mergedKey(fn);
  }

  /**
   * The function a key names, when the key names one.
   *
   * <p>A key is either the function's identity or its bare signature. The identity always names one
   * function. The bare signature names one function only when exactly one function carries it, and
   * the fallback table says so.
   *
   * @param key the key
   * @return the identity, or null when the key names no function
   */
  private String resolveKey(String key) {
    if (key == null || key.isEmpty()) return null;
    if (functions.containsKey(key)) return key;
    return identityBySignature.get(key);
  }

  // ── entry point ───────────────────────────────────────────────────────

  /**
   * Analyse a whole program to a fixpoint.
   *
   * <p>Seeds every context-insensitive allocation and every method's entry parameters, then drains
   * the worklist. Under a context-sensitive policy the caller/callee edges are followed as the
   * callgraph allows, so a second context for a method is discovered while draining rather than
   * enumerated up front.
   */
  public void solve(Collection<TacFunction> program) {
    // The bare signature -> the identity, and the number of functions that carry it. A signature
    // two functions carry has no honest single answer, so it is left out of the fallback table.
    Map<String, String> identityBySignature = new LinkedHashMap<>();
    Map<String, Integer> signatureClaims = new LinkedHashMap<>();
    for (TacFunction fn : program) {
      if (fn == null) continue;
      String signature = fn.signature();
      if (signature == null || signature.isEmpty()) continue;
      identityBySignature.put(signature, identityOf(fn));
      signatureClaims.merge(signature, 1, Integer::sum);
    }
    for (TacFunction fn : program) {
      if (fn == null) continue;
      String identity = identityOf(fn);
      functions.put(identity, fn);
      paramsByFunction.put(identity, List.copyOf(fn.params()));
      methodContexts.computeIfAbsent(identity, k -> new LinkedHashSet<>()).add(Context.empty());
      String name = fn.name();
      if (name != null && !name.isEmpty()) {
        int params = fn.params().size();
        String key = name + "/" + params;
        // Prefer the first declaration so overloads resolve deterministically; the
        // callgraph, not the points-to solver, is where overload selection belongs.
        byNameArity.putIfAbsent(key, identity);
      }
      // The same function under the names a CALL SITE spells it with, and under the arity the
      // call passes -- which is the number of USER arguments, not the number of declared
      // parameters: Python's `self` is a parameter, so a Python method with one argument
      // declares two and is called with one.
      registerByQualifiedName(fn);
      // The receiver variable of this function, so the call site knows where to put the
      // receiver's objects.
      TacOperand.TacVar receiver = receiverVarOf(fn);
      if (receiver != null) {
        receiverVars.put(identity, receiver);
      }
    }
    // The fallback table: a bare signature that exactly one function carries.
    signatureClaims.forEach(
        (signature, claims) -> {
          if (claims == 1) {
            this.identityBySignature.put(signature, identityBySignature.get(signature));
          }
        });
    // Seed every method's trivial context. Contexts discovered later are seeded by ensureContext
    // at the moment the call edge that reveals them is followed.
    for (String identity : new ArrayList<>(functions.keySet())) {
      ensureContext(identity, Context.empty());
    }
    drain();
  }

  /**
   * Fixpoint loop.
   *
   * <p>Re-seeds and re-propagates until nothing changes. A plain worklist over "what changed" would
   * be faster, but the program sizes Plumb sees make a bounded rescan the clearer trade: it is
   * obviously correct and the cost is linear in functions times program size.
   *
   * <p>The context list is snapshotted before iterating because a context-sensitive pass calls
   * {@link #ensureContext}, which appends to {@link #methodContexts} while this loop is walking it.
   * Iterating the live map would raise a ConcurrentModificationException on exactly the runs that
   * discover a second context.
   */
  private void drain() {
    int rounds = 0;
    boolean changed = true;
    while (changed && rounds++ < 64) {
      changed = false;
      List<String> sigs = new ArrayList<>(functions.keySet());
      for (String sig : sigs) {
        for (Context ctx : new ArrayList<>(methodContexts.getOrDefault(sig, Set.of()))) {
          changed |= propagate(sig, ctx);
        }
      }
    }
  }

  /** One propagation pass over one method in one context. Returns true when anything grew. */
  private boolean propagate(String function, Context ctx) {
    TacFunction fn = functions.get(function);
    if (fn == null) return false;
    boolean changed = false;
    int i = 0;
    for (TacInstruction ins : fn.instructions()) {
      changed |= step(function, ctx, ins, i);
      i++;
    }
    return changed;
  }

  private boolean step(String function, Context ctx, TacInstruction ins, int index) {
    switch (ins.kind) {
      case MOVE -> {
        if (!(ins.dest instanceof TacOperand.TacVar d)) return false;
        // a null literal on either side of the copy propagates nullness. Handling this as a
        // plain TacVar copy would miss `b = null`, which is the single most common way a reference
        // becomes null in the corpus.
        if (ins.lhs1 instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.NULL) {
          return nullVars.add(key(function, d, ctx));
        }
        if (ins.lhs1 instanceof TacOperand.TacVar s) {
          boolean ch = add(key(function, d, ctx), points(function, s, ctx));
          // Copy the null direction alongside the object direction. This is NOT a may-analysis
          // "remove on reassignment": a name is never proven non-null here, so the copied fact
          // stays a may-fact about the alias, exactly like the object sets.
          if (nullVars.contains(key(function, s, ctx))) {
            ch |= nullVars.add(key(function, d, ctx));
          }
          return ch;
        }
        return false;
      }
      case NEW -> {
        // A construction allocates an object, and the class's initialiser runs on THAT
        // object. Binding the initialiser's receiver to the allocated object is what
        // makes the members the initialiser writes reachable from the code that
        // allocated it.
        //
        // Without the binding the constructor's `this` points at nothing, so every
        // write it makes lands on no object: `o.inner` was empty because the
        // constructor that filled it had no object to fill, and the taint that went
        // into `o.inner.v` stopped there.
        if (!(ins.dest instanceof TacOperand.TacVar d)) return false;
        Set<Obj> allocated = points(function, d, ctx);
        if (allocated.isEmpty()) return false;
        String ctor = constructorFunction(ins);
        if (ctor == null) return false;
        TacOperand.TacVar receiver = receiverVars.get(ctor);
        if (receiver == null) return false;
        // An initialiser that TAKES AN ARGUMENT is handed that argument by the
        // caller, and the engine does not model that handover yet. Binding the
        // receiver there would make the initialiser's parameter -- which the engine
        // treats as a trust boundary -- the origin of every read of a member of the
        // field it wrote, and a member holding a constant would be reported.
        //
        // So the binding is made only where it cannot invent that: an initialiser
        // with no arguments of its own writes only what the class knows.
        if (userArityOf(functions.get(ctor)) > 0) return false;
        Context ctorCtx = constructionContext(function, ctx, index, allocated);
        ensureContext(ctor, ctorCtx);
        return add(new VarKey(ctor, receiver.name(), qual(ctorCtx)), allocated);
      }
      case FIELDSTORE -> {
        if (!(ins.lhs1 instanceof TacOperand.TacVar recv)) return false;
        boolean ch = false;
        boolean storeNull =
            ins.dest instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.NULL;
        for (Obj o : points(function, recv, ctx)) {
          AbstractField slot = new AbstractField(o, fieldNameOf(ins));
          if (storeNull) {
            // record the NULL direction, not just the object direction. This is the fact
            // that lets a consumer tell "assigned null" apart from "never assigned".
            ch |= nullFields.add(slot);
          } else {
            ch |= addField(slot, points(function, asVar(ins.dest), ctx));
          }
        }
        return ch;
      }
      case FIELDLOAD -> {
        if (!(ins.dest instanceof TacOperand.TacVar d)) return false;
        if (!(ins.lhs1 instanceof TacOperand.TacVar recv)) return false;
        boolean ch = false;
        for (Obj o : points(function, recv, ctx)) {
          AbstractField slot = new AbstractField(o, fieldNameOf(ins));
          ch |= add(key(function, d, ctx), fieldObjects(slot));
          // A load of a slot that may hold null makes the destination nullable. The ANY analogue
          // is intentionally absent: unlike an unknown array index, an unknown FIELD is not
          // modelled here, so this does not over-approximate across unrelated fields.
          if (nullFields.contains(slot)) {
            ch |= nullVars.add(key(function, d, ctx));
          }
        }
        return ch;
      }
      case ARRAYSTORE -> {
        // ARRAYSTORE carries the array in lhs1, the index in lhs2, and the STORED VALUE in
        // dest -- not in lhs2. Getting this backwards silently loses every array write.
        if (!(ins.lhs1 instanceof TacOperand.TacVar arr)) return false;
        TacOperand.TacVar value = asVar(ins.dest);
        boolean storeNull =
            value == null
                && ins.dest instanceof TacOperand.Const c
                && c.kind() == TacOperand.Const.Kind.NULL;
        if (value == null && !storeNull) return false;
        boolean ch = false;
        for (Obj o : points(function, arr, ctx)) {
          // A subscript whose key is a STRING names an ENTRY of a keyed namespace, and an
          // entry's identity is the pair (object, key). A subscript whose key is an
          // INTEGER names a POSITION, and a position's identity is (object, index).
          //
          // They are different locations, and treating a string key as the position zero
          // gave every member of one object the same slot: `o.first` and `o.second` were
          // one location, so a value written into one of them reached the other.
          if (isStringKey(ins)) {
            ContainerCell cell = new ContainerCell(o, keyOf(ins.lhs2), true);
            ch |=
                storeNull
                    ? nullContainerCells.add(cell)
                    : addContainer(cell, points(function, value, ctx));
            continue;
          }
          AbstractArrayIndex cell = AbstractArrayIndex.of(o, literalIndex(ins));
          ch |= storeNull ? nullArrayCells.add(cell) : addArray(cell, points(function, value, ctx));
        }
        return ch;
      }
      case ARRAYLOAD -> {
        if (!(ins.dest instanceof TacOperand.TacVar d)) return false;
        if (!(ins.lhs1 instanceof TacOperand.TacVar arr)) return false;
        boolean ch = false;
        for (Obj o : points(function, arr, ctx)) {
          if (isStringKey(ins)) {
            // The same split as the write side: a string key names an entry, and the
            // entry is read together with the container's catch-all cell -- a write
            // through a key the analysis could not resolve may have landed in it.
            ContainerCell cell = new ContainerCell(o, keyOf(ins.lhs2), true);
            ch |= add(key(function, d, ctx), containerObjects(cell));
            ch |=
                add(
                    key(function, d, ctx),
                    containerObjects(new ContainerCell(o, ContainerCell.ANY_KEY, true)));
            if (nullContainerCells.contains(cell)
                || nullContainerCells.contains(new ContainerCell(o, ContainerCell.ANY_KEY, true))) {
              ch |= nullVars.add(key(function, d, ctx));
            }
            continue;
          }
          ch |=
              add(key(function, d, ctx), arrayObjects(AbstractArrayIndex.of(o, literalIndex(ins))));
          ch |= add(key(function, d, ctx), arrayObjects(AbstractArrayIndex.any(o)));
          // A key the analysis could not resolve may have named ANY entry, so every
          // entry of this object is a candidate. This is the read side of the rule that
          // makes a literal key and an unresolved key meet.
          if (!isIntKey(ins)) {
            for (ContainerCell cell : containerCellsOf(o, true)) {
              ch |= add(key(function, d, ctx), containerObjects(cell));
            }
          }
          // a known index must also see null written at an unknown index, mirroring the
          // ANY read above. Without this a `new String[n]` default-initialised cell -- which is
          // null by language definition -- would be invisible.
          if (nullArrayCells.contains(AbstractArrayIndex.of(o, literalIndex(ins)))
              || nullArrayCells.contains(AbstractArrayIndex.any(o))) {
            ch |= nullVars.add(key(function, d, ctx));
          }
        }
        return ch;
      }
      case CALL -> {
        boolean ch = false;
        // container store/load BEFORE callee resolution. `map.get` resolves to no function
        // in this program, so handling it after resolution would make it unreachable -- the same
        // structural defect that left the CWE-502 rule registered but unfireable.
        // a container access returns a container cell, not the result of a call into this
        // program. Letting it fall through to the callee path as well is how a second object
        // reached the destination: the caller-side return binding contributed whatever the
        // resolved signature happened to yield, and the cell's value was unioned with it.
        //
        // So a recognised container operation is handled here and returns. Whether the signature
        // ALSO resolves to a local function does not matter -- `Map.get` is library code in both
        // readings, and its result is the cell.
        if (applyContainerOp(function, ctx, ins)) {
          return true;
        }
        // A call that RETURNS ITS ARGUMENT hands the argument's objects to its
        // destination. `Object.freeze(o)` returns `o`, so without this the destination
        // points at nothing and the object the program wrote into and the object it read
        // out of are two different locations. The taint written into a frozen object
        // stopped between the write and the read.
        ch |= bindReturnedArgument(function, ctx, ins);
        // Arguments bind to the callee's formals, in both directions.
        String callee = resolveCallee(ins);
        if (callee == null) return ch;
        Context calleeCtx = calleeContext(function, ctx, ins, index);
        ensureContext(callee, calleeCtx);
        List<TacOperand.TacVar> formals = paramsByFunction.get(callee);
        if (formals != null) {
          // The TAC keeps the receiver at args[0]; user arguments start at args[1].
          //
          // The receiver is a FORMAL in some languages and a LOCAL in others: Python declares
          // `self` as the first parameter, while TypeScript and Java keep `this` a local. The
          // user's arguments therefore start at a different FORMAL index in the two cases, and
          // the offset is the receiver's own position in the formal list.
          TacOperand.TacVar receiver = receiverVars.get(callee);
          int receiverFormalIndex = -1;
          if (receiver != null) {
            for (int i = 0; i < formals.size(); i++) {
              if (formals.get(i).name().equals(receiver.name())) {
                receiverFormalIndex = i;
                break;
              }
            }
          }
          int userFormalBase = receiverFormalIndex >= 0 ? receiverFormalIndex + 1 : 0;
          for (int a = 1; a < ins.args.size(); a++) {
            if (!(ins.args.get(a) instanceof TacOperand.TacVar actual)) continue;
            int p = (a - 1) + userFormalBase;
            if (p < formals.size()) {
              // Bound into the CALLEE's context, not the empty one: under a context-sensitive
              // policy this is what keeps two invocations' parameters disjoint.
              ch |=
                  add(
                      new VarKey(callee, formals.get(p).name(), qual(calleeCtx)),
                      points(function, actual, ctx));
            }
          }
          // The receiver binds to the callee's RECEIVER variable -- `this` or `self` -- and not
          // to the first user formal.
          //
          // The two are different variables. `this` is a LOCAL in TypeScript, JavaScript, Java
          // and PHP, and the first USER formal is the method's first argument; binding the
          // receiver's objects to that formal gave the argument the receiver's identity and
          // left `this` with none. A callee that could not say which object it was called on
          // could not say which object its fields belonged to, so every instance of a class
          // shared every field of that class -- one instance's tainted property reached
          // another's clean one.
          if (!ins.args.isEmpty()
              && ins.args.get(0) instanceof TacOperand.TacVar recv
              && receiver != null) {
            ch |=
                add(
                    new VarKey(callee, receiver.name(), qual(calleeCtx)),
                    points(function, recv, ctx));
          }
        }
        ch |= bindReturn(callee, calleeCtx, function, ctx, ins);
        // the null half of the return summary. `StringBuilder b = mayReturnNull();` was
        // previously indistinguishable from one returning a fresh object, because the return
        // store had no way to record null.
        if (ins.dest instanceof TacOperand.TacVar dst
            && nullReturns.contains(new ContextKey(callee, qual(calleeCtx)))) {
          ch |= nullVars.add(key(function, dst, ctx));
        }
        return ch;
      }
      case RETURN -> {
        ContextKey ck = new ContextKey(function, qual(ctx));
        if (ins.lhs1 instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.NULL) {
          // `return null` is the same shape as any other return fact.
          return nullReturns.add(ck);
        }
        if (ins.lhs1 instanceof TacOperand.TacVar r) {
          // Keyed by the returning method's own context, so a value returned under one call
          // site's context is never visible to another's.
          boolean ch = addReturn(ck, points(function, r, ctx));
          if (nullVars.contains(key(function, r, ctx))) {
            ch |= nullReturns.add(ck);
          }
          return ch;
        }
        return false;
      }
      default -> {
        return false;
      }
    }
  }

  // ── container cells ───────────────────────────────────────────

  /**
   * one cell of a Java container.
   *
   * <p>{@code key} is the literal string or index when the access site used one, and {@link
   * #ANY_KEY} otherwise. Distinguishing keys is what keeps two map entries separate: with a single
   * merged cell per container, a guard on one entry would silence a dereference of a different
   * entry, which is a wrong "safe" of exactly the kind a guard-transfer rule must not produce.
   *
   * <p>{@code ANY_KEY} aliases every concrete key of the same container. An access with a computed
   * key could be reading any entry, so claiming otherwise would be unsound in the other direction.
   */
  /**
   * one cell of a Java container: {@code container[key]}.
   *
   * <p>Keys match <em>exactly</em>, the opposite of {@link AbstractArrayIndex}, and the difference
   * is load-bearing. An array's ANY cell exists because a computed index genuinely cannot say which
   * element it touches. A container's literal key is known: {@code store.get("b")} is about exactly
   * one entry, and letting its cell alias {@code put("a", ..)}'s cell would report two unrelated
   * entries as one object. For a guard-transfer rule that is a false "safe" manufactured by
   * imprecision rather than by a real alias.
   *
   * <p>The conservative direction is confined to the access sites: an unrecognised key stores under
   * {@link #ANY_KEY} and reads consult every cell of the container, so no fact is ever lost, while
   * a recognised key stays exact.
   */
  private record ContainerCell(Obj container, String key, boolean mapCell) {
    static final String ANY_KEY = "\u0000*";

    boolean isAnyKey() {
      return ANY_KEY.equals(key);
    }
  }

  /**
   * container operations modelled as store and load edges.
   *
   * <p>Modelled by callee signature, with the receiver at {@code args[0]} per the TAC convention:
   *
   * <pre>
   *   map.put(receiver, key, value)   store receiver[key] = pts(value)
   *   map.get(receiver, key)          pts(dest) ⊇ receiver[key]
   *   map.remove(receiver, key)       clears receiver[key] -- accepted but not subtracted, since
   *                                   this solver is may-analysis and cannot retract facts
   *   list.add(receiver, value)       store receiver[#size] = pts(value); the index is unknown
   *   list.get(receiver, i)           pts(dest) ⊇ receiver[i]
   *   list.set(receiver, i, value)    store receiver[i] = pts(value)
   * </pre>
   *
   * <p>Only signatures ending in the bare method name are matched, so {@code Map.put} and a user
   * {@code Foo.put} do not collide. An explicit {@code java.util.Map.put} style signature is
   * matched exactly.
   *
   * <p>{@code list.add} cannot know the index it will occupy, so it writes {@link
   * ContainerCell#ANY_KEY}. A {@code list.get(0)} then observes it. The consequence is that two
   * elements added to the same list are <em>not</em> distinguished: {@code get(0)} may see either.
   * That is the conservative direction and is documented rather than papered over.
   *
   * @return the kind of cell touched, or {@code null} when this call is not a container operation.
   */
  private String containerOp(TacInstruction ins) {
    String sig = ins.calleeSig;
    if (sig == null || sig.isEmpty()) return null;
    List<TacOperand> args = ins.args;
    if (args == null || args.size() < 2) return null;
    String name = bareName(sig);
    if (name == null) return null;
    return switch (name) {
      case "put", "remove" ->
          args.size() >= 3 && keyOf(args.get(1)) != null ? "map:" + keyOf(args.get(1)) : null;
      case "get" -> keyOf(args.get(1)) != null ? "map:" + keyOf(args.get(1)) : null;
      // A `set` is a map's write when the key is a STRING and a list's write when it is an
      // INDEX. The two are different locations, and reading one as the other loses the
      // entry: a map's `set("k", v)` written into the list's cell is invisible to the
      // map's `get("k")`, which reads the map's cell.
      case "set" -> {
        if (args.size() < 3) yield null;
        TacOperand key = args.get(1);
        if (key instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.STRING) {
          yield "map:" + keyOf(key);
        }
        yield "list:" + indexOf(key);
      }
      case "add", "offer", "push", "append" -> ContainerCell.ANY_KEY;
      default -> null;
    };
  }

  /** The bare method name of a callee signature, or {@code null} when it has none. */
  static String bareName(String sig) {
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(sig);
    if (parts == null || !parts.hasArity() || parts.qualified().isEmpty()) return null;
    String name = parts.method();
    // A resolved signature such as `java.util.Map.put/2` carries a package qualifier; a bare
    // `put/2` from the translator does not. Both are accepted, but a package-qualified name must
    // actually be a JDK container so a user-defined `put` cannot hijack the rule.
    if (parts.hasOwner()) {
      String qualifier = parts.owner();
      if (!isJdkContainer(qualifier)) return null;
    }
    return name.isEmpty() ? null : name;
  }

  private static boolean isJdkContainer(String qualifier) {
    return qualifier.startsWith("java.util.")
        || qualifier.startsWith("java.lang.")
        || qualifier.contains("Map")
        || qualifier.contains("List")
        || qualifier.contains("Set")
        || qualifier.contains("Queue")
        || qualifier.contains("Deque")
        || qualifier.contains("Collection")
        // The script languages' own container types. A JavaScript array is written through
        // `Array.push`, and a Python list through `list.append` -- neither is a JDK type,
        // and without them a value pushed into a list was invisible to the read that
        // fetched it back out.
        || qualifier.contains("Array")
        || "list".equals(qualifier)
        || "dict".equals(qualifier);
  }

  /**
   * The key text of a map access, or {@code null} when it is not a literal.
   *
   * <p>Only literals are recognised on purpose. A computed key could be any entry, so admitting it
   * with its text would claim a precision the IR does not have; {@link ContainerCell#ANY_KEY} is
   * the honest answer, and a read through it still sees every literal-keyed write.
   */
  private static String keyOf(TacOperand op) {
    if (op instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.STRING) {
      Object v = c.value();
      return v == null ? ContainerCell.ANY_KEY : "\"" + v + "\"";
    }
    if (op instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.INT) {
      Integer v = (Integer) c.value();
      return v == null ? ContainerCell.ANY_KEY : "i" + v;
    }
    return ContainerCell.ANY_KEY;
  }

  /** The index text of a list access, or {@code null} when it is not an integer literal. */
  private static String indexOf(TacOperand op) {
    if (op instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.INT) {
      Integer v = (Integer) c.value();
      return v == null ? ContainerCell.ANY_KEY : "i" + v;
    }
    return ContainerCell.ANY_KEY;
  }

  // ── set operations ────────────────────────────────────────────────────

  /**
   * Qualify a context for use as a map key.
   *
   * <p>Under {@link Policy#CONTEXT_INSENSITIVE} every variable shares one context, so any context
   * collapses to {@link Context#empty()} here. Naming this separately from {@link #key(String,
   * TacOperand.TacVar, Context)} matters: the two look almost identical at a call site and mixing
   * them up compiles into a key with the wrong arity.
   */
  private Context qual(Context ctx) {
    return policy.isContextSensitive() ? ctx : Context.empty();
  }

  private VarKey key(String function, TacOperand.TacVar v, Context ctx) {
    // The key names the FUNCTION, and the function's identity is what the facts are filed under.
    // A caller that knows only the bare signature gets the identity back when exactly one method
    // carries it; when two do, there is no honest answer and the lookup finds nothing.
    String identity = resolveKey(function);
    return new VarKey(identity == null ? function : identity, v.name(), qual(ctx));
  }

  private Set<Obj> points(String function, TacOperand.TacVar v, Context ctx) {
    if (v == null) return Set.of();
    Set<Obj> s = pts.get(key(function, v, ctx));
    return s == null ? Set.of() : s;
  }

  private Set<Obj> fieldObjects(AbstractField slot) {
    Set<Obj> s = fields.get(slot);
    return s == null ? Set.of() : s;
  }

  /** Every cell recorded for one container object, used when the access key is unknown. */
  private java.util.List<ContainerCell> containerCellsOf(Obj container, boolean mapCell) {
    java.util.List<ContainerCell> out = new ArrayList<>();
    for (ContainerCell cell : containerCells.keySet()) {
      if (cell.container().equals(container) && cell.mapCell() == mapCell) {
        out.add(cell);
      }
    }
    return out;
  }

  private Set<Obj> containerObjects(ContainerCell cell) {
    Set<Obj> s = containerCells.get(cell);
    return s == null ? Set.of() : s;
  }

  private boolean addContainer(ContainerCell cell, Collection<Obj> objects) {
    if (cell == null || objects == null || objects.isEmpty()) return false;
    return containerCells.computeIfAbsent(cell, x -> new LinkedHashSet<>()).addAll(objects);
  }

  private Set<Obj> arrayObjects(AbstractArrayIndex cell) {
    // The ANY cell is a catch-all: a known-index read must also see whatever an
    // unknown-index write could have stored.
    Set<Obj> s = arrayCells.get(cell);
    return s == null ? Set.of() : s;
  }

  private Set<Obj> returnObjects(ContextKey ck) {
    Set<Obj> s = returns.get(ck);
    return s == null ? Set.of() : s;
  }

  private boolean add(VarKey k, Obj object) {
    return pts.computeIfAbsent(k, x -> ConcurrentHashMap.newKeySet()).add(object);
  }

  private boolean add(VarKey k, Collection<Obj> objects) {
    if (objects.isEmpty()) return false;
    Set<Obj> target = pts.computeIfAbsent(k, x -> ConcurrentHashMap.newKeySet());
    return target.addAll(objects);
  }

  private boolean addField(AbstractField slot, Collection<Obj> objects) {
    if (objects.isEmpty()) return false;
    return fields.computeIfAbsent(slot, x -> new LinkedHashSet<>()).addAll(objects);
  }

  private boolean addArray(AbstractArrayIndex cell, Collection<Obj> objects) {
    if (objects.isEmpty()) return false;
    return arrayCells.computeIfAbsent(cell, x -> new LinkedHashSet<>()).addAll(objects);
  }

  private boolean addReturn(ContextKey ck, Collection<Obj> objects) {
    if (objects.isEmpty()) return false;
    boolean changed = returns.computeIfAbsent(ck, x -> new LinkedHashSet<>()).addAll(objects);
    // A return object found after the call site was already visited still has to reach every
    // reader of this (method, context). Re-firing here is what makes the flow bidirectional.
    if (changed) {
      for (VarKey reader : returnReaders.getOrDefault(ck, Set.of())) {
        changed |= add(reader, objects);
      }
    }
    return changed;
  }

  // ── context edges ─────────────────────────────────────────────────────

  /**
   * The context a callee is analysed under, given the caller's context and this call site.
   *
   * <p>1-CFA: the context is the call site -- the caller plus the call index. The element is {@code
   * callerSignature#instructionIndex}, which is unique inside the caller, so two distinct call
   * sites in the same method yield two distinct callee contexts and the callee's locals never
   * merge. That is exactly the property that stops taint on one call path from appearing on
   * another.
   *
   * <p><b>The context is NOT the caller's context with the call site appended.</b> That shape looks
   * like a deeper context sensitivity, and on an acyclic program it behaves like one, but it is
   * UNBOUNDED on a recursive call: the recursive call's context is the caller's context plus one
   * element, so every level of the recursion is a new context, every allocation site in it is a new
   * abstract object, and the solver's fact space grows without limit. A 37-line TypeScript function
   * that recurses over an array never finished because of it, and the same growth showed up as an
   * {@code OutOfMemoryError} on a 68 KB PHP file. A context that is a function of the CALL SITE is
   * bounded: the recursive call reaches the same call site at every level, so it gets the same
   * context, and the recursion terminates.
   *
   * <p>k-OBJ adds the receiver's abstract object to that same pair, so even two different call
   * sites dispatching to the same method on different receivers stay apart. The receiver is looked
   * up in the caller's context, which is the context the call site is actually in.
   */
  private Context calleeContext(
      String callerSig, Context callerCtx, TacInstruction ins, int index) {
    if (policy == Policy.CONTEXT_INSENSITIVE) {
      return Context.empty();
    }
    String callSite = callerSig + "#" + index;
    if (policy == Policy.CALL_SITE) {
      return Context.of(callSite);
    }
    // Policy.OBJECT
    TacOperand.TacVar recv = ins.args == null || ins.args.isEmpty() ? null : asVar(ins.args.get(0));
    List<String> elements = new ArrayList<>();
    elements.add(callSite);
    if (recv != null) {
      Set<Obj> receivers = points(callerSig, recv, callerCtx == null ? Context.empty() : callerCtx);
      elements.add("recv:" + receivers.stream().map(Obj::site).sorted().toList());
    }
    return Context.of(elements.toArray(new String[0]));
  }

  /**
   * Register a method under a newly discovered context and seed its allocations.
   *
   * <p>Seeding is separate from context discovery on purpose: a context created halfway through the
   * drain still has to contribute its {@code new} sites, and doing that immediately is what keeps
   * the fixpoint monotone instead of needing a second pass.
   */
  private void ensureContext(String function, Context ctx) {
    ContextKey ck = new ContextKey(function, ctx);
    if (!seededContexts.add(ck)) return;
    methodContexts.computeIfAbsent(function, k -> new LinkedHashSet<>()).add(ctx);
    TacFunction fn = functions.get(function);
    if (fn == null) return;
    int i = 0;
    for (TacInstruction ins : fn.instructions()) {
      if (ins.kind == TacInstruction.Kind.NEW || ins.kind == TacInstruction.Kind.NEWARRAY) {
        if (ins.dest instanceof TacOperand.TacVar d) {
          String type = ins.ctorType == null ? "java.lang.Object" : ins.ctorType.toString();
          Obj o = Obj.at(function, i, type, ctx);
          add(key(function, d, ctx), o);
          if (isResourceType(type)) resourceAllocSites.add(o.site());
        }
      } else if (ins.kind == TacInstruction.Kind.MOVE
          && ins.dest instanceof TacOperand.TacVar d
          && ins.lhs1 instanceof TacOperand.TacVar s) {
        add(key(function, d, ctx), points(function, s, ctx));
      }
      i++;
    }
  }

  /**
   * Connect a call site's destination to the callee's return value in that callee's context.
   *
   * <p>Two things are recorded: the destination becomes a reader of {@code (callee, calleeCtx)},
   * and it is seeded with whatever is known so far. The registration is idempotent per call site
   * because {@code drain} revisits instructions until the fixpoint is reached.
   */
  private boolean bindReturn(
      String callee, Context calleeCtx, String callerSig, Context callerCtx, TacInstruction ins) {
    TacOperand.TacVar dest = asVar(ins.dest);
    if (dest == null) return false;
    ContextKey ck = new ContextKey(callee, qual(calleeCtx));
    VarKey reader = new VarKey(callerSig, dest.name(), qual(callerCtx));
    if (returnReaders.computeIfAbsent(ck, x -> new LinkedHashSet<>()).add(reader)) {
      contextEdgesRegistered.add(callerSig + "#" + reader.varName() + "@" + ck);
    }
    return add(reader, returnObjects(ck));
  }

  /**
   * Hand a call's argument to its destination, for a call that returns its argument.
   *
   * <p><b>Why this is not a copy.</b> The destination does not hold a NEW object that looks like
   * the argument: it holds the very object the argument holds. That is why the objects are added to
   * the destination's own set rather than copied into a fresh one -- the fields written through the
   * argument have to be the same fields read through the destination.
   *
   * <p><b>Why it happens before the callee is resolved.</b> A library call resolves to no function
   * in this program, so the call site would otherwise contribute nothing at all and the destination
   * would point at nothing.
   *
   * @return true when a fact grew
   */
  private boolean bindReturnedArgument(String function, Context ctx, TacInstruction ins) {
    TacOperand.TacVar dest = asVar(ins.dest);
    if (dest == null) return false;
    Integer argIndex = ReturnsItsArgument.argumentIndex(ins.calleeSig);
    if (argIndex == null) return false;
    // The TAC keeps a slot at args[0] for the receiver; user arguments start at args[1].
    int slot = argIndex + 1;
    if (ins.args == null || slot >= ins.args.size()) return false;
    if (!(ins.args.get(slot) instanceof TacOperand.TacVar argument)) return false;
    return add(key(function, dest, ctx), points(function, argument, ctx));
  }

  /**
   * apply one container store or load. Returns true when a fact grew.
   *
   * <p>Each concrete-keyed cell is read together with the {@link ContainerCell#ANY_KEY} cell, in
   * both directions: a read through an unknown key must see every literal-keyed write, and a write
   * through an unknown key must be visible to every literal-keyed read. Reading only the literal
   * cell would be unsound, and writing only the literal cell would lose the entry entirely.
   */
  /**
   * apply one container store or load.
   *
   * @return {@code true} when this instruction was a container access and has been fully handled
   *     here, whether or not a fact grew. An empty-cell write is still a handled access, and
   *     running the callee path on it as well is what previously let a second object reach the
   *     destination.
   * @return {@code false} when this is an ordinary call and the caller should continue.
   */
  private boolean applyContainerOp(String function, Context ctx, TacInstruction ins) {
    String op = containerOp(ins);
    if (op == null) return false;
    applyContainerFacts(function, ctx, ins, op);
    return true;
  }

  private void applyContainerFacts(String function, Context ctx, TacInstruction ins, String op) {
    List<TacOperand> args = ins.args;
    if (args == null || args.size() < 2) return;
    if (!(args.get(0) instanceof TacOperand.TacVar recv)) return;
    boolean mapCell = !op.startsWith("list:");
    String key =
        op.startsWith("map:") || op.startsWith("list:")
            ? op.substring(op.indexOf(':') + 1)
            : ContainerCell.ANY_KEY;
    // The stored value is the LAST argument for put/set, the only argument for add/offer/push.
    boolean isLoad = "get".equals(bareName(ins.calleeSig));
    if (!isLoad && args.size() >= 2) {
      int valueIdx = "set".equals(bareName(ins.calleeSig)) ? 2 : args.size() - 1;
      // `store.put(k, null)` and `list.add(null)` store the null literal. The operand is a
      // Const rather than a TacVar, so it has to be recognised before the TacVar branch below --
      // otherwise the store is silently dropped, which is the whole gap being closed.
      boolean storeNull =
          valueIdx < args.size()
              && args.get(valueIdx) instanceof TacOperand.Const kc
              && kc.kind() == TacOperand.Const.Kind.NULL;
      if (storeNull) {
        for (Obj o : points(function, recv, ctx)) {
          nullContainerCells.add(new ContainerCell(o, key, mapCell));
        }
      } else if (valueIdx < args.size() && args.get(valueIdx) instanceof TacOperand.TacVar value) {
        Set<Obj> stored = points(function, value, ctx);
        for (Obj o : points(function, recv, ctx)) {
          // a literal key populates ONLY its own cell.
          //
          // Writing the ANY_KEY cell as well is the "conservative" choice and it is wrong here:
          // every literal-keyed read consults ANY_KEY, so one extra write under a literal makes
          // every entry of the container appear to hold every object ever stored. `get("b")`
          // would then return the object put under "a" -- and a guard on one entry would silence a
          // dereference of an unrelated one.
          //
          // The unsound direction is covered on the read side instead: an unrecognised key
          // consults every cell, and an unrecognised write populates ANY_KEY.
          addContainer(new ContainerCell(o, key, mapCell), stored);
          // A write whose key is NOT known may have landed at any position of a positional
          // container, so the array's catch-all cell takes it as well.
          //
          // This is what makes `arr.push(x)` visible to `arr[0]`. The push does not know
          // the index it will occupy, and the ANY cell is where an unknown index lives --
          // the array read already consults it, because a read of a KNOWN index must also
          // see whatever an unknown-index write could have stored.
          if (ContainerCell.ANY_KEY.equals(key)) {
            addArray(AbstractArrayIndex.any(o), stored);
          }
        }
      }
    }
    TacOperand.TacVar dest = asVar(ins.dest);
    if (isLoad && dest != null) {
      for (Obj o : points(function, recv, ctx)) {
        if (ContainerCell.ANY_KEY.equals(key)) {
          // An unrecognised key could be any entry, so every recorded cell of this container is a
          // candidate. This is where the conservatism lives: the write side stays exact, and the
          // imprecision is confined to accesses the IR could not pin down.
          for (ContainerCell cell : containerCellsOf(o, mapCell)) {
            add(key(function, dest, ctx), containerObjects(cell));
          }
          for (ContainerCell cell : nullContainerCellsOf(o, mapCell)) {
            nullVars.add(key(function, dest, ctx));
          }
        } else {
          // A literal key is exact: its own cell, plus the ANY cell holding facts written under an
          // unrecognised key. No other entry can leak in.
          add(key(function, dest, ctx), containerObjects(new ContainerCell(o, key, mapCell)));
          add(
              key(function, dest, ctx),
              containerObjects(new ContainerCell(o, ContainerCell.ANY_KEY, mapCell)));
          if (nullContainerCells.contains(new ContainerCell(o, key, mapCell))
              || nullContainerCells.contains(
                  new ContainerCell(o, ContainerCell.ANY_KEY, mapCell))) {
            nullVars.add(key(function, dest, ctx));
          }
        }
      }
    }
  }

  /** Every null-marked cell of one container object, used when the access key is unknown. */
  private java.util.List<ContainerCell> nullContainerCellsOf(Obj container, boolean mapCell) {
    java.util.List<ContainerCell> out = new ArrayList<>();
    for (ContainerCell cell : nullContainerCells) {
      if (cell.container().equals(container) && cell.mapCell() == mapCell) {
        out.add(cell);
      }
    }
    return out;
  }

  // ── the null direction, as a query ──────────────────────────────────────────

  /**
   * may this local hold the null literal?
   *
   * <p>Tri-valued, and the third state is the one that matters. {@code false} means the analysis
   * found no null path; it does <em>not</em> mean the reference is proven non-null, because an
   * unmodelled write (through a parameter, across a TU boundary, or via a callee the solver could
   * not resolve) leaves no trace here at all.
   *
   * <p>A consumer must therefore treat {@code false} as "nothing known", never as "safe". That is
   * the same rule that governs the empty points-to set, and it is why this is a may-query and not a
   * proof obligation.
   */
  public boolean mayBeNull(String function, TacOperand.TacVar v, Context ctx) {
    return v != null && nullVars.contains(key(function, v, ctx));
  }

  public boolean mayBeNull(String function, TacOperand.TacVar v) {
    return mayBeNull(function, v, Context.empty());
  }

  /** may this field slot hold null? Same "unknown is not false" contract. */
  public boolean fieldMayBeNull(AbstractField slot) {
    return slot != null && nullFields.contains(slot);
  }

  /** may this array cell hold null? */
  public boolean arrayMayBeNull(AbstractArrayIndex cell) {
    return cell != null && nullArrayCells.contains(cell);
  }

  /** may this container cell hold null? */
  public boolean containerMayBeNull(Obj container, String key, boolean mapCell) {
    return container != null
        && (nullContainerCells.contains(new ContainerCell(container, key, mapCell))
            || nullContainerCells.contains(
                new ContainerCell(container, ContainerCell.ANY_KEY, mapCell)));
  }

  /** may this method return null in this context? */
  public boolean returnMayBeNull(String function, Context ctx) {
    if (function == null) return false;
    String identity = resolveKey(function);
    if (identity == null) return false;
    return nullReturns.contains(new ContextKey(identity, qual(ctx)));
  }

  /**
   * every local of {@code function} that may hold null.
   *
   * <p>Exists so a consumer does not have to iterate locals itself when it needs a suppression set.
   */
  public Set<TacOperand.TacVar> nullableVars(String function, Context ctx) {
    Set<TacOperand.TacVar> out = new java.util.LinkedHashSet<>();
    String identity = resolveKey(function);
    if (identity == null) return out;
    TacFunction fn = functions.get(identity);
    if (fn == null) return out;
    for (VarKey vk : nullVars) {
      if (!vk.function().equals(identity)) continue;
      if (!policy.isContextSensitive() || vk.context().equals(qual(ctx))) {
        TacOperand.TacVar v = varOf(identity, vk.varName());
        if (v != null) out.add(v);
      }
    }
    return out;
  }

  /** The declared TacVar for a name in a function, or null when the function is unknown. */
  private TacOperand.TacVar varOf(String function, String name) {
    String identity = resolveKey(function);
    if (identity == null) return null;
    TacFunction fn = functions.get(identity);
    if (fn == null) return null;
    for (TacOperand.TacVar v : fn.locals()) {
      if (v.name().equals(name)) return v;
    }
    for (TacOperand.TacVar v : fn.params()) {
      if (v.name().equals(name)) return v;
    }
    return null;
  }

  // ── queries for checkers ──────────────────────────────────────────────

  /** The objects a variable may point at. Never null; empty means "unknown / nothing tracked". */
  public Set<Obj> pointsTo(String function, TacOperand.TacVar v, Context ctx) {
    return Set.copyOf(points(function, v, ctx));
  }

  /** Context-free convenience for a single-context analysis. */
  public Set<Obj> pointsTo(String function, TacOperand.TacVar v) {
    return pointsTo(function, v, Context.empty());
  }

  /**
   * The objects a variable may point at, across ALL of the contexts the variable is analysed under.
   *
   * <p>This is the query a caller wants when it does not know which context it is running in -- and
   * that is the normal case for a checker, because a checker walks a function's instructions
   * without knowing which call site led there.
   *
   * <p><b>Why the context-free overload is not enough.</b> Under a context-sensitive policy the
   * empty context is NOT one of the contexts a method is analysed under: the solver binds a
   * callee's parameters in the CALL SITE's context, so {@code pointsTo(sig, v)} with the empty
   * context finds nothing at all. A query that answers "no objects" when the solver knows exactly
   * which objects the variable holds is worse than no query: it makes the engine believe a
   * parameter is untracked.
   *
   * <p>The union is the sound over-approximation: it can name an object that one particular context
   * would not hold, but it never omits one it would.
   *
   * @param function the method's signature
   * @param v the variable
   * @return the objects the variable may point at in any context, or an empty set when the variable
   *     is unknown
   */
  public Set<Obj> pointsToAcrossContexts(String function, TacOperand.TacVar v) {
    if (function == null || v == null) return Set.of();
    // The SAME key the write side used. A key that names no function keeps its own name: the
    // facts filed under it were filed under it too, and a fact written under one name has to
    // be found under that name. In a solved program the facts are filed under the identity,
    // so this fallback bucket is empty and the answer is the same one the identity gives.
    String lookup = resolveKey(function);
    if (lookup == null) lookup = function;
    Set<Obj> out = new LinkedHashSet<>();
    for (Context ctx : methodContexts.getOrDefault(lookup, Set.of())) {
      out.addAll(points(lookup, v, ctx));
    }
    if (out.isEmpty()) {
      // A method that was never entered under a discovered context still has its trivial
      // context, but a solver that never seeded it would answer nothing. Fall back to the
      // empty context so the answer is "the objects the solver knows", not "none".
      out.addAll(points(lookup, v, Context.empty()));
    }
    return Set.copyOf(out);
  }

  /**
   * May these two references be the same object? Unknown references answer {@code false}.
   *
   * <p>Both variables must belong to {@code function}: the key is {@code (function, name)}, so
   * passing two locals from different methods under one key would silently compare the same entry
   * against itself and answer {@code true} for any non-empty set. That is exactly the shape of bug
   * a caller writes when it forgets the method boundary, so the query takes one function and the
   * contract is "both of these are locals of this function".
   */
  public boolean mayAlias(String function, TacOperand.TacVar a, TacOperand.TacVar b, Context ctx) {
    if (function == null || a == null || b == null) return false;
    Set<Obj> sa = points(function, a, ctx);
    Set<Obj> sb = points(function, b, ctx);
    if (sa.isEmpty() || sb.isEmpty()) return false;
    for (Obj o : sa) {
      if (sb.contains(o)) return true;
    }
    return false;
  }

  public boolean mayAlias(String function, TacOperand.TacVar a, TacOperand.TacVar b) {
    return mayAlias(function, a, b, Context.empty());
  }

  /**
   * Cross-method alias query: may a local of {@code sigA} and a local of {@code sigB} be the same
   * object?
   *
   * <p>Needed because same-named locals in different methods are different variables -- asking
   * {@link #mayAlias} with one function would compare one entry against itself. This is the query a
   * caller wants when a value crosses a boundary, e.g. "does the object the caller passed in alias
   * the one the callee stashed in a field".
   */
  public boolean mayAliasAcross(
      String sigA, TacOperand.TacVar a, String sigB, TacOperand.TacVar b, Context ctx) {
    if (sigA == null || sigB == null || a == null || b == null) return false;
    Set<Obj> sa = points(sigA, a, ctx);
    Set<Obj> sb = points(sigB, b, ctx);
    if (sa.isEmpty() || sb.isEmpty()) return false;
    for (Obj o : sa) {
      if (sb.contains(o)) return true;
    }
    return false;
  }

  /** Every object reachable from any reference this analysis knows about. */
  public Set<Obj> allObjects() {
    Set<Obj> all = new LinkedHashSet<>();
    for (Set<Obj> s : pts.values()) {
      all.addAll(s);
    }
    return all;
  }

  /**
   * the objects {@code receiver} may point at, restricted to one context.
   *
   * <p>Exposed so an alias-aware checker can start from a suspect reference and ask "which other
   * references in this function could be the same object?", rather than having to enumerate the
   * function's locals itself and issue a pairwise {@link #mayAlias} per combination.
   *
   * <p>Returns an empty set for an unknown reference. Callers must treat empty as "no alias
   * information" and fall back to their previous behaviour -- never as "definitely not aliased with
   * anything", because that reading would turn missing information into a suppressed finding.
   */
  public Set<Obj> objectsOf(String function, TacOperand.TacVar receiver, Context ctx) {
    if (function == null || receiver == null) return Set.of();
    return Set.copyOf(points(function, receiver, ctx));
  }

  /**
   * The objects a method may return, across ALL of its contexts.
   *
   * <p>The return store is keyed by {@code (function, context)}, because under a context-sensitive
   * policy one method can return a different object per caller. This accessor deliberately UNIONS
   * the contexts: the question it answers is "which objects can this method return?", and the
   * answer is the union because a caller does not know which context it will run in.
   *
   * <p>That union is a sound over-approximation: it can name an object the caller's particular
   * context would not receive, but it never omits one it would. A consumer that needs the precise
   * per-context answer uses the {@link #returnObjectsOf(String, Context)} overload.
   *
   * @param function the method's identity, or its bare signature when only one method carries it
   * @return the objects the method may return, or an empty set when it returns nothing tracked
   */
  public Set<Obj> returnObjectsOf(String function) {
    if (function == null) return Set.of();
    String identity = resolveKey(function);
    if (identity == null) return Set.of();
    Set<Obj> out = new LinkedHashSet<>();
    for (Map.Entry<ContextKey, Set<Obj>> e : returns.entrySet()) {
      if (e.getKey().function.equals(identity) && e.getValue() != null) {
        out.addAll(e.getValue());
      }
    }
    return Set.copyOf(out);
  }

  /**
   * The objects a method may return in one specific context.
   *
   * @param function the method's identity, or its bare signature when only one method carries it
   * @param ctx the context
   * @return the objects the method may return there, or an empty set
   */
  public Set<Obj> returnObjectsOf(String function, Context ctx) {
    if (function == null) return Set.of();
    String identity = resolveKey(function);
    if (identity == null) return Set.of();
    Set<Obj> s = returns.get(new ContextKey(identity, qual(ctx)));
    return s == null ? Set.of() : Set.copyOf(s);
  }

  /**
   * Record that a variable may point at a set of objects.
   *
   * <p>This is how a fact learnt OUTSIDE the solver enters its model: a callee's summary says "I
   * return objects A and B", and the caller's destination inherits that set. Without this the
   * solver's answer is only ever what the solver itself derived, and a summary's points-to
   * information cannot refine the caller's view of the heap.
   *
   * <p>The set is a UNION, never a replacement: adding an object to a points-to set can only make
   * the answer larger, and a larger points-to set is the conservative direction. A consumer that
   * has less precise information must not shrink the solver's answer.
   *
   * @param function the function the variable belongs to
   * @param v the variable
   * @param objects the objects it may point at
   */
  public void addPointsTo(String function, TacOperand.TacVar v, Collection<Obj> objects) {
    if (function == null || v == null || objects == null || objects.isEmpty()) return;
    add(key(function, v, Context.empty()), objects);
  }

  /**
   * every local of {@code signature} that may hold an object also reachable from {@code receiver}.
   *
   * <p>This is the "alias class" of a reference, and it is what makes a null-ness guard
   * transferable between names: if {@code a} is proven non-null on this path and {@code b} is in
   * {@code a}'s alias class, then {@code b} denotes the same object and is non-null here too.
   *
   * <p>The result always contains {@code receiver} itself when its points-to set is non-empty, so
   * callers can use membership without special-casing the seed. Empty when the receiver is unknown.
   */
  public java.util.Set<TacOperand.TacVar> aliasesOf(
      String function, TacOperand.TacVar receiver, Context ctx) {
    java.util.Set<TacOperand.TacVar> out = new java.util.LinkedHashSet<>();
    Set<Obj> seed = objectsOf(function, receiver, ctx);
    if (seed.isEmpty()) return out;
    String identity = resolveKey(function);
    if (identity == null) return out;
    TacFunction fn = functions.get(identity);
    if (fn == null) return out;
    java.util.List<TacOperand.TacVar> candidates = new ArrayList<>(fn.locals());
    candidates.addAll(fn.params());
    for (TacOperand.TacVar candidate : candidates) {
      if (mayAlias(identity, receiver, candidate, ctx)) {
        out.add(candidate);
      }
    }
    return out;
  }

  /**
   * does this reference reach {@code candidate} through a container cell?
   *
   * <p>Separate from {@link #mayAlias} because the answer may hold even when neither variable has a
   * points-to set of its own: the value lives in a map cell, and the two references are the writer
   * and the reader of that cell. Points-to answers that question for fields and arrays; this is the
   * same reachability stated over container cells.
   */
  public boolean linkedViaContainer(
      String function, TacOperand.TacVar writer, TacOperand.TacVar reader, Context ctx) {
    if (function == null || writer == null || reader == null) return false;
    Set<Obj> written = points(function, writer, ctx);
    Set<Obj> read = points(function, reader, ctx);
    if (written.isEmpty() || read.isEmpty()) return false;
    for (ContainerCell cell : containerCells.keySet()) {
      Set<Obj> inCell = containerCells.get(cell);
      if (inCell == null) continue;
      boolean writerTouches = written.stream().anyMatch(inCell::contains);
      boolean readerTouches = read.stream().anyMatch(inCell::contains);
      if (writerTouches && readerTouches) return true;
    }
    return false;
  }

  public Map<String, TacFunction> functions() {
    return Map.copyOf(functions);
  }

  public Set<Obj> released() {
    return Set.copyOf(released);
  }

  // ── helpers ───────────────────────────────────────────────────────────

  /**
   * Register a function under every name a call site may spell it with, with the arity the call
   * passes.
   *
   * <p>The arity is the number of USER arguments. A Python method declares its receiver as a
   * parameter, so {@code def set_payload(self, value)} declares two parameters and is called with
   * one argument -- and the declared arity is registered as well, because a call site that spells
   * the receiver as an argument counts it.
   */
  private void registerByQualifiedName(TacFunction fn) {
    String qualified = qualifiedNameOf(fn);
    if (qualified == null || qualified.isEmpty()) return;
    int userArity = userArityOf(fn);
    int declaredArity = fn.params().size();
    String identity = identityOf(fn);
    for (String suffix : qualifiedSuffixes(qualified)) {
      byQualifiedArity.putIfAbsent(suffix + "/" + userArity, identity);
      if (declaredArity != userArity) {
        byQualifiedArity.putIfAbsent(suffix + "/" + declaredArity, identity);
      }
    }
  }

  /**
   * The name a call site addresses a function by: its signature without the parameter list.
   *
   * <p>The signature is {@code Owner.method(Type):Return}, so the name is everything before the
   * opening parenthesis.
   *
   * <p><b>Why the hash comes second.</b> A signature that spells the declaring class with a hash
   * ({@code pkg.Class#run(int):void}) also has a parameter list, and the parameter list is cut
   * first: the name is then {@code pkg.Class#run}, with the hash still on it. The hash cut is for a
   * signature that has NO parameter list to cut at -- {@code pkg.Class#run} -- and it applies only
   * when the parenthesis is absent. Reading the hash first would cut {@code pkg.Class#run} down to
   * {@code pkg.Class} and lose the method name, which is the part a call site addresses the
   * function by.
   */
  private static String qualifiedNameOf(TacFunction fn) {
    if (fn == null) return null;
    String sig = fn.signature();
    if (sig == null || sig.isEmpty()) return null;
    int paren = sig.indexOf('(');
    if (paren >= 0) return sig.substring(0, paren);
    int hash = sig.indexOf('#');
    if (hash >= 0) return sig.substring(0, hash);
    return sig;
  }

  /**
   * Every suffix of a qualified name that starts at a segment boundary.
   *
   * <p>{@code G1.Notice.setPayload} yields {@code G1.Notice.setPayload}, {@code Notice.setPayload}
   * and {@code setPayload}. A call site that names the class in full finds the first; one that
   * names it by its simple name finds the second; one that names no class at all finds the third.
   */
  private static List<String> qualifiedSuffixes(String qualified) {
    List<String> out = new ArrayList<>();
    out.add(qualified);
    for (int i = qualified.indexOf('.'); i >= 0 && i < qualified.length() - 1; ) {
      String suffix = qualified.substring(i + 1);
      if (!out.contains(suffix)) out.add(suffix);
      i = qualified.indexOf('.', i + 1);
    }
    return out;
  }

  /**
   * The number of arguments a call to this function passes.
   *
   * <p>It is the number of declared parameters minus the receiver, when the receiver is one of
   * them: Python declares {@code self} as a parameter and the call does not pass it.
   */
  private int userArityOf(TacFunction fn) {
    if (fn == null) return 0;
    TacOperand.TacVar receiver = receiverVarOf(fn);
    boolean receiverIsParam = false;
    if (receiver != null) {
      for (TacOperand.TacVar p : fn.params()) {
        if (p.name().equals(receiver.name())) {
          receiverIsParam = true;
          break;
        }
      }
    }
    return Math.max(0, fn.params().size() - (receiverIsParam ? 1 : 0));
  }

  /**
   * The variable a method is called on: {@code this} in TypeScript, JavaScript, Java and PHP,
   * {@code self} in Python.
   *
   * <p>It is a LOCAL in some languages and a PARAMETER in others, and which one it is decides where
   * the caller's arguments land in the callee's formal list.
   *
   * @param fn the function
   * @return the receiver variable, or null when the function is not a method
   */
  private static TacOperand.TacVar receiverVarOf(TacFunction fn) {
    if (fn == null) return null;
    for (TacOperand.TacVar v : fn.locals()) {
      if (isReceiverName(v.name())) return v;
    }
    for (TacOperand.TacVar v : fn.params()) {
      if (isReceiverName(v.name())) return v;
    }
    return null;
  }

  /** Whether a variable name is the receiver of a method. */
  private static boolean isReceiverName(String name) {
    return "this".equals(name) || "self".equals(name);
  }

  /**
   * The class a callee name names, by SIMPLE name, or null when it names none.
   *
   * <p>The simple name is what the frontends agree on: the Python one calls the class {@code
   * Notice} where the function's own signature says {@code G1PyTwoInstances.Notice}.
   */
  private static String ownerSimpleNameOf(String calleeName) {
    if (calleeName == null) return null;
    int dot = calleeName.lastIndexOf('.');
    if (dot <= 0) return null;
    String owner = calleeName.substring(0, dot);
    int inner = owner.lastIndexOf('.');
    return inner < 0 ? owner : owner.substring(inner + 1);
  }

  private static TacOperand.TacVar asVar(Object operand) {
    return operand instanceof TacOperand.TacVar v ? v : null;
  }

  private static String fieldNameOf(TacInstruction ins) {
    return ins.fieldName == null || ins.fieldName.isEmpty() ? "<field>" : ins.fieldName;
  }

  private static int literalIndex(TacInstruction ins) {
    Object raw = ins.lhs2;
    if (raw instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.INT) {
      Integer v = (Integer) c.value();
      return v == null ? 0 : v;
    }
    return 0;
  }

  /**
   * Whether a subscript's key is a string constant -- an ENTRY of a keyed namespace rather than a
   * POSITION.
   *
   * <p>The IR does not say which kind of namespace a subscript reaches; the KEY does. A string key
   * names an entry, and an entry's identity is the pair (object, key); an integer key names a
   * position, and a position's identity is (object, index).
   */
  private static boolean isStringKey(TacInstruction ins) {
    return ins.lhs2 instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.STRING;
  }

  /** Whether a subscript's key is an integer constant -- a POSITION rather than an entry. */
  private static boolean isIntKey(TacInstruction ins) {
    return ins.lhs2 instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.INT;
  }

  /**
   * The declared signature of a CALL's callee, or null when it cannot be resolved.
   *
   * <p>The IR spells a call two ways and they do not match each other: a same-class call is {@code
   * make/0} or {@code Class.method/arity}, while a declared function is {@code make():Object} or
   * {@code Class.method(Type):Ret}. Both namespaces have to be reduced to {@code name/arity} before
   * a callee can be found, which is the same normalisation the callgraph strategies perform.
   *
   * <p><b>Why the class the call names has to match.</b> The table keeps the FIRST declaration
   * under a shared name, and the bare method name is shared by every class that declares a method
   * of that name. A call that names a class must therefore reach a method of THAT class: the check
   * is what keeps a call to one class's method from binding another class's receiver. A call that
   * names no class names a method of the CALLER's own class, and the caller knows that class --
   * which is why the table holds the class-qualified names as well as the bare one.
   *
   * <p><b>What it returns.</b> The function's IDENTITY, not its signature: the signature does not
   * name the declaring class, so two classes that declare a method of the same name are one entry
   * under it, and the facts of the other method would be unreachable.
   */
  String resolveCallee(TacInstruction ins) {
    String sig = ins.calleeSig;
    if (sig == null || sig.isEmpty()) return null;
    // The key space is the IDENTITY, so a bare signature is resolved through the
    // fallback table: a signature two methods carry has no honest answer.
    String direct = resolveKey(sig);
    if (direct != null) return direct;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(sig);
    if (parts == null || !parts.hasArity() || parts.qualified().isEmpty()) return null;
    String name = parts.qualified();
    int arity = parseArity(parts.arity());
    if (arity < 0) return null;
    String key = name + "/" + arity;
    String resolved = byQualifiedArity.get(key);
    if (resolved == null) {
      resolved = byNameArity.get(key);
    }
    if (resolved == null) return null;
    // A call that names a class must reach a method of THAT class. The table keeps the first
    // declaration under a shared name, so the check is what keeps a call to one class's method
    // from binding another class's receiver.
    String owner = ownerSimpleNameOf(name);
    if (owner != null) {
      TacFunction target = functions.get(resolved);
      String targetOwner = ownerSimpleNameOf(qualifiedNameOf(target));
      if (targetOwner != null && !targetOwner.equals(owner)) return null;
    }
    return resolved;
  }

  /**
   * The class a NEW allocates, by its SIMPLE name.
   *
   * <p>The IR states the class two ways: the instruction's {@code ctorType} names it, and the
   * callee signature spells it ({@code Outer.<init>/0}). The simple name is what the front ends
   * agree on -- the Python one calls the class {@code Outer} where the function's own signature
   * says {@code pkg.Outer.<init>}.
   *
   * @param ins the NEW instruction
   * @return the class's simple name, or null when the instruction names no class
   */
  static String constructedClassName(TacInstruction ins) {
    if (ins == null) return null;
    if (ins.ctorType != null && ins.ctorType.kind() == TacType.Kind.CLASS) {
      String name = ins.ctorType.className();
      if (name != null && !name.isEmpty()) {
        int dot = name.lastIndexOf('.');
        return dot < 0 ? name : name.substring(dot + 1);
      }
    }
    String sig = ins.calleeSig;
    if (sig == null || sig.isEmpty()) return null;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(sig);
    if (parts == null) return null;
    String name = parts.method();
    if ("<init>".equals(name) && !parts.owner().isEmpty()) {
      String owner = parts.owner();
      int inner = owner.lastIndexOf('.');
      return inner < 0 ? owner : owner.substring(inner + 1);
    }
    return name.isEmpty() ? null : name;
  }

  /**
   * The function that initialises the instances of a class.
   *
   * <p>Two shapes exist and a program may use either. An explicit constructor is named {@code
   * <init>}, and the front ends that have one emit it under that name. A class that declares no
   * constructor of its own is given a SYNTHETIC initialiser, and that one is named after the CLASS
   * -- it is the function that runs when the class is initialised, and it holds the field
   * initialisers. The explicit one wins when a class has both.
   *
   * @param ins the NEW instruction
   * @return the initialiser's signature, or null when the program declares no such function
   */
  private String constructorFunction(TacInstruction ins) {
    String className = constructedClassName(ins);
    if (className == null) return null;
    String explicit = null;
    String synthetic = null;
    for (TacFunction fn : functions.values()) {
      if (!className.equals(declaringClassOf(fn))) continue;
      if (isConstructorFunction(fn)) {
        if (explicit == null) explicit = identityOf(fn);
      } else if (synthetic == null) {
        synthetic = identityOf(fn);
      }
    }
    return explicit != null ? explicit : synthetic;
  }

  /**
   * The class a function belongs to, by its SIMPLE name.
   *
   * <p>A constructor's qualified name ends in {@code .<init>}, and the class is the segment before
   * it. Every other member's qualified name ends in the member's own name, so the class cannot be
   * read that way -- and the synthetic initialiser is named after the class itself, which is what
   * makes the class the last segment there.
   *
   * @param fn the function
   * @return the class's simple name, or null when the function names no class
   */
  private static String declaringClassOf(TacFunction fn) {
    String qualified = qualifiedNameOf(fn);
    if (qualified == null || qualified.isEmpty()) return null;
    if (qualified.endsWith(".<init>")) {
      String owner = qualified.substring(0, qualified.length() - ".<init>".length());
      int dot = owner.lastIndexOf('.');
      return dot < 0 ? owner : owner.substring(dot + 1);
    }
    int dot = qualified.lastIndexOf('.');
    return dot < 0 ? qualified : qualified.substring(dot + 1);
  }

  /**
   * Whether a function is a class's constructor rather than one of its methods.
   *
   * @param fn the function
   * @return true when the function is named {@code <init>}
   */
  private static boolean isConstructorFunction(TacFunction fn) {
    if (fn == null) return false;
    String name = fn.name();
    if (name == null) return false;
    return "<init>".equals(name) || name.endsWith(".<init>");
  }

  /**
   * The context a constructor is analysed under, given the caller's context and the construction.
   *
   * <p>It is the call site -- the caller plus the construction's index -- because a construction IS
   * a call on the object it allocates. Under {@link Policy#OBJECT} the allocated object is part of
   * the context, so two constructions of one class at two sites do not share it.
   *
   * <p>Like {@link #calleeContext}, the context is a function of the call site and NOT of the
   * caller's context: a construction inside a recursive function would otherwise produce a new
   * context at every level of the recursion, and the fact space would grow without limit.
   *
   * @param callerSig the allocating function's signature
   * @param callerCtx the allocating function's context
   * @param index the construction's index in the allocating function
   * @param allocated the objects the construction allocates
   * @return the constructor's context
   */
  private Context constructionContext(
      String callerSig, Context callerCtx, int index, Set<Obj> allocated) {
    if (policy == Policy.CONTEXT_INSENSITIVE) {
      return Context.empty();
    }
    List<String> elements = new ArrayList<>();
    elements.add(callerSig + "#" + index);
    if (policy == Policy.OBJECT && allocated != null && !allocated.isEmpty()) {
      elements.add("recv:" + allocated.stream().map(Obj::site).sorted().toList());
    }
    return Context.of(elements.toArray(new String[0]));
  }

  /** `2`, `+2`, `?2` -> 2; anything else -> -1. */
  private static int parseArity(String suffix) {
    StringBuilder digits = new StringBuilder();
    for (int i = 0; i < suffix.length(); i++) {
      char c = suffix.charAt(i);
      if (Character.isDigit(c)) digits.append(c);
    }
    return digits.length() == 0 ? -1 : Integer.parseInt(digits.toString());
  }

  private static boolean isResourceType(String type) {
    if (type == null) return false;
    return type.contains("InputStream")
        || type.contains("OutputStream")
        || type.contains("Reader")
        || type.contains("Writer")
        || type.contains("Connection")
        || type.contains("Statement")
        || type.contains("ResultSet")
        || type.contains("Socket")
        || type.contains("Channel");
  }

  /** Recorded for consumers that distinguish resources from other allocations. */
  public Set<String> resourceAllocSites() {
    return Set.copyOf(resourceAllocSites);
  }

  /** The declared type of a variable, for consumers that need it alongside the points-to set. */
  public static String typeOf(TacOperand.TacVar v) {
    TacType t = v == null ? null : v.type();
    if (t == null || t.kind() != TacType.Kind.CLASS) return null;
    return t.className();
  }
}
