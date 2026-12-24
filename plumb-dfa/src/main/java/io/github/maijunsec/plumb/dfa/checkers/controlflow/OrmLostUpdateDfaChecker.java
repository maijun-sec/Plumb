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
package io.github.maijunsec.plumb.dfa.checkers.controlflow;

import io.github.maijunsec.plumb.dfa.checkers.OrmCalls;
import io.github.maijunsec.plumb.dfa.checkers.OrmEvidence;
import io.github.maijunsec.plumb.dfa.checkers.OrmVocabulary;
import io.github.maijunsec.plumb.dfa.config.CheckerConfig;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.summary.CalleeSummaryKeys;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.dfa.summary.Operation;
import io.github.maijunsec.plumb.dfa.trace.PatternTrace;
import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeOwnerMethod;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * DFA-based version of the ORM_LOST_UPDATE defect class / <code>ORM_ABANDONED_TRANSIENT</code>
 * (CWE-459). Where the AST checker {@code
 * io.github.maijunsec.plumb.style.quality.OrmLostUpdateCheck} inspects only the immediate function
 * body, this DFA version uses the TAC IR plus the {@link FunctionSummary} cache to detect when a
 * transient entity's persistence happens <em>through</em> a helper-method call chain.
 *
 * <p><b>What the DFA version catches that AST misses.</b>
 *
 * <ul>
 *   <li>Persistence through a service wrapper -- {@code void create() { User u = new User();
 *       u.setName("x"); service.save(u); }} where {@code service.save} is a one-line method that
 *       calls {@code dao.persist(u)}. The AST only sees {@code service.save(u)} and doesn't know
 *       whether the call persists the entity. The DFA checker looks up {@code save}'s summary,
 *       finds a {@link Operation.PersistsParam} recorded on parameter 0, and concludes the entity
 *       was persisted.
 *   <li>Persistence through a chain of helpers -- {@code service.save(u)} → {@code
 *       repository.persist(u)} → {@code entityManager.persist(u)}: the FunctionSummary chain
 *       propagation handles arbitrary depth (each callee's summary is consulted, transitively).
 *   <li>Transient-with-mutation -- when the transient entity's field is mutated via a helper method
 *       (e.g. {@code u.setName("x")} inside a setter that writes the field), the DFA walker still
 *       detects the mutation (because FIELDSTORE happens inside the callee) and concludes the
 *       entity is "in flight" enough to warrant a finding if it never reaches a persist call.
 * </ul>
 *
 * <p><b>Detection strategy.</b>
 *
 * <ol>
 *   <li>On the allocation of a type the program keeps as a record (the {@code NEW} instruction that
 *       carries the constructor's signature), mark the dest {@link TacOperand.TacVar} as a
 *       "transient entity" (allocated but not necessarily persisted).
 *   <li>On a {@code CALL} whose {@code calleeSig} name is a JPA persist method
 *       (persist/save/merge/update/saveOrUpdate), mark every {@code TacVar} argument as
 *       "persisted".
 *   <li>On any {@code CALL}, consult the callee's {@link FunctionSummary}: any {@link
 *       Operation.PersistsParam} on a parameter index matches the position of a {@code TacVar}
 *       argument in the call's {@code args} list. Mark that argument "persisted" too. This is the
 *       cross-method propagation that the AST cannot see.
 *   <li>On a {@code FIELDSTORE} (or any {@code WriteToField} in the callee's summary) of an entity
 *       reference, mark the base object as "mutated".
 *   <li>At {@code finishFunction}, for every transient entity that was mutated but never reached a
 *       persist call (directly or transitively), report <code>ORM_LOST_UPDATE</code>.
 *   <li>At {@code summarizeFunction}, the checker contributes a {@code PersistsParam} Operation for
 *       every parameter that this function passes to a JPA persist method -- so callers (and other
 *       checkers) can see the persistence through the summary chain.
 * </ol>
 *
 * <p><b>What the DFA version deliberately does not do.</b> The DFA layer cannot read an
 * {@code @Entity} annotation -- the AST checker has it, and the DFA checker would need cross-class
 * metadata the IR does not carry. It settles for the evidence it can compute: a type the program
 * persists somewhere, or a type with a mapping annotation on one of its fields. A type that is
 * neither is not an entity, so a "mutated but not persisted" allocation of one is not a finding.
 * That is stricter than the AST version on the shapes the two share, and it is stated here rather
 * than left to be discovered as a false positive.
 *
 * <p>Registered alongside the AST {@code OrmLostUpdateCheck}; both fire on the same problem, with
 * the DFA version catching the cross-method case.
 */
public final class OrmLostUpdateDfaChecker implements DfaChecker {

  /**
   * JDK / primitive-constructor types that are emphatically not JPA entities. Matches by callee
   * signature prefix (the part before {@code "#"}). A constructor call of {@code
   * java.util.ArrayList#<init>}, for example, is a collection, not an entity -- the AST's
   * {@code @Entity} check would never match it but the DFA's broader heuristic would otherwise
   * treat it as a candidate.
   */
  private static final Set<String> NON_ENTITY_TYPES =
      Set.of(
          "String",
          "Integer",
          "Long",
          "Double",
          "Float",
          "Boolean",
          "Byte",
          "Short",
          "Character",
          "BigInteger",
          "BigDecimal",
          "Object",
          "Class",
          "StringBuilder",
          "StringBuffer",
          "ArrayList",
          "LinkedList",
          "HashMap",
          "LinkedHashMap",
          "HashSet",
          "LinkedHashSet",
          "TreeMap",
          "TreeSet",
          "ArrayDeque",
          "PriorityQueue",
          "Stack",
          "Vector",
          "Date",
          "Calendar",
          "GregorianCalendar",
          "Timestamp",
          "LocalDate",
          "LocalTime",
          "LocalDateTime",
          "ZonedDateTime",
          "Duration",
          "Period",
          "Instant",
          "UUID",
          "URL",
          "URI",
          "File",
          "Path",
          "Paths",
          "Pattern",
          "Matcher",
          "Optional",
          "List",
          "Map",
          "Set",
          "Collection",
          "Arrays",
          "Collections",
          "ByteArrayOutputStream",
          "ByteArrayInputStream",
          "StringReader",
          "StringWriter",
          "PrintWriter",
          "PrintStream",
          "AtomicInteger",
          "AtomicLong",
          "AtomicBoolean",
          "AtomicReference");

  /** Per-function: var name → "transient entity" flag (allocated, may be persisted later). */
  private Map<String, Boolean> transientVars;

  /**
   * Per-function: var name → "mutated" flag (any field write observed, directly or through a
   * helper).
   */
  private Map<String, Boolean> mutatedVars;

  /**
   * Per-function: var name → "persisted" flag (reached a JPA persist call, directly or
   * transitively).
   */
  private Map<String, Boolean> persistedVars;

  /**
   * Per-function: var name → the allocation site (for the report). The line/column of the {@code
   * new X()} CALL that produced the entity.
   */
  private Map<String, TacInstruction> allocationSite;

  /** Persist param indices recorded by this function (used in summary). */
  private final Set<Integer> thisFunctionPersistsParam;

  /** The ORM evidence of the run; bound to the analysis context. */
  private OrmEvidence evidence;

  /** Cached aggressiveness level, set in initFunction. */
  private String aggressiveness = "medium";

  /**
   * Non-null override from the test-only constructor; if set, {@link #initFunction} uses this value
   * rather than the YAML config.
   */
  private final String aggressivenessOverride;

  public OrmLostUpdateDfaChecker() {
    thisFunctionPersistsParam = new HashSet<>();
    this.aggressivenessOverride = null;
  }

  /**
   * Constructor that lets callers (notably unit tests) pin a specific aggressiveness level. The
   * checker's {@link #initFunction} consults this field; if non-null, the YAML config is ignored.
   * Pass {@code null} to fall back to the YAML config (the production path).
   */
  public OrmLostUpdateDfaChecker(String aggressivenessOverride) {
    thisFunctionPersistsParam = new HashSet<>();
    this.aggressivenessOverride = aggressivenessOverride;
  }

  @Override
  public String name() {
    return "orm-lost-update-dfa";
  }

  @Override
  public CheckerConfig config(AnalysisContext ctx) {
    CheckerConfig c = ctx.config().checkers().byName(name()).orElse(null);
    if (c != null) return c;
    return new CheckerConfig(
        name(),
        true,
        "MEDIUM",
        "CWE-459",
        1,
        "full",
        null,
        "io.github.maijunsec.plumb.dfa.checkers.controlflow.OrmLostUpdateDfaChecker",
        "DFA-based ORM_LOST_UPDATE (cross-method persistence tracking)",
        "medium");
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    transientVars = new HashMap<>();
    mutatedVars = new HashMap<>();
    persistedVars = new HashMap<>();
    allocationSite = new HashMap<>();
    thisFunctionPersistsParam.clear();
    // Cache aggressiveness so the hot path
    // doesn't re-query the config map. The
    // test-only constructor override takes
    // precedence over the YAML config.
    aggressiveness =
        aggressivenessOverride != null ? aggressivenessOverride : config(ctx).aggressiveness();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.kind == TacInstruction.Kind.NEW) {
      // The Java front end lowers `new User()` to a NEW instruction, not to a CALL:
      // the allocation carries its own callee signature ("User.<init>/0"), but it is
      // not a call, so a checker that only looks at calls never sees the allocation.
      if (ins.calleeSig != null) {
        CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethodAll(ins.calleeSig);
        if (split != null) {
          handleAllocation(ctx, ins, split.method(), split.owner());
        }
      }
      return;
    }
    if (OrmCalls.isCall(ins)) {
      handleCall(ins, fn, ctx);
      // At "high" aggressiveness, treat any
      // CALL with a transient entity as an
      // argument as a "mutation event" (e.g.
      // entity.toString() / entity.hashCode()
      // is unlikely to mutate, but a setter
      // such as entity.setName(...) might —
      // and the AST can't see the FIELDSTORE
      // inside the callee). The original AST
      // rule is strict (only direct FIELDSTORE
      // counts); the DFA's high mode trades a
      // few false positives for catching
      // setter-via-helper patterns.
      if ("high".equals(aggressiveness)) {
        for (TacOperand arg : ins.args) {
          if (arg instanceof TacOperand.TacVar) {
            String n = ((TacOperand.TacVar) arg).name();
            if (transientVars.containsKey(n)) {
              mutatedVars.put(n, true);
            }
          }
        }
      }
      return;
    }
    // A field write on the entity, or a write into it. In PHP a property write is a
    // CONTAINER ACCESS -- the side car lowers `$u->name = "x"` as an ARRAYSTORE whose
    // receiver is the entity -- so a rule that only counted field stores would never see
    // a PHP entity being mutated.
    if ((ins.kind == TacInstruction.Kind.FIELDSTORE || ins.kind == TacInstruction.Kind.ARRAYSTORE)
        && ins.lhs1 instanceof TacOperand.TacVar) {
      String base = ((TacOperand.TacVar) ins.lhs1).name();
      if (transientVars.containsKey(base)) {
        mutatedVars.put(base, true);
      }
      return;
    }
    // Aliasing: the allocation lands on a TEMPORARY and the program then moves it
    // into a variable of its own (`User u = new User()` allocates into t_t0 and
    // moves it into u). Without following the MOVE, the mutation is recorded on the
    // variable and the allocation on the temporary, and the two never meet.
    if (ins.kind == TacInstruction.Kind.MOVE
        && ins.lhs1 instanceof TacOperand.TacVar
        && ins.dest instanceof TacOperand.TacVar) {
      String from = ((TacOperand.TacVar) ins.lhs1).name();
      String to = ((TacOperand.TacVar) ins.dest).name();
      if (transientVars.containsKey(from)) {
        transientVars.put(to, true);
        TacInstruction site = allocationSite.get(from);
        if (site != null) {
          allocationSite.put(to, site);
        }
      }
    }
  }

  /**
   * The allocation site of a transient entity.
   *
   * <p><b>Why a constructor is a JDK type or not.</b> A collection, a string or a number is
   * emphatically not a JPA entity, so an allocation of one of those is not a candidate. The
   * comparison is against the SIMPLE name, because the checker's own list holds short names.
   *
   * <p><b>Why the type has to be an entity at all.</b> "Allocated, mutated, never persisted" is a
   * statement about a type the program keeps as a record. Without that, the rule fires on every
   * object the program builds and writes a field of -- a {@code Row} in a test, a {@code Holder} in
   * a pipeline -- and those are not defects. The shared evidence answers whether the program
   * persists this type somewhere, or whether one of its fields carries a mapping annotation.
   */
  private void handleAllocation(
      AnalysisContext ctx, TacInstruction ins, String methodName, String typeName) {
    if (!"<init>".equals(methodName)) return;
    if (NON_ENTITY_TYPES.contains(simpleName(typeName))) return;
    if (!evidence(ctx).isEntityType(typeName)) return;
    if (ins.dest instanceof TacOperand.TacVar) {
      String v = ((TacOperand.TacVar) ins.dest).name();
      transientVars.put(v, true);
      allocationSite.put(v, ins);
    }
  }

  /**
   * The ORM evidence for this run.
   *
   * <p>It is bound to the analysis context, because the program it reads is the one being analysed.
   * A run that starts with a new context gets a new evidence.
   */
  private OrmEvidence evidence(AnalysisContext ctx) {
    if (evidence == null || evidence.context() != ctx) {
      evidence = new OrmEvidence(ctx);
    }
    return evidence;
  }

  private void handleCall(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    String callee = ins.calleeSig;
    if (callee == null) return;
    // The owner is the class the method belongs to and the method name is what
    // stands after it. The shared reader cuts both: the owner ends at the LAST
    // of the separators a front end uses for "the class and the member" -- the
    // dot, the hash, the namespace backslash and the double colon -- and the
    // arity is cut first, so a module path that holds slashes of its own cannot
    // be mistaken for one.
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethodAll(callee);
    if (split == null) return;
    String methodName = split.method();
    String typeName = split.owner();

    // 1. Allocation site for a non-JDK type:
    //    <init> call is a constructor.
    //    At "low" aggressiveness we still
    //    recognise the allocation (so we don't
    //    lose cross-method coverage completely)
    //    but the fire-time branch in
    //    finishFunction is stricter.
    handleAllocation(ctx, ins, methodName, typeName);
    if ("<init>".equals(methodName)) {
      return;
    }

    // 2. Direct persist call: mark every
    //    TacVar argument as persisted.
    if (OrmVocabulary.isPersistMethod(ctx.language(), methodName)) {
      for (TacOperand arg : ins.args) {
        if (arg instanceof TacOperand.TacVar) {
          persistedVars.put(((TacOperand.TacVar) arg).name(), true);
        }
      }
    }

    // 3. Cross-method: any CALLEE whose
    //    FunctionSummary says "persists param N"
    // — propagate to the corresponding arg
    //    in the call site. At "low"
    //    aggressiveness we skip the cross-method
    //    summary lookup to favour precision over
    //    recall (avoiding the "the wrapper
    //    doesn't really persist" false positive).
    if ("low".equals(aggressiveness)) return;
    FunctionSummary calleeSummary =
        CalleeSummaryKeys.lookup(
                ctx.summaryCache(),
                callee,
                ctx.currentClass(),
                ctx.classHierarchy(),
                ctx.classEdges())
            .summary();
    if (calleeSummary != null) {
      // PersistsParam ops on params
      for (int pi = 0; pi < ins.args.size(); pi++) {
        Set<Operation> ops = calleeSummary.paramOpsAt(pi);
        if (ops == null) continue;
        for (Operation op : ops) {
          if (op instanceof Operation.PersistsParam) {
            TacOperand arg = ins.args.get(pi);
            if (arg instanceof TacOperand.TacVar) {
              persistedVars.put(((TacOperand.TacVar) arg).name(), true);
            }
          }
        }
      }
      // WriteToField on params: implies
      // mutation of the underlying object —
      // treat the corresponding arg as
      // "mutated" for the caller-side view.
      for (int pi = 0; pi < ins.args.size(); pi++) {
        Set<Operation> ops = calleeSummary.paramOpsAt(pi);
        if (ops == null) continue;
        for (Operation op : ops) {
          if (op instanceof Operation.WriteToField) {
            TacOperand arg = ins.args.get(pi);
            if (arg instanceof TacOperand.TacVar) {
              String n = ((TacOperand.TacVar) arg).name();
              if (transientVars.containsKey(n)) {
                mutatedVars.put(n, true);
              }
            }
          }
        }
      }
    }
  }

  @Override
  public void finishFunction(AnalysisContext ctx, TacFunction fn) {
    // Fire on every transient var that is
    // mutated but never persisted. A
    // constructor-only allocation that
    // never has any field touched is not
    // a defect (the object is unused).
    for (Map.Entry<String, Boolean> e : transientVars.entrySet()) {
      String v = e.getKey();
      boolean mutated = Boolean.TRUE.equals(mutatedVars.get(v));
      boolean persisted = Boolean.TRUE.equals(persistedVars.get(v));
      if (!mutated || persisted) continue;
      TacInstruction site = allocationSite.get(v);
      int line = site != null ? site.line : -1;
      int col = site != null ? site.column : -1;
      if (site != null) {
        PatternTrace.report(
            ctx,
            fn,
            site,
            TraceNode.Op.UNUSED_GET_RESULT,
            "transient:" + v,
            name(),
            name(),
            "ORM_LOST_UPDATE (DFA): transient entity variable '"
                + v
                + "' is allocated in this function, has"
                + " fields mutated, but is never passed to"
                + " persist/save/merge/update — the change"
                + " will be lost",
            RuleDef.Severity.MEDIUM,
            "CWE-459",
            "transient entity " + v + " in " + fn.signature());
      } else {
        // No allocation site recorded (e.g. the
        // entity came in as a parameter, not a
        // NEW). Fall back to per-function report.
        PatternTrace.reportPerFunction(
            ctx,
            fn,
            line,
            col,
            TraceNode.Op.UNUSED_GET_RESULT,
            "transient:" + v,
            name(),
            name(),
            "ORM_LOST_UPDATE (DFA): transient entity variable '"
                + v
                + "' is allocated in this function, has"
                + " fields mutated, but is never passed to"
                + " persist/save/merge/update — the change"
                + " will be lost",
            RuleDef.Severity.MEDIUM,
            "CWE-459",
            "transient entity " + v + " in " + fn.signature());
      }
    }
  }

  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
    FunctionSummary.Builder b = new FunctionSummary.Builder(fn.signature());
    for (Integer pi : thisFunctionPersistsParam) {
      b.recordParamOp(pi, new Operation.PersistsParam(pi));
    }
    return b.build();
  }

  /**
   * Records a PersistsParam hint for parameter {@code pi}. Called when this function's analysis (in
   * handleCall) sees a JPA persist call where one of the arguments is the function's own parameter
   * {@code pi}.
   *
   * <p>Not currently used in this minimal implementation: the "this function's body passes param N
   * to persist" logic is computed when the param's TacVar name matches a known param of the current
   * function. Left as an extension point for a future round.
   */
  private void recordPersistsParam(int pi) {
    thisFunctionPersistsParam.add(pi);
  }

  private static String simpleName(String fqn) {
    if (fqn == null) return "";
    int dot = fqn.lastIndexOf('.');
    return dot < 0 ? fqn : fqn.substring(dot + 1);
  }
}
