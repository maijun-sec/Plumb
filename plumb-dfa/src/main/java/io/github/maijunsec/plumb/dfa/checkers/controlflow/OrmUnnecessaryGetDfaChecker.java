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
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.trace.OperandRef;
import io.github.maijunsec.plumb.reporter.trace.Trace;
import io.github.maijunsec.plumb.reporter.trace.TraceBuilder;
import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeOwnerMethod;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * DFA-based version of the ORM_UNNECESSARY_GET defect class (CWE-252). Where the AST checker {@code
 * io.github.maijunsec.plumb.style.quality.OrmUnnecessaryGetCheck} only looks at variable uses
 * within a single method, the DFA version tracks the result of a {@code get} / {@code find} /
 * {@code getById} call through the function's data flow.
 *
 * <p><b>What the DFA version catches that AST misses.</b>
 *
 * <ul>
 *   <li>Result of a {@code get}/{@code find} call is <em>never used at all</em> in the function (a
 *       dead store from the JPA point of view). The AST version explicitly suppresses this case
 *       (it's a different finding -- unused variable); the DFA version fires too, because the
 *       ORM_UNNECESSARY_GET defect class covers the "the result is loaded but the entity contents
 *       are never used" pattern, of which "never used at all" is a special case.
 *   <li>Result is propagated through a {@code MOVE} (aliasing) to a different variable, then used
 *       as an argument. The AST version tracks the original variable; the DFA version follows the
 *       alias.
 * </ul>
 *
 * <p><b>Detection strategy.</b>
 *
 * <ol>
 *   <li>On a {@code CALL} to one of the documented {@code get}/{@code find}/{@code getById}/{@code
 *       read} methods, mark the dest {@link TacOperand.TacVar} as "from-get" in a per-function map.
 *   <li>Propagate the "from-get" mark through {@code MOVE} (aliasing).
 *   <li>A "from-get" var that's never read anywhere in the function is unnecessary -- fire on the
 *       original {@code get}/{@code find} call site.
 *   <li>A "from-get" var that's only used as an argument to other calls (no {@code FIELDLOAD} on
 *       the var, no method call on the var as receiver, no assignment to a field from the var's
 *       contents) is also unnecessary -- fire.
 * </ol>
 *
 * <p>The DFA checker is registered alongside the AST one. Their rule ids differ ({@code -dfa}
 * suffix on the DFA version) so SARIF consumers can distinguish them.
 */
public final class OrmUnnecessaryGetDfaChecker implements DfaChecker {

  /** Per-function: var name → "from-get" flag (always true). */
  private Map<String, Boolean> fromGetVars;

  /** Per-function: var name → the original CALL instruction that created it. */
  private Map<String, TacInstruction> getCallSite;

  /** The ORM evidence of the run; bound to the analysis context. */
  private OrmEvidence evidence;

  /**
   * v2 trace state. Per-function map from "from-get" var name to its v2 handle -- the {@code
   * CALL_INSTANCE} source node, propagated through alias MOVEs.
   */
  private Map<String, Integer> v2HandleByVar;

  private TraceBuilder v2;
  private final java.util.List<Integer> sinkHandles = new java.util.ArrayList<>();

  @Override
  public String name() {
    return "orm-unnecessary-get-dfa";
  }

  @Override
  public CheckerConfig config(AnalysisContext ctx) {
    CheckerConfig c = ctx.config().checkers().byName(name()).orElse(null);
    if (c != null) return c;
    return new CheckerConfig(
        name(),
        true,
        "LOW",
        "CWE-252",
        1,
        "full",
        null,
        "io.github.maijunsec.plumb.dfa.checkers.controlflow.OrmUnnecessaryGetDfaChecker",
        "DFA-based ORM_UNNECESSARY_GET");
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    fromGetVars = new HashMap<>();
    getCallSite = new HashMap<>();
    v2HandleByVar = new HashMap<>();
    v2 = new TraceBuilder();
    sinkHandles.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    // Track a "from-get" marker on the dest of a
    // get/find call.
    if (OrmCalls.isCall(ins)
        && ins.calleeSig != null
        && isGetCall(ctx, ins.calleeSig)
        && ins.dest != null
        && ins.dest instanceof TacOperand.TacVar) {
      String dest = ((TacOperand.TacVar) ins.dest).name();
      fromGetVars.put(dest, true);
      getCallSite.put(dest, ins);
      // emit CALL_INSTANCE source for
      // the get/find call. The dest var's
      // v2 handle points back to this node.
      int handle =
          v2.addSource(
              TraceNode.Op.CALL_INSTANCE,
              List.of(new OperandRef.Var(dest, 0), new OperandRef.CallRef(ins.calleeSig)),
              "JPA get/find: " + ins.calleeSig,
              "",
              ins.line,
              ins.column,
              fn.signature());
      v2HandleByVar.put(dest, handle);
      return;
    }
    // Aliasing via MOVE.
    if (ins.kind == TacInstruction.Kind.MOVE
        && ins.lhs1 != null
        && ins.lhs1 instanceof TacOperand.TacVar
        && ins.dest != null
        && ins.dest instanceof TacOperand.TacVar) {
      String from = ((TacOperand.TacVar) ins.lhs1).name();
      String to = ((TacOperand.TacVar) ins.dest).name();
      if (fromGetVars.containsKey(from)) {
        fromGetVars.put(to, true);
        getCallSite.put(to, getCallSite.get(from));
        // emit a MOVE propagate
        // chained to the source handle.
        Integer parent = v2HandleByVar.get(from);
        if (parent != null) {
          int handle =
              v2.addPropagate(
                  TraceNode.Op.MOVE,
                  List.of(new OperandRef.Var(to, 0), new OperandRef.Var(from, 0)),
                  parent,
                  "alias: " + to + " = " + from,
                  "",
                  ins.line,
                  ins.column,
                  fn.signature());
          v2HandleByVar.put(to, handle);
        }
      }
    }
  }

  @Override
  public void finishFunction(AnalysisContext ctx, TacFunction fn) {
    // For each from-get var: scan the function
    // body. If the var is never read in any
    // FIELDLOAD or as a non-trivial call
    // argument, fire.
    for (Map.Entry<String, Boolean> e : fromGetVars.entrySet()) {
      String var = e.getKey();
      if (usedInContentAccess(fn, aliasesOf(fn, var))) continue;
      TacInstruction origin = getCallSite.get(var);
      if (origin == null) continue;
      // emit VIOLATION with the
      // unused-result op wired back to the
      // get call's source handle.
      Integer parent = v2HandleByVar.get(var);
      int handle =
          v2.addViolation(
              TraceNode.Op.UNUSED_GET_RESULT,
              List.of(new OperandRef.Var(var, 0)),
              parent == null ? java.util.List.of() : java.util.List.of(parent),
              "from-get var '" + var + "' never used in content access",
              "",
              origin.line,
              origin.column,
              fn.signature());
      sinkHandles.add(handle);
      Trace trace = v2.build(sinkHandles, Trace.CompressionLevel.FULL);
      Finding f =
          Finding.dfaWithTrace(
              name(),
              name(),
              "ORM_UNNECESSARY_GET (DFA): variable '"
                  + var
                  + "' is the result of a JPA get/find call but"
                  + " is not used in a content access (no field"
                  + " load, no non-getId method call). Consider"
                  + " Session.load() / EntityManager.getReference()"
                  + " to avoid the DB hit",
              RuleDef.Severity.LOW,
              "CWE-252",
              "",
              origin.line,
              origin.column,
              var + " in " + fn.signature(),
              trace);
      ctx.reporter().reportWithTrace(f, trace);
    }
  }

  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
    // The DFA version doesn't contribute to
    // cross-function summaries for get/find
    // results yet — that's a future enhancement
    // when we have proper "getter-of-field"
    // modeling for setter cross-method analysis.
    return FunctionSummary.empty();
  }

  /**
   * True if any of these variables is ever used in a way that accesses its contents -- read as a
   * field receiver (FIELDLOAD), or touched as a container (ARRAYLOAD / ARRAYSTORE).
   *
   * <p><b>Why the container accesses count.</b> In PHP an object is a NAMESPACE: the side car
   * lowers {@code $o->name} as an ARRAYLOAD whose key is the property name, not as a field load. A
   * rule that only counted field loads would call a used entity an unused one on every PHP program
   * -- and "the result is never used" is the whole claim this rule makes. In the JVM the container
   * accesses count too: an array element read out of the result reads the result's contents.
   */
  private static boolean usedInContentAccess(TacFunction fn, Set<String> vars) {
    for (TacInstruction ins : fn.instructions()) {
      if (ins.lhs1 == null || !(ins.lhs1 instanceof TacOperand.TacVar)) continue;
      if (!vars.contains(((TacOperand.TacVar) ins.lhs1).name())) continue;
      if (ins.kind == TacInstruction.Kind.FIELDLOAD
          || ins.kind == TacInstruction.Kind.ARRAYLOAD
          || ins.kind == TacInstruction.Kind.ARRAYSTORE) {
        return true;
      }
    }
    return false;
  }

  /**
   * The names a value reaches on its way out of the call.
   *
   * <p>The result of a get call lands on a TEMPORARY, and the program moves it into a variable of
   * its own: {@code User u = repo.findById(1)} is a call into {@code t_t1} and a move into {@code
   * u}. The contents are then read off {@code u}, so a check that only looked at the temporary
   * would call a used entity an unused one. The alias set is the temporary plus everything it is
   * moved into.
   */
  private static Set<String> aliasesOf(TacFunction fn, String var) {
    Set<String> names = new java.util.LinkedHashSet<>();
    names.add(var);
    boolean grew = true;
    while (grew) {
      grew = false;
      for (TacInstruction ins : fn.instructions()) {
        if (ins.kind != TacInstruction.Kind.MOVE) continue;
        if (ins.lhs1 == null || !(ins.lhs1 instanceof TacOperand.TacVar)) continue;
        if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar)) continue;
        String from = ((TacOperand.TacVar) ins.lhs1).name();
        String to = ((TacOperand.TacVar) ins.dest).name();
        if (names.contains(from) && !names.contains(to)) {
          names.add(to);
          grew = true;
        }
      }
    }
    return names;
  }

  /**
   * Is this call a JPA get/find?
   *
   * <p><b>Why the owner matters.</b> The method name alone does not say: {@code Map.get} and {@code
   * List.get} carry the same name as a repository's {@code find}, and a rule that fires on every
   * unused {@code Map.get} result is not a finding. The owner is what separates them, so the rule
   * reads the owner and asks the shared evidence whether it is an ORM accessor.
   *
   * <p><b>Why the name table is per language.</b> The names an ORM uses are the names of the ORM,
   * and the ORM is the one the language ships with: Spring Data says {@code findById}, Doctrine
   * says {@code findOneBy}, TypeORM says {@code findOne}. The shared vocabulary holds each
   * language's own names, so the same rule speaks about the repository of whichever language it is
   * looking at.
   */
  private boolean isGetCall(AnalysisContext ctx, String calleeSig) {
    // The method name of the callee. The shared reader cuts the qualified name at
    // the LAST of the separators a front end uses for "the class and the member"
    // -- the dot, the hash, the namespace backslash and the double colon -- and
    // the arity is cut first, so a module path that holds slashes of its own
    // cannot be mistaken for one.
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethodAll(calleeSig);
    if (split == null) return false;
    if (!OrmVocabulary.isGetMethod(ctx.language(), split.method())) return false;
    return evidence(ctx).isOrmAccessor(split.owner());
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
}
