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

/**
 * DFA-based version of the ORM_LOAD_NULL_CHECK defect class (CWE-252). Where the AST checker {@code
 * io.github.maijunsec.plumb.style.quality.OrmLoadNullCheckCheck} only looks at the statement
 * immediately after the load call, the DFA version tracks the result of a load call and checks
 * every later reference in the same function.
 *
 * <p><b>What the DFA version catches that AST misses.</b>
 *
 * <ul>
 *   <li>The null check is several statements after the load (with assignments in between). The AST
 *       version requires the null check on the next statement; the DFA version handles arbitrary
 *       intervening code.
 *   <li>The load result is aliased through one or more variables before the null check. The AST
 *       version tracks the original variable name; the DFA version follows the alias chain via
 *       {@code MOVE}.
 * </ul>
 *
 * <p><b>Detection strategy.</b>
 *
 * <ol>
 *   <li>On a {@code CALL} to {@code load} / {@code getReference} / {@code getOne} / {@code
 *       loadById}, mark the dest {@link TacOperand.TacVar} as "from-load".
 *   <li>Propagate "from-load" through {@code MOVE} (aliasing).
 *   <li>At {@code BRANCH} (if-statement), inspect the condition: if the condition is a {@code ==
 *       null} or {@code != null} comparison against any "from-load" var, fire on the load call
 *       site.
 * </ol>
 */
public final class OrmLoadNullCheckDfaChecker implements DfaChecker {

  /** Per-function: var name → "from-load" flag. */
  private Map<String, Boolean> fromLoadVars;

  /** Per-function: var name → the load call's instruction. */
  private Map<String, TacInstruction> loadCallSite;

  /** The ORM evidence of the run; bound to the analysis context. */
  private OrmEvidence evidence;

  /**
   * v2 trace state. Per-function map from "from-load" var name to its v2 handle -- the load call's
   * {@code CALL_INSTANCE} source node, propagated through alias MOVEs. Lets the final {@code
   * LOAD_NOT_NULL} violation fire wire its parent edge back to the load call site.
   */
  private Map<String, Integer> v2HandleByVar;

  private TraceBuilder v2;
  private final java.util.List<Integer> sinkHandles = new java.util.ArrayList<>();

  @Override
  public String name() {
    return "orm-load-null-check-dfa";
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
        "io.github.maijunsec.plumb.dfa.checkers.controlflow.OrmLoadNullCheckDfaChecker",
        "DFA-based ORM_LOAD_NULL_CHECK");
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    fromLoadVars = new HashMap<>();
    loadCallSite = new HashMap<>();
    v2HandleByVar = new HashMap<>();
    v2 = new TraceBuilder();
    sinkHandles.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (OrmCalls.isCall(ins)
        && ins.calleeSig != null
        && isLoadCall(ctx, ins.calleeSig)
        && ins.dest != null
        && ins.dest instanceof TacOperand.TacVar) {
      String dest = ((TacOperand.TacVar) ins.dest).name();
      fromLoadVars.put(dest, true);
      loadCallSite.put(dest, ins);
      // emit CALL_INSTANCE source for
      // the load call. The dest var's v2
      // handle points back to this node.
      int handle =
          v2.addSource(
              TraceNode.Op.CALL_INSTANCE,
              List.of(new OperandRef.Var(dest, 0), new OperandRef.CallRef(ins.calleeSig)),
              "JPA load: " + ins.calleeSig,
              "",
              ins.line,
              ins.column,
              fn.signature());
      v2HandleByVar.put(dest, handle);
      return;
    }
    // Aliasing.
    if (ins.kind == TacInstruction.Kind.MOVE
        && ins.lhs1 != null
        && ins.lhs1 instanceof TacOperand.TacVar
        && ins.dest != null
        && ins.dest instanceof TacOperand.TacVar) {
      String from = ((TacOperand.TacVar) ins.lhs1).name();
      String to = ((TacOperand.TacVar) ins.dest).name();
      if (fromLoadVars.containsKey(from)) {
        fromLoadVars.put(to, true);
        loadCallSite.put(to, loadCallSite.get(from));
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
    // For each "from-load" var, find every comparison
    // instruction that null-compares against it.
    for (TacInstruction ins : fn.instructions()) {
      // The comparison is its OWN instruction: the TAC computes `u == null` into a
      // temporary and the BRANCH only tests that temporary. A checker that looks at
      // the BRANCH never sees the comparison at all.
      if (ins.kind != TacInstruction.Kind.BINOP) continue;
      if (ins.lhs1 == null || ins.lhs2 == null) continue;
      if (ins.binop == null) continue;
      if (ins.binop != io.github.maijunsec.plumb.tac.ir.BinaryOperator.EQ
          && ins.binop != io.github.maijunsec.plumb.tac.ir.BinaryOperator.NE) continue;
      // var == null  /  null == var
      // The variable side is matched against fromLoadVars and the other side
      // must be the null LITERAL -- read off the operand itself, not off
      // its printed form: a variable's printed form carries its type
      // ("u:User"), and a literal's carries its value, so the two are told
      // apart by what they ARE rather than by how they spell themselves.
      String varSide = null;
      boolean otherIsNull = false;
      if (isVariable(ins.lhs1) && fromLoadVars.containsKey(variableName(ins.lhs1))) {
        varSide = variableName(ins.lhs1);
        otherIsNull = isNullLiteral(ins.lhs2);
      } else if (isVariable(ins.lhs2) && fromLoadVars.containsKey(variableName(ins.lhs2))) {
        varSide = variableName(ins.lhs2);
        otherIsNull = isNullLiteral(ins.lhs1);
      }
      boolean isNullCompare = varSide != null && otherIsNull;
      if (!isNullCompare) continue;
      TacInstruction origin = loadCallSite.get(varSide);
      if (origin == null) continue;
      // emit LOAD_NOT_NULL violation
      // with the null-check's BRANCH as the
      // line (semantically the dead check
      // site) and the load call as the
      // v2 source parent.
      Integer parent = v2HandleByVar.get(varSide);
      int handle =
          v2.addViolation(
              TraceNode.Op.LOAD_NOT_NULL,
              List.of(new OperandRef.Var(varSide, 0)),
              parent == null ? java.util.List.of() : java.util.List.of(parent),
              "null check on line "
                  + ins.line
                  + " is dead code: "
                  + varSide
                  + " never null after JPA load",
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
              "ORM_LOAD_NULL_CHECK (DFA): variable '"
                  + varSide
                  + "' is the result of a JPA load method"
                  + " (load / getReference / getOne) which never"
                  + " returns null — the null check on line "
                  + ins.line
                  + " is dead code",
              RuleDef.Severity.LOW,
              "CWE-252",
              "",
              origin.line,
              origin.column,
              varSide + " in " + fn.signature(),
              trace);
      ctx.reporter().reportWithTrace(f, trace);
    }
  }

  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
    return FunctionSummary.empty();
  }

  /**
   * Is this call a JPA load?
   *
   * <p><b>Why the owner matters.</b> The method name alone does not say: a {@code Collection} that
   * happens to have a {@code load} method is not a JPA session, and a rule that fires on every
   * unused result of every {@code load} is not a finding. The owner is what separates them, so the
   * rule reads the owner and asks the shared evidence whether it is an ORM accessor.
   */
  private boolean isLoadCall(AnalysisContext ctx, String calleeSig) {
    // The method name of the callee. The shared reader cuts the qualified name at
    // the LAST of the separators a front end uses for "the class and the member"
    // -- the dot, the hash, the namespace backslash and the double colon -- and
    // the arity is cut first, so a module path that holds slashes of its own
    // cannot be mistaken for one.
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethodAll(calleeSig);
    if (split == null) return false;
    if (!OrmVocabulary.isLoadMethod(ctx.language(), split.method())) return false;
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

  /**
   * Is this operand a variable?
   *
   * @param operand the operand to read
   * @return whether the operand names a storage location
   */
  private static boolean isVariable(TacOperand operand) {
    return operand instanceof TacOperand.TacVar;
  }

  /**
   * The name of a variable operand.
   *
   * @param operand the operand to read
   * @return the variable's name, or an empty string when the operand is not a variable
   */
  private static String variableName(TacOperand operand) {
    return operand instanceof TacOperand.TacVar var ? var.name() : "";
  }

  /**
   * Is this operand the null literal?
   *
   * <p><b>Why the operand and not its text.</b> A null literal and a variable both print in ways
   * that have to be told apart by hand: the literal prints as {@code null} and a variable prints as
   * its name and its type. The IR knows which is which, so the rule asks the IR.
   *
   * @param operand the operand to read
   * @return whether the operand is the null literal
   */
  private static boolean isNullLiteral(TacOperand operand) {
    return operand instanceof TacOperand.Const constant
        && constant.kind() == TacOperand.Const.Kind.NULL;
  }
}
