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
/*
 * Decompiled with CFR 0.152.
 *
 * Could not load the following classes:
 *  io.github.maijunsec.plumb.dfa.engine.AnalysisContext
 *  io.github.maijunsec.plumb.dfa.engine.Finding
 *  io.github.maijunsec.plumb.dfa.summary.FunctionSummary$Builder
 *  io.github.maijunsec.plumb.dfa.summary.Operation
 *  io.github.maijunsec.plumb.dfa.summary.Operation$SolverZ3Predicate
 *  io.github.maijunsec.plumb.dfa.taint.GuardTracker
 *  io.github.maijunsec.plumb.dfa.taint.GuardTracker$Guard
 *  io.github.maijunsec.plumb.dfa.taint.InputSourcePatterns
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain$NumericTaint
 *  io.github.maijunsec.plumb.dfa.taint.TaintRule
 *  io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase
 *  io.github.maijunsec.plumb.tac.ir.BinaryOperator
 *  io.github.maijunsec.plumb.tac.ir.TacFunction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction$Kind
 *  io.github.maijunsec.plumb.tac.ir.TacOperand
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$TacVar
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.dfa.summary.Operation;
import io.github.maijunsec.plumb.dfa.taint.GuardTracker;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.FlowStep;
import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.util.HashSet;
import java.util.Set;

/**
 * Heuristic, taint-derived unchecked-array-index checker.
 *
 * <p><b>Deprecated.</b> The {@code plumb.numeric.unchecked-array-index} rule is superseded by the
 * boundary framework ({@link
 * io.github.maijunsec.plumb.dfa.checkers.boundary.ArrayBoundsConstraintChecker}, rule {@code
 * plumb.boundary.array-out-of-bounds}), which is a Range-lattice + Z3 SMT-solver implementation
 * rather than a taint-only heuristic, and which reaches the out-of-bounds cases the taint chain
 * cannot follow.
 *
 * <p>Class kept (not deleted) because:
 *
 * <ol>
 *   <li>unit tests still exercise the heuristic path as a regression baseline;
 *   <li>existing user configs may explicitly enable {@code checks.arrayBounds: true} as a fallback
 *       for callers that have not migrated to {@code plumb.boundary.array-out-of-bounds};
 *   <li>a caller may want to compare the heuristic against the boundary rule directly.
 * </ol>
 *
 * <p>To disable this rule while keeping boundary active, set {@code checks.arrayBounds: {enabled:
 * false}} in your YAML config (the boundary rule {@code plumb.boundary.array-out-of-bounds} is
 * independent and does not have an opt-out switch).
 */
@Deprecated
public final class ArrayIndexChecker extends TaintedCheckerBase {
  private final GuardTracker guards = new GuardTracker();
  private AnalysisContext currentCtx;

  /**
   * The guards in force on the path that reaches the instruction being checked.
   *
   * <p><b>Why this is not the checker's own tracker.</b> The engine walks a function's blocks in
   * reverse post-order, and that order visits a branch's FALSE arm before the TRUE arm's
   * terminator. A tracker fed in walk order therefore still holds the true arm's guard while the
   * false arm is analysed, and the guard refutes a sink on a path it does not hold — which hides a
   * real finding. The engine's own snapshot is built in the translator's LINEAR layout and indexed
   * by instruction position, so it answers "what was true HERE?".
   */
  private java.util.List<GuardTracker.Guard> pathGuards = java.util.List.of();

  /** The false-edge facts in force on the path that reaches the instruction being checked. */
  private java.util.List<GuardTracker.Guard> pathFalseEdgeGuards = java.util.List.of();

  public ArrayIndexChecker() {
    super(
        new TaintRule(
            "dfa-taint-unchecked-array-index",
            "dfa-taint-untrusted-source",
            "array.index.sinks",
            "CWE-129",
            "HIGH",
            (TaintDomain) TaintDomain.NumericTaint.INSTANCE));
  }

  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    super.initFunction(ctx, fn);
    this.guards.clear();
    this.currentCtx = ctx;
  }

  /**
   * Read the guards that are in force at the instruction being checked.
   *
   * @param ctx the analysis context
   */
  private void refreshPathScope(AnalysisContext ctx) {
    GuardTracker shared = ctx == null ? null : ctx.functionGuards();
    int index = ctx == null ? -1 : ctx.currentInstructionIndex();
    if (shared != null && shared.hasRecordedPositions() && index >= 0) {
      pathGuards = shared.guardsAt(index);
      pathFalseEdgeGuards = shared.falseEdgeGuardsAt(index);
      return;
    }
    pathGuards = this.guards.activeGuards();
    pathFalseEdgeGuards = this.guards.falseEdgeGuards();
  }

  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    super.checkInstruction(ins, fn, ctx);
    // The base class owns the "input source" label: it marks an input-source
    // call's destination with "input:<callee>" and the matching flow path.
    // This checker used to write that label again, with its own copy of the
    // format -- the two agreed only by coincidence, and a change to the base's
    // format would have left this checker writing the old one, so the same
    // source would carry two labels depending on which rule reported it.
    this.guards.track(ins);
    // What was true HERE: the guards the path to this instruction establishes.
    refreshPathScope(ctx);
    // also handle NEWARRAY (`new T[size]`) — the
    // canonical CWE-129 array-allocation sink. The size
    // operand lives in lhs1 (per TacInstruction.NEWARRAY
    // shape). When size is tainted AND not bounds-checked
    // (no GE/GT guard seen), report.
    if (ins.kind == TacInstruction.Kind.NEWARRAY) {
      TacOperand.TacVar size =
          (ins.lhs1 instanceof TacOperand.TacVar) ? (TacOperand.TacVar) ins.lhs1 : null;
      if (size == null) return;
      if (!this.taintedVars.containsKey(size)) return;
      if (this.guards.isGuardedByIncludingDerived(pathGuards, size, BinaryOperator.GE)
          || this.guards.isGuardedByIncludingDerived(pathGuards, size, BinaryOperator.GT)) {
        return;
      }
      String src = this.labelOf(size);
      String msg = "Array allocation with tainted size: new T[" + size.name() + "]";
      String newArrayFlow = "unchecked-newarray: " + src;
      // Emit a single "violation" FlowStep. The taint
      // source is the input that flowed into `size`; the
      // step's expr carries the label.
      FlowStep newArrayStep =
          new FlowStep(
              "violation",
              "",
              ins.line,
              ins.column,
              fn == null ? "" : (fn.signature() == null ? "" : fn.signature()),
              newArrayFlow);
      ctx.reporter()
          .report(
              Finding.dfa(
                  this.rule.ruleId(),
                  this.rule.ruleId(),
                  msg,
                  this.rule.severity(),
                  this.rule.cwe(),
                  "",
                  ins.line,
                  ins.column,
                  newArrayFlow,
                  java.util.Collections.singletonList(newArrayStep)));
      return;
    }
    if (ins.kind != TacInstruction.Kind.ARRAYLOAD && ins.kind != TacInstruction.Kind.ARRAYSTORE) {
      return;
    }
    TacOperand.TacVar index =
        (ins.lhs2 instanceof TacOperand.TacVar) ? (TacOperand.TacVar) ins.lhs2 : null;
    if (index == null) return;
    if (!this.taintedVars.containsKey(index)) {
      return;
    }
    // A subscript whose key is a STRING names an ENTRY of a keyed namespace, not a
    // POSITION -- and in Python that is certain. A list is indexed by integers, so a
    // string key is either a mapping's key or a TypeError, and neither of those is an
    // index that can leave the array.
    //
    // The rule is asked in Python only, because the other languages disagree: in
    // JavaScript `arr["0"]` IS `arr[0]`, so a string key can name a position there.
    if (isPython(ctx) && isStringKey(index)) {
      return;
    }
    // The array being indexed. A bound against another array's length says nothing about this
    // one, so the identity matters.
    TacOperand.TacVar array =
        (ins.lhs1 instanceof TacOperand.TacVar) ? (TacOperand.TacVar) ins.lhs1 : null;
    // A subscript of a container that is not a SEQUENCE names an ENTRY and not a POSITION.
    //
    // In Python only a sequence is indexed by position: a list, a tuple, a string, a bytes
    // object. Everything else -- a dictionary above all -- is subscripted through __getitem__,
    // so the key names an entry and there is no position that can leave anything. CWE-129 is
    // about an INDEX, so there is nothing here to report.
    //
    // The container's type is what says which it is. A CLASS is a reference to an object, and
    // an object is not a sequence. A container whose kind could not be worked out is an UNKNOWN
    // one, and it is not one of these either -- so the rule keeps reporting there, which is the
    // reading that leaves no finding unaccounted for.
    if (isPython(ctx) && isNotASequence(array)) {
      return;
    }
    if (this.guards.isIndexProvenInRange(pathGuards, pathFalseEdgeGuards, index, array)) {
      return;
    }
    String src = this.labelOf(index);
    String msg =
        (ins.kind == TacInstruction.Kind.ARRAYLOAD
                ? "Array index out of bounds: load at index "
                : "Array index out of bounds: store at index ")
            + index.name();
    String arrayOpFlow = "unchecked-index: " + src;
    // Emit a single "violation" FlowStep at the
    // ARRAYLOAD / ARRAYSTORE site.
    FlowStep arrayOpStep =
        new FlowStep(
            "violation",
            "",
            ins.line,
            ins.column,
            fn == null ? "" : (fn.signature() == null ? "" : fn.signature()),
            arrayOpFlow);
    ctx.reporter()
        .report(
            Finding.dfa(
                this.rule.ruleId(),
                this.rule.ruleId(),
                msg,
                this.rule.severity(),
                this.rule.cwe(),
                "",
                ins.line,
                ins.column,
                arrayOpFlow,
                java.util.Collections.singletonList(arrayOpStep)));
  }

  protected void emitSummaryOps(FunctionSummary.Builder b, TacFunction fn) {
    super.emitSummaryOps(b, fn);
    HashSet<String> emitted = new HashSet<>();
    for (GuardTracker.Guard g : this.guards.allGuardsSeen()) {
      String desc;
      if (g.op() != BinaryOperator.GE && g.op() != BinaryOperator.GT) continue;
      desc = g.boundedVar().name() + " " + g.op() + " " + g.literalDescription();
      if (!emitted.add(desc)) continue;
      b.recordReturnOp(
          (Operation) new Operation.SolverZ3Predicate(desc, Set.of(g.boundedVar().name())));
      if (this.currentCtx == null || this.currentCtx.guardStore() == null) continue;
      this.currentCtx
          .guardStore()
          .add(g.boundedVar().name(), DivByZeroChecker.rewriteForArithDsl(desc));
    }
  }

  /**
   * Whether the key of a subscript names an ENTRY rather than a POSITION.
   *
   * <p>A key that is a string is a name, and a name is not a position. The points-to solver already
   * draws that line -- a string key and an integer key are different locations -- and this rule
   * draws it too: a subscript whose key is a string is not an array index, so there is no index
   * that can leave the array.
   *
   * @param index the key of the subscript
   * @return true when the key is a string
   */
  private static boolean isStringKey(TacOperand.TacVar index) {
    if (index == null) {
      return false;
    }
    TacType type = index.type();
    return type != null && type.kind() == TacType.Kind.STRING;
  }

  /**
   * Whether the program being analysed is written in Python.
   *
   * @param ctx the analysis context
   * @return true when the program is Python
   */
  private static boolean isPython(AnalysisContext ctx) {
    SourceLanguage language = ctx == null ? SourceLanguage.UNKNOWN : ctx.language();
    return language == SourceLanguage.PYTHON3;
  }

  /**
   * Whether the container is one that is not indexed by position.
   *
   * <p>A container whose type is a CLASS is a reference to an OBJECT, and an object is not a
   * sequence: in Python a subscript of one names an entry of a keyed namespace, so there is no
   * position that can leave it. A container whose type is an ARRAY is a sequence, and so is a
   * STRING -- a text is indexed by position as well -- and an UNKNOWN container is one whose kind
   * could not be worked out, which is not the same thing as a container that is known not to be a
   * sequence.
   *
   * @param container the receiver of the subscript
   * @return true when the container is a reference to an object rather than a sequence
   */
  private static boolean isNotASequence(TacOperand.TacVar container) {
    if (container == null) {
      return false;
    }
    TacType type = container.type();
    return type != null && type.kind() == TacType.Kind.CLASS;
  }
}
