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
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$Const
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$TacVar
 *  io.github.maijunsec.plumb.tac.ir.TacType
 *  io.github.maijunsec.plumb.tac.ir.UnaryOperator
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.checkers.StringConcatTracker;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.dfa.summary.Operation;
import io.github.maijunsec.plumb.dfa.taint.GuardTracker;
import io.github.maijunsec.plumb.dfa.taint.NumericTypeModel;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.FlowStep;
import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.HashSet;
import java.util.Set;

/**
 * Heuristic, taint-derived integer-underflow checker.
 *
 * <p><b>Deprecated since </b> the {@code plumb.numeric.integer-underflow} rule is fully superseded
 * by the boundary framework ({@link
 * io.github.maijunsec.plumb.dfa.checkers.boundary.UnderflowConstraintChecker}, rule {@code
 * plumb.boundary.integer-underflow}), which is a Range-lattice + Z3 SMT-solver implementation
 * rather than a taint-only heuristic. The boundary rule reaches the underflow shapes that the
 * taint-based heuristic severs at abstract-method dispatch.
 *
 * <p>Class kept (not deleted) because:
 *
 * <ol>
 *   <li>unit tests still exercise the heuristic path as a regression baseline;
 *   <li>existing user configs may explicitly enable {@code checks.intUnderflow: true} as a fallback
 *       for callers that have not migrated to {@code plumb.boundary.integer-underflow};
 *   <li>a caller may want to compare the heuristic against the boundary rule directly.
 * </ol>
 *
 * <p>To disable this rule while keeping boundary active, set {@code checks.intUnderflow: {enabled:
 * false}} in your YAML config (the boundary rule {@code plumb.boundary.integer-underflow} is
 * independent and does not have an opt-out switch).
 */
@Deprecated
public final class IntUnderflowChecker extends TaintedCheckerBase {
  private final GuardTracker guards = new GuardTracker();

  /**
   * Which values this function has shown to hold strings.
   *
   * <p>The arithmetic rules must not report a concatenation: adding two strings does not overflow.
   * A script front end types nothing, so the only evidence of a string is a literal next to the
   * operation -- and a concatenation whose string-ness is one step away had no evidence at all.
   */
  private final StringConcatTracker strings = new StringConcatTracker();

  private AnalysisContext currentCtx;

  public IntUnderflowChecker() {
    super(
        new TaintRule(
            "dfa-taint-integer-underflow",
            "plumb.numeric.overflow-hazard",
            "numeric.binop-arith.sinks",
            "CWE-191",
            "HIGH",
            (TaintDomain) TaintDomain.NumericTaint.INSTANCE));
  }

  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    super.initFunction(ctx, fn);
    this.guards.clear();
    this.strings.clear();
    this.currentCtx = ctx;
  }

  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    boolean lhs2Hazard;
    TacOperand.TacVar d;
    super.checkInstruction(ins, fn, ctx);
    // The base class owns the "input source" label: it marks an input-source
    // call's destination with "input:<callee>" and the matching flow path.
    // This checker used to write that label again, with its own copy of the
    // format -- the two agreed only by coincidence, and a change to the base's
    // format would have left this checker writing the old one, so the same
    // source would carry two labels depending on which rule reported it.
    this.guards.track(ins);
    // Note what the instruction holds, before the branches below read it: a
    // concatenation is not arithmetic, and the value it produces is a string
    // that the NEXT concatenation needs to know.
    this.strings.observe(ins);
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar)) {
      return;
    }
    d = (TacOperand.TacVar) ins.dest;
    TacOperand.TacVar destVar = (TacOperand.TacVar) d;
    TacType dt = destVar.type();
    // The type gate. A script language's `double` is the front end's ONLY numeric type, so it
    // stands for "a number the front end could not narrow further" rather than for "a
    // floating-point value" -- and skipping it skipped every number in the language.
    if (!NumericTypeModel.isArithmeticHazardType(dt, fn == null ? null : fn.sourceLanguage())) {
      return;
    }
    if (ins.kind == TacInstruction.Kind.UNARYOP) {
      if (ins.unop != UnaryOperator.PRE_DEC && ins.unop != UnaryOperator.POST_DEC) {
        return;
      }
      String operandLabel = this.isRealHazard(ins.lhs1);
      if (operandLabel != null) {
        this.taintedVars.put(destVar, factFor(destVar, "underflow:" + String.valueOf(ins.unop)));
      }
      if (operandLabel == null) {
        return;
      }
      if (this.isGuardBoundedUnderflowByOperand(ins.lhs1)) {
        return;
      }
      // The message includes the actual Java type.
      // Also: this is the SOLE owner of PRE_DEC/POST_DEC
      // findings (IntOverflowChecker used to fire on the
      // same instructions with a mismatched CWE-191
      // tag). Force CWE-191 here so every PRE_DEC
      // finding has consistent rule_id ↔ CWE.
      //
      // see IntOverflowChecker — fall back to
      // the operand's type when dest is UNKNOWN.
      String unopFlow = "underflow-hazard: " + operandLabel;
      TacType unopType =
          (destVar.type() == TacType.UNKNOWN)
              ? (ins.lhs1 instanceof TacOperand.TacVar
                  ? ((TacOperand.TacVar) ins.lhs1).type()
                  : destVar.type())
              : destVar.type();
      ctx.reporter()
          .report(
              Finding.dfa(
                  this.rule.ruleId(),
                  this.rule.ruleId(),
                  "Integer underflow risk: "
                      + String.valueOf(ins.unop)
                      + " on "
                      + typeName(unopType)
                      + " at "
                      + String.valueOf(ins),
                  this.rule.severity(),
                  "CWE-191",
                  "",
                  ins.line,
                  ins.column,
                  unopFlow,
                  java.util.Collections.singletonList(
                      new FlowStep(
                          "violation",
                          "",
                          ins.line,
                          ins.column,
                          fn == null ? "" : (fn.signature() == null ? "" : fn.signature()),
                          unopFlow))));
      return;
    }
    if (ins.kind != TacInstruction.Kind.BINOP) {
      return;
    }
    BinaryOperator op = ins.binop;
    if (op != BinaryOperator.SUB && op != BinaryOperator.ADD && op != BinaryOperator.MUL) {
      return;
    }
    String lhs1Label = this.isRealHazard(ins.lhs1);
    String lhs2Label = this.isRealHazard(ins.lhs2);
    boolean lhs1Hazard = lhs1Label != null;
    boolean bl = lhs2Hazard = lhs2Label != null;
    if (lhs1Hazard || lhs2Hazard) {
      this.taintedVars.put(destVar, factFor(destVar, "underflow:" + String.valueOf(op)));
    }
    if (lhs1Hazard || lhs2Hazard) {
      if (this.strings.lastWasConcat()) {
        return;
      }
      if (this.isGuardBoundedUnderflow(ins)) {
        return;
      }
      // Direction split. When one operand is a
      // literal int/long constant, the math can only
      // go one direction. Mirror of IntOverflowChecker's
      // direction gate: underflow bit (value 2) is
      // required for this checker to emit.
      Long constRhs = IntUnderflowChecker.constRhsValue(ins.lhs1, ins.lhs2, lhs1Hazard, lhs2Hazard);
      if (constRhs != null) {
        int possible = IntUnderflowChecker.possibleDirections(op, constRhs);
        if ((possible & 2) == 0) {
          // underflow direction not possible for
          // this op + const rhs. Skip
          // IntUnderflowChecker's emit; the overflow
          // direction (if applicable) is the other
          // checker's responsibility.
          return;
        }
      }
      // The message includes the actual Java type, and the CWE
      // forced to CWE-191 to match rule_id. The op
      // (SUB / ADD / MUL) is preserved because Juliet
      // CWE-191 uses both SUB (e.g. `data - 1` when
      // data is MIN_VALUE) and MUL (e.g. `data * 2`
      // when data is in the underflow range).
      //
      // see IntOverflowChecker — fall back to the
      // hazardous operand's type when dest is UNKNOWN.
      TacType destType = destVar.type();
      if (destType == TacType.UNKNOWN) {
        if (lhs1Hazard && ins.lhs1 instanceof TacOperand.TacVar) {
          destType = ((TacOperand.TacVar) ins.lhs1).type();
        } else if (ins.lhs2 instanceof TacOperand.TacVar) {
          destType = ((TacOperand.TacVar) ins.lhs2).type();
        }
      }
      String uBinFlow = "underflow-hazard: " + (lhs1Hazard ? lhs1Label : lhs2Label);
      ctx.reporter()
          .report(
              Finding.dfa(
                  this.rule.ruleId(),
                  this.rule.ruleId(),
                  "Integer underflow risk: "
                      + String.valueOf(op)
                      + " on "
                      + typeName(destType)
                      + " at "
                      + String.valueOf(ins),
                  this.rule.severity(),
                  "CWE-191",
                  "",
                  ins.line,
                  ins.column,
                  uBinFlow,
                  java.util.Collections.singletonList(
                      new FlowStep(
                          "violation",
                          "",
                          ins.line,
                          ins.column,
                          fn == null ? "" : (fn.signature() == null ? "" : fn.signature()),
                          uBinFlow))));
    }
  }

  /**
   * See IntOverflowChecker#constRhsValue. Mirror helper for the underflow checker; identical body,
   * kept as a separate method so each checker owns its own copy (the two checkers are already
   * parallel implementations of TaintedCheckerBase's emit logic; we don't want to introduce a
   * shared util just for two static methods).
   */
  private static Long constRhsValue(
      TacOperand lhs1, TacOperand lhs2, boolean lhs1Hazard, boolean lhs2Hazard) {
    TacOperand otherSide = null;
    if (lhs1Hazard && !lhs2Hazard) otherSide = lhs2;
    else if (lhs2Hazard && !lhs1Hazard) otherSide = lhs1;
    else return null;
    if (!(otherSide instanceof TacOperand.Const)) return null;
    TacOperand.Const c = (TacOperand.Const) otherSide;
    if (c.kind() == TacOperand.Const.Kind.INT) {
      return (long) (Integer) c.value();
    }
    if (c.kind() == TacOperand.Const.Kind.LONG) {
      return (Long) c.value();
    }
    return null;
  }

  /**
   * See IntOverflowChecker#possibleDirections. Same direction bitmask. Underflow-only cases (bit 2
   * set) are the cases IntUnderflowChecker handles; the int underflow checker is the only owner of
   * those.
   */
  static int possibleDirections(BinaryOperator op, long rhs) {
    if (op == BinaryOperator.ADD) {
      if (rhs > 0) return 1;
      if (rhs < 0) return 2;
      return 0;
    }
    if (op == BinaryOperator.SUB) {
      if (rhs > 0) return 2;
      if (rhs < 0) return 1;
      return 0;
    }
    if (op == BinaryOperator.MUL) {
      if (rhs == 0 || rhs == 1 || rhs == -1) return 0;
      return 3;
    }
    return 3;
  }

  /**
   * See IntOverflowChecker#typeName. Same mapping to keep the human-readable type in the underflow
   * message consistent with the overflow message.
   */
  private static String typeName(TacType dt) {
    if (dt == null) return "int/long";
    if (dt == TacType.BYTE) return "byte";
    if (dt == TacType.SHORT) return "short";
    if (dt == TacType.INT) return "int";
    if (dt == TacType.LONG) return "long";
    if (dt == TacType.CHAR) return "char";
    return "int/long";
  }

  private String isRealHazard(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar)) {
      return null;
    }
    TacOperand.TacVar v = (TacOperand.TacVar) operand;
    String label = this.labelOf(v);
    if (label == null) {
      return null;
    }
    if (label.startsWith("param:")) {
      return null;
    }
    return label;
  }

  private boolean isGuardBoundedUnderflow(TacInstruction ins) {
    BinaryOperator op = ins.binop;
    if (op == null) {
      return false;
    }
    if (op == BinaryOperator.SUB) {
      return this.isOperandGuarded(ins.lhs1, BinaryOperator.GT)
          || this.isOperandGuarded(ins.lhs1, BinaryOperator.GE)
          || this.isOperandGuarded(ins.lhs2, BinaryOperator.GT)
          || this.isOperandGuarded(ins.lhs2, BinaryOperator.GE);
    }
    if (op == BinaryOperator.MUL) {
      return this.isBoundedProductUnderflow(ins);
    }
    return false;
  }

  /**
   * Is the multiplication's underflow direction ruled out by the operand's lower bound?
   *
   * <p>The mirror of {@code IntOverflowChecker#isBoundedProduct}: a product underflows when it
   * drops below the type's minimum, so the operand's LOWER bound decides it -- and only if the
   * bound is tight enough. {@code data > 0} rules out the underflow of {@code data * 2}; {@code
   * data > Integer.MIN_VALUE} does not.
   *
   * <p>The multiplier has to be a known constant: with an unknown multiplier there is no number to
   * check the bound against.
   */
  private boolean isBoundedProductUnderflow(TacInstruction ins) {
    boolean lhs1Hazard = this.isRealHazard(ins.lhs1) != null;
    boolean lhs2Hazard = this.isRealHazard(ins.lhs2) != null;
    // Exactly one hazardous side: with two, the product's size is not bounded by either.
    if (lhs1Hazard == lhs2Hazard) return false;
    TacOperand.TacVar hazard =
        lhs1Hazard ? (TacOperand.TacVar) ins.lhs1 : (TacOperand.TacVar) ins.lhs2;
    Long multiplier = IntUnderflowChecker.constRhsValue(ins.lhs1, ins.lhs2, lhs1Hazard, lhs2Hazard);
    if (multiplier == null) return false;
    // A negative multiplier makes the product overflow at the other end, so the operand's
    // lower bound says nothing about it.
    if (multiplier < 0) return false;
    if (multiplier == 0) return true; // x * 0 is 0
    Long lower = this.guards.lowerBoundOf(hazard);
    if (lower == null) return false;
    // hazard >= lower  =>  hazard * multiplier >= lower * multiplier, and that stays above the
    // type's minimum exactly when lower >= min / multiplier. Java's division truncates toward
    // zero, which makes the bound STRICTER than the exact one -- the safe direction.
    return lower >= minOf(hazard.type()) / multiplier;
  }

  /**
   * The smallest value of the given type.
   *
   * <p>An UNKNOWN type gets the widest bound, because an unknown type may be a {@code long}. Byte
   * and short widen to {@code int} in Java's arithmetic.
   */
  private static long minOf(TacType type) {
    if (type == TacType.BYTE || type == TacType.SHORT || type == TacType.INT) {
      return Integer.MIN_VALUE;
    }
    return Long.MIN_VALUE;
  }

  private boolean isOperandGuarded(TacOperand operand, BinaryOperator guardOp) {
    if (!(operand instanceof TacOperand.TacVar)) {
      return false;
    }
    TacOperand.TacVar v = (TacOperand.TacVar) operand;
    return this.guards.isGuardedBy(v, guardOp);
  }

  private boolean isGuardBoundedUnderflowByOperand(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar)) {
      return false;
    }
    return this.isOperandGuarded(operand, BinaryOperator.GT)
        || this.isOperandGuarded(operand, BinaryOperator.GE);
  }

  protected void emitSummaryOps(FunctionSummary.Builder b, TacFunction fn) {
    super.emitSummaryOps(b, fn);
    HashSet<String> emitted = new HashSet<>();
    for (GuardTracker.Guard g : this.guards.allGuardsSeen()) {
      String desc;
      if (g.op() != BinaryOperator.GT && g.op() != BinaryOperator.GE) continue;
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
}
