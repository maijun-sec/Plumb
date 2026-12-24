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

public final class IntOverflowChecker extends TaintedCheckerBase {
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

  public IntOverflowChecker() {
    super(
        new TaintRule(
            "dfa-taint-integer-overflow",
            "plumb.numeric.overflow-hazard",
            "numeric.binop-arith.sinks",
            "CWE-190",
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
    TacOperand.TacVar l2;
    TacOperand.TacVar l1;
    TacOperand tacOperand;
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
    if (ins.kind == TacInstruction.Kind.UNARYOP) {
      // PRE_INC / POST_INC can overflow the operand
      // just like ADD with literal 1. The Juliet CWE-190
      // postinc / preinc variants use `data++` / `++data`
      // patterns; without UNARYOP handling they silently
      // miss every pre/post-inc overflow.
      //
      // PRE_DEC / POST_DEC are now IntUnderflowChecker's
      // territory. Previously both checkers fired on the
      // same instruction, but IntOverflowChecker tagged
      // the finding CWE-191 while its rule_id was
      // plumb.numeric.integer-overflow (rule-level CWE =
      // ['190']); the eval pipeline's CWE alignment then
      // marked the finding as cwe-mismatch. Splitting the
      // pre/post-dec semantics into IntUnderflowChecker
      // gives every UNOP finding exactly one owner.
      UnaryOperator uop = ins.unop;
      if (uop == UnaryOperator.PRE_INC || uop == UnaryOperator.POST_INC) {
        if (ins.dest instanceof TacOperand.TacVar destVar
            && ins.lhs1 instanceof TacOperand.TacVar operand
            && this.taintedVars.containsKey(operand)) {
          TacType dt = destVar.type();
          if (NumericTypeModel.isArithmeticHazardType(
              dt, fn == null ? null : fn.sourceLanguage())) {
            if (this.guards.isGuardedBy(operand, BinaryOperator.LT)
                || this.guards.isGuardedBy(operand, BinaryOperator.LE)
                || this.guards.isGuardedBy(operand, BinaryOperator.GT)
                || this.guards.isGuardedBy(operand, BinaryOperator.GE)) {
              // Operand is bounded; skip.
            } else {
              String label = "arith:" + uop.name();
              this.taintedVars.put(destVar, factFor(destVar, label));
              String unopFlow = "overflow-hazard: " + this.labelOf(operand);
              // same UNKNOWN-fallback as the
              // BINOP branch — if dest is UNKNOWN,
              // use the operand's type.
              TacType unopType = (dt == TacType.UNKNOWN && operand != null) ? operand.type() : dt;
              FlowStep unopStep =
                  new FlowStep(
                      "violation",
                      "",
                      ins.line,
                      ins.column,
                      fn == null ? "" : (fn.signature() == null ? "" : fn.signature()),
                      unopFlow);
              ctx.reporter()
                  .report(
                      Finding.dfa(
                          this.rule.ruleId(),
                          this.rule.ruleId(),
                          "Integer overflow risk: "
                              + uop.name()
                              + " on "
                              + typeName(unopType)
                              + " at "
                              + ins,
                          this.rule.severity(),
                          "CWE-190",
                          "",
                          ins.line,
                          ins.column,
                          unopFlow,
                          java.util.Collections.singletonList(unopStep)));
            }
          }
        }
      }
      return;
    }
    if (ins.kind != TacInstruction.Kind.BINOP) {
      return;
    }
    BinaryOperator op = ins.binop;
    // IntOverflowChecker now owns ADD and MUL only.
    // SUB underflow is IntUnderflowChecker's territory
    // (it tags CWE-191 on every SUB finding, which keeps
    // the rule_id ↔ finding-CWE invariant for the eval
    // pipeline's CWE-alignment check). Pre- both
    // checkers fired on SUB but IntOverflowChecker tagged
    // CWE-191 while rule_id was plumb.numeric.integer-overflow
    // (rule-level CWE = ['190']) — every such finding was
    // marked cwe-mismatch by eval and dropped.
    if (op != BinaryOperator.ADD && op != BinaryOperator.MUL) {
      return;
    }
    if (ins.dest == null || !((tacOperand = ins.dest) instanceof TacOperand.TacVar)) {
      return;
    }
    TacOperand.TacVar destVar = (TacOperand.TacVar) tacOperand;
    TacType dt = destVar.type();
    // The type gate. A script language's `double` is the front end's ONLY numeric type, so it
    // stands for "a number the front end could not narrow further" rather than for "a
    // floating-point value" -- and skipping it skipped every number in the language.
    if (!NumericTypeModel.isArithmeticHazardType(dt, fn == null ? null : fn.sourceLanguage())) {
      return;
    }
    TacOperand tacOperand2 = ins.lhs1;
    boolean lhs1Hazard =
        tacOperand2 instanceof TacOperand.TacVar
            && this.taintedVars.containsKey(l1 = (TacOperand.TacVar) tacOperand2);
    TacOperand tacOperand3 = ins.lhs2;
    boolean lhs2Hazard =
        tacOperand3 instanceof TacOperand.TacVar
            && this.taintedVars.containsKey(l2 = (TacOperand.TacVar) tacOperand3);
    // The arithmetic result carries the hazard ONLY when the arithmetic carries taint in.
    //
    // It used to be marked unconditionally, and that was a lie: a clean addition is not an
    // untrusted value. The mark was not harmless, because the location-keyed taint store is
    // shared, so the mark of a CLEAN concatenation was read by the OTHER rules as taint on the
    // value -- a value the program had already sanitised came back as untrusted, and the rule
    // that read it reported a defect that was not there.
    //
    // The rule itself never needed the mark on a clean operation: the finding is emitted only
    // under the hazard test below, so putting the mark inside it changes nothing about what this
    // rule reports.
    if (lhs1Hazard || lhs2Hazard) {
      this.taintedVars.put(destVar, factFor(destVar, "arith:" + String.valueOf(op)));
      if (this.strings.lastWasConcat()) {
        return;
      }
      if (this.isGuardBoundedOverflow(ins)) {
        return;
      }
      // Direction split. When one operand is a
      // literal int/long constant, the math can only go
      // one direction (overflow or underflow, not both).
      // For example `byte - 1` only underflows (lhs hits
      // MIN, no overflow possible because -1 doesn't
      // push lhs above MAX). Pre- both checkers fired
      // on every ADD/MUL/SUB, then eval's CWE-alignment
      // skipped the wrong-direction one. lets each
      // checker ONLY emit when its direction is
      // mathematically possible. The two-taint-operand
      // case (no const rhs) still fires both directions
      // (conservative).
      //
      // Note: this assumes the LHS is signed (which is
      // true for byte/short/int/long). Char is unsigned
      // but the translator only assigns char to
      // unsigned arithmetic contexts, so the cwe-190
      // boundary number for char would be different;
      // for now we treat it the same as signed and
      // accept the small precision drift.
      Long constRhs = IntOverflowChecker.constRhsValue(ins.lhs1, ins.lhs2, lhs1Hazard, lhs2Hazard);
      if (constRhs != null) {
        int possible = IntOverflowChecker.possibleDirections(op, constRhs);
        if ((possible & 1) == 0) {
          // overflow direction not possible for this
          // op const rhs. Skip IntOverflowChecker's
          // emit; IntUnderflowChecker (if direction
          // bit 2 is set) will fire instead.
          return;
        }
      }
      // Emit a single "violation" FlowStep at the
      // binary-op itself. — message includes the
      // actual Java type (byte / short / int / long)
      // so the human reader sees what's at risk, not
      // just "int/long" as the legacy message claimed.
      //
      // when the dest's type is UNKNOWN (e.g. the
      // translator inferred `<unknown>` for the result
      // because the source operand's type didn't
      // propagate through the BINOP), fall back to the
      // hazardous operand's type. The lhs1/lhs2 type is
      // usually the same as the dest (Java widens
      // byte/short to int for BINOP, so the dest is
      // typically int even when the source is byte).
      // We still want to surface that the underlying
      // variable is byte / short / etc.
      String binopFlow =
          "overflow-hazard: " + (lhs1Hazard ? this.labelOf(ins.lhs1) : this.labelOf(ins.lhs2));
      TacType sourceType =
          (lhs1Hazard && ins.lhs1 instanceof TacOperand.TacVar)
              ? ((TacOperand.TacVar) ins.lhs1).type()
              : dt;
      if (dt == TacType.UNKNOWN && sourceType != TacType.UNKNOWN) {
        dt = sourceType;
      }
      FlowStep binopStep =
          new FlowStep(
              "violation",
              "",
              ins.line,
              ins.column,
              fn == null ? "" : (fn.signature() == null ? "" : fn.signature()),
              binopFlow);
      ctx.reporter()
          .report(
              Finding.dfa(
                  this.rule.ruleId(),
                  this.rule.ruleId(),
                  "Integer overflow risk: "
                      + String.valueOf(op)
                      + " on "
                      + typeName(dt)
                      + " at "
                      + String.valueOf(ins),
                  this.rule.severity(),
                  "CWE-190",
                  "",
                  ins.line,
                  ins.column,
                  binopFlow,
                  java.util.Collections.singletonList(binopStep)));
    }
  }

  /**
   * Extract the literal constant on the non-hazard side of the BINOP. Returns null if the
   * non-hazard side is a taint var (no const rhs to inspect) or if the const is not int/long
   * (float/double/char etc., which the existing type filter already excludes -- defensive).
   */
  private static Long constRhsValue(
      TacOperand lhs1, TacOperand lhs2, boolean lhs1Hazard, boolean lhs2Hazard) {
    // Hazard is the taint var; the other side is the const.
    TacOperand otherSide = null;
    if (lhs1Hazard && !lhs2Hazard) otherSide = lhs2;
    else if (lhs2Hazard && !lhs1Hazard) otherSide = lhs1;
    else return null; // both or neither taint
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
   * Direction bitmask for `taint op const` on a signed integer type. Bit 1 (value 1) = overflow
   * possible; bit 2 (value 2) = underflow possible. Returns 0 when no risk, 1 when only overflow, 2
   * when only underflow, 3 when both.
   *
   * <p>For signed types the math is direction-asymmetric:
   *
   * <ul>
   *   <li>ADD rhs > 0: only overflow (lhs + positive can't underflow because adding positive never
   *       crosses the negative boundary -- at worst it crosses the positive boundary)
   *   <li>ADD rhs < 0: only underflow (adding negative crosses the negative boundary, not positive)
   *   <li>SUB rhs > 0: only underflow (subtracting positive pushes lhs down, can cross MIN)
   *   <li>SUB rhs < 0: only overflow (subtracting negative = adding positive)
   *   <li>MUL rhs == 0 / ±1: no risk (result is exact)
   *   <li>MUL |rhs| ≥ 2: both possible in principle (signed mul by 64 of a byte-typed taint CAN
   *       wrap to MIN). But the underflow direction is only reachable when the taint's value is
   *       non-trivially large; the overflow direction is the primary one. We fire both for safety
   *       but the static eval will keep only the matching CWE.
   * </ul>
   */
  static int possibleDirections(BinaryOperator op, long rhs) {
    if (op == BinaryOperator.ADD) {
      if (rhs > 0) return 1; // overflow only
      if (rhs < 0) return 2; // underflow only
      return 0; // rhs == 0: no risk
    }
    if (op == BinaryOperator.SUB) {
      if (rhs > 0) return 2; // underflow only
      if (rhs < 0) return 1; // overflow only (sub neg = add pos)
      return 0;
    }
    if (op == BinaryOperator.MUL) {
      if (rhs == 0 || rhs == 1 || rhs == -1) return 0;
      // Signed mul: overflow when |result| > MAX;
      // underflow when result wraps to < MIN (only
      // possible when |rhs| >= 2 and the taint's |val|
      // is large enough to make |result| > 2 * MAX
      // *before* the wrap, which is rare). For
      // simplicity we say "both possible" and let
      // eval filter on CWE alignment. Static analysis
      // can't know the taint's actual |val|.
      return 3; // both
    }
    return 3; // unknown op: conservative
  }

  /**
   * Human-readable Java type name for the numeric overflow message. TacType enum values include
   * {@code BYTE}, {@code SHORT}, {@code INT}, {@code LONG} but also {@code UNKNOWN} (when the
   * translator loses the source-level type) and {@code FLOAT}/{@code DOUBLE} (which this checker
   * filters out, but defensive). Signed types ({@code byte}/{@code short}/{@code int}/{@code long})
   * are the common case; for unknown types we fall back to "int/long" so the message is at least
   * directionally correct.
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

  private boolean isGuardBoundedOverflow(TacInstruction ins) {
    BinaryOperator op = ins.binop;
    if (op == null) {
      return false;
    }
    if (op == BinaryOperator.ADD) {
      return this.isOperandGuarded(ins.lhs1, BinaryOperator.LT)
          || this.isOperandGuarded(ins.lhs1, BinaryOperator.LE)
          || this.isOperandGuarded(ins.lhs2, BinaryOperator.LT)
          || this.isOperandGuarded(ins.lhs2, BinaryOperator.LE);
    }
    if (op == BinaryOperator.SUB) {
      return this.isOperandGuarded(ins.lhs1, BinaryOperator.GT)
          || this.isOperandGuarded(ins.lhs1, BinaryOperator.GE)
          || this.isOperandGuarded(ins.lhs2, BinaryOperator.GT)
          || this.isOperandGuarded(ins.lhs2, BinaryOperator.GE);
    }
    if (op == BinaryOperator.MUL) {
      return this.isBoundedProduct(ins);
    }
    return false;
  }

  /**
   * Is the multiplication's overflow direction ruled out by the operand's upper bound?
   *
   * <p>A product overflows when it exceeds the type's maximum, so the operand's upper bound decides
   * it -- but only if the bound is <b>tight enough</b>. {@code data < Integer.MAX_VALUE} does
   * <b>not</b> stop {@code data * 2} from overflowing (data may be MAX-1), while {@code data <
   * (Integer.MAX_VALUE / 2)} does. One of them is a real fix and the other is not, and only the
   * bound's <b>value</b> tells them apart -- which is why this reads {@link
   * GuardTracker#upperBoundOf} rather than asking whether a bound exists.
   *
   * <p>The multiplier has to be a known constant: with an unknown multiplier there is no number to
   * check the bound against, and guessing would suppress a finding that is real.
   *
   * <p>This is the one place where the bound's strictness matters, so it is resolved here: {@code
   * data < K} means {@code data <= K - 1}.
   */
  private boolean isBoundedProduct(TacInstruction ins) {
    boolean lhs1Hazard =
        ins.lhs1 instanceof TacOperand.TacVar v1 && this.taintedVars.containsKey(v1);
    boolean lhs2Hazard =
        ins.lhs2 instanceof TacOperand.TacVar v2 && this.taintedVars.containsKey(v2);
    // Exactly one hazardous side: with two, the product's size is not bounded by either.
    if (lhs1Hazard == lhs2Hazard) return false;
    TacOperand.TacVar hazard =
        lhs1Hazard ? (TacOperand.TacVar) ins.lhs1 : (TacOperand.TacVar) ins.lhs2;
    Long multiplier = IntOverflowChecker.constRhsValue(ins.lhs1, ins.lhs2, lhs1Hazard, lhs2Hazard);
    if (multiplier == null) return false;
    // A negative multiplier makes the product overflow at the OTHER end, so the operand's
    // upper bound says nothing about it.
    if (multiplier < 0) return false;
    if (multiplier == 0) return true; // x * 0 is 0
    Long upper = this.guards.upperBoundOf(hazard);
    if (upper == null) return false;
    // hazard <= upper  =>  hazard * multiplier <= upper * multiplier, and that fits in the
    // type exactly when upper <= max / multiplier. The division avoids overflowing the
    // multiplication itself.
    return upper <= maxOf(hazard.type()) / multiplier;
  }

  /**
   * The largest value of the given type.
   *
   * <p>An UNKNOWN type gets the widest bound, because an unknown type may be a {@code long} and a
   * {@code long} does not overflow where an {@code int} would. Byte and short widen to {@code int}
   * in Java's arithmetic, so they get the {@code int} bound.
   */
  private static long maxOf(TacType type) {
    if (type == TacType.BYTE || type == TacType.SHORT || type == TacType.INT) {
      return Integer.MAX_VALUE;
    }
    // A script language's number is a double, and the largest integer a double holds EXACTLY is
    // 2^53. Treating it as a long would let the rule call a product of two bounded script numbers
    // safe when it is not: the product would leave the range the double represents exactly.
    if (type == TacType.DOUBLE) {
      return 1L << 53;
    }
    return Long.MAX_VALUE;
  }

  private boolean isOperandGuarded(TacOperand operand, BinaryOperator guardOp) {
    if (!(operand instanceof TacOperand.TacVar)) {
      return false;
    }
    TacOperand.TacVar v = (TacOperand.TacVar) operand;
    return this.guards.isGuardedBy(v, guardOp);
  }

  protected void emitSummaryOps(FunctionSummary.Builder b, TacFunction fn) {
    super.emitSummaryOps(b, fn);
    HashSet<String> emitted = new HashSet<>();
    for (GuardTracker.Guard g : this.guards.allGuardsSeen()) {
      String desc =
          g.boundedVar().name() + " " + String.valueOf(g.op()) + " " + g.literalDescription();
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
