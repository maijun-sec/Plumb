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
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.HashSet;
import java.util.Set;

/**
 * NumericTruncation checker (CWE-197).
 *
 * <p>Casts a tainted int / long / double into a narrower type (byte / short / char) silently
 * truncates high bits, producing an attacker-controllable value. The fix is to validate the range
 * first (e.g. {@code if (data >= Byte.MIN_VALUE && data <= Byte.MAX_VALUE) ...}).
 *
 * <p>Built on the unified {@link TaintedCheckerBase} taint machinery: a var is tainted when it
 * flows from an input-source call (e.g. {@code readLine}, {@code parseInt}) via MOVE / BINOP /
 * CALL. When a {@code CAST} UNARYOP has a tainted source AND narrows the type, fire.
 *
 * <p>A variable that a comparison has already bounded is suppressed, because an {@code if (v >= LO
 * && v <= HI)} range check in front of the cast is the fix the CWE asks for (the Juliet goodB2G
 * pattern). The suppression is by NAME and does not look at the bounds the comparison used, so it
 * also silences a truncation whose value was checked against something else.
 */
public final class NumericTruncationChecker extends TaintedCheckerBase {

  public NumericTruncationChecker() {
    super(
        new TaintRule(
            "dfa-taint-numeric-truncation",
            BuiltinFactKinds.UNTRUSTED_SOURCE,
            "numeric.cast.sinks",
            "CWE-197",
            "MEDIUM",
            TaintDomain.NumericTaint.INSTANCE));
  }

  /** Per-function: vars validated by a range-check of any kind. */
  private final Set<String> validatedVars = new HashSet<>();

  /** Per-function: dedup keys to avoid double-firing. */
  private final Set<String> reported = new HashSet<>();

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    super.initFunction(ctx, fn);
    validatedVars.clear();
    reported.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    // 1. Track range-checks for the suppression set.
    //    A pattern like `if (v >= -128 && v <= 127)` (and
    //    its IR form: BRANCH on `v >= -128` followed by
    //    BRANCH on `v <= 127`) marks `v` as validated.
    if (ins.kind == TacInstruction.Kind.BINOP
        && isRangeBound(ins.binop)
        && ins.lhs1 instanceof TacOperand.TacVar v) {
      validatedVars.add(v.name());
      super.checkInstruction(ins, fn, ctx);
      return;
    }
    if (ins.kind != TacInstruction.Kind.UNARYOP) {
      super.checkInstruction(ins, fn, ctx);
      return;
    }
    if (ins.unop != UnaryOperator.CAST) {
      super.checkInstruction(ins, fn, ctx);
      return;
    }
    if (ins.castType == null
        || ins.dest == null
        || !(ins.dest instanceof TacOperand.TacVar)
        || ins.lhs1 == null
        || !(ins.lhs1 instanceof TacOperand.TacVar src)) {
      super.checkInstruction(ins, fn, ctx);
      return;
    }
    if (!taintedVars.containsKey(src)) {
      super.checkInstruction(ins, fn, ctx);
      return;
    }
    if (validatedVars.contains(src.name())) {
      super.checkInstruction(ins, fn, ctx);
      return;
    }
    if (!isNarrowing(src.type(), ins.castType)) {
      super.checkInstruction(ins, fn, ctx);
      return;
    }
    String key = "cwe197|" + ins.line + "|" + ins.castType;
    if (!reported.add(key)) {
      super.checkInstruction(ins, fn, ctx);
      return;
    }
    // The base class still has to see this instruction. A CAST is a MOVE for
    // the taint state, so the cast's own destination carries the taint on --
    // and a later narrowing cast of that destination is a second truncation.
    super.checkInstruction(ins, fn, ctx);
    emit(ins, fn, ctx, src);
  }

  private static boolean isRangeBound(BinaryOperator op) {
    return op == BinaryOperator.GE
        || op == BinaryOperator.LE
        || op == BinaryOperator.GT
        || op == BinaryOperator.LT
        || op == BinaryOperator.EQ
        || op == BinaryOperator.NE;
  }

  /**
   * Return true if {@code from -> to} is a narrowing cast (wider source type → narrower target
   * type).
   */
  private static boolean isNarrowing(TacType from, TacType to) {
    if (from == null || to == null) return false;
    int fromBits = bitWidth(from);
    int toBits = bitWidth(to);
    return toBits < fromBits;
  }

  private static int bitWidth(TacType t) {
    if (t == null) return 0;
    return switch (t.kind()) {
      case LONG -> 64;
      case INT, BOOLEAN -> 32;
      case CHAR -> 16;
      case SHORT -> 16;
      case BYTE -> 8;
      case FLOAT -> 32;
      case DOUBLE -> 64;
      default -> 0;
    };
  }

  private void emit(
      TacInstruction ins, TacFunction fn, AnalysisContext ctx, TacOperand.TacVar src) {
    Finding f =
        Finding.violation(
            "NumericTruncation",
            "dfa-taint-numeric-truncation",
            "Narrow cast of tainted value '"
                + src.name()
                + "' from "
                + src.type()
                + " to "
                + ins.castType
                + " may silently truncate attacker-controllable bits (CWE-197). "
                + "Validate the range first.",
            RuleDef.Severity.MEDIUM,
            "CWE-197",
            ins.line,
            ins.column,
            fn.signature(),
            "numeric-truncation: " + src.name());
    ctx.reporter().report(f);
  }
}
