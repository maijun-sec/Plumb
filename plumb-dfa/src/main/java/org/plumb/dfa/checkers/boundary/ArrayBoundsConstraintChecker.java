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
package org.plumb.dfa.checkers.boundary;

import java.util.LinkedHashMap;
import java.util.Map;
import org.plumb.dfa.engine.AnalysisContext;
import org.plumb.dfa.taint.TaintDomain;
import org.plumb.dfa.taint.TaintRule;
import org.plumb.tac.ir.TacInstruction;
import org.plumb.tac.ir.TacOperand;
import org.plumb.tac.ir.TacType;

/**
 * CWE-129: improper validation of array index (out-of-bounds read/write/alloc).
 *
 * <p>Fires when the index to {@code arr[i]}, {@code arr[i] = ...}, or {@code new T[i]} could be
 * &lt; 0 (no underflow possible for length because Java throws NegativeArraySizeException at
 * allocation time, which is also a CWE-129 hazard).
 *
 * <p><b>And when it reaches past the array's length.</b> The negative side is a question about the
 * INDEX's range, and the range lattice answers it. The other side is a question about the ARRAY: an
 * index of 4 into a four-element array is out of bounds even though it is perfectly non-negative.
 * The length is not in the index's range -- it is a fact about the allocation -- so this rule
 * tracks it: {@code new int[4]} gives the variable it fills a length of 4, a copy carries the
 * length with it, and an index that can reach the length is reported.
 *
 * <p>The length is only known where the allocation is in the same function. An array that arrives
 * as a parameter, or that is read out of a field, has no known length here, and the rule says
 * nothing about it. That is the sound answer rather than a missed finding: the rule cannot claim an
 * index is out of bounds when it does not know how long the array is.
 *
 * <p>The {@link Range} lattice tracks the index's interval; the inherited {@link
 * BoundaryConstraintChecker#sinkPredicate} builds the SMT predicate the {@link
 * org.plumb.dfa.solver.SolverZ3Bridge} evaluates against recorded guards.
 *
 * <p>For NEWARRAY specifically, the {@code mem-alloc.sinks} family (sink-families.yaml) only
 * matches CALL patterns (Lesson 918). fixed this for the strict taint checker; this checker handles
 * NEWARRAY independently via {@link #isBoundarySensitive}.
 */
public final class ArrayBoundsConstraintChecker extends BoundaryConstraintChecker {

  /**
   * The length of every array this function has allocated, by the variable that holds it.
   *
   * <p>An absent entry means "the length is not known here": the array arrived as a parameter, or
   * it was read out of a field, or its size was not a constant. The rule says nothing about such an
   * array -- the length is what turns the upper bound into a fact rather than a guess.
   */
  private final Map<TacOperand.TacVar, Long> arrayLengths = new LinkedHashMap<>();

  public ArrayBoundsConstraintChecker() {
    super(
        new TaintRule(
            "dfa-boundary-array-out-of-bounds",
            "dfa-boundary-array-out-of-bounds",
            "array.sinks",
            "CWE-129",
            "HIGH",
            TaintDomain.NumericTaint.INSTANCE));
  }

  @Override
  protected String hazardKind() {
    return "out-of-bounds";
  }

  @Override
  protected boolean isBoundarySensitive(TacInstruction ins) {
    switch (ins.kind) {
      case ARRAYLOAD, ARRAYSTORE -> {
        // ARRAYLOAD/ARRAYSTORE has the
        // index in lhs2 (per TAC convention).
        if (!(ins.lhs2 instanceof TacOperand.TacVar idx)) return false;
        return isArithType(idx.type());
      }
      case NEWARRAY -> {
        // NEWARRAY has size in lhs1
        // (the array type is in dest's
        // arrayComponent).
        if (!(ins.lhs1 instanceof TacOperand.TacVar size)) return false;
        return isArithType(size.type());
      }
      default -> {
        return false;
      }
    }
  }

  @Override
  protected String sinkPredicate(TacInstruction ins, AnalysisContext ctx) {
    TacOperand.TacVar idx;
    if (ins.kind == TacInstruction.Kind.ARRAYLOAD || ins.kind == TacInstruction.Kind.ARRAYSTORE) {
      if (!(ins.lhs2 instanceof TacOperand.TacVar v)) return null;
      idx = v;
    } else if (ins.kind == TacInstruction.Kind.NEWARRAY) {
      if (!(ins.lhs1 instanceof TacOperand.TacVar v)) return null;
      idx = v;
    } else {
      return null;
    }
    // The bound question is "idx < 0" — for
    // NEWARRAY the only meaningful bound is
    // the lower bound (negative sizes throw).
    // The upper bound (>= array.length) is a
    // question about the ARRAY, not about the
    // index, so it does not fit here: it is
    // asked in checkOwnBound, where the
    // length the allocation gave is known.
    return "(" + idx.name() + " < 0)";
  }

  @Override
  public void initFunction(AnalysisContext ctx, org.plumb.tac.ir.TacFunction fn) {
    super.initFunction(ctx, fn);
    arrayLengths.clear();
  }

  @Override
  protected void checkOwnBound(
      TacInstruction ins, org.plumb.tac.ir.TacFunction fn, AnalysisContext ctx) {
    rememberArrayLength(ins);
    if (ins.kind != TacInstruction.Kind.ARRAYLOAD && ins.kind != TacInstruction.Kind.ARRAYSTORE) {
      return;
    }
    if (!(ins.lhs1 instanceof TacOperand.TacVar array)) {
      return;
    }
    Long length = arrayLengths.get(array);
    if (length == null || length < 0) {
      // The length is not known here, so the upper bound is not a fact to report on.
      return;
    }
    Long index = largestIndex(ins.lhs2);
    if (index == null || index < length) {
      return;
    }
    String subject = ins.lhs2 instanceof TacOperand.TacVar v ? v.name() : "index";
    reportFinding(ins, fn, ctx, "(" + subject + " >= " + length + ")");
  }

  /**
   * Remember how long the array is.
   *
   * <p>The allocation gives the length to the variable it fills, and a copy carries the length with
   * it. A variable that is given something else -- another array, a value that is not an array --
   * loses its length: the old length would be a fact about an array that is no longer there.
   */
  private void rememberArrayLength(TacInstruction ins) {
    if (ins == null) {
      return;
    }
    switch (ins.kind) {
      case NEWARRAY -> {
        if (ins.dest instanceof TacOperand.TacVar array) {
          Long length = allocationLength(ins.lhs1);
          if (length == null) {
            arrayLengths.remove(array);
          } else {
            arrayLengths.put(array, length);
          }
        }
      }
      case MOVE -> {
        if (ins.dest instanceof TacOperand.TacVar dest) {
          Long length = ins.lhs1 instanceof TacOperand.TacVar src ? arrayLengths.get(src) : null;
          if (length == null) {
            arrayLengths.remove(dest);
          } else {
            arrayLengths.put(dest, length);
          }
        }
      }
      case BINOP, UNARYOP, CALL, FIELDLOAD, ARRAYLOAD, ARRAYSTORE -> {
        if (ins.dest instanceof TacOperand.TacVar dest) {
          // The destination holds something else now, and the old length is a fact about
          // an array that is no longer there.
          arrayLengths.remove(dest);
        }
      }
      default -> {
        /* only an allocation and a copy change what a variable holds */
      }
    }
  }

  /**
   * The length of an allocation, when it is a known constant.
   *
   * @param size the allocation's size operand
   * @return the length, or null when the size is not a known constant
   */
  private Long allocationLength(TacOperand size) {
    if (size instanceof TacOperand.Const c) {
      return constantValue(c);
    }
    if (size instanceof TacOperand.TacVar v) {
      Range r = assignedRanges().get(v);
      if (r == null || r.isBottom || r.lo != r.hi || r.lo < 0) {
        return null;
      }
      return r.lo;
    }
    return null;
  }

  /**
   * The largest value the index can hold.
   *
   * <p>The value comes from the JOIN of every value the index was given, and not from the live
   * range. The live range is narrowed in place by the guards, so {@code if (data >= 0)} leaves it
   * at {@code [0, MAX]} -- and a rule that read the largest value of that would say "the index may
   * reach past the end" about the very guard the programmer wrote to keep it in range.
   *
   * <p>The join is not narrowed by the guards, because the guards are not assignments. Its largest
   * value is the one that decides, because the rule asks whether the index MAY be out of bounds:
   * the index may hold any of the values it was given, and the largest of them is the one that
   * reaches past the end. A value the program never gave the index says nothing at all: an unknown
   * index (the bottom of the lattice) is the taint rule's business, and the taint rule is the one
   * that says "this index came from outside".
   *
   * @param operand the index operand
   * @return the largest value the index can hold, or null when it is unknown
   */
  private Long largestIndex(TacOperand operand) {
    if (operand instanceof TacOperand.Const c) {
      return constantValue(c);
    }
    if (operand instanceof TacOperand.TacVar v) {
      Range r = assignedRanges().get(v);
      if (r == null || r.isBottom) {
        return null;
      }
      return r.hi;
    }
    return null;
  }

  private static boolean isArithType(TacType t) {
    if (t == null) return false;
    return switch (t.kind()) {
      case BYTE, SHORT, INT, LONG, UNKNOWN -> true;
      // A floating-point index is a number too. The script languages have no integer type:
      // TypeScript's `number` and JavaScript's numbers are doubles, so an index in those
      // languages is a double -- and a gate that only accepts integer types left the rule
      // switched off for every script language, which is not a safe reading of "the index
      // might be outside the array". A negative index is out of bounds whatever its type is.
      case FLOAT, DOUBLE -> true;
      default -> false;
    };
  }
}
