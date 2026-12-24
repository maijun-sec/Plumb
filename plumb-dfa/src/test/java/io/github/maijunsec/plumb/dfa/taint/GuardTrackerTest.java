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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import org.junit.jupiter.api.Test;

/** Tests for the path-sensitive guard tracker. */
class GuardTrackerTest {

  private static TacOperand.TacVar v(String name) {
    return new TacOperand.TacVar(name, TacType.UNKNOWN, false);
  }

  private static TacInstruction binop(
      String dest, TacOperand lhs1, TacOperand lhs2, BinaryOperator op) {
    return TacInstruction.builder(TacInstruction.Kind.BINOP)
        .dest(v(dest))
        .lhs1(lhs1)
        .lhs2(lhs2)
        .binop(op)
        .build();
  }

  private static TacInstruction branch(TacOperand cond) {
    return TacInstruction.builder(TacInstruction.Kind.BRANCH)
        .lhs1(cond)
        .trueLabel("L1")
        .falseLabel("L2")
        .build();
  }

  private static TacInstruction jump() {
    return TacInstruction.builder(TacInstruction.Kind.JUMP).label("L2").build();
  }

  @Test
  void empty_noActiveGuards() {
    GuardTracker t = new GuardTracker();
    assertThat(t.isGuarded(v("data"))).isFalse();
    assertThat(t.activeGuards()).isEmpty();
  }

  @Test
  void branchOnLiteralLessThan_pushesGuard() {
    GuardTracker t = new GuardTracker();
    // t1 = data < 5
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(5), BinaryOperator.LT));
    // BRANCH t1
    t.track(branch(v("t1")));
    assertThat(t.isGuarded(v("data"))).isTrue();
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isTrue();
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.GT)).isFalse();
  }

  @Test
  void branchOnFieldLoadConst_pushesGuard() {
    GuardTracker t = new GuardTracker();
    // t_t24 = Byte.MAX_VALUE
    TacInstruction fld =
        TacInstruction.builder(TacInstruction.Kind.FIELDLOAD)
            .dest(v("t_t24"))
            .lhs1(v("Byte")) // unresolved class name as TacVar
            .fieldName("MAX_VALUE")
            .build();
    t.track(fld);
    // t_t25 = data < t_t24
    t.track(binop("t_t25", v("data"), v("t_t24"), BinaryOperator.LT));
    // BRANCH t_t25
    t.track(branch(v("t_t25")));
    assertThat(t.isGuarded(v("data"))).isTrue();
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isTrue();
  }

  @Test
  void jumpPopsGuard() {
    GuardTracker t = new GuardTracker();
    // enter guard
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(5), BinaryOperator.LT));
    t.track(branch(v("t1")));
    assertThat(t.isGuarded(v("data"))).isTrue();
    // exit guard
    t.track(jump());
    assertThat(t.isGuarded(v("data"))).isFalse();
  }

  @Test
  void nestedGuards_handledCorrectly() {
    GuardTracker t = new GuardTracker();
    // outer: data < 100
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(100), BinaryOperator.LT));
    t.track(branch(v("t1")));
    // inner: data < 50
    t.track(binop("t2", v("data"), TacOperand.Const.ofInt(50), BinaryOperator.LT));
    t.track(branch(v("t2")));
    assertThat(t.activeGuards()).hasSize(2);
    // exit inner
    t.track(jump());
    assertThat(t.activeGuards()).hasSize(1);
    assertThat(t.isGuarded(v("data"))).isTrue();
    // exit outer
    t.track(jump());
    assertThat(t.isGuarded(v("data"))).isFalse();
  }

  @Test
  void nonZeroGuard_recorded() {
    GuardTracker t = new GuardTracker();
    // t1 = data != 0
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(0), BinaryOperator.NE));
    t.track(branch(v("t1")));
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.NE)).isTrue();
  }

  @Test
  void unsupportedOp_notRecorded() {
    GuardTracker t = new GuardTracker();
    // t1 = data == 5 — EQ not in BOUNDING_OPS
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(5), BinaryOperator.EQ));
    t.track(branch(v("t1")));
    assertThat(t.isGuarded(v("data"))).isFalse();
  }

  @Test
  void clear_resetsState() {
    GuardTracker t = new GuardTracker();
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(5), BinaryOperator.LT));
    t.track(branch(v("t1")));
    assertThat(t.isGuarded(v("data"))).isTrue();
    t.clear();
    assertThat(t.isGuarded(v("data"))).isFalse();
    assertThat(t.activeGuards()).isEmpty();
  }

  /**
   * Short-circuit {@code &&} / {@code ||} between two CONST-anchored guards activates both
   * underlying guards. Example: the CWE-190 / CWE-191 / CWE-369 goodB2G patterns {@code if (data <
   * MAX && data > MIN)} or {@code if (data < 0 || data > MAX)} with both bounds being compile-time
   * constants should activate both GE/GT and LT/LE guards.
   *
   * <p>NOTE: For the CWE-129 goodB2G pattern {@code if (data >= 0 && data < length)}, the {@code
   * data < length} arm is NOT tracked here because GuardTracker's {@code knownConstants} only
   * recognises static-final field loads (e.g. {@code Byte.MAX_VALUE}), not array length. A separate
   * fix is needed for that case (out of scope here).
   */
  @Test
  void land_combinesTwoConstAnchoredGuards() {
    GuardTracker t = new GuardTracker();
    // t1 = data >= 0
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(0), BinaryOperator.GE));
    // t3 = data < 5  (literal RHS)
    t.track(binop("t3", v("data"), TacOperand.Const.ofInt(5), BinaryOperator.LT));
    // t4 = t1 LAND t3
    t.track(binop("t4", v("t1"), v("t3"), BinaryOperator.LAND));
    // BRANCH t4
    t.track(branch(v("t4")));
    // Both underlying guards must be active.
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.GE)).isTrue();
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isTrue();
  }

  @Test
  void lor_combinesTwoConstAnchoredGuards() {
    GuardTracker t = new GuardTracker();
    // t1 = data < 0
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(0), BinaryOperator.LT));
    // t3 = data > 255
    t.track(binop("t3", v("data"), TacOperand.Const.ofInt(255), BinaryOperator.GT));
    // t4 = t1 LOR t3
    t.track(binop("t4", v("t1"), v("t3"), BinaryOperator.LOR));
    // BRANCH t4
    t.track(branch(v("t4")));
    // A disjunction proves only what BOTH arms prove. `data < 0 || data > 255` says data is
    // outside [0, 255]; it does not say `data < 0`, and it does not say `data > 255`. Pushing
    // either guard would suppress a real finding.
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isFalse();
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.GT)).isFalse();
  }

  @Test
  void lor_keepsAGuardBothArmsEstablish() {
    GuardTracker t = new GuardTracker();
    // t1 = data >= 0
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(0), BinaryOperator.GE));
    // t3 = data >= 0   (the same bound, from the other arm)
    t.track(binop("t3", v("data"), TacOperand.Const.ofInt(0), BinaryOperator.GE));
    // t4 = t1 LOR t3
    t.track(binop("t4", v("t1"), v("t3"), BinaryOperator.LOR));
    t.track(branch(v("t4")));
    // Both arms prove `data >= 0`, so the disjunction proves it too.
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.GE)).isTrue();
  }

  /**
   * A conjunction proves every guard that either arm proves. `data >= 0 && somethingElse` still
   * proves `data >= 0`, so the other arm not carrying a guard must not lose it.
   */
  @Test
  void land_withNonTrackedOperand_keepsTheTrackedArmsGuard() {
    GuardTracker t = new GuardTracker();
    // t1 = data >= 0
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(0), BinaryOperator.GE));
    // t3 = someOtherCondition (no BINOP recorded)
    // t4 = t1 LAND t3 — t3 has no entry, but t1's guard still holds
    t.track(binop("t4", v("t1"), v("t3"), BinaryOperator.LAND));
    t.track(branch(v("t4")));
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.GE)).isTrue();
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isFalse();
  }

  /**
   * An array's length is a bound, but not a <i>numeric</i> one. `data < array.length` says nothing
   * about `Integer.MAX_VALUE`, so it must not answer a numeric query -- an earlier attempt that
   * modelled the length as a constant cost 555 true positives in the merged-program analysis.
   */
  @Test
  void arrayLength_trackedAsBound() {
    GuardTracker t = new GuardTracker();
    // t_t2 = array.length  (FIELDLOAD)
    TacInstruction fld =
        TacInstruction.builder(TacInstruction.Kind.FIELDLOAD)
            .dest(v("t_t2"))
            .lhs1(v("array"))
            .fieldName("length")
            .build();
    t.track(fld);
    // t1 = data >= 0
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(0), BinaryOperator.GE));
    // t3 = data < t_t2  (length var)
    t.track(binop("t3", v("data"), v("t_t2"), BinaryOperator.LT));
    // t4 = t1 LAND t3
    t.track(binop("t4", v("t1"), v("t3"), BinaryOperator.LAND));
    t.track(branch(v("t4")));
    // The lower bound is numeric, so it answers the numeric query.
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.GE)).isTrue();
    // The upper bound is against an array's length, so it does NOT answer a numeric query.
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isFalse();
    // It does answer the index question, for the array it was measured against.
    assertThat(t.isIndexProvenInRange(v("data"), v("array"))).isTrue();
    assertThat(t.isIndexProvenInRange(v("data"), v("other"))).isFalse();
  }

  @Test
  void arrayLength_alone_notEnough() {
    GuardTracker t = new GuardTracker();
    // t_t2 = array.length
    TacInstruction fld =
        TacInstruction.builder(TacInstruction.Kind.FIELDLOAD)
            .dest(v("t_t2"))
            .lhs1(v("array"))
            .fieldName("length")
            .build();
    t.track(fld);
    // t1 = data < t_t2  (no GE guard, the bad() pattern)
    t.track(binop("t1", v("data"), v("t_t2"), BinaryOperator.LT));
    t.track(branch(v("t1")));
    // The upper bound alone does not prove the index is in range: data could be negative.
    assertThat(t.hasLowerBound(v("data"))).isFalse();
    assertThat(t.isIndexProvenInRange(v("data"), v("array"))).isFalse();
  }

  /**
   * Frame-marker pairing. When a LAND/LOR BRANCH pushes multiple guards, the JUMP at the end of the
   * if-true block must pop ALL of them. Without this, the leftover guards leak into the outer scope
   * and incorrectly suppress a sibling (no-GE) branch. The CWE-129 _12 / _14 / _15 / _16 Juliet
   * files (with two `if(IO.staticReturnsTrueOrFalse())` arms, one with `data < length` and one with
   * `data >= 0 && data < length`) were over-suppressed by the leftover GE guard from the LAND
   * branch.
   */
  @Test
  void landBranch_jumpPopsAllGuards() {
    GuardTracker t = new GuardTracker();
    // t1 = data >= 0
    t.track(binop("t1", v("data"), TacOperand.Const.ofInt(0), BinaryOperator.GE));
    // t2 = data < 5  (literal)
    t.track(binop("t2", v("data"), TacOperand.Const.ofInt(5), BinaryOperator.LT));
    // t3 = t1 LAND t2
    t.track(binop("t3", v("t1"), v("t2"), BinaryOperator.LAND));
    t.track(branch(v("t3")));
    // Both guards active.
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.GE)).isTrue();
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isTrue();
    // JUMP at the end of the if-true block.
    // With frame markers, BOTH guards pop
    // (not just 1).
    t.track(jump());
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.GE)).isFalse();
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isFalse();
  }

  /**
   * The result of "constant op constant" can serve as a guard's bound.
   *
   * <p>The translator folds {@code Integer.MAX_VALUE} into a literal, so {@code Integer.MAX_VALUE /
   * 2} reaches the IR as two literals divided. The right-hand bound of the comparison is then a
   * temporary variable -- neither a literal nor a FIELDLOAD-loaded symbolic constant =&gt; the
   * guard <b>cannot recognise it</b> =&gt; the comparison carries no bound at all.
   *
   * <p>That is the most common fix shape in Juliet's CWE190 / CWE191 families ({@code if (data <
   * (Integer.MAX_VALUE/2))}); the guard cannot recognise it =&gt; the multiplication that follows
   * is reported as an overflow.
   */
  @Test
  void aConstantFoldedBoundIsRecognised() {
    GuardTracker t = new GuardTracker();
    // t0 = Integer.MAX_VALUE / 2  (two literals, folded)
    t.track(
        binop(
            "t0",
            TacOperand.Const.ofInt(Integer.MAX_VALUE),
            TacOperand.Const.ofInt(2),
            BinaryOperator.DIV));
    // t1 = data < t0
    t.track(binop("t1", v("data"), v("t0"), BinaryOperator.LT));
    t.track(branch(v("t1")));
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isTrue();
  }

  /**
   * A folded bound is a <b>number</b>, not a symbolic name -- the arithmetic contradiction check
   * and the solver both need a number.
   *
   * <p>A symbolic name ({@code "Integer.MAX_VALUE"}) does not survive {@code
   * GuardPredicateTranslator}'s literal normalisation: it reads the name as an unconstrained free
   * variable, so the question it asks is a different one.
   */
  @Test
  void aConstantFoldedBoundCarriesItsNumber() {
    GuardTracker t = new GuardTracker();
    t.track(
        binop(
            "t0",
            TacOperand.Const.ofInt(Integer.MAX_VALUE),
            TacOperand.Const.ofInt(2),
            BinaryOperator.DIV));
    t.track(binop("t1", v("data"), v("t0"), BinaryOperator.LT));
    t.track(branch(v("t1")));
    assertThat(t.activeGuards()).hasSize(1);
    assertThat(t.activeGuards().get(0).literalDescription()).isEqualTo("1073741823");
  }

  /**
   * A folded constant follows the binding.
   *
   * <p>After {@code int limit = Integer.MAX_VALUE / 2;} the {@code data < limit} comparison uses
   * the same bound.
   */
  @Test
  void aConstantFoldedBoundFollowsTheBinding() {
    GuardTracker t = new GuardTracker();
    t.track(
        binop(
            "t0",
            TacOperand.Const.ofInt(Integer.MAX_VALUE),
            TacOperand.Const.ofInt(2),
            BinaryOperator.DIV));
    // limit = t0
    t.track(
        TacInstruction.builder(TacInstruction.Kind.MOVE).dest(v("limit")).lhs1(v("t0")).build());
    // t1 = data < limit
    t.track(binop("t1", v("data"), v("limit"), BinaryOperator.LT));
    t.track(branch(v("t1")));
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isTrue();
  }

  /**
   * A folded constant that would be wrong is <b>not</b> folded.
   *
   * <p>{@code Integer.MAX_VALUE * 2} overflows in int arithmetic, so the expression does NOT have
   * the value we would compute; recording a wrong bound is worse than recording none -- it silences
   * a real finding.
   */
  @Test
  void aConstantFoldThatOverflowsIsNotFolded() {
    GuardTracker t = new GuardTracker();
    // t0 = Integer.MAX_VALUE * 2  (overflows)
    t.track(
        binop(
            "t0",
            TacOperand.Const.ofInt(Integer.MAX_VALUE),
            TacOperand.Const.ofInt(2),
            BinaryOperator.MUL));
    // t1 = data < t0
    t.track(binop("t1", v("data"), v("t0"), BinaryOperator.LT));
    t.track(branch(v("t1")));
    assertThat(t.isGuardedBy(v("data"), BinaryOperator.LT)).isFalse();
  }
}
