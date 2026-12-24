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

import io.github.maijunsec.plumb.dfa.checkers.taint.NullDerefFromReturnDfaChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The null-dereference rule must not report a value the program has already proved present.
 *
 * <h2>The shape</h2>
 *
 * <p>The script languages check for absence with a truthiness test, not with a comparison:
 *
 * <pre>
 *   const plan = planQuotas.get(key);
 *   if (!plan) { throw new NotFoundException(...); }
 *   const { quota } = plan;          // &lt;- the value is present here
 * </pre>
 *
 * <p>The side car lowers {@code !plan} to a unary negation and a branch on its result, so there is
 * no {@code == null} for the guard tracker to read. Every such program was reported as a null
 * dereference.
 *
 * <h2>Why the cases are shaped the way they are</h2>
 *
 * <p>A guard that proves presence is only worth having if it proves it where it is true. The cases
 * below pin the boundary:
 *
 * <ul>
 *   <li>the true block RETURNS: the false edge is the only way into the code after the check, so
 *       the value is present there;
 *   <li>the true block falls through: the code after the check is reachable from the true edge too,
 *       and on that edge the value may still be absent -- so the report must stay;
 *   <li>the value is written again between the check and the use: the guard proved the value that
 *       was there, not the one that is;
 *   <li>and the control: with no check at all, the report must be there.
 * </ul>
 */
@DisplayName("Null dereference: a truthiness guard proves the value present")
class TruthinessGuardTest {

  private static final String RULE = "dfa-taint-null-deref-from-return";

  // ── the guard holds ────────────────────────────────────────────────────

  @Test
  @DisplayName("a `!x` guard whose block returns silences the dereference")
  void aTruthinessGuardWhoseBlockReturnsSilencesTheDereference() {
    List<Finding> found = scan(guardedShape());
    assertThat(found).as("the value is present on the only path that reaches the use").isEmpty();
  }

  // ── the controls ───────────────────────────────────────────────────────

  @Test
  @DisplayName("without a guard the dereference is still reported")
  void withoutAGuardTheDereferenceIsStillReported() {
    List<Finding> found = scan(unguardedShape());
    assertThat(found).as("an unguarded call result may be absent").hasSize(1);
    assertThat(found.get(0).message()).as("the report names the receiver").contains("plan");
  }

  @Test
  @DisplayName("a `!x` guard whose block falls through does not silence it")
  void aTruthinessGuardWhoseBlockFallsThroughDoesNotSilenceIt() {
    List<Finding> found = scan(fallingThroughShape());
    assertThat(found)
        .as("the true edge reaches the use too, and there the value may still be absent")
        .hasSize(1);
  }

  @Test
  @DisplayName("a value written again after the guard is not covered by it")
  void aValueWrittenAgainAfterTheGuardIsNotCoveredByIt() {
    List<Finding> found = scan(reboundShape());
    assertThat(found)
        .as("the guard proved the value that was there, not the one that is")
        .hasSize(1);
  }

  // ── the hand-written TAC ───────────────────────────────────────────────

  /** The value the guard tests. */
  private static final TacOperand.TacVar PLAN = var("plan");

  /** The temp holding the call result. */
  private static final TacOperand.TacVar RESULT = var("t_t1");

  /** The temp holding the negation. */
  private static final TacOperand.TacVar NEGATED = var("t_t2");

  /** The temp holding the loaded slot. */
  private static final TacOperand.TacVar LOADED = var("t_t3");

  /**
   * The guarded shape: the call result is copied into a variable, a truthiness test on it ends in a
   * return, and the variable is read afterwards.
   */
  private static List<TacInstruction> guardedShape() {
    return List.of(
        call(RESULT),
        move(PLAN, RESULT),
        not(NEGATED, PLAN),
        branch(NEGATED),
        label("L_THEN"),
        returnInstruction(),
        jump("L_END"),
        label("L_ELSE"),
        label("L_END"),
        arrayLoad(LOADED, PLAN));
  }

  /** The same program without the check. */
  private static List<TacInstruction> unguardedShape() {
    return List.of(call(RESULT), move(PLAN, RESULT), arrayLoad(LOADED, PLAN));
  }

  /**
   * The same program with a true block that falls through into the code after the check, so both
   * edges reach the use.
   */
  private static List<TacInstruction> fallingThroughShape() {
    return List.of(
        call(RESULT),
        move(PLAN, RESULT),
        not(NEGATED, PLAN),
        branch(NEGATED),
        label("L_THEN"),
        move(PLAN, var("t_t9")),
        label("L_ELSE"),
        label("L_END"),
        arrayLoad(LOADED, PLAN));
  }

  /** The same program with a second binding of the variable between the check and the use. */
  private static List<TacInstruction> reboundShape() {
    return List.of(
        call(RESULT),
        move(PLAN, RESULT),
        not(NEGATED, PLAN),
        branch(NEGATED),
        label("L_THEN"),
        returnInstruction(),
        jump("L_END"),
        label("L_ELSE"),
        label("L_END"),
        move(PLAN, var("t_t9")),
        arrayLoad(LOADED, PLAN));
  }

  // ── the helpers ────────────────────────────────────────────────────────

  private static TacOperand.TacVar var(String name) {
    return new TacOperand.TacVar(name, TacType.UNKNOWN, false);
  }

  /** A call whose result may be absent. */
  private static TacInstruction call(TacOperand.TacVar dest) {
    return TacInstruction.builder(TacInstruction.Kind.CALL)
        .dest(dest)
        .calleeSig("planQuotas.get/1")
        .line(1)
        .column(1)
        .build();
  }

  /** A copy. */
  private static TacInstruction move(TacOperand.TacVar dest, TacOperand.TacVar src) {
    return TacInstruction.builder(TacInstruction.Kind.MOVE)
        .dest(dest)
        .lhs1(src)
        .line(2)
        .column(1)
        .build();
  }

  /** The unary negation the side car emits for {@code !x}. */
  private static TacInstruction not(TacOperand.TacVar dest, TacOperand.TacVar src) {
    return TacInstruction.builder(TacInstruction.Kind.UNARYOP)
        .dest(dest)
        .lhs1(src)
        .unop(UnaryOperator.NOT)
        .line(3)
        .column(1)
        .build();
  }

  /** The branch on the negation. */
  private static TacInstruction branch(TacOperand.TacVar condition) {
    return TacInstruction.builder(TacInstruction.Kind.BRANCH)
        .lhs1(condition)
        .trueLabel("L_THEN")
        .falseLabel("L_ELSE")
        .line(3)
        .column(1)
        .build();
  }

  /** A label. */
  private static TacInstruction label(String name) {
    return TacInstruction.builder(TacInstruction.Kind.LABEL).label(name).build();
  }

  /** A jump. */
  private static TacInstruction jump(String target) {
    return TacInstruction.builder(TacInstruction.Kind.JUMP).label(target).build();
  }

  /** A return. */
  private static TacInstruction returnInstruction() {
    return TacInstruction.builder(TacInstruction.Kind.RETURN).build();
  }

  /** The load that dereferences the receiver. */
  private static TacInstruction arrayLoad(TacOperand.TacVar dest, TacOperand.TacVar receiver) {
    return TacInstruction.builder(TacInstruction.Kind.ARRAYLOAD)
        .dest(dest)
        .lhs1(receiver)
        .lhs2(TacOperand.Const.ofString("quota"))
        .line(9)
        .column(1)
        .build();
  }

  /** The function under analysis. */
  private static TacFunction function(List<TacInstruction> instructions) {
    return new TacFunction(
        "handler",
        "app.handler():any",
        TacType.UNKNOWN,
        List.of(),
        List.of(),
        instructions,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.TYPESCRIPT,
        IrPrecision.SOURCE_FULL);
  }

  /** Scan a hand-written function and return the null-dereference findings. */
  private static List<Finding> scan(List<TacInstruction> instructions) {
    TacProgram program = new TacProgram(Path.of("app.ts"), "app");
    program.addFunction(function(instructions));
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new NullDerefFromReturnDfaChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (RULE.equals(finding.ruleId())) out.add(finding);
    }
    return out;
  }
}
