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

import io.github.maijunsec.plumb.dfa.checkers.boundary.ArrayBoundsConstraintChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A copy of a bounded variable carries the bounds.
 *
 * <p><b>What was wrong.</b> The boundary checker keeps a live range per variable. Two comparisons
 * that bound the same variable from both sides leave an ENVELOPE in that map -- the join of the two
 * narrowings -- and the envelope of {@code n >= 0} and {@code n <= 2} is the whole integer range:
 * the lower bound is gone. The bounds themselves survive as GUARD facts, and the query-time meet
 * puts them back for the variable they were proved on. A copy of that variable did not get them: a
 * {@code MOVE} copied the raw envelope, so {@code idx = n} left {@code idx} with no bounds at all,
 * and an in-range read of a three-element array was reported as out of bounds.
 *
 * <p><b>Why the three shapes are here.</b> The languages do not lower the same condition the same
 * way, and each of them hit the defect:
 *
 * <ul>
 *   <li>Java's {@code &&} is a LAND, whose arms the guard tracker unions.
 *   <li>Python's chained comparison and TypeScript's {@code &&} both accumulate onto ONE temporary
 *       with a MOVE, and the branch that gates the body tests that temporary -- so the branch sees
 *       only the LAST comparison.
 * </ul>
 *
 * A fix that repaired one shape and not the others would pass a test that pins only one of them, so
 * all three are pinned.
 *
 * <p><b>Why the two controls are here.</b> A fix that copied the bounds too eagerly would report
 * nothing at all. The controls are the cases a copy must NOT silence: a value the guard does not
 * bound, and a copy of a variable the guard says nothing about. They have to stay reported, or the
 * first tests prove nothing.
 *
 * <p><b>Why the instructions are written out by hand.</b> The point of these tests is the ENGINE's
 * answer, not the engine's input shape. The TAC below is the one the side cars produce for the
 * corresponding sources.
 */
@DisplayName("Boundary: a copy of a bounded variable carries the bounds")
class ChainedComparisonGuardTest {

  /** The rule: an index that may be outside the array. */
  private static final String BOUNDS_RULE = "dfa-boundary-array-out-of-bounds";

  @Test
  @DisplayName("the Python shape of a chained comparison keeps both bounds")
  void thePythonShapeOfAChainedComparisonKeepsBothBounds() {
    List<Finding> findings = scan(pythonChainedComparison("n", "n"));

    assertThat(hasRule(findings, BOUNDS_RULE))
        .as(
            "if 0 <= n <= 2: idx = n -- the chain is a conjunction, so the index is in [0, 2] and"
                + " the read of a three-element array is in range")
        .isFalse();
  }

  @Test
  @DisplayName("the TypeScript shape of the same condition keeps both bounds")
  void theTypeScriptShapeOfTheSameConditionKeepsBothBounds() {
    List<Finding> findings = scan(typeScriptConjunction("n"));

    assertThat(hasRule(findings, BOUNDS_RULE))
        .as(
            "if (n >= 0 && n <= 2) -- the same condition in the other spelling, and the engine's"
                + " range handling is shared, so it must keep both bounds too")
        .isFalse();
  }

  @Test
  @DisplayName("the Java shape of the same condition keeps both bounds")
  void theJavaShapeOfTheSameConditionKeepsBothBounds() {
    List<Finding> findings = scan(javaConjunction("n"));

    assertThat(hasRule(findings, BOUNDS_RULE))
        .as(
            "if (n >= 0 && n <= 2) in Java -- Java lowers && to a LAND, so this is a third shape"
                + " of the same condition and it has to keep both bounds as well")
        .isFalse();
  }

  @Test
  @DisplayName("a comparison against a floating-point literal bounds the value")
  void aComparisonAgainstAFloatingPointLiteralBoundsTheValue() {
    List<Finding> findings = scan(typeScriptFloatingPointLiteral());

    assertThat(hasRule(findings, BOUNDS_RULE))
        .as(
            "TypeScript has no integer type, so every numeric literal in it is a floating"
                + " point constant -- and a comparison against one still bounds the value, so"
                + " the guarded read is in range")
        .isFalse();
  }

  @Test
  @DisplayName("a floating-point index is checked too")
  void aFloatingPointIndexIsCheckedToo() {
    List<Finding> findings = scan(typeScriptUnguardedIndex("n"));

    assertThat(hasRule(findings, BOUNDS_RULE))
        .as(
            "TypeScript's number is a double, so an index in that language is a double -- and"
                + " an index that can be negative is out of bounds whatever its type is, so the"
                + " rule has to run on it")
        .isTrue();
  }

  @Test
  @DisplayName("a copy the guard does not bound is still reported")
  void aCopyTheGuardDoesNotBoundIsStillReported() {
    List<Finding> findings = scan(pythonChainedComparison("m", "n"));

    assertThat(hasRule(findings, BOUNDS_RULE))
        .as(
            "if 0 <= m <= 2: idx = n -- the guard bounds m, not n, so the copy of n is still"
                + " unbounded and the read has to be reported")
        .isTrue();
  }

  @Test
  @DisplayName("a copy that also holds an unbounded value is still reported")
  void aCopyThatAlsoHoldsAnUnboundedValueIsStillReported() {
    List<Finding> findings = scan(pythonChainedComparisonWithNegativeElse("n"));

    assertThat(hasRule(findings, BOUNDS_RULE))
        .as(
            "if 0 <= n <= 2: idx = n else: idx = -5 -- the else arm assigns a negative value, so"
                + " the index can be negative and the read has to be reported")
        .isTrue();
  }

  // ---- the programs ---------------------------------------------------------------------------

  /**
   * The Python shape: {@code if 0 <= n <= 2: idx = n} with the array read afterwards.
   *
   * <p>The chain lowers to a comparison, a MOVE onto the accumulator, a branch, and -- inside the
   * branch -- the second comparison and another MOVE onto the SAME accumulator. The branch that
   * gates the body tests the accumulator, so it sees the second comparison only.
   *
   * @param bounded the variable the comparisons bound
   * @param copied the variable the body copies into the index
   */
  private static TacFunction pythonChainedComparison(String bounded, String copied) {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar b = intVar(bounded);
    TacOperand.TacVar n = intVar(copied);
    TacOperand.TacVar idx = intVar("idx");
    TacOperand.TacVar acc = boolTemp("t_t1");
    TacOperand.TacVar first = boolTemp("t_t2");
    TacOperand.TacVar second = boolTemp("t_t3");

    out.add(compare(first, i(0), BinaryOperator.LE, b, 10));
    out.add(move(acc, first, 10));
    out.add(branch(first, "L2", "L1", 10));
    out.add(label("L2", 10));
    out.add(compare(second, b, BinaryOperator.LE, i(2), 10));
    out.add(move(acc, second, 10));
    out.add(jump("L1", 10));
    out.add(label("L1", 10));
    out.add(branch(acc, "L3", "L4", 10));
    out.add(label("L3", 10));
    out.add(move(idx, n, 11));
    out.add(jump("L5", 11));
    out.add(label("L4", 11));
    out.add(move(idx, i(0), 12));
    out.add(label("L5", 12));
    addArrayRead(out, idx, 13);
    return function(
        out,
        SourceLanguage.PYTHON3,
        List.of(n, b),
        List.of(n, b, idx),
        "app.py_chain_guard(any):any");
  }

  /**
   * The Python shape with an unbounded value on the other arm: {@code else: idx = -5}.
   *
   * @param copied the variable the body copies into the index
   */
  private static TacFunction pythonChainedComparisonWithNegativeElse(String copied) {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar n = intVar(copied);
    TacOperand.TacVar idx = intVar("idx");
    TacOperand.TacVar acc = boolTemp("t_t1");
    TacOperand.TacVar first = boolTemp("t_t2");
    TacOperand.TacVar second = boolTemp("t_t3");

    out.add(compare(first, i(0), BinaryOperator.LE, n, 10));
    out.add(move(acc, first, 10));
    out.add(branch(first, "L2", "L1", 10));
    out.add(label("L2", 10));
    out.add(compare(second, n, BinaryOperator.LE, i(2), 10));
    out.add(move(acc, second, 10));
    out.add(jump("L1", 10));
    out.add(label("L1", 10));
    out.add(branch(acc, "L3", "L4", 10));
    out.add(label("L3", 10));
    out.add(move(idx, n, 11));
    out.add(jump("L5", 11));
    out.add(label("L4", 11));
    out.add(move(idx, i(-5), 12));
    out.add(label("L5", 12));
    addArrayRead(out, idx, 13);
    return function(
        out,
        SourceLanguage.PYTHON3,
        List.of(n),
        List.of(n, idx),
        "app.py_chain_guard_neg(any):any");
  }

  /**
   * The TypeScript shape: {@code if (n >= 0 && n <= 2) { idx = n; }}.
   *
   * <p>TypeScript's {@code &&} accumulates onto one temporary the same way Python's chain does: the
   * first comparison is tested, the second is evaluated inside the branch the first one opened, and
   * the branch that gates the body tests the accumulator.
   *
   * @param copied the variable the body copies into the index
   */
  private static TacFunction typeScriptConjunction(String copied) {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar n = doubleVar(copied);
    TacOperand.TacVar idx = doubleVar("idx");
    TacOperand.TacVar acc = boolTemp("t_t2");
    TacOperand.TacVar first = boolTemp("t_t1");
    TacOperand.TacVar second = boolTemp("t_t3");

    out.add(compare(first, n, BinaryOperator.GE, i(0), 10));
    out.add(move(acc, first, 10));
    out.add(branch(first, "L1", "L2", 10));
    out.add(label("L1", 10));
    out.add(compare(second, n, BinaryOperator.LE, i(2), 10));
    out.add(move(acc, second, 10));
    out.add(jump("L2", 10));
    out.add(label("L2", 10));
    out.add(branch(acc, "L3", "L4", 10));
    out.add(label("L3", 10));
    out.add(move(idx, n, 11));
    out.add(jump("L5", 11));
    out.add(label("L4", 11));
    out.add(move(idx, i(0), 12));
    out.add(label("L5", 12));
    addArrayRead(out, idx, 13);
    return function(
        out, SourceLanguage.TYPESCRIPT, List.of(n), List.of(n, idx), "app.ts_chain_guard(any):any");
  }

  /**
   * The TypeScript shape with no guard at all: {@code arr[idx]} where the index is a {@code
   * number}.
   *
   * <p>This is the control for the rule's TYPE GATE. TypeScript has no integer type, so every index
   * in that language is a double; a gate that only accepts integer types leaves the rule switched
   * off for the whole language, and a program with an out-of-range index reports nothing.
   *
   * @param copied the variable the index is read from
   */
  private static TacFunction typeScriptUnguardedIndex(String copied) {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar n = doubleVar(copied);
    TacOperand.TacVar idx = doubleVar("idx");
    TacOperand.TacVar backing = temp("t_array");
    TacOperand.TacVar arr = temp("arr");
    out.add(newArray(backing, 3, 10));
    out.add(arrayStore(backing, i(0), i(1), 10));
    out.add(arrayStore(backing, i(1), i(2), 10));
    out.add(arrayStore(backing, i(2), i(3), 10));
    out.add(move(arr, backing, 10));
    out.add(arrayLoad(temp("t_element"), arr, idx, 11));
    return function(
        out,
        SourceLanguage.TYPESCRIPT,
        List.of(n),
        List.of(n, idx),
        "app.ts_unguarded_index(any):any");
  }

  /**
   * The TypeScript shape with FLOATING-POINT literals, which is what the front end emits.
   *
   * <p>TypeScript has no integer type, so every numeric literal in it is a double. The comparison
   * against it still bounds the value -- the reader that asks "is this literal an INTEGER type"
   * says no, and a script language's literal is never one, so a reader that asked that question
   * left every comparison in those languages without a range and without a guard.
   */
  private static TacFunction typeScriptFloatingPointLiteral() {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar n = doubleVar("n");
    TacOperand.TacVar idx = doubleVar("idx");
    TacOperand.TacVar acc = boolTemp("t_t2");
    TacOperand.TacVar first = boolTemp("t_t1");
    TacOperand.TacVar second = boolTemp("t_t3");

    out.add(compare(first, n, BinaryOperator.GE, d(0.0), 10));
    out.add(move(acc, first, 10));
    out.add(branch(first, "L1", "L2", 10));
    out.add(label("L1", 10));
    out.add(compare(second, n, BinaryOperator.LE, d(2.0), 10));
    out.add(move(acc, second, 10));
    out.add(jump("L2", 10));
    out.add(label("L2", 10));
    out.add(branch(acc, "L3", "L4", 10));
    out.add(label("L3", 10));
    out.add(move(idx, n, 11));
    out.add(jump("L5", 11));
    out.add(label("L4", 11));
    out.add(move(idx, d(0.0), 12));
    out.add(label("L5", 12));
    addArrayRead(out, idx, 13);
    return function(
        out,
        SourceLanguage.TYPESCRIPT,
        List.of(n),
        List.of(n, idx),
        "app.ts_float_literal_guard(any):any");
  }

  /**
   * The Java shape: {@code if (n >= 0 && n <= 2) { idx = n; }}.
   *
   * <p>Java lowers {@code &&} to a LAND, so the two comparisons are computed side by side and
   * combined into one boolean -- a third shape of the same condition.
   *
   * @param copied the variable the body copies into the index
   */
  private static TacFunction javaConjunction(String copied) {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar n = intVar(copied);
    TacOperand.TacVar idx = intVar("idx");
    TacOperand.TacVar lower = boolTemp("t_t0");
    TacOperand.TacVar upper = boolTemp("t_t1");
    TacOperand.TacVar both = boolTemp("t_t2");

    out.add(compare(lower, n, BinaryOperator.GE, i(0), 10));
    out.add(compare(upper, n, BinaryOperator.LE, i(2), 10));
    out.add(logical(both, lower, upper, BinaryOperator.LAND, 10));
    out.add(branch(both, "L_THEN_0", "L_ELSE_1", 10));
    out.add(label("L_THEN_0", 10));
    out.add(move(idx, n, 11));
    out.add(jump("L_END_IF_2", 11));
    out.add(label("L_ELSE_1", 11));
    out.add(move(idx, i(0), 12));
    out.add(label("L_END_IF_2", 12));
    addArrayRead(out, idx, 13);
    return function(
        out, SourceLanguage.JAVA, List.of(n), List.of(n, idx), "JavaChainGuard.handle(int):void");
  }

  /** The three-element array and the read through the index. */
  private static void addArrayRead(List<TacInstruction> out, TacOperand.TacVar idx, int line) {
    TacOperand.TacVar backing = temp("t_array");
    TacOperand.TacVar arr = temp("arr");
    out.add(newArray(backing, 3, line));
    out.add(arrayStore(backing, i(0), i(1), line));
    out.add(arrayStore(backing, i(1), i(2), line));
    out.add(arrayStore(backing, i(2), i(3), line));
    out.add(move(arr, backing, line));
    out.add(arrayLoad(temp("t_element"), arr, idx, line));
  }

  // ---- the harness ---------------------------------------------------------------------------

  private static TacFunction function(
      List<TacInstruction> out,
      SourceLanguage language,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      String signature) {
    return new TacFunction(
        "handle",
        // The signature is part of the OBJECT LABEL the points-to solver hands out, and the keyed
        // taint store is keyed by that label. Two programs in the same JVM that allocate the same
        // type at the same site under the same signature therefore share the store's keys -- so a
        // test that reuses a common signature can be broken by a test that ran before it. These
        // name themselves.
        signature,
        TacType.UNKNOWN,
        params,
        locals,
        out,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        language,
        IrPrecision.SOURCE_FULL);
  }

  private static List<Finding> scan(TacFunction function) {
    TacProgram program = new TacProgram(Path.of("app.py"), "app");
    program.addFunction(function);
    EngineConfig config = ConfigLoader.loadFromClasspath();
    List<DfaChecker> checkers = new ArrayList<>();
    checkers.add(new ArrayBoundsConstraintChecker());
    FindingReporter reporter =
        new DfaEngine(config, checkers, "global", null).runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId().startsWith("dfa-boundary-")) out.add(f);
    }
    return out;
  }

  private static boolean hasRule(List<Finding> findings, String ruleId) {
    for (Finding f : findings) {
      if (f.ruleId().equals(ruleId)) return true;
    }
    return false;
  }

  // ---- the instruction builders ----------------------------------------------------------------

  private static TacOperand.TacVar intVar(String name) {
    return new TacOperand.TacVar(name, TacType.INT, false);
  }

  private static TacOperand.TacVar doubleVar(String name) {
    return new TacOperand.TacVar(name, TacType.DOUBLE, false);
  }

  private static TacOperand.TacVar boolTemp(String name) {
    return new TacOperand.TacVar(name, TacType.BOOLEAN, true);
  }

  private static TacOperand.TacVar temp(String name) {
    return new TacOperand.TacVar(name, TacType.UNKNOWN, true);
  }

  private static TacOperand.Const i(int value) {
    return TacOperand.Const.ofInt(value);
  }

  private static TacOperand.Const d(double value) {
    return TacOperand.Const.ofDouble(value);
  }

  private static TacInstruction compare(
      TacOperand dest, TacOperand lhs1, BinaryOperator op, TacOperand lhs2, int line) {
    return TacInstruction.builder(TacInstruction.Kind.BINOP)
        .binop(op)
        .dest(dest)
        .lhs1(lhs1)
        .lhs2(lhs2)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction logical(
      TacOperand dest, TacOperand lhs1, TacOperand lhs2, BinaryOperator op, int line) {
    return TacInstruction.builder(TacInstruction.Kind.BINOP)
        .binop(op)
        .dest(dest)
        .lhs1(lhs1)
        .lhs2(lhs2)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction branch(
      TacOperand cond, String trueLabel, String falseLabel, int line) {
    return TacInstruction.builder(TacInstruction.Kind.BRANCH)
        .lhs1(cond)
        .trueLabel(trueLabel)
        .falseLabel(falseLabel)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction label(String name, int line) {
    return TacInstruction.builder(TacInstruction.Kind.LABEL)
        .label(name)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction jump(String target, int line) {
    return TacInstruction.builder(TacInstruction.Kind.JUMP)
        .label(target)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction move(TacOperand dest, TacOperand src, int line) {
    return TacInstruction.builder(TacInstruction.Kind.MOVE)
        .dest(dest)
        .lhs1(src)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction newArray(TacOperand dest, int size, int line) {
    // The size is part of the shape: every side car that lowers an array literal writes the
    // element count into the NEWARRAY (Python's `lower_sequence`, TypeScript's
    // `lowerArrayLiteral`, Java's `new int[3]`), and the length of the array is what the
    // rule's bounds are asked about.
    return TacInstruction.builder(TacInstruction.Kind.NEWARRAY)
        .dest(dest)
        .lhs1(i(size))
        .ctorType(TacType.arrayOf(TacType.UNKNOWN))
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction arrayStore(
      TacOperand receiver, TacOperand key, TacOperand value, int line) {
    return TacInstruction.builder(TacInstruction.Kind.ARRAYSTORE)
        .lhs1(receiver)
        .lhs2(key)
        .dest(value)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction arrayLoad(
      TacOperand dest, TacOperand receiver, TacOperand key, int line) {
    return TacInstruction.builder(TacInstruction.Kind.ARRAYLOAD)
        .dest(dest)
        .lhs1(receiver)
        .lhs2(key)
        .line(line)
        .column(1)
        .build();
  }
}
