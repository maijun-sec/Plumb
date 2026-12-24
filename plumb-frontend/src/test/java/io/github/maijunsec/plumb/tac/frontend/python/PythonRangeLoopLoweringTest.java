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
package io.github.maijunsec.plumb.tac.frontend.python;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A Python {@code range} loop, as the side car lowers it.
 *
 * <p><b>Why a range is not iterated through the protocol.</b> The iteration protocol -- {@code
 * __iter__} and {@code __next__} -- is what the side car uses when the iterable's type is not
 * known: the element is whatever the iterator hands back, and the analysis cannot say more than
 * that. A {@code range} is a sequence of NUMBERS, and the side car knows them: {@code range(4)} is
 * 0, 1, 2, 3. So the loop COUNTS them -- the counter starts at the range's start, grows by its
 * step, and stops before its stop -- and the counter IS the value the loop variable holds.
 *
 * <p><b>Why the counter has to be the value.</b> The counter is a number the loop knows: it starts
 * at zero and grows by one. A value that came out of {@code __next__} is a number the analysis
 * knows NOTHING about, so every rule that asks "how big is this index?" has to say "it could be
 * anything" -- and a rule that says that about {@code items[i]} inside {@code for i in
 * range(len(items))} reports a program that cannot fail.
 *
 * <p><b>Why the loop ends at the STOP.</b> The counter starts at the range's start, so it is the
 * stop it reaches last: {@code range(1, 4)} is 1, 2, 3 and the counter runs 1, 2, 3 -- it stops
 * before 4. The number of values would be the wrong bound for a counter that starts above zero.
 *
 * <p><b>Why this is a shape assertion and not a position one.</b> The loop's instructions move
 * whenever anything above them changes. What has to stay true is the RELATION between them: the
 * loop variable is a copy of the counter, the counter starts at the range's start, and the loop
 * compares the counter with the range's stop.
 */
@DisplayName("Python: a range loop counts the numbers the range holds")
class PythonRangeLoopLoweringTest {

  /** The simplest range: 0, 1, 2, ... */
  private static final String SOURCE =
      """
      def handle(request):
          for i in range(3):
              use(i)
          return i
      """;

  /** A range that starts above zero. */
  private static final String STARTED_SOURCE =
      """
      def handle(request):
          for i in range(1, 4):
              use(i)
          return i
      """;

  /** A range that grows by two. */
  private static final String STEPPED_SOURCE =
      """
      def handle(request):
          for i in range(0, 6, 2):
              use(i)
          return i
      """;

  /** A program that binds its own {@code range}. */
  private static final String SHADOWED_SOURCE =
      """
      def range(count):
          return [count]

      def handle(request):
          for i in range(3):
              use(i)
          return i
      """;

  @Test
  @DisplayName("the loop variable is the counter")
  void theLoopVariableIsTheCounter(@TempDir Path directory) throws IOException {
    TacFunction handle = translate(directory, SOURCE);

    assertThat(PythonTestSupport.firstCallTo(handle, "__next__"))
        .as(
            "a range holds numbers the side car knows, so the loop does not go through the"
                + " iteration protocol")
        .isNull();
    assertThat(PythonTestSupport.firstCallTo(handle, "__iter__"))
        .as("a range is not iterated through the protocol either")
        .isNull();

    TacOperand.TacVar counter = theCounterOf(handle);
    TacInstruction assignment = PythonTestSupport.moveTo(handle, "i");
    assertThat(assignment).as("the loop variable is never assigned").isNotNull();
    assertThat(assignment.lhs1)
        .as("the loop variable is a copy of the counter")
        .isInstanceOf(TacOperand.TacVar.class);
    TacOperand.TacVar element = (TacOperand.TacVar) assignment.lhs1;
    assertThat(PythonTestSupport.moveTo(handle, element.name()).lhs1)
        .as("the copy takes the counter's own value")
        .isEqualTo(counter);

    assertThat(intValueOf(PythonTestSupport.moveTo(handle, counter.name()).lhs1))
        .as("range(3) starts at zero")
        .isEqualTo(0);
    assertThat(intValueOf(theBoundOf(handle).lhs1)).as("range(3) stops before three").isEqualTo(3);
  }

  @Test
  @DisplayName("the counter starts at the range's start")
  void theCounterStartsAtTheRangesStart(@TempDir Path directory) throws IOException {
    TacFunction handle = translate(directory, STARTED_SOURCE);

    TacOperand.TacVar counter = theCounterOf(handle);
    assertThat(intValueOf(PythonTestSupport.moveTo(handle, counter.name()).lhs1))
        .as("range(1, 4) starts at one")
        .isEqualTo(1);
    assertThat(intValueOf(theBoundOf(handle).lhs1))
        .as("the counter runs 1, 2, 3 -- so it stops before four")
        .isEqualTo(4);
  }

  @Test
  @DisplayName("the counter grows by the range's step")
  void theCounterGrowsByTheRangesStep(@TempDir Path directory) throws IOException {
    TacFunction handle = translate(directory, STEPPED_SOURCE);

    TacOperand.TacVar counter = theCounterOf(handle);
    TacInstruction increment = theIncrementOf(handle, counter);
    assertThat(increment.binop).as("the counter grows by addition").isEqualTo(BinaryOperator.ADD);
    assertThat(intValueOf(increment.lhs2)).as("the step is two").isEqualTo(2);
    assertThat(intValueOf(theBoundOf(handle).lhs1)).as("the counter stops before six").isEqualTo(6);
  }

  @Test
  @DisplayName("a program that binds its own range does not get the built-in's numbers")
  void aProgramThatBindsItsOwnRangeDoesNotGetTheBuiltinsNumbers(@TempDir Path directory)
      throws IOException {
    TacFunction handle = translate(directory, SHADOWED_SOURCE);

    assertThat(PythonTestSupport.firstCallTo(handle, "__next__"))
        .as(
            "the program's own range is not Python's, so the loop goes through the iteration"
                + " protocol -- the side car must not count the built-in's numbers here")
        .isNotNull();
  }

  // ---- the harness ---------------------------------------------------------------------------

  /** Translate the source and return the function under test. */
  private static TacFunction translate(Path directory, String source) throws IOException {
    List<TacFunction> functions = PythonTestSupport.translateAll(directory, source);
    TacFunction handle = PythonTestSupport.functionNamed(functions, "handle");
    assertThat(handle).as("the function must be in the stream").isNotNull();
    return handle;
  }

  /**
   * The counter of the loop.
   *
   * <p>The counter is the variable the loop's comparison reads: the loop ends when the counter
   * reaches the bound, so the comparison names it.
   */
  private static TacOperand.TacVar theCounterOf(TacFunction function) {
    TacInstruction comparison = theComparisonOf(function);
    assertThat(comparison).as("the loop must compare its counter with its bound").isNotNull();
    assertThat(comparison.lhs1)
        .as("the counter is the left side of the comparison")
        .isInstanceOf(TacOperand.TacVar.class);
    return (TacOperand.TacVar) comparison.lhs1;
  }

  /** The move that writes the bound, or null. */
  private static TacInstruction theBoundOf(TacFunction function) {
    TacInstruction comparison = theComparisonOf(function);
    assertThat(comparison).as("the loop must compare its counter with its bound").isNotNull();
    assertThat(comparison.lhs2)
        .as("the bound is the right side of the comparison")
        .isInstanceOf(TacOperand.TacVar.class);
    return PythonTestSupport.moveTo(function, ((TacOperand.TacVar) comparison.lhs2).name());
  }

  /** The comparison that ends the loop, or null. */
  private static TacInstruction theComparisonOf(TacFunction function) {
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind == TacInstruction.Kind.BINOP
          && instruction.binop == BinaryOperator.LT
          && instruction.lhs1 instanceof TacOperand.TacVar
          && instruction.lhs2 instanceof TacOperand.TacVar) {
        return instruction;
      }
    }
    return null;
  }

  /** The addition that grows the counter, or null. */
  private static TacInstruction theIncrementOf(TacFunction function, TacOperand.TacVar counter) {
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind == TacInstruction.Kind.BINOP
          && instruction.binop == BinaryOperator.ADD
          && counter.equals(instruction.lhs1)) {
        return instruction;
      }
    }
    return null;
  }

  /** The number an operand is, when it is an integer constant. */
  private static Integer intValueOf(TacOperand operand) {
    if (!(operand instanceof TacOperand.Const constant)) {
      return null;
    }
    if (constant.kind() != TacOperand.Const.Kind.INT) {
      return null;
    }
    Object value = constant.value();
    return value instanceof Integer number ? number : null;
  }
}
