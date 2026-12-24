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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * What the Python front end has to say for the ANALYSIS to be able to reason.
 *
 * <p><b>Why the front end is the place these claims belong.</b> The engine reasons about the TAC
 * and about nothing else. A value whose type never arrives is an untyped value; a comparison whose
 * result is a plain boolean tells the engine nothing about the values it compared; a container
 * whose size is missing cannot be asked whether an index is inside it. None of these is visible in
 * the findings alone -- a program with no types is a program the engine says nothing about -- so
 * the front end's own output is where the claim has to be measured.
 *
 * <p>Each claim is a fact the source states outright: a comparison IS a boolean, a copy of a number
 * IS a number, a three-element list IS three elements long, and a chained comparison IS two
 * comparisons where the second one only runs when the first one held.
 */
@DisplayName("Python: what the lowering has to carry for the analysis to reason")
class PythonLoweringPrecisionTest {

  /** A comparison, a copy, and a list literal. */
  private static final String SOURCE =
      """
      def handle(n: int):
          if 0 <= n <= 2:
              idx = n
          else:
              idx = 0
          arr = [1, 2, 3]
          print(arr[idx])
      """;

  @TempDir Path directory;

  @Test
  @DisplayName("a comparison is a boolean")
  void aComparisonIsABoolean() throws IOException {
    TacFunction handle = translate();

    TacInstruction comparison =
        handle.instructions().stream()
            .filter(i -> i.binop == io.github.maijunsec.plumb.tac.ir.BinaryOperator.LE)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the comparison was not lowered"));

    assertThat(comparison.dest)
        .as("a comparison is a boolean, and the engine reads a boolean as a boolean")
        .isInstanceOf(TacOperand.TacVar.class);
    TacOperand.TacVar dest = (TacOperand.TacVar) comparison.dest;
    assertThat(dest.type().kind()).isEqualTo(TacType.Kind.BOOLEAN);
  }

  @Test
  @DisplayName("a copy of a number is a number")
  void aCopyOfANumberIsANumber() throws IOException {
    TacFunction handle = translate();

    TacInstruction copy =
        handle.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.MOVE)
            .filter(
                i ->
                    i.dest instanceof TacOperand.TacVar v
                        && "idx".equals(v.name())
                        && i.lhs1 instanceof TacOperand.TacVar s
                        && "n".equals(s.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the copy was not lowered"));

    assertThat(((TacOperand.TacVar) copy.dest).type().kind())
        .as(
            "the range of the parameter does not reach the variable that copies it unless the copy"
                + " is a typed value in the first place")
        .isEqualTo(TacType.Kind.INT);
  }

  @Test
  @DisplayName("a list literal knows its length")
  void aListLiteralKnowsItsLength() throws IOException {
    TacFunction handle = translate();

    TacInstruction allocation =
        handle.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.NEWARRAY)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the list was not lowered"));

    assertThat(allocation.lhs1)
        .as(
            "the allocation carries the size, and an allocation without a size cannot be asked"
                + " whether an index is inside it")
        .isInstanceOf(TacOperand.Const.class);
    TacOperand.Const size = (TacOperand.Const) allocation.lhs1;
    assertThat(size.kind())
        .as("the size of an allocation is a number")
        .isEqualTo(TacOperand.Const.Kind.INT);
    assertThat(size.value()).as("the list literal holds three elements").isEqualTo(3);
  }

  @Test
  @DisplayName("a chained comparison is two comparisons, and the second one waits for the first")
  void aChainedComparisonIsShortCircuited() throws IOException {
    TacFunction handle = translate();

    List<Integer> comparisons = new ArrayList<>();
    Integer branch = null;
    for (int index = 0; index < handle.instructions().size(); index++) {
      TacInstruction instruction = handle.instructions().get(index);
      if (instruction.binop == io.github.maijunsec.plumb.tac.ir.BinaryOperator.LE) {
        comparisons.add(index);
      }
      if (branch == null && instruction.kind == TacInstruction.Kind.BRANCH) {
        branch = index;
      }
    }

    assertThat(comparisons).as("the chain has two comparisons").hasSize(2);
    assertThat(branch).as("the chain opens a branch").isNotNull();
    assertThat(comparisons.get(0))
        .as("the first comparison is evaluated before the branch")
        .isLessThan(branch);
    assertThat(comparisons.get(1))
        .as("the second comparison is evaluated INSIDE the branch the first one opened")
        .isGreaterThan(branch);
  }

  /** Translates the fixture and returns the function it declares. */
  private TacFunction translate() throws IOException {
    Files.writeString(directory.resolve("app.py"), SOURCE);
    try (PythonTacFrontend frontend = new PythonTacFrontend()) {
      assumeTrue(
          PythonSidecarClient.locatePython() != null
              && PythonSidecarClient.locateScript(null) != null,
          "the Python front end needs a Python 3 interpreter on the PATH");
      TacFrontend.ParseResult result = frontend.parse(SOURCE, directory.resolve("app.py"), null);
      assertThat(result.problems()).isEmpty();
      return result.functions().stream()
          .filter(f -> f.signature().contains("handle"))
          .findFirst()
          .orElseThrow(() -> new AssertionError("the function was not lowered"));
    }
  }
}
