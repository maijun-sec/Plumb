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
package io.github.maijunsec.plumb.dfa.checkers.boundary;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CWE-129: a loop that counts to the LENGTH of an array.
 *
 * <p><b>Why the length has to be a number.</b> A program that asks how long an array is gets a
 * number back, and a number the analysis knows is what the loop's bound can be compared with. The
 * counter of {@code for (int i = 0; i < items.length; i++)} is below that number on every step it
 * takes, so the counter's own upper bound is a fact about the program.
 *
 * <p><b>What was wrong.</b> The length was known to the checker that tracks the lengths of arrays,
 * and to nobody else: it never reached the interval lattice, so the comparison against it could not
 * narrow anything. A loop whose bound was a length was a loop whose bound was unknown, and the
 * index that leaves the array on the last step was not reported.
 *
 * <p><b>What the cases claim.</b>
 *
 * <ul>
 *   <li>the index leaves the array on the last step -- it fires, and it fires because the index
 *       reaches the length;
 *   <li>the index IS the counter -- it is silent, and the silence is the point: the counter stops
 *       below the length;
 *   <li>the length in a VARIABLE -- it is the same number, so the same answer;
 *   <li>the bound is a CONSTANT -- it fires as well, and it fired before the change too: the
 *       constant path is the control that says the change did not break the old one;
 *   <li>the length of an array this function did NOT allocate -- it is unknown, and the rule says
 *       nothing.
 * </ul>
 */
class LoopBoundFromLengthTest {

  /** The index leaves the array on the last step of the loop. */
  private static final String THE_INDEX_LEAVES_THE_ARRAY =
      """
      class Lb1 {
        void go() {
          int[] items = new int[4];
          for (int i = 0; i < items.length; i++) {
            items[i + 1] = 9;
          }
        }
      }
      """;

  /** The index IS the counter, so it stops below the length. */
  private static final String THE_INDEX_IS_THE_COUNTER =
      """
      class Lb2 {
        void go() {
          int[] items = new int[4];
          for (int i = 0; i < items.length; i++) {
            items[i] = 9;
          }
        }
      }
      """;

  /** The length is put in a variable, and the loop counts to the variable. */
  private static final String THE_LENGTH_IN_A_VARIABLE =
      """
      class Lb3 {
        void go() {
          int[] items = new int[4];
          int n = items.length;
          for (int i = 0; i < n; i++) {
            items[i + 1] = 9;
          }
        }
      }
      """;

  /** The bound is a constant: the same shape, and it was already known. */
  private static final String THE_BOUND_IS_A_CONSTANT =
      """
      class Lb4 {
        void go() {
          int[] items = new int[4];
          for (int i = 0; i < 4; i++) {
            items[i + 1] = 9;
          }
        }
      }
      """;

  /** The array came from another function, so its length is not known here. */
  private static final String THE_LENGTH_OF_AN_ARRAY_FROM_ELSEWHERE =
      """
      class Lb5 {
        void use(int[] items) {
          for (int i = 0; i < items.length; i++) {
            items[i + 1] = 9;
          }
        }

        void go() {
          use(new int[4]);
        }
      }
      """;

  @TempDir Path tmp;

  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(base, List.of(new ArrayBoundsConstraintChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if ("dfa-boundary-array-out-of-bounds".equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  @Test
  void theIndexLeavesTheArrayOnTheLastStep() throws Exception {
    List<Finding> found = scan(THE_INDEX_LEAVES_THE_ARRAY, "Lb1.java");

    assertThat(found)
        .as(
            "CWE-129: the loop counts to the length of a four-element array and the index is the"
                + " counter plus one -- so on the last step the index is the length, which is one"
                + " past the end")
        .isNotEmpty();
    assertThat(found.get(0).flow())
        .as("the reason is the upper bound: the index reaches the length")
        .contains(">=");
  }

  @Test
  void theIndexIsTheCounterAndStaysInside() throws Exception {
    assertThat(scan(THE_INDEX_IS_THE_COUNTER, "Lb2.java"))
        .as(
            "CWE-129: the index is the counter, and the counter stops below the length of the"
                + " four-element array -- so the index is inside it")
        .isEmpty();
  }

  @Test
  void theLengthInAVariableIsTheSameLength() throws Exception {
    List<Finding> found = scan(THE_LENGTH_IN_A_VARIABLE, "Lb3.java");

    assertThat(found)
        .as(
            "CWE-129: the variable holds the length of a four-element array, and the loop counts to"
                + " it -- so the index reaches the length on the last step")
        .isNotEmpty();
    assertThat(found.get(0).flow())
        .as("the reason is the upper bound: the index reaches the length")
        .contains(">=");
  }

  @Test
  void theBoundIsAConstantAndItFiresToo() throws Exception {
    List<Finding> found = scan(THE_BOUND_IS_A_CONSTANT, "Lb4.java");

    assertThat(found)
        .as(
            "CWE-129: the bound is the constant 4 and the array holds four elements, so the index"
                + " leaves it on the last step -- this is the control that says the change did not"
                + " break the path that already worked")
        .isNotEmpty();
    assertThat(found.get(0).flow())
        .as("the reason is the upper bound: the index reaches the length")
        .contains(">=");
  }

  @Test
  void theLengthOfAnArrayFromElsewhereIsUnknown() throws Exception {
    assertThat(scan(THE_LENGTH_OF_AN_ARRAY_FROM_ELSEWHERE, "Lb5.java"))
        .as(
            "CWE-129: the array was allocated in another function, so its length is not known here,"
                + " and the rule cannot claim that the index reaches the end")
        .isEmpty();
  }
}
