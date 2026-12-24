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
 * CWE-129: the counter of a loop is bounded by the loop's own condition.
 *
 * <p><b>Why the loop has to be read.</b> The counter of a loop is incremented AFTER the access that
 * uses it, and the engine walks every block once, so the values the counter was assigned do not say
 * how far it counted -- they say it started at zero. The loop's condition says the rest: {@code for
 * (int i = 0; i &lt; items.length; i++)} holds in the body, so the counter is below the length
 * there, and an index that reaches the end of the array on the last step is an index that reaches
 * it.
 *
 * <p><b>Why the condition and not a guard.</b> A guard states an upper bound, and an upper bound is
 * not a value the program reaches. The loop's condition is different: the counter walks up to the
 * bound, so the bound IS a value the counter takes.
 *
 * <p><b>What the cases claim.</b>
 *
 * <ul>
 *   <li>the counter counts to the length of one array and writes into a SHORTER one -- it fires;
 *   <li>the counter counts to a constant longer than the array -- it fires;
 *   <li>the counter counts to the length of the array it writes into -- it is silent, and the
 *       silence is the point: the counter stops below the length;
 *   <li>the counter counts DOWN -- it is silent;
 *   <li>the bound is below the length -- it is silent;
 *   <li>an index that comes from outside the program -- it is still reported.
 * </ul>
 */
class LoopCounterBoundTest {

  /** The counter counts to the length of the big array and writes into the small one. */
  private static final String THE_COUNTER_COUNTS_TO_ANOTHER_ARRAY =
      """
      class Lc1 {
        void go() {
          int[] small = new int[2];
          int[] big = new int[4];
          for (int i = 0; i < big.length; i++) {
            small[i] = 9;
          }
        }
      }
      """;

  /** The counter counts to a constant that is longer than the array. */
  private static final String THE_COUNTER_COUNTS_TO_A_CONSTANT =
      """
      class Lc2 {
        void go() {
          int[] small = new int[2];
          for (int i = 0; i < 4; i++) {
            small[i] = 9;
          }
        }
      }
      """;

  /** The counter counts to the length of the array it writes into. */
  private static final String THE_COUNTER_COUNTS_TO_THE_SAME_ARRAY =
      """
      class Lc3 {
        void go() {
          int[] items = new int[4];
          for (int i = 0; i < items.length; i++) {
            items[i] = 9;
          }
        }
      }
      """;

  /** The counter counts down to zero, so the index stays inside the array. */
  private static final String THE_COUNTER_COUNTS_DOWN =
      """
      class Lc4 {
        void go() {
          int[] items = new int[4];
          for (int i = 3; i >= 0; i--) {
            items[i] = 9;
          }
        }
      }
      """;

  /** The bound is below the length, so the index stays inside the array. */
  private static final String THE_BOUND_IS_BELOW_THE_LENGTH =
      """
      class Lc5 {
        void go() {
          int[] items = new int[4];
          for (int i = 0; i < 3; i++) {
            items[i] = 9;
          }
        }
      }
      """;

  /** The index comes from outside the program, so it may be negative. */
  private static final String THE_INDEX_COMES_FROM_OUTSIDE =
      """
      class Lc6 {
        void go(int other) {
          int[] items = new int[4];
          for (int i = 0; i < items.length; i++) {
            items[other] = 9;
          }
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
  void theCounterCountsToAnotherArrayAndItFires() throws Exception {
    List<Finding> found = scan(THE_COUNTER_COUNTS_TO_ANOTHER_ARRAY, "Lc1.java");

    assertThat(found)
        .as(
            "CWE-129: the counter counts to the length of a four-element array, and it writes into"
                + " a two-element one -- so the counter reaches past the end of the small one")
        .isNotEmpty();
    assertThat(found.get(0).flow())
        .as("the reason is the upper bound: the index reaches the length")
        .contains(">=");
  }

  @Test
  void theCounterCountsToAConstantAndItFires() throws Exception {
    List<Finding> found = scan(THE_COUNTER_COUNTS_TO_A_CONSTANT, "Lc2.java");

    assertThat(found)
        .as(
            "CWE-129: the counter counts to 4 and it writes into a two-element array -- so the"
                + " index reaches past the end")
        .isNotEmpty();
    assertThat(found.get(0).flow())
        .as("the reason is the upper bound: the index reaches the length")
        .contains(">=");
  }

  @Test
  void theCounterCountsToTheSameArrayAndItIsSilent() throws Exception {
    assertThat(scan(THE_COUNTER_COUNTS_TO_THE_SAME_ARRAY, "Lc3.java"))
        .as(
            "CWE-129: the counter counts to the length of the array it writes into, so it stops"
                + " below the length and the index is inside it")
        .isEmpty();
  }

  @Test
  void theCounterCountsDownAndItIsSilent() throws Exception {
    assertThat(scan(THE_COUNTER_COUNTS_DOWN, "Lc4.java"))
        .as(
            "CWE-129: the counter counts down from 3 to 0, so the index is one of 3, 2, 1 and 0 --"
                + " all of them inside a four-element array")
        .isEmpty();
  }

  @Test
  void theBoundIsBelowTheLengthAndItIsSilent() throws Exception {
    assertThat(scan(THE_BOUND_IS_BELOW_THE_LENGTH, "Lc5.java"))
        .as(
            "CWE-129: the counter counts to 3 and the array holds four elements, so the index is"
                + " one of 0, 1 and 2 -- all of them inside it")
        .isEmpty();
  }

  @Test
  void theIndexFromOutsideIsStillReported() throws Exception {
    List<Finding> found = scan(THE_INDEX_COMES_FROM_OUTSIDE, "Lc6.java");

    assertThat(found)
        .as(
            "CWE-129: the index comes from outside the program, so it may be negative -- the loop's"
                + " bound says nothing about it")
        .isNotEmpty();
    assertThat(found.get(0).flow())
        .as("the reason is the lower bound: the index may be negative")
        .contains("< 0");
  }
}
