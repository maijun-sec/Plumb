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
 * The counter of a loop is bounded from above; the bound must not make it look unbounded below.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The lower bound of an index asks one question: can the index be negative? The answer is read
 * from the live range, and the live range is JOINED with the interval a comparison implies.
 *
 * <p>The interval a comparison implies has two ends, and only one of them is a fact. {@code index <
 * 3} says the index is at most 2; the other end of the interval is the type's minimum, which the
 * comparison says nothing about. A join keeps the WIDER of the two intervals, so the type's minimum
 * was dragged into the live range -- and the live range stopped saying that a counter which starts
 * at 0 cannot be negative.
 *
 * <p>So {@code for (int index = 0; index < 3; index++) { data[index] = 1; }} was reported as an
 * index that may be negative. Writing the same fact out loud -- {@code if (index >= 0)} -- silenced
 * the report, so the two programs differed only in whether the redundant guard was written down.
 *
 * <h2>What the engine does now</h2>
 *
 * <p>The interval a comparison implies takes the end the comparison STATES and the end the variable
 * has been ASSIGNED -- the range of the values the program has actually put into it. The type's end
 * is what that range says when the variable came from outside and nothing is known about it, so a
 * parameter keeps the old behaviour word for word.
 *
 * <p>The end comes from the ASSIGNED range and not from the live one because the live range already
 * carries the ends of the comparisons that came before: two comparisons that a disjunction joins
 * are facts about DIFFERENT paths, and the live range is the envelope of both. Taking its end for a
 * third comparison would cut that envelope down to one arm of the disjunction, and the guard that
 * proves the bounds of the path that falls through would then contradict it.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a counter bounded by a constant is not reported for the lower bound;
 *   <li>the same program with the guard written out is not reported either -- the two agree;
 *   <li>an index that comes from outside the program is still reported;
 *   <li>a counter that really does count below zero is still reported;
 *   <li>a counter that counts down to zero is not reported;
 *   <li>the bound the loop states is still used: an index it pushes past the end is reported.
 * </ul>
 */
class ArrayBoundsLoopGuardTest {

  private static final String OOB_RULE = "dfa-boundary-array-out-of-bounds";

  /** A counter that starts at 0 and is bounded from above by a constant. */
  private static final String COUNTER_WITH_A_CONSTANT_BOUND =
      """
      class CounterWithAConstantBound {
        void go() {
          int[] data = new int[4];
          for (int index = 0; index < 3; index++) {
            data[index] = 1; // LOOP_SINK
          }
        }
      }
      """;

  /** The same program with the fact the loop already states written out. */
  private static final String THE_GUARD_WRITTEN_OUT =
      """
      class TheGuardWrittenOut {
        void go() {
          int[] data = new int[4];
          for (int index = 0; index < 3; index++) {
            if (index >= 0) {
              data[index] = 1; // GUARDED_SINK
            }
          }
        }
      }
      """;

  /** The index comes from outside the program, so it may be negative. */
  private static final String AN_INDEX_FROM_OUTSIDE =
      """
      class AnIndexFromOutside {
        void go(int other) {
          int[] data = new int[4];
          for (int index = 0; index < 3; index++) {
            data[other] = 1; // OUTSIDE_SINK
          }
        }
      }
      """;

  /** The counter counts below zero, so the index really can be negative. */
  private static final String A_COUNTER_THAT_COUNTS_BELOW_ZERO =
      """
      class ACounterThatCountsBelowZero {
        void go() {
          int[] data = new int[4];
          int index = 0;
          while (index > -5) {
            data[index] = 1; // BELOW_ZERO_SINK
            index = index - 1;
          }
        }
      }
      """;

  /** The counter counts down to zero, so the index never goes below it. */
  private static final String A_COUNTER_THAT_COUNTS_DOWN_TO_ZERO =
      """
      class ACounterThatCountsDownToZero {
        void go() {
          int[] data = new int[4];
          for (int index = 3; index >= 0; index--) {
            data[index] = 1; // DOWN_TO_ZERO_SINK
          }
        }
      }
      """;

  /** The loop's bound pushes the index past the end of the array. */
  private static final String THE_INDEX_THE_LOOP_PUSHES_PAST_THE_END =
      """
      class TheIndexTheLoopPushesPastTheEnd {
        void go() {
          int[] data = new int[4];
          for (int index = 0; index < 3; index++) {
            data[index + 5] = 1; // PAST_THE_END_SINK
          }
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aCounterBoundedByAConstantIsNotReportedForTheLowerBound() throws Exception {
    List<Finding> findings = scan(COUNTER_WITH_A_CONSTANT_BOUND, "CounterWithAConstantBound.java");

    assertThat(inFile(findings, OOB_RULE, "CounterWithAConstantBound.java"))
        .as(
            "the counter starts at 0 and the loop only raises it, so the index cannot be negative"
                + " -- the bound the loop states is about the top of the range, and it must not"
                + " cost the bottom of it")
        .isEmpty();
  }

  @Test
  void theSameProgramWithTheGuardWrittenOutAgrees() throws Exception {
    List<Finding> findings = scan(THE_GUARD_WRITTEN_OUT, "TheGuardWrittenOut.java");

    assertThat(inFile(findings, OOB_RULE, "TheGuardWrittenOut.java"))
        .as(
            "writing the redundant guard out changes nothing -- the two programs say the same thing"
                + " about the index, so they get the same answer")
        .isEmpty();
  }

  @Test
  void anIndexThatComesFromOutsideIsStillReported() throws Exception {
    List<Finding> findings = scan(AN_INDEX_FROM_OUTSIDE, "AnIndexFromOutside.java");

    assertThat(inFile(findings, OOB_RULE, "AnIndexFromOutside.java"))
        .as(
            "the index is a parameter, so it may hold any value -- the loop's bound is about the"
                + " counter, not about this index")
        .extracting(Finding::line)
        .containsExactly(lineOf(AN_INDEX_FROM_OUTSIDE, "OUTSIDE_SINK"));
  }

  @Test
  void aCounterThatCountsBelowZeroIsStillReported() throws Exception {
    List<Finding> findings =
        scan(A_COUNTER_THAT_COUNTS_BELOW_ZERO, "ACounterThatCountsBelowZero.java");

    assertThat(inFile(findings, OOB_RULE, "ACounterThatCountsBelowZero.java"))
        .as(
            "the loop runs while the counter is above -5 and lowers it every time, so the counter"
                + " does go below zero -- and the index is the counter")
        .extracting(Finding::line)
        .containsExactly(lineOf(A_COUNTER_THAT_COUNTS_BELOW_ZERO, "BELOW_ZERO_SINK"));
  }

  @Test
  void aCounterThatCountsDownToZeroIsNotReported() throws Exception {
    List<Finding> findings =
        scan(A_COUNTER_THAT_COUNTS_DOWN_TO_ZERO, "ACounterThatCountsDownToZero.java");

    assertThat(inFile(findings, OOB_RULE, "ACounterThatCountsDownToZero.java"))
        .as(
            "the loop stops at zero, so the counter never goes below it -- the index is inside the"
                + " array")
        .isEmpty();
  }

  @Test
  void theIndexTheLoopPushesPastTheEndIsStillReported() throws Exception {
    List<Finding> findings =
        scan(THE_INDEX_THE_LOOP_PUSHES_PAST_THE_END, "TheIndexTheLoopPushesPastTheEnd.java");

    assertThat(inFile(findings, OOB_RULE, "TheIndexTheLoopPushesPastTheEnd.java"))
        .as(
            "the loop's bound still says where the counter reaches, and the counter plus five is"
                + " past the end of a four-element array -- the bound the loop states is used")
        .extracting(Finding::line)
        .containsExactly(lineOf(THE_INDEX_THE_LOOP_PUSHES_PAST_THE_END, "PAST_THE_END_SINK"));
  }

  /** The findings a scan reported for one rule in one file of the program. */
  private static List<Finding> inFile(List<Finding> findings, String ruleId, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      if (!ruleId.equals(f.ruleId())) continue;
      if ((f.filePath() == null ? "" : f.filePath()).contains(fileName)) out.add(f);
    }
    return out;
  }

  /**
   * The line a marker sits on, counted the way the scanner counts them: the text block's first line
   * is line 1 of the written file.
   */
  private static int lineOf(String source, String marker) {
    String[] lines = source.split("\n");
    for (int i = 0; i < lines.length; i++) {
      if (lines[i].contains(marker)) return i + 1;
    }
    throw new IllegalStateException("no marker " + marker + " in the source");
  }

  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(base, List.of(new ArrayBoundsConstraintChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
