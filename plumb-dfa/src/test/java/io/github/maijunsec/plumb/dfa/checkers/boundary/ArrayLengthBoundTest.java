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
 * The length of an array whose size is a VARIABLE.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The upper bound asks whether the index can reach past the end, and it can only answer when it
 * knows how long the array is. It knew a length only when the allocation's size was a constant, so
 * {@code new int[data]} -- the shape every "array of attacker-controlled size" program has -- was
 * silent, whatever the guard said.
 *
 * <p>What the analysis can name about such an array is the BOUND a guard put on its size where the
 * array was made: {@code if (data >= 0)} says the length is at least 0, and a write to index 0 then
 * reaches past the end of an array of length 0; {@code if (data > 0)} says the length is at least
 * 1, and the same write is inside. That difference is the whole defect, and it is a question about
 * the LENGTH rather than about the index.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a guard that allows a length of zero is reported;
 *   <li>a guard that forbids it is not;
 *   <li>an index below the bound is not reported, and an index at the bound is;
 *   <li>a size with no guard at all reports no upper bound -- the type's own floor is not a fact;
 *   <li>an index derived from the size reports no upper bound -- it moves with the length, and
 *       intervals cannot say which of the two is larger;
 *   <li>a constant length keeps the answer it always had.
 * </ul>
 *
 * <p>Only the UPPER bound is asserted. The rule has a second half -- a size or an index that may be
 * negative -- and that half has its own answer for two of these shapes: an unguarded size can be
 * negative, and so can an index one below it. Both are defects in their own right, and the tests
 * here say nothing about them.
 */
class ArrayLengthBoundTest {

  private static final String OOB_RULE = "dfa-boundary-array-out-of-bounds";

  /** The guard allows a length of zero, and the write is to index 0. */
  private static final String GUARD_ALLOWS_ZERO =
      """
      class GuardAllowsZero {
        void go(int data) {
          if (data >= 0) {
            int[] array = new int[data];
            array[0] = 1; // ZERO_SINK
          }
        }
      }
      """;

  /** The same program with the guard one step tighter: the length is at least 1. */
  private static final String GUARD_FORBIDS_ZERO =
      """
      class GuardForbidsZero {
        void go(int data) {
          if (data > 0) {
            int[] array = new int[data];
            array[0] = 1; // SAFE_SINK
          }
        }
      }
      """;

  /** The bound is 2 and the index is 1: the index is inside whatever the array is. */
  private static final String INDEX_BELOW_THE_BOUND =
      """
      class IndexBelowTheBound {
        void go(int data) {
          if (data >= 2) {
            int[] array = new int[data];
            array[1] = 1; // BELOW_SINK
          }
        }
      }
      """;

  /** The bound is 2 and the index is 2: an array of length 2 does not hold index 2. */
  private static final String INDEX_AT_THE_BOUND =
      """
      class IndexAtTheBound {
        void go(int data) {
          if (data >= 2) {
            int[] array = new int[data];
            array[2] = 1; // AT_SINK
          }
        }
      }
      """;

  /** No guard at all: nothing in force bounds the size from below. */
  private static final String NO_GUARD =
      """
      class NoGuard {
        void go(int data) {
          int[] array = new int[data];
          array[0] = 1; // UNGUARDED_SINK
        }
      }
      """;

  /** The index is derived from the size, so it moves with the length. */
  private static final String INDEX_DERIVED_FROM_THE_SIZE =
      """
      class IndexDerivedFromTheSize {
        void go(int data) {
          if (data >= 0) {
            int[] array = new int[data];
            array[data - 1] = 1; // DERIVED_SINK
          }
        }
      }
      """;

  /** A length the program chose: the answer this rule always gave. */
  private static final String CONSTANT_LENGTH =
      """
      class ConstantLength {
        void go() {
          int[] array = new int[4];
          array[0] = 1; // CONSTANT_SINK
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aGuardThatAllowsALengthOfZeroIsReported() throws Exception {
    List<Finding> findings = scan(GUARD_ALLOWS_ZERO, "GuardAllowsZero.java");

    assertThat(upperBoundIn(findings, "GuardAllowsZero.java"))
        .as(
            "the guard says the size is not negative, so the array may have no element at all --"
                + " and the write is to index 0")
        .extracting(Finding::line)
        .containsExactly(lineOf(GUARD_ALLOWS_ZERO, "ZERO_SINK"));
  }

  @Test
  void aGuardThatForbidsALengthOfZeroIsNotReported() throws Exception {
    List<Finding> findings = scan(GUARD_FORBIDS_ZERO, "GuardForbidsZero.java");

    assertThat(upperBoundIn(findings, "GuardForbidsZero.java"))
        .as("the guard says the size is at least 1, so index 0 is inside whatever the array is")
        .isEmpty();
  }

  @Test
  void anIndexBelowTheBoundIsNotReported() throws Exception {
    List<Finding> findings = scan(INDEX_BELOW_THE_BOUND, "IndexBelowTheBound.java");

    assertThat(upperBoundIn(findings, "IndexBelowTheBound.java"))
        .as("the array is at least 2 long, and the index is 1")
        .isEmpty();
  }

  @Test
  void anIndexAtTheBoundIsReported() throws Exception {
    List<Finding> findings = scan(INDEX_AT_THE_BOUND, "IndexAtTheBound.java");

    assertThat(upperBoundIn(findings, "IndexAtTheBound.java"))
        .as("the array may be exactly 2 long, and an array of length 2 has no index 2")
        .extracting(Finding::line)
        .containsExactly(lineOf(INDEX_AT_THE_BOUND, "AT_SINK"));
  }

  @Test
  void aSizeWithNoGuardReportsNoUpperBound() throws Exception {
    List<Finding> findings = scan(NO_GUARD, "NoGuard.java");

    assertThat(upperBoundIn(findings, "NoGuard.java"))
        .as(
            "nothing in force bounds the size from below -- the type's own floor is not a fact, and"
                + " a rule that cannot say something does not report it")
        .isEmpty();
  }

  @Test
  void anIndexDerivedFromTheSizeReportsNoUpperBound() throws Exception {
    List<Finding> findings = scan(INDEX_DERIVED_FROM_THE_SIZE, "IndexDerivedFromTheSize.java");

    assertThat(upperBoundIn(findings, "IndexDerivedFromTheSize.java"))
        .as(
            "the index is one below the size, so it moves with the length and is always inside --"
                + " comparing the largest index with the smallest length would say otherwise")
        .isEmpty();
  }

  @Test
  void aConstantLengthKeepsItsAnswer() throws Exception {
    List<Finding> findings = scan(CONSTANT_LENGTH, "ConstantLength.java");

    assertThat(upperBoundIn(findings, "ConstantLength.java"))
        .as("the array has four elements and the index is 0")
        .isEmpty();
  }

  /** The findings this rule reported in one file of the program. */
  private static List<Finding> inFile(List<Finding> findings, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      if (!OOB_RULE.equals(f.ruleId())) continue;
      if ((f.filePath() == null ? "" : f.filePath()).contains(fileName)) out.add(f);
    }
    return out;
  }

  /**
   * The findings of the UPPER-bound half in one file: the ones that say an index can reach past the
   * end of the array.
   *
   * <p>The other half of the rule reports a size or an index that may be negative, and its findings
   * say so with {@code <} in the flow. The two halves answer different questions, and a shape can
   * be silent for one and reported for the other -- both on the same instruction, so the
   * instruction alone does not tell them apart.
   */
  private static List<Finding> upperBoundIn(List<Finding> findings, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : inFile(findings, fileName)) {
      String flow = f.flow() == null ? "" : f.flow();
      if (flow.contains(">=")) out.add(f);
    }
    return out;
  }

  /** The line a marker sits on, counted the way the scanner counts them. */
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
