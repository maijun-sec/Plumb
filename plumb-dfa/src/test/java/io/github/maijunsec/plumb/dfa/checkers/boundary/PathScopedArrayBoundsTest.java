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
 * A guard bounds the arm the branch takes, and the arm it falls through to is not bounded by it.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The array-bounds rule asked "can this index be negative?" and refuted the question with the
 * guard the branch had established:
 *
 * <pre>{@code
 * if (length >= 0 && length < data.length) {
 *   int ok = data[length];    // in bounds: the guard holds here
 * } else {
 *   int bad = data[length];    // OUT of bounds: the guard does NOT hold here
 * }
 * }</pre>
 *
 * <p>The guard was established before BOTH accesses, so a scope that asked "was it established
 * before the sink?" said yes at both of them, and the access in the else arm was refuted as
 * impossible. The finding that was lost is a certain defect: the else arm is reached exactly when
 * the bounds do not hold.
 *
 * <p>The scope that answers the question is the PATH: the engine's position-indexed guard snapshot
 * carries the guard at the first access and carries nothing at the second, because the else arm is
 * reached when the guard fails.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>the access in the arm the branch tested is not reported -- the guard holds there;
 *   <li>the access in the arm the branch falls through to IS reported -- the guard does not hold
 *       there, and the index may be negative;
 *   <li>an access with no guard at all is reported, so the rule did not simply stop reporting.
 * </ul>
 */
class PathScopedArrayBoundsTest {

  private static final String OOB_RULE = "dfa-boundary-array-out-of-bounds";

  /** The branch bounds the index, and both arms read the array with it. */
  private static final String GUARDED_BOTH_ARMS =
      """
      class GuardedBothArms {
        void go(int[] data, int length) {
          if (length >= 0 && length < data.length) {
            int ok = data[length]; // SINK_IN_BOUND_ARM
            System.out.println(ok);
          } else {
            int bad = data[length]; // SINK_IN_FALL_THROUGH_ARM
            System.out.println(bad);
          }
        }
      }
      """;

  /** Nothing bounds the index at all. */
  private static final String UNGUARDED =
      """
      class Unguarded {
        void go(int[] data, int length) {
          int bad = data[length]; // SINK
          System.out.println(bad);
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void theArmTheBranchFallsThroughToIsNotBoundedByItsGuard() throws Exception {
    List<Finding> findings = scan(GUARDED_BOTH_ARMS, "GuardedBothArms.java");

    assertThat(inFile(findings, OOB_RULE, "GuardedBothArms.java"))
        .as(
            "the else arm is reached exactly when the bounds do NOT hold, so the index may be"
                + " negative there and the access can leave the array -- the guard of the other"
                + " arm must not refute it")
        .extracting(Finding::line)
        .containsExactly(lineOf(GUARDED_BOTH_ARMS, "SINK_IN_FALL_THROUGH_ARM"));
  }

  @Test
  void theArmTheBranchTestedIsStillBoundedByItsGuard() throws Exception {
    List<Finding> findings = scan(GUARDED_BOTH_ARMS, "GuardedBothArms.java");

    assertThat(inFile(findings, OOB_RULE, "GuardedBothArms.java"))
        .as(
            "inside the arm the branch tested the index is inside the array, so the access there"
                + " must not be reported -- scoping the guard must not cost the rule its own"
                + " refutation")
        .extracting(Finding::line)
        .doesNotContain(lineOf(GUARDED_BOTH_ARMS, "SINK_IN_BOUND_ARM"));
  }

  @Test
  void anAccessWithNoGuardIsStillReported() throws Exception {
    List<Finding> findings = scan(UNGUARDED, "Unguarded.java");

    assertThat(inFile(findings, OOB_RULE, "Unguarded.java"))
        .as("nothing bounds the index, so the access can leave the array")
        .extracting(Finding::line)
        .containsExactly(lineOf(UNGUARDED, "SINK"));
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
