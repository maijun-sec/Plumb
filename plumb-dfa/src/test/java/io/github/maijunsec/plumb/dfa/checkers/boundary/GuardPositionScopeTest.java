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
 * A guard is in force on the path that reached it, and nowhere else.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The boundary checker kept its guards in a table keyed by variable, appended to it for the
 * whole function, and never removed one. Two consequences followed:
 *
 * <ol>
 *   <li>a guard proved on one branch reached a sink on a sibling branch;
 *   <li>a guard proved about a value stopped applying once the variable was assigned a new value.
 * </ol>
 *
 * <p>The first one cost a true positive. The corpus shape:
 *
 * <pre>{@code
 * if (flag) { data = Byte.MIN_VALUE; } else { data = 2; }
 * if (flag) {
 *   if (data < 0) {
 *     byte result = (byte) (data * 2);   // can underflow: data may be -128
 *   }
 * } else {
 *   if (data < 0) {
 *     if (data > (Byte.MIN_VALUE / 2)) {  // the guard lives on THIS branch only
 *       byte result = (byte) (data * 2); // cannot underflow
 *     }
 *   }
 * }
 * }</pre>
 *
 * <p>The bound {@code Byte.MIN_VALUE / 2} folds to -64, so the checker derived the guard {@code
 * data > -64}. Because the guard table was not scoped, that bound was met with the {@code data < 0}
 * guard of the <em>other</em> branch as well: {@code data} came out as {@code [-63, -1]}, so {@code
 * data * 2} came out as {@code [-126, -2]}, whose lower bound is above {@code Byte.MIN_VALUE}. The
 * multiplication that can underflow was refuted as impossible.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a guard on a sibling branch does not protect the sink on this branch — the multiplication
 *       that can underflow is still reported;
 *   <li>a guard on a sibling branch does protect the sink inside that branch — the multiplication
 *       that cannot underflow is not reported;
 *   <li>a guard established AFTER the sink does not apply to it — the division is still reported;
 *   <li>a guard established BEFORE the sink does apply to it — the division is not reported;
 *   <li>a guard does NOT apply after the branch it guarded — the code after a branch is reached
 *       from both arms, so the divisor may be zero there and the division is reported;
 *   <li>a guard established before the variable was assigned does not apply to the new value — the
 *       division is still reported;
 *   <li>a guard established after the variable was assigned does apply — the division is not
 *       reported;
 *   <li>a guard that does not hold for the new value is not a fact — the division is still
 *       reported.
 * </ul>
 *
 * <p>The first and the fifth are the claims: they turn red when the scoping is removed. The other
 * four are the controls: without them, "the rule learned the guard" and "the rule stopped
 * reporting" would be the same claim. The third is a control for a property the scoping does not
 * have to provide — along a straight line the guard is emitted after the sink, so it was never in
 * the table yet; it is there to pin that down, because the blocks are walked in reverse post-order
 * and a guard on a later block CAN reach an earlier sink.
 *
 * <p>The last one is a control for the guard itself: a guard that the value contradicts is not a
 * fact about the path, and using it to refute a finding would swallow one that is real.
 */
class GuardPositionScopeTest {

  private static final String UNDERFLOW_RULE = "dfa-boundary-integer-underflow";
  private static final String DIV_ZERO_RULE = "dfa-boundary-divide-by-zero";

  /**
   * The corpus shape: one branch multiplies without a bound, the sibling branch multiplies under
   * one.
   */
  private static final String GUARD_ON_SIBLING_BRANCH =
      """
      class GuardOnSiblingBranch {
        void go(boolean flag) {
          byte data;
          if (flag) {
            data = Byte.MIN_VALUE;
          } else {
            data = 2;
          }
          if (flag) {
            if (data < 0) {
              byte result = (byte) (data * 2); // SINK_WITHOUT_BOUND
              System.out.println(result);
            }
          } else {
            if (data < 0) {
              if (data > (Byte.MIN_VALUE / 2)) {
                byte result = (byte) (data * 2); // SINK_WITH_BOUND
                System.out.println(result);
              }
            }
          }
        }
      }
      """;

  /** The division sits before the guard that would protect it. */
  private static final String GUARD_AFTER_SINK =
      """
      class GuardAfterSink {
        void go(int data) {
          int result = 100 / data;
          System.out.println(result);
          if (data > 0) {
            System.out.println(data);
          }
        }
      }
      """;

  /** The guard that protects the division sits before it. */
  private static final String GUARD_BEFORE_SINK =
      """
      class GuardBeforeSink {
        void go(int data) {
          if (data > 0) {
            int result = 100 / data;
            System.out.println(result);
          }
        }
      }
      """;

  /**
   * The division sits after the branch the guard proved.
   *
   * <p>The guard holds inside the arm the branch took. The code after the branch is reached from
   * BOTH arms, so the divisor may be zero there: the guard does not hold on that path.
   */
  private static final String SINK_AFTER_THE_BRANCH =
      """
      class SinkAfterTheBranch {
        void go(int data) {
          if (data > 0) {
            System.out.println(data);
          }
          int result = 100 / data; // SINK
          System.out.println(result);
        }
      }
      """;

  /** The guard is proved about the old value of the variable. */
  private static final String GUARD_BEFORE_ASSIGNMENT =
      """
      class GuardBeforeAssignment {
        void go(int data) {
          if (data > 0) {
            System.out.println(data);
          }
          data = 0;
          int result = 100 / data;
          System.out.println(result);
        }
      }
      """;

  /**
   * The guard is proved about the new value of the variable.
   *
   * <p>The new value is 5, so the guard `data > 0` HOLDS for it: the guard is a fact about this
   * path, and the division by 5 cannot divide by zero. The value has to be one the guard holds -- a
   * new value the guard does not hold is a different case, and it is covered by {@code
   * aGuardThatDoesNotHoldIsNotAFact}.
   */
  private static final String GUARD_AFTER_ASSIGNMENT =
      """
      class GuardAfterAssignment {
        void go(int data) {
          data = 5;
          if (data > 0) {
            System.out.println(data);
          }
          int result = 100 / data;
          System.out.println(result);
        }
      }
      """;

  /**
   * The guard does not hold for the new value of the variable.
   *
   * <p>The new value is 0 and the guard says `data > 0`, so the guard is FALSE on this path: the
   * arm it guards cannot run, and the code after the branch runs on the other arm. The divisor is
   * still 0, so the division divides by zero -- and a guard that does not hold must not be used to
   * refute that.
   */
  private static final String GUARD_FALSE_AFTER_ASSIGNMENT =
      """
      class GuardFalseAfterAssignment {
        void go(int data) {
          data = 0;
          if (data > 0) {
            System.out.println(data);
          }
          int result = 100 / data; // SINK
          System.out.println(result);
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aGuardOnASiblingBranchDoesNotProtectTheSink() throws Exception {
    List<Finding> findings = scan(GUARD_ON_SIBLING_BRANCH, "GuardOnSiblingBranch.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "GuardOnSiblingBranch.java"))
        .as(
            "the bound `data > Byte.MIN_VALUE / 2` was proved on the other branch, so on this"
                + " branch `data` may still be Byte.MIN_VALUE and the multiplication may underflow"
                + " — the guard must not reach across branches")
        .extracting(Finding::line)
        .containsExactly(lineOf(GUARD_ON_SIBLING_BRANCH, "SINK_WITHOUT_BOUND"));
  }

  @Test
  void aGuardOnASiblingBranchStillProtectsItsOwnSink() throws Exception {
    List<Finding> findings = scan(GUARD_ON_SIBLING_BRANCH, "GuardOnSiblingBranch.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "GuardOnSiblingBranch.java"))
        .as(
            "inside the branch that carries the bound, `data * 2` cannot underflow — scoping the"
                + " guard must not cost the rule its own refutation")
        .extracting(Finding::line)
        .doesNotContain(lineOf(GUARD_ON_SIBLING_BRANCH, "SINK_WITH_BOUND"));
  }

  @Test
  void aGuardEstablishedAfterTheSinkDoesNotApplyToIt() throws Exception {
    List<Finding> findings = scan(GUARD_AFTER_SINK, "GuardAfterSink.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "GuardAfterSink.java"))
        .as("the guard is proved after the division, so the divisor may still be zero there")
        .hasSize(1);
  }

  @Test
  void aGuardEstablishedBeforeTheSinkAppliesToIt() throws Exception {
    List<Finding> findings = scan(GUARD_BEFORE_SINK, "GuardBeforeSink.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "GuardBeforeSink.java"))
        .as("the guard is proved before the division, so the divisor cannot be zero there")
        .isEmpty();
  }

  @Test
  void aGuardDoesNotApplyAfterTheBranchItGuarded() throws Exception {
    List<Finding> findings = scan(SINK_AFTER_THE_BRANCH, "SinkAfterTheBranch.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "SinkAfterTheBranch.java"))
        .as(
            "the guard holds inside the arm the branch took; the code after the branch is reached"
                + " from BOTH arms, so the divisor may be zero there and the division divides by"
                + " zero -- a guard that does not hold on the path must not refute it")
        .extracting(Finding::line)
        .containsExactly(lineOf(SINK_AFTER_THE_BRANCH, "SINK"));
  }

  @Test
  void aGuardAboutTheOldValueDoesNotApplyToTheNewOne() throws Exception {
    List<Finding> findings = scan(GUARD_BEFORE_ASSIGNMENT, "GuardBeforeAssignment.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "GuardBeforeAssignment.java"))
        .as(
            "the guard was proved about the old value; after `data = 0` the divisor is zero, so the"
                + " guard must not carry over to the new value")
        .hasSize(1);
  }

  @Test
  void aGuardAboutTheNewValueAppliesToIt() throws Exception {
    List<Finding> findings = scan(GUARD_AFTER_ASSIGNMENT, "GuardAfterAssignment.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "GuardAfterAssignment.java"))
        .as(
            "the guard is proved after the assignment, so it applies to the value the variable"
                + " holds")
        .isEmpty();
  }

  @Test
  void aGuardThatDoesNotHoldIsNotAFact() throws Exception {
    List<Finding> findings = scan(GUARD_FALSE_AFTER_ASSIGNMENT, "GuardFalseAfterAssignment.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "GuardFalseAfterAssignment.java"))
        .as(
            "the guard says `data > 0` and the new value is 0, so the guard does not hold: the"
                + " arm it guards cannot run, and the code after the branch runs on the other arm"
                + " with the divisor still 0 -- a guard that is not a fact must not refute the"
                + " divide by zero that is real")
        .extracting(Finding::line)
        .containsExactly(lineOf(GUARD_FALSE_AFTER_ASSIGNMENT, "SINK"));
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
        new DfaEngine(
                base,
                List.of(new DivZeroConstraintChecker(), new UnderflowConstraintChecker()),
                "global",
                null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
