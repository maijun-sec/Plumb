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
 * The arm of a constant branch that cannot run decides nothing.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The boundary checker read every instruction of the function, including the ones no execution
 * can reach. The arm of a constant branch that is not taken is such an instruction, and the checker
 * took what it said at face value.
 *
 * <p>The blocks are walked in reverse post-order, and that order is not the order the program runs
 * in: the arm that runs first is often walked second. So the dead arm's assignment reached the sink
 * AFTER the live arm's assignment, and overwrote it:
 *
 * <pre>{@code
 * if (false) { data = 0.0f; } else { data = 2.0f; }
 * int result = (int) (100.0 / data);   // data is 2.0f -- the division is safe
 * }</pre>
 *
 * <p>The checker saw {@code data} as {@code 0.0f} at the division and reported a divide by zero
 * that cannot happen. The same shape hid a real finding the other way round: a dead arm that
 * assigned a value that is not zero made the division look safe.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>the dead arm's assignment does not decide the value at the sink — the division is not
 *       reported;
 *   <li>a sink inside the dead arm is not reported — the code cannot run;
 *   <li>the dead arm's assignment does not hide a finding at the join — the division is reported;
 *   <li>a sink in the live arm of a constant branch is still reported;
 *   <li>a division by a value the analysis does not know is still reported;
 *   <li>a branch on a variable keeps both arms — the rule is about constant conditions only;
 *   <li>a sink inside a catch handler is still reported — the handler runs when the code before it
 *       throws.
 * </ul>
 *
 * <p>The first three are the claims: they turn red when the dead-arm rule is removed. The other
 * four are the controls: without them, "the rule learned that the arm is dead" and "the rule
 * stopped reporting" would be the same claim.
 */
class ConstantBranchReachabilityTest {

  private static final String DIV_ZERO_RULE = "dfa-boundary-divide-by-zero";

  /** The dead arm assigns a value the live arm does not. */
  private static final String DEAD_ARM_ASSIGNS =
      """
      class DeadArmAssigns {
        void go() {
          float data;
          if (false) {
            data = 0.0f; // DEAD_ASSIGNMENT
          } else {
            data = 2.0f;
          }
          int result = (int) (100.0 / data); // SAFE_SINK
          System.out.println(result);
        }
      }
      """;

  /** The sink sits inside the arm that cannot run. */
  private static final String SINK_INSIDE_THE_DEAD_ARM =
      """
      class SinkInsideTheDeadArm {
        void go() {
          int data = 0;
          if (false) {
            int result = 100 / data; // DEAD_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** The dead arm assigns a value that is not zero. */
  private static final String DEAD_ARM_HIDES_THE_FINDING =
      """
      class DeadArmHidesTheFinding {
        void go(int data) {
          if (false) {
            data = 5; // DEAD_JOIN_ASSIGNMENT
          }
          int result = 100 / data; // JOIN_SINK
          System.out.println(result);
        }
      }
      """;

  /** The sink sits inside the arm that runs. */
  private static final String SINK_INSIDE_THE_LIVE_ARM =
      """
      class SinkInsideTheLiveArm {
        void go() {
          int data = 0;
          if (true) {
            int result = 100 / data; // LIVE_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** The divisor is a value the analysis does not know. */
  private static final String UNKNOWN_DIVISOR =
      """
      class UnknownDivisor {
        void go(int data) {
          int result = 100 / data; // UNKNOWN_SINK
          System.out.println(result);
        }
      }
      """;

  /** The condition is a variable, so both arms can run. */
  private static final String VARIABLE_CONDITION =
      """
      class VariableCondition {
        void go(boolean flag) {
          int data;
          if (flag) {
            data = 0; // VARIABLE_ARM_ASSIGNMENT
          } else {
            data = 2;
          }
          int result = 100 / data; // VARIABLE_SINK
          System.out.println(result);
        }
      }
      """;

  /** The catch handler runs when the code before it throws. */
  private static final String CATCH_HANDLER =
      """
      class CatchHandler {
        void go(int data) {
          try {
            int result = 100 / data; // TRY_SINK
            System.out.println(result);
          } catch (ArithmeticException e) {
            int zero = 0;
            int other = 100 / zero; // CATCH_SINK
            System.out.println(other);
          }
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void theDeadArmDoesNotDecideTheValueAtTheSink() throws Exception {
    List<Finding> findings = scan(DEAD_ARM_ASSIGNS, "DeadArmAssigns.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "DeadArmAssigns.java"))
        .as(
            "the arm that cannot run assigned 0.0f, and it was walked after the arm that does run"
                + " -- the divisor is 2.0f, so the division cannot divide by zero")
        .isEmpty();
  }

  @Test
  void aSinkInsideTheDeadArmIsNotReported() throws Exception {
    List<Finding> findings = scan(SINK_INSIDE_THE_DEAD_ARM, "SinkInsideTheDeadArm.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "SinkInsideTheDeadArm.java"))
        .as("the division sits in the arm of `if (false)`, which cannot run")
        .isEmpty();
  }

  @Test
  void theDeadArmDoesNotHideAFindingAtTheJoin() throws Exception {
    List<Finding> findings = scan(DEAD_ARM_HIDES_THE_FINDING, "DeadArmHidesTheFinding.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "DeadArmHidesTheFinding.java"))
        .as(
            "the arm that cannot run assigned 5, and the divisor is the parameter -- the value the"
                + " program really has is whatever came in, so the division may divide by zero")
        .extracting(Finding::line)
        .containsExactly(lineOf(DEAD_ARM_HIDES_THE_FINDING, "JOIN_SINK"));
  }

  @Test
  void aSinkInsideTheLiveArmIsStillReported() throws Exception {
    List<Finding> findings = scan(SINK_INSIDE_THE_LIVE_ARM, "SinkInsideTheLiveArm.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "SinkInsideTheLiveArm.java"))
        .as("the arm of `if (true)` runs, and the divisor is zero there")
        .extracting(Finding::line)
        .containsExactly(lineOf(SINK_INSIDE_THE_LIVE_ARM, "LIVE_SINK"));
  }

  @Test
  void aDivisionByAnUnknownValueIsStillReported() throws Exception {
    List<Finding> findings = scan(UNKNOWN_DIVISOR, "UnknownDivisor.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "UnknownDivisor.java"))
        .as("the divisor is a parameter, so it may be zero")
        .extracting(Finding::line)
        .containsExactly(lineOf(UNKNOWN_DIVISOR, "UNKNOWN_SINK"));
  }

  @Test
  void aBranchOnAVariableKeepsBothArms() throws Exception {
    List<Finding> findings = scan(VARIABLE_CONDITION, "VariableCondition.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "VariableCondition.java"))
        .as(
            "the condition is a variable, so both arms can run and one of them assigns zero -- the"
                + " rule is about constant conditions only")
        .extracting(Finding::line)
        .containsExactly(lineOf(VARIABLE_CONDITION, "VARIABLE_SINK"));
  }

  @Test
  void aSinkInsideACatchHandlerIsStillReported() throws Exception {
    List<Finding> findings = scan(CATCH_HANDLER, "CatchHandler.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "CatchHandler.java"))
        .as("the handler runs when the code before it throws, so it is not dead code")
        .extracting(Finding::line)
        .contains(lineOf(CATCH_HANDLER, "CATCH_SINK"));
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
        new DfaEngine(base, List.of(new DivZeroConstraintChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
