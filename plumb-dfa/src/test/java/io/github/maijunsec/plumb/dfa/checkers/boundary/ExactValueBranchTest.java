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
 * A comparison against a value the program already knows decides itself.
 *
 * <h2>What was wrong</h2>
 *
 * <p>A comparison narrows a variable's range: after {@code if (data < 0)} the checker may say that
 * {@code data} is negative. That is only sound when the comparison may come out either way. When
 * the value is already known -- when the program assigned it and nothing has changed it since --
 * the comparison decides itself, and the narrowing threw a fact the program had away:
 *
 * <pre>{@code
 * byte data = 2;
 * if (data < 0) {                 // 2 is not negative: this arm never runs
 *   byte result = (byte) (data * 2);
 * }
 * }</pre>
 *
 * <p>The checker took the range of {@code data} as {@code [2, 2]}, joined it with the range the
 * comparison allows ({@code [-128, -1]} for a byte), and got {@code [-128, 2]}: a value that is
 * neither. The multiplication then looked like it could go below {@link Byte#MIN_VALUE}, and the
 * rule reported an underflow that cannot happen.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a comparison against a known value does not widen the value -- the multiplication after the
 *       branch is not reported;
 *   <li>a known value that sits behind an arm which cannot run is still known -- the comparison
 *       after it decides itself, and the multiplication in the arm it excludes is not reported;
 *   <li>the arm a known value excludes is not reported at all -- the code cannot run;
 *   <li>the arm a known value excludes is not reported by the overflow rule either -- a comparison
 *       that does not hold must not put a bound on the value that makes a multiplication look as if
 *       it could go the other way;
 *   <li>the arm a known value keeps is still reported -- the value is negative there and the
 *       multiplication underflows;
 *   <li>a comparison against a value the analysis does not know is not decided -- the arm may run;
 *   <li>two arms that write different values leave the value unknown -- the arm may run, and the
 *       finding on the path where it does is real;
 *   <li>a finding after the comparison is still reported -- a comparison that does not hold is not
 *       a contradiction, and a contradiction would refute findings that are real;
 *   <li>the arm that cannot run does not decide the value either -- the value of the live arm is
 *       the one the program has.
 * </ul>
 *
 * <p>The first four are the claims: they turn red when the rule is removed. The others are the
 * controls: without them, "the rule learned the value" and "the rule stopped reporting" would be
 * the same claim.
 */
class ExactValueBranchTest {

  private static final String UNDERFLOW_RULE = "dfa-boundary-integer-underflow";
  private static final String OVERFLOW_RULE = "dfa-boundary-integer-overflow";

  /** The value is known, and the comparison cannot change it. */
  private static final String KNOWN_VALUE_AFTER_THE_BRANCH =
      """
      class KnownValueAfterTheBranch {
        void go() {
          byte data = 2;
          if (data < 0) {
            System.out.println("never");
          }
          byte result = (byte) (data * 2); // KNOWN_VALUE_SINK
          System.out.println(result);
        }
      }
      """;

  /** The value is assigned in the arm that runs, behind an arm that cannot. */
  private static final String KNOWN_VALUE_BEHIND_A_DEAD_ARM =
      """
      class KnownValueBehindADeadArm {
        void go() {
          byte data;
          if (false) {
            data = -100; // DEAD_ARM_ASSIGN
          } else {
            data = 2; // LIVE_ARM_ASSIGN
          }
          if (data < 0) {
            byte result = (byte) (data * 2); // EXCLUDED_ARM_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** The value is known and negative, so the arm that runs holds a real underflow. */
  private static final String THE_ARM_THE_VALUE_KEEPS =
      """
      class TheArmTheValueKeeps {
        void go() {
          byte data = -100;
          if (data < 0) {
            byte result = (byte) (data * 2); // LIVE_ARM_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** The value is not known, so the comparison does not decide anything. */
  private static final String UNKNOWN_VALUE =
      """
      class UnknownValue {
        void go(byte data) {
          if (data < 0) {
            byte result = (byte) (data * 2); // UNKNOWN_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** Two arms write different values, so the value at the join is not known. */
  private static final String TWO_LIVE_ARMS =
      """
      class TwoLiveArms {
        void go(boolean flag) {
          byte data;
          if (flag) {
            data = -128; // ARM_ONE_ASSIGN
          } else {
            data = 2; // ARM_TWO_ASSIGN
          }
          if (data < 0) {
            byte result = (byte) (data * 2); // TWO_ARMS_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** A finding after a comparison that does not hold is still a finding. */
  private static final String A_FINDING_AFTER_THE_COMPARISON =
      """
      class AFindingAfterTheComparison {
        void go() {
          byte data = 2;
          if (data < 0) {
            System.out.println("never");
          }
          byte other = -100;
          byte result = (byte) (other * 2); // LATER_SINK
          System.out.println(result);
        }
      }
      """;

  /** The arm that cannot run does not decide the value of the live arm. */
  private static final String THE_DEAD_ARM_DOES_NOT_DECIDE_THE_VALUE =
      """
      class TheDeadArmDoesNotDecideTheValue {
        void go() {
          byte data;
          if (false) {
            data = 2; // DEAD_ARM_VALUE
          } else {
            data = -100; // LIVE_ARM_VALUE
          }
          if (data < 0) {
            byte result = (byte) (data * 2); // DEAD_ARM_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** The value is known, and the arm it excludes holds a multiplication that would underflow. */
  private static final String THE_EXCLUDED_ARM_HOLDS_A_REAL_UNDERFLOW =
      """
      class TheExcludedArmHoldsARealUnderflow {
        void go() {
          byte data = -100;
          if (data > 0) {
            byte result = (byte) (data * 2); // EXCLUDED_UNDERFLOW
            System.out.println(result);
          }
        }
      }
      """;

  /** The same shape, read by the overflow rule: the multiplication cannot overflow either. */
  private static final String THE_EXCLUDED_ARM_HOLDS_NO_OVERFLOW =
      """
      class TheExcludedArmHoldsNoOverflow {
        void go() {
          int data = -2000000000;
          if (data > 0) {
            int result = data * 4; // EXCLUDED_OVERFLOW
            System.out.println(result);
          }
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aComparisonAgainstAKnownValueDoesNotWidenIt() throws Exception {
    List<Finding> findings = scan(KNOWN_VALUE_AFTER_THE_BRANCH, "KnownValueAfterTheBranch.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "KnownValueAfterTheBranch.java"))
        .as(
            "the value is 2, and comparing it with 0 widened it to [-128, 2] -- a byte of 2"
                + " multiplied by 2 is 4, and that is not below Byte.MIN_VALUE")
        .isEmpty();
  }

  @Test
  void aKnownValueBehindAnArmThatCannotRunIsStillKnown() throws Exception {
    List<Finding> findings = scan(KNOWN_VALUE_BEHIND_A_DEAD_ARM, "KnownValueBehindADeadArm.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "KnownValueBehindADeadArm.java"))
        .as(
            "the arm that cannot run assigns -100 and the arm that runs assigns 2, so the value"
                + " is 2 -- the comparison decides itself and the multiplication cannot underflow")
        .isEmpty();
  }

  @Test
  void theArmAKnownValueExcludesIsNotReported() throws Exception {
    List<Finding> findings =
        scan(THE_EXCLUDED_ARM_HOLDS_A_REAL_UNDERFLOW, "TheExcludedArmHoldsARealUnderflow.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "TheExcludedArmHoldsARealUnderflow.java"))
        .as(
            "the value is -100, which is not above 0, so the arm cannot run -- the"
                + " multiplication underflows, but the code that does it is never reached")
        .isEmpty();
  }

  @Test
  void theArmAKnownValueExcludesIsNotReportedByTheOverflowRuleEither() throws Exception {
    List<Finding> findings =
        scan(THE_EXCLUDED_ARM_HOLDS_NO_OVERFLOW, "TheExcludedArmHoldsNoOverflow.java");

    assertThat(inFile(findings, OVERFLOW_RULE, "TheExcludedArmHoldsNoOverflow.java"))
        .as(
            "the value is -2000000000, which is not above 0, so the arm cannot run -- and a"
                + " comparison that does not hold must not put a bound on the value that lets a"
                + " multiplication look as if it could overflow")
        .isEmpty();
  }

  @Test
  void theArmAKnownValueKeepsIsStillReported() throws Exception {
    List<Finding> findings = scan(THE_ARM_THE_VALUE_KEEPS, "TheArmTheValueKeeps.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "TheArmTheValueKeeps.java"))
        .as("the value is -100, the arm runs, and -100 * 2 is below Byte.MIN_VALUE")
        .extracting(Finding::line)
        .containsExactly(lineOf(THE_ARM_THE_VALUE_KEEPS, "LIVE_ARM_SINK"));
  }

  @Test
  void aComparisonAgainstAnUnknownValueIsNotDecided() throws Exception {
    List<Finding> findings = scan(UNKNOWN_VALUE, "UnknownValue.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "UnknownValue.java"))
        .as("the value is a parameter, so it may be Byte.MIN_VALUE and the arm may run")
        .extracting(Finding::line)
        .containsExactly(lineOf(UNKNOWN_VALUE, "UNKNOWN_SINK"));
  }

  @Test
  void twoArmsThatWriteDifferentValuesLeaveTheValueUnknown() throws Exception {
    List<Finding> findings = scan(TWO_LIVE_ARMS, "TwoLiveArms.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "TwoLiveArms.java"))
        .as(
            "one arm assigns Byte.MIN_VALUE and the other assigns 2, so the value at the join is"
                + " not known -- on the path where it is Byte.MIN_VALUE the multiplication does"
                + " underflow")
        .extracting(Finding::line)
        .containsExactly(lineOf(TWO_LIVE_ARMS, "TWO_ARMS_SINK"));
  }

  @Test
  void aFindingAfterTheComparisonIsStillReported() throws Exception {
    List<Finding> findings =
        scan(A_FINDING_AFTER_THE_COMPARISON, "AFindingAfterTheComparison.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "AFindingAfterTheComparison.java"))
        .as(
            "the comparison does not hold, so it is not a fact about this path -- and a fact that"
                + " does not hold would make the path condition a contradiction, which refutes"
                + " findings that are real")
        .extracting(Finding::line)
        .containsExactly(lineOf(A_FINDING_AFTER_THE_COMPARISON, "LATER_SINK"));
  }

  @Test
  void theArmThatCannotRunDoesNotDecideTheValue() throws Exception {
    List<Finding> findings =
        scan(THE_DEAD_ARM_DOES_NOT_DECIDE_THE_VALUE, "TheDeadArmDoesNotDecideTheValue.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "TheDeadArmDoesNotDecideTheValue.java"))
        .as(
            "the arm that cannot run assigns 2 and the arm that runs assigns -100 -- the value the"
                + " program has is -100, and the multiplication underflows")
        .extracting(Finding::line)
        .containsExactly(lineOf(THE_DEAD_ARM_DOES_NOT_DECIDE_THE_VALUE, "DEAD_ARM_SINK"));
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
                List.of(new UnderflowConstraintChecker(), new OverflowConstraintChecker()),
                "global",
                null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
