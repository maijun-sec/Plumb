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
 * A comparison of two constants decides the branch, and arms that agree leave the value known.
 *
 * <h2>What was wrong</h2>
 *
 * <p>A branch whose condition is a literal boolean decides itself: {@code if (false)} never takes
 * its then arm. A branch whose condition is a comparison of two constants decides itself the same
 * way -- {@code if (5 != 5)} is false at every run -- and the arm it excludes cannot run:
 *
 * <pre>{@code
 * if (5 != 5) {
 *   data = 0;              // this arm never runs
 * } else {
 *   data = 2;
 * }
 * if (data < 0) {          // 2 is not negative: this arm never runs either
 *   byte result = (byte) (data * 2);
 * }
 * }</pre>
 *
 * <p>The analysis did not see the first branch decide anything, so the write of {@code 0} counted:
 * two writes reached the comparison, the value was unknown, and the multiplication was reported.
 *
 * <p>The second shape is the same problem without a constant branch. Two arms that write the SAME
 * value leave that value behind whichever way the branch went:
 *
 * <pre>{@code
 * if (flag) {
 *   data = 2;
 * } else {
 *   data = 2;              // the same value: the program holds 2 either way
 * }
 * }</pre>
 *
 * <p>The analysis asked "how many writes reach this point", and two writes meant "the value is not
 * known". The question it should have asked is "do the writes agree", and they do.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a comparison of two constants decides the branch -- the arm it excludes cannot run, and the
 *       value the live arm writes is the value the program has;
 *   <li>an ordering of two constants decides the branch too -- the question is whether the
 *       comparison can be answered, not which operator it uses;
 *   <li>a comparison of two constants decides the branch for a floating-point value too -- the
 *       division by the value is not a division by zero;
 *   <li>arms that write the same value leave the value known -- the comparison after them decides
 *       itself, and the multiplication in the arm it excludes is not reported;
 *   <li>an equality test against a known value decides the branch -- the arm it excludes cannot
 *       run, and the multiplication in it is not a multiplication that can underflow;
 *   <li>the arm a constant comparison keeps is still reported -- the value it writes is negative,
 *       and the multiplication underflows;
 *   <li>arms that write different values leave the value unknown -- the arm may run, and the
 *       finding on the path where it does is real;
 *   <li>a parameter's value is not known -- the arm may run.
 * </ul>
 *
 * <p>The first five are the claims: they turn red when the rule is removed. The others are the
 * controls: without them, "the rule learned the value" and "the rule stopped reporting" would be
 * the same claim.
 */
class ConstantComparisonBranchTest {

  private static final String UNDERFLOW_RULE = "dfa-boundary-integer-underflow";
  private static final String DIVIDE_BY_ZERO_RULE = "dfa-boundary-divide-by-zero";

  /** A comparison of two constants: the arm that writes 0 cannot run. */
  private static final String A_COMPARISON_OF_TWO_CONSTANTS =
      """
      class AComparisonOfTwoConstants {
        void go() {
          byte data;
          if (5 != 5) {
            data = 0; // NEVER_RUNS
          } else {
            data = 2; // RUNS
          }
          if (data < 0) {
            byte result = (byte) (data * 2); // EXCLUDED_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** A comparison of two constants that is not an equality test. */
  private static final String AN_ORDERING_OF_TWO_CONSTANTS =
      """
      class AnOrderingOfTwoConstants {
        void go() {
          byte data;
          if (5 < 3) {
            data = 0; // NEVER_RUNS
          } else {
            data = 2; // RUNS
          }
          if (data < 0) {
            byte result = (byte) (data * 2); // EXCLUDED_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** The same shape, with a floating-point value and a division. */
  private static final String A_FLOAT_VALUE_BEHIND_A_CONSTANT_COMPARISON =
      """
      class AFloatValueBehindAConstantComparison {
        void go() {
          float data;
          if (5 != 5) {
            data = 0.0f; // NEVER_RUNS
          } else {
            data = 2.0f; // RUNS
          }
          if (5 == 5) {
            int result = (int) (100.0 / data); // SAFE_DIVISION
            System.out.println(result);
          }
        }
      }
      """;

  /** Two arms that write the same value: the program holds that value either way. */
  private static final String TWO_ARMS_THAT_AGREE =
      """
      class TwoArmsThatAgree {
        void go(boolean flag) {
          byte data;
          if (flag) {
            data = 2; // ARM_ONE
          } else {
            data = 2; // ARM_TWO
          }
          if (data < 0) {
            byte result = (byte) (data * 2); // EXCLUDED_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** An equality test against a value the program knows. */
  private static final String AN_EQUALITY_TEST_AGAINST_A_KNOWN_VALUE =
      """
      class AnEqualityTestAgainstAKnownValue {
        void go() {
          byte data = -128;
          if (data == 0) {
            byte result = (byte) (data * 2); // EXCLUDED_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** The arm a constant comparison keeps writes a value that really underflows. */
  private static final String THE_ARM_A_CONSTANT_COMPARISON_KEEPS =
      """
      class TheArmAConstantComparisonKeeps {
        void go() {
          byte data;
          if (5 == 5) {
            data = -100; // RUNS
          } else {
            data = 2; // NEVER_RUNS
          }
          if (data < 0) {
            byte result = (byte) (data * 2); // LIVE_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** Two arms that write different values: the value at the join is not known. */
  private static final String TWO_ARMS_THAT_DISAGREE =
      """
      class TwoArmsThatDisagree {
        void go(boolean flag) {
          byte data;
          if (flag) {
            data = -128; // ARM_ONE
          } else {
            data = 2; // ARM_TWO
          }
          if (data < 0) {
            byte result = (byte) (data * 2); // LIVE_SINK
            System.out.println(result);
          }
        }
      }
      """;

  /** A parameter's value is not known. */
  private static final String A_PARAMETER_VALUE =
      """
      class AParameterValue {
        void go(byte data) {
          if (data < 0) {
            byte result = (byte) (data * 2); // LIVE_SINK
            System.out.println(result);
          }
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aComparisonOfTwoConstantsDecidesTheBranch() throws Exception {
    List<Finding> findings = scan(A_COMPARISON_OF_TWO_CONSTANTS, "AComparisonOfTwoConstants.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "AComparisonOfTwoConstants.java"))
        .as(
            "5 is not 5, so the arm that writes 0 never runs and the value is 2 -- the comparison"
                + " with 0 decides itself and the multiplication cannot underflow")
        .isEmpty();
  }

  @Test
  void anOrderingOfTwoConstantsDecidesTheBranch() throws Exception {
    List<Finding> findings = scan(AN_ORDERING_OF_TWO_CONSTANTS, "AnOrderingOfTwoConstants.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "AnOrderingOfTwoConstants.java"))
        .as(
            "5 is not below 3, so the arm that writes 0 never runs and the value is 2 -- the"
                + " comparison with 0 decides itself and the multiplication cannot underflow")
        .isEmpty();
  }

  @Test
  void aComparisonOfTwoConstantsDecidesTheBranchForAFloatingPointValue() throws Exception {
    List<Finding> findings =
        scan(
            A_FLOAT_VALUE_BEHIND_A_CONSTANT_COMPARISON,
            "AFloatValueBehindAConstantComparison.java");

    assertThat(inFile(findings, DIVIDE_BY_ZERO_RULE, "AFloatValueBehindAConstantComparison.java"))
        .as(
            "the arm that writes 0.0 never runs, so the value is 2.0 and the division is not a"
                + " division by zero")
        .isEmpty();
  }

  @Test
  void twoArmsThatWriteTheSameValueLeaveTheValueKnown() throws Exception {
    List<Finding> findings = scan(TWO_ARMS_THAT_AGREE, "TwoArmsThatAgree.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "TwoArmsThatAgree.java"))
        .as(
            "both arms write 2, so the program holds 2 whichever way the branch went -- the"
                + " comparison with 0 decides itself and the multiplication cannot underflow")
        .isEmpty();
  }

  @Test
  void anEqualityTestAgainstAKnownValueDecidesTheBranch() throws Exception {
    List<Finding> findings =
        scan(AN_EQUALITY_TEST_AGAINST_A_KNOWN_VALUE, "AnEqualityTestAgainstAKnownValue.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "AnEqualityTestAgainstAKnownValue.java"))
        .as(
            "the value is -128, which is not 0, so the arm cannot run -- the multiplication"
                + " underflows, but the code that does it is never reached")
        .isEmpty();
  }

  @Test
  void theArmAConstantComparisonKeepsIsStillReported() throws Exception {
    List<Finding> findings =
        scan(THE_ARM_A_CONSTANT_COMPARISON_KEEPS, "TheArmAConstantComparisonKeeps.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "TheArmAConstantComparisonKeeps.java"))
        .as("5 is 5, so the arm that writes -100 runs, and -100 * 2 is below Byte.MIN_VALUE")
        .extracting(Finding::line)
        .containsExactly(lineOf(THE_ARM_A_CONSTANT_COMPARISON_KEEPS, "LIVE_SINK"));
  }

  @Test
  void twoArmsThatWriteDifferentValuesLeaveTheValueUnknown() throws Exception {
    List<Finding> findings = scan(TWO_ARMS_THAT_DISAGREE, "TwoArmsThatDisagree.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "TwoArmsThatDisagree.java"))
        .as(
            "one arm assigns Byte.MIN_VALUE and the other assigns 2, so the value at the join is"
                + " not known -- on the path where it is Byte.MIN_VALUE the multiplication does"
                + " underflow")
        .extracting(Finding::line)
        .containsExactly(lineOf(TWO_ARMS_THAT_DISAGREE, "LIVE_SINK"));
  }

  @Test
  void aParametersValueIsNotKnown() throws Exception {
    List<Finding> findings = scan(A_PARAMETER_VALUE, "AParameterValue.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "AParameterValue.java"))
        .as("the value is a parameter, so it may be Byte.MIN_VALUE and the arm may run")
        .extracting(Finding::line)
        .containsExactly(lineOf(A_PARAMETER_VALUE, "LIVE_SINK"));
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
                List.of(
                    new UnderflowConstraintChecker(),
                    new OverflowConstraintChecker(),
                    new DivZeroConstraintChecker()),
                "global",
                null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
