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
 * A guard on an absolute value is a statement about the value it was taken of.
 *
 * <h2>What was wrong</h2>
 *
 * <p>{@code Math.abs} reaches the IR as an ordinary call with no semantics attached: the result is
 * a fresh temporary, and the guard that follows is recorded on that temporary, not on the variable
 * the program cares about.
 *
 * <pre>{@code
 * if (Math.abs(data) > 0.000001) {
 *   int result = (int) (100.0 / data);   // data cannot be zero here
 * }
 * }</pre>
 *
 * <p>The divide-by-zero rule asked "is the divisor zero?" about {@code data}, found no guard that
 * named {@code data}, and reported a division that cannot happen. The corpus uses this shape
 * throughout CWE-369's fixed variants, so the cost was hundreds of false positives in one family.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a guard that puts the absolute value strictly above a non-negative bound ⇒ the division is
 *       NOT reported;
 *   <li>a guard that puts the absolute value at or above a POSITIVE bound ⇒ the division is NOT
 *       reported;
 *   <li>a guard that puts the absolute value at or above zero ⇒ still reported ({@code |x| >= 0}
 *       holds for every value, so it says nothing about zero-ness);
 *   <li>a guard on the absolute value of ANOTHER variable ⇒ still reported;
 *   <li>the same division OUTSIDE the guard ⇒ still reported (the guard does not hold on that
 *       path);
 *   <li>no guard at all ⇒ still reported.
 * </ul>
 *
 * <p>The last four are the controls: without them, "the rule learned the absolute value" and "the
 * rule stopped reporting" would be the same claim.
 */
class AbsGuardDivZeroTest {

  private static final String DIV_ZERO_RULE = "dfa-boundary-divide-by-zero";

  /** The divisor is guarded by the absolute value of itself. */
  private static final String ABS_GUARD =
      """
      class AbsGuard {
        int go(java.io.BufferedReader reader) throws Exception {
          float data;
          data = Float.parseFloat(reader.readLine());
          if (Math.abs(data) > 0.000001) {
            int result = (int) (100.0 / data);
            System.out.println(result);
          }
          return 0;
        }
      }
      """;

  /** The same guard written with an inclusive comparison against a positive bound. */
  private static final String ABS_GUARD_INCLUSIVE =
      """
      class AbsGuardInclusive {
        int go(java.io.BufferedReader reader) throws Exception {
          float data;
          data = Float.parseFloat(reader.readLine());
          if (Math.abs(data) >= 0.000001) {
            int result = (int) (100.0 / data);
            System.out.println(result);
          }
          return 0;
        }
      }
      """;

  /** The bound is zero, which every value satisfies. */
  private static final String ABS_GUARD_ZERO_BOUND =
      """
      class AbsGuardZeroBound {
        int go(java.io.BufferedReader reader) throws Exception {
          float data;
          data = Float.parseFloat(reader.readLine());
          if (Math.abs(data) >= 0.0) {
            int result = (int) (100.0 / data);
            System.out.println(result);
          }
          return 0;
        }
      }
      """;

  /** The guard is about a different variable than the divisor. */
  private static final String ABS_GUARD_OTHER_VARIABLE =
      """
      class AbsGuardOtherVariable {
        int go(java.io.BufferedReader reader) throws Exception {
          float data;
          float other;
          data = Float.parseFloat(reader.readLine());
          other = Float.parseFloat(reader.readLine());
          if (Math.abs(other) > 0.000001) {
            int result = (int) (100.0 / data);
            System.out.println(result);
          }
          return 0;
        }
      }
      """;

  /** The division is outside the guard, where the guard does not hold. */
  private static final String ABS_GUARD_OUTSIDE =
      """
      class AbsGuardOutside {
        int go(java.io.BufferedReader reader) throws Exception {
          float data;
          data = Float.parseFloat(reader.readLine());
          if (Math.abs(data) > 0.000001) {
            System.out.println(data);
          }
          int result = (int) (100.0 / data);
          System.out.println(result);
          return 0;
        }
      }
      """;

  /** Nothing guards the divisor. */
  private static final String NO_GUARD =
      """
      class NoGuard {
        int go(java.io.BufferedReader reader) throws Exception {
          float data;
          data = Float.parseFloat(reader.readLine());
          int result = (int) (100.0 / data);
          System.out.println(result);
          return 0;
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aGuardOnTheAbsoluteValueProtectsTheDivisor() throws Exception {
    List<Finding> findings = scan(ABS_GUARD, "AbsGuard.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "AbsGuard.java"))
        .as(
            "the divisor's absolute value is strictly above a positive bound on this path, so the"
                + " divisor cannot be zero — the rule has to read the guard through the"
                + " absolute-value call")
        .isEmpty();
  }

  @Test
  void anInclusiveGuardAboveAPositiveBoundAlsoProtectsTheDivisor() throws Exception {
    List<Finding> findings = scan(ABS_GUARD_INCLUSIVE, "AbsGuardInclusive.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "AbsGuardInclusive.java"))
        .as("|x| >= 0.000001 means |x| is at least 0.000001, so x is not zero")
        .isEmpty();
  }

  @Test
  void aGuardAtOrAboveZeroSaysNothingAboutZero() throws Exception {
    List<Finding> findings = scan(ABS_GUARD_ZERO_BOUND, "AbsGuardZeroBound.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "AbsGuardZeroBound.java"))
        .as("|x| >= 0 holds for every value, so the guard must not silence the rule")
        .hasSize(1);
  }

  @Test
  void aGuardOnAnotherVariablesAbsoluteValueDoesNotProtectTheDivisor() throws Exception {
    List<Finding> findings = scan(ABS_GUARD_OTHER_VARIABLE, "AbsGuardOtherVariable.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "AbsGuardOtherVariable.java"))
        .as("the guard is about `other`, so it says nothing about `data`")
        .hasSize(1);
  }

  @Test
  void theDivisionOutsideTheGuardIsStillReported() throws Exception {
    List<Finding> findings = scan(ABS_GUARD_OUTSIDE, "AbsGuardOutside.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "AbsGuardOutside.java"))
        .as(
            "after the guarded block the guard does not hold, so the divisor may be zero again —"
                + " the guard must be scoped to the path it was proved on")
        .hasSize(1);
  }

  @Test
  void anUnguardedDivisorIsStillReported() throws Exception {
    List<Finding> findings = scan(NO_GUARD, "NoGuard.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "NoGuard.java"))
        .as("nothing says the divisor is not zero")
        .hasSize(1);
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
