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
 * A guard belongs to the arm the branch tested, and to nothing else.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The boundary family kept its OWN guard tracker and fed it in the order the engine walks the
 * function. The engine walks a function's blocks in reverse post-order, and that order visits a
 * branch's FALSE arm before the TRUE arm's terminator — so the tracker still held the true arm's
 * guard while the false arm was analysed, and the guard refuted a sink on a path it does not hold.
 *
 * <p>Two findings went missing that way, and both of them are certain defects:
 *
 * <pre>{@code
 * if (value != 0) {
 *   ...
 * } else {
 *   int bad = 100 / value;     // the guard does not hold here: value IS zero
 * }
 *
 * if (value == 0) {
 *   int bad = 100 / value;     // the branch PROVES the divisor is zero
 * }
 * }</pre>
 *
 * <p>The engine already builds a position-indexed guard snapshot in the translator's LINEAR layout,
 * and every other path-sensitive consumer reads it. The boundary family read its own tracker
 * instead, and that is where the two findings went.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a guard that holds in the branch's own arm still suppresses the division there;
 *   <li>the guard does NOT reach the sibling arm, and the division there is reported;
 *   <li>a branch that proves the divisor is zero has its division reported;
 *   <li>the early-return idiom still suppresses the division that follows it.
 * </ul>
 *
 * <p>The first and the last are the controls: without them, "the rule stopped reporting" and "the
 * rule learned the guard" would be the same claim.
 */
class DivZeroBranchGuardScopeTest {

  private static final String DIV_ZERO_RULE = "dfa-boundary-divide-by-zero";

  /** The guard holds in the arm the branch tested. */
  private static final String GUARDED_ARM =
      """
      class GuardedArm {
        void go(int value) {
          if (value != 0) {
            int ok = 100 / value;
            System.out.println(ok);
          }
        }
      }
      """;

  /** The sibling arm does not have the guard, and the division there is a certain defect. */
  private static final String SIBLING_ARM =
      """
      class SiblingArm {
        void go(int value) {
          if (value != 0) {
            System.out.println(value);
          } else {
            int bad = 100 / value;
            System.out.println(bad);
          }
        }
      }
      """;

  /** The branch proves the divisor is zero, so the division is a certain defect. */
  private static final String BRANCH_PROVES_ZERO =
      """
      class BranchProvesZero {
        void go(int value) {
          if (value == 0) {
            int bad = 100 / value;
            System.out.println(bad);
          }
        }
      }
      """;

  /** The early-return idiom: the code after the branch is reached with the divisor not zero. */
  private static final String EARLY_RETURN =
      """
      class EarlyReturn {
        int go(int value) {
          if (value == 0) {
            return 0;
          }
          int ok = 100 / value;
          System.out.println(ok);
          return ok;
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aGuardThatHoldsSuppressesTheDivisionInItsOwnArm() throws Exception {
    List<Finding> findings = scan(GUARDED_ARM, "GuardedArm.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "GuardedArm.java"))
        .as("the branch proves the divisor is not zero, so the division cannot divide by zero")
        .isEmpty();
  }

  @Test
  void aGuardDoesNotReachTheSiblingArm() throws Exception {
    List<Finding> findings = scan(SIBLING_ARM, "SiblingArm.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "SiblingArm.java"))
        .as(
            "the else arm is reached exactly when the divisor IS zero, and the guard that proved"
                + " it is not zero belongs to the other arm — the division there must be reported")
        .hasSize(1);
  }

  @Test
  void aBranchThatProvesTheDivisorIsZeroHasItsDivisionReported() throws Exception {
    List<Finding> findings = scan(BRANCH_PROVES_ZERO, "BranchProvesZero.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "BranchProvesZero.java"))
        .as("the branch proves the divisor is zero, so the division divides by zero for certain")
        .hasSize(1);
  }

  @Test
  void theEarlyReturnIdiomStillSuppressesTheDivisionThatFollowsIt() throws Exception {
    List<Finding> findings = scan(EARLY_RETURN, "EarlyReturn.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "EarlyReturn.java"))
        .as(
            "the code after the branch is reached only when the divisor is not zero, so the"
                + " division cannot divide by zero")
        .isEmpty();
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
