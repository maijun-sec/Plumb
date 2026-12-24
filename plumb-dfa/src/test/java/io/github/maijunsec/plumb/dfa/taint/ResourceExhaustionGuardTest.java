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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.ResourceExhaustionChecker;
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
 * A tainted count that the program has already bounded is not an uncontrolled resource.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The rule fired on every loop whose bound was tainted and on every {@code Thread.sleep} with a
 * tainted duration -- and it never asked whether the program had already bounded that value. The
 * engine's guard tracker knows the answer: the guard is pushed at the branch that validates the
 * count and popped at the end of that branch's block, so the guards in force AT the sink are
 * exactly the validations that dominate it. The rule simply never looked.
 *
 * <pre>{@code
 * int count = Integer.parseInt(reader.readLine());   // tainted
 * if (count > 0 && count <= 20) {                     // the program validated it
 *     for (i = 0; i < count; i++) { ... }             // bounded : not a denial of service
 * }
 * }</pre>
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a validated loop bound ⇒ NOT reported;
 *   <li>a validated sleep duration ⇒ NOT reported;
 *   <li>no validation at all ⇒ still reported;
 *   <li>a validation in a SIBLING branch ⇒ still reported (it does not dominate the loop);
 *   <li>a validation about ANOTHER value ⇒ still reported;
 *   <li>a LOWER bound only ⇒ still reported (it says nothing about how long the loop runs).
 * </ul>
 *
 * <p>The last four are the controls: without them, "the guard applied" and "the rule stopped
 * reporting" would be the same claim.
 */
class ResourceExhaustionGuardTest {

  private static final String RULE = "dfa-taint-resource-exhaustion";

  /** The count is validated before it becomes the loop bound. */
  private static final String CAPPED_LOOP =
      """
      package mini;
      public class CappedLoop {
        public void go(java.io.BufferedReader reader) throws Exception {
          int count = Integer.parseInt(reader.readLine());
          int i = 0;
          if (count > 0 && count <= 20) {
            for (i = 0; i < count; i++) {
              System.out.println("tick");
            }
          }
        }
      }
      """;

  /** Nothing validates the count: the attacker picks it. */
  private static final String UNCAPPED_LOOP =
      """
      package mini;
      public class UncappedLoop {
        public void go(java.io.BufferedReader reader) throws Exception {
          int count = Integer.parseInt(reader.readLine());
          int i = 0;
          for (i = 0; i < count; i++) {
            System.out.println("tick");
          }
        }
      }
      """;

  /** The validation is in a SIBLING branch, so it does not dominate the loop. */
  private static final String SIBLING_GUARD =
      """
      package mini;
      public class SiblingGuard {
        public void go(java.io.BufferedReader reader) throws Exception {
          int count = Integer.parseInt(reader.readLine());
          int i = 0;
          if (count > 0 && count <= 20) {
            System.out.println("checked");
          }
          for (i = 0; i < count; i++) {
            System.out.println("tick");
          }
        }
      }
      """;

  /** The validation is about ANOTHER value, so it says nothing about this one. */
  private static final String GUARD_ON_OTHER_VALUE =
      """
      package mini;
      public class GuardOnOtherValue {
        public void go(java.io.BufferedReader reader) throws Exception {
          int count = Integer.parseInt(reader.readLine());
          int other = Integer.parseInt(reader.readLine());
          int i = 0;
          if (other > 0 && other <= 20) {
            for (i = 0; i < count; i++) {
              System.out.println("tick");
            }
          }
        }
      }
      """;

  /**
   * Only a LOWER bound: the loop can still run an unbounded number of times.
   *
   * <p>The conjunction keeps the guard on the tainted count while the branch itself is not a
   * comparison of it -- a single comparison in a branch is a shape this rule reports on its own,
   * and that shape is not what this case is about.
   */
  private static final String LOWER_BOUND_ONLY =
      """
      package mini;
      public class LowerBoundOnly {
        public void go(java.io.BufferedReader reader) throws Exception {
          int count = Integer.parseInt(reader.readLine());
          boolean proceed = true;
          int i = 0;
          if (count > 0 && proceed) {
            for (i = 0; i < count; i++) {
              System.out.println("tick");
            }
          }
        }
      }
      """;

  /** The sleep duration is validated before the sleep. */
  private static final String CAPPED_SLEEP =
      """
      package mini;
      public class CappedSleep {
        public void go(java.io.BufferedReader reader) throws Exception {
          int count = Integer.parseInt(reader.readLine());
          if (count > 0 && count <= 2000) {
            Thread.sleep(count);
          }
        }
      }
      """;

  /** Nothing validates the sleep duration. */
  private static final String UNCAPPED_SLEEP =
      """
      package mini;
      public class UncappedSleep {
        public void go(java.io.BufferedReader reader) throws Exception {
          int count = Integer.parseInt(reader.readLine());
          Thread.sleep(count);
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aValidatedLoopBoundIsNotAnUncontrolledResource() throws Exception {
    String dir = "a" + uid();
    List<Finding> findings = scan(List.of(translate(dir + "/CappedLoop.java", CAPPED_LOOP)));

    assertThat(inFile(findings, "CappedLoop.java"))
        .as(
            "the program validated the count against a constant before using it as the loop bound,"
                + " so the loop runs a bounded number of times")
        .isEmpty();
  }

  @Test
  void aValidatedSleepDurationIsNotADenialOfService() throws Exception {
    String dir = "b" + uid();
    List<Finding> findings = scan(List.of(translate(dir + "/CappedSleep.java", CAPPED_SLEEP)));

    assertThat(inFile(findings, "CappedSleep.java"))
        .as(
            "the duration was capped at a constant, so the sleep cannot be stretched by the"
                + " attacker")
        .isEmpty();
  }

  @Test
  void anUnvalidatedLoopBoundIsStillReported() throws Exception {
    String dir = "c" + uid();
    List<Finding> findings = scan(List.of(translate(dir + "/UncappedLoop.java", UNCAPPED_LOOP)));

    assertThat(inFile(findings, "UncappedLoop.java"))
        .as("nothing bounds the count, so the attacker chooses the iteration count")
        .hasSize(1);
  }

  @Test
  void anUnvalidatedSleepDurationIsStillReported() throws Exception {
    String dir = "d" + uid();
    List<Finding> findings = scan(List.of(translate(dir + "/UncappedSleep.java", UNCAPPED_SLEEP)));

    assertThat(inFile(findings, "UncappedSleep.java"))
        .as("nothing bounds the duration, so the attacker chooses how long the thread sleeps")
        .hasSize(1);
  }

  @Test
  void aValidationInASiblingBranchDoesNotSilenceTheLoop() throws Exception {
    String dir = "e" + uid();
    List<Finding> findings = scan(List.of(translate(dir + "/SiblingGuard.java", SIBLING_GUARD)));

    assertThat(inFile(findings, "SiblingGuard.java"))
        .as(
            "the validation holds only inside the other branch, so it does not dominate the loop"
                + " and says nothing about the count there")
        .hasSize(1);
  }

  @Test
  void aValidationAboutAnotherValueDoesNotSilenceTheLoop() throws Exception {
    String dir = "f" + uid();
    List<Finding> findings =
        scan(List.of(translate(dir + "/GuardOnOtherValue.java", GUARD_ON_OTHER_VALUE)));

    assertThat(inFile(findings, "GuardOnOtherValue.java"))
        .as("the validation is about a different value, so this count is still unbounded")
        .hasSize(1);
  }

  @Test
  void aLowerBoundDoesNotSilenceTheLoop() throws Exception {
    String dir = "g" + uid();
    List<Finding> findings =
        scan(List.of(translate(dir + "/LowerBoundOnly.java", LOWER_BOUND_ONLY)));

    assertThat(inFile(findings, "LowerBoundOnly.java"))
        .as("a lower bound says nothing about how many times the loop runs")
        .hasSize(1);
  }

  /** The findings a scan reported for one file of the program. */
  private static List<Finding> inFile(List<Finding> findings, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      if ((f.filePath() == null ? "" : f.filePath()).contains(fileName)) out.add(f);
    }
    return out;
  }

  private List<Finding> scan(List<TacProgram> programs) {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds.registryWithBuiltins(),
            base.checkers(),
            base.cweMappings(),
            new io.github.maijunsec.plumb.dfa.config.TuningConfig(
                2,
                1000,
                1000,
                100,
                4,
                false,
                false,
                false,
                "full",
                "cwe_family",
                "sarif",
                false,
                0),
            base.receiverPassthroughPatterns());
    FindingReporter reporter =
        new DfaEngine(cfg, List.of(new ResourceExhaustionChecker()), "global", null)
            .runWithGlobalStore(programs, 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (RULE.equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  private TacProgram translate(String relPath, String source) throws Exception {
    Path file = tmp.resolve(relPath);
    Files.createDirectories(file.getParent());
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    return new TacTranslator(ps).translate();
  }

  /** Per-call suffix so each test gets its own package, keeping @TempDir dirs independent. */
  private static String uid() {
    return java.util.UUID.randomUUID().toString().substring(0, 8);
  }
}
