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
package io.github.maijunsec.plumb.dfa.checkers.taint;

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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CWE-789: an ARRAY allocation is an allocation site.
 *
 * <p><b>The gap this records.</b> The rule's sink family names the CONSTRUCTOR calls that take a
 * size ({@code new ArrayList<>(n)}), and a family entry is matched against a call's callee
 * signature. An array allocation is not a call: the TAC states it as a {@code NEWARRAY} instruction
 * whose size lives in {@code lhs1}. So the family could not match it, and {@code new byte[size]} --
 * the most common unbounded allocation in Java -- was invisible to the rule, even though the rule's
 * own contract names it.
 *
 * <p><b>Why the allocation site has to be recognised as one.</b> A byte array of attacker-chosen
 * length and an ArrayList of attacker-chosen length are the same defect: the client decides how
 * much memory the server takes. CWE-789 is the class that names it, and the rule already reported
 * one of the two shapes.
 *
 * <p><b>Why the bound is an UPPER bound.</b> {@code size <= 1024} caps the allocation, so the
 * finding would be wrong there. {@code size >= 0} says only that the size is not negative, and an
 * allocation whose size is merely known to be non-negative is exactly the allocation this rule is
 * about.
 *
 * <p>Each claim is paired with the shape that must stay silent, because a rule that reports every
 * allocation is a rule nobody can turn on.
 */
@DisplayName("CWE-789: an array allocation with an unbounded size is an unbounded allocation")
class MemAllocArraySiteTest {

  /** The rule this test is about. */
  private static final String RULE = "dfa-taint-uncontrolled-mem-alloc";

  @TempDir Path tmp;

  /** The claim: the size comes from outside, so the client decides how much memory is taken. */
  private static final String ARRAY_FROM_CALLER =
      """
      class ArrayFromCaller {
        byte[] go(int size) {
          return new byte[size];
        }
      }
      """;

  /** The control: the same allocation with a size the program chose. */
  private static final String ARRAY_FIXED =
      """
      class ArrayFixed {
        byte[] go() {
          return new byte[1024];
        }
      }
      """;

  /** The control: the size is bounded, so the allocation cannot grow with the input. */
  private static final String ARRAY_BOUNDED =
      """
      class ArrayBounded {
        byte[] go(int size) {
          if (size <= 1024) {
            return new byte[size];
          }
          return new byte[1024];
        }
      }
      """;

  /** Runs the rule over one source file and returns the findings it produced. */
  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new UncontrolledMemAllocChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (RULE.equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  @Test
  @DisplayName("an array whose size comes from the caller is reported")
  void anArrayWhoseSizeComesFromTheCallerIsReported() throws Exception {
    List<Finding> out = scan(ARRAY_FROM_CALLER, "ArrayFromCaller.java");

    assertThat(out)
        .as(
            "the size of the array is the caller's number and nothing bounds it, so the client"
                + " decides how much memory the server takes -- the same defect the rule already"
                + " reports for `new ArrayList<>(n)`")
        .hasSize(1);
  }

  @Test
  @DisplayName("an array with a fixed size is not reported")
  void anArrayWithAFixedSizeIsNotReported() throws Exception {
    List<Finding> out = scan(ARRAY_FIXED, "ArrayFixed.java");

    assertThat(out)
        .as("a fixed size cannot grow with the input, so there is nothing to report")
        .isEmpty();
  }

  @Test
  @DisplayName("an array whose size the program bounds is not reported")
  void anArrayWhoseSizeTheProgramBoundsIsNotReported() throws Exception {
    List<Finding> out = scan(ARRAY_BOUNDED, "ArrayBounded.java");

    assertThat(out)
        .as("the guard says the size is at most 1024, so the allocation is bounded")
        .isEmpty();
  }
}
