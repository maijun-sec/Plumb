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
 * CWE-129: the array's LENGTH is the other half of the bound.
 *
 * <p>The rule used to ask one question -- "can the index be negative?" -- and the answer came out
 * of the index's own range. The other half cannot: an index of 4 into a four-element array is out
 * of bounds even though 4 is perfectly non-negative, and the index's range says nothing about how
 * long the array is.
 *
 * <p>So the rule tracks the length at the allocation and asks the second question. These cases pin
 * the three ways the answer can go: the index reaches past the end (it fires), the index stays
 * inside (it is silent), and the length is not known here (it is silent, because the rule cannot
 * claim an index is out of bounds when it does not know how long the array is).
 */
class ArrayBoundsUpperBoundTest {

  /** The index is given the length as its value: the store is out of bounds. */
  private static final String REACHES_PAST_THE_END =
      """
      class Ub1 {
        void go() {
          int[] data = new int[4];
          int index = 1;
          index = 4;
          data[index] = 1;
        }
      }
      """;

  /** The same shape, with the index inside the array. */
  private static final String STAYS_INSIDE =
      """
      class Ub2 {
        void go() {
          int[] data = new int[4];
          int index = 1;
          index = 3;
          data[index] = 1;
        }
      }
      """;

  /** The index comes from a method that returns a constant past the end. */
  private static final String REACHES_PAST_THE_END_THROUGH_A_CALL =
      """
      class Ub3 {
        void go() {
          int[] data = new int[4];
          data[index()] = 1;
        }
        int index() { return 9; }
      }
      """;

  /** The array arrives as a parameter, so its length is not known here. */
  private static final String LENGTH_NOT_KNOWN_HERE =
      """
      class Ub4 {
        void go(int[] data) {
          int index = 1;
          data[index] = 1;
        }
      }
      """;

  /** The index nobody can bound: the taint rule's business, not this one's. */
  private static final String INDEX_NOT_BOUNDED =
      """
      class Ub5 {
        void go() {
          int[] data = new int[4];
          int index = Integer.parseInt("1");
          data[index] = 1;
        }
      }
      """;

  @TempDir Path tmp;

  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(base, List.of(new ArrayBoundsConstraintChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if ("dfa-boundary-array-out-of-bounds".equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  /** The findings whose flow is about the upper bound, not about the lower one. */
  private static List<Finding> upperBound(List<Finding> findings) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      String flow = f.flow();
      if (flow != null && flow.contains(">=")) out.add(f);
    }
    return out;
  }

  @Test
  void anIndexThatReachesTheLengthFires() throws Exception {
    assertThat(upperBound(scan(REACHES_PAST_THE_END, "Ub1.java")))
        .as("CWE-129: an index of 4 into a four-element array is out of bounds")
        .isNotEmpty();
  }

  @Test
  void anIndexThatStaysInsideTheArrayIsSilent() throws Exception {
    assertThat(scan(STAYS_INSIDE, "Ub2.java"))
        .as("CWE-129: an index of 3 into a four-element array is in range")
        .isEmpty();
  }

  @Test
  void anIndexThatComesFromACallReachingTheLengthFires() throws Exception {
    assertThat(upperBound(scan(REACHES_PAST_THE_END_THROUGH_A_CALL, "Ub3.java")))
        .as("CWE-129: the index is a call's constant return value, and it is past the end")
        .isNotEmpty();
  }

  @Test
  void anArrayWhoseLengthIsNotKnownHereIsSilent() throws Exception {
    assertThat(scan(LENGTH_NOT_KNOWN_HERE, "Ub4.java"))
        .as("CWE-129: the array arrived as a parameter, so its length is not known here")
        .isEmpty();
  }

  @Test
  void anIndexNobodyCanBoundIsNotReportedAsTooLarge() throws Exception {
    assertThat(upperBound(scan(INDEX_NOT_BOUNDED, "Ub5.java")))
        .as("CWE-129: an index nobody can bound says nothing about the upper bound")
        .isEmpty();
  }
}
