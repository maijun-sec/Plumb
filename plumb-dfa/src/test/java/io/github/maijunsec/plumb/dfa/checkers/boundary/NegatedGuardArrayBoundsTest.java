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
 * A guard written as a NEGATION proves the same bound as the guard written the other way round.
 *
 * <p>{@code if (data >= 0)} and {@code if (!(data < 0))} say the same thing, and the program that
 * wrote the second one means exactly what the first one means. The front end lowers the second one
 * to a negation of the comparison's result, so the branch tests a value that holds no comparison of
 * its own -- and without a step that reads the negation, the branch activates nothing.
 *
 * <p>The arm is then analysed as if it had no guard at all, and CWE-129 fires on an index the
 * program has already proved to be in range.
 *
 * <p><b>What this does NOT claim.</b> The negation of a CONJUNCTION is a disjunction, and a
 * disjunction proves nothing about either arm, so {@code !(data >= 0 && data < array.length)} must
 * not be read as a bound. And a NAME that holds the negated value may hold something else on
 * another path, so the bound does not travel with the name.
 */
class NegatedGuardArrayBoundsTest {

  /** The guard written the plain way: {@code data >= 0}. */
  private static final String PLAIN_GUARD =
      """
      class Rcv1 {
        int go(int data) {
          int[] array = new int[5];
          if (data >= 0) {
            return array[data];
          }
          return 0;
        }
      }
      """;

  /** The same guard written as a negation: {@code !(data < 0)}. */
  private static final String NEGATED_GUARD =
      """
      class Rcv2 {
        int go(int data) {
          int[] array = new int[5];
          if (!(data < 0)) {
            return array[data];
          }
          return 0;
        }
      }
      """;

  /** The negation's other arm: reaching it means the comparison held, so the index IS negative. */
  private static final String NEGATED_GUARD_ELSE =
      """
      class Rcv3 {
        int go(int data) {
          int[] array = new int[5];
          if (!(data < 0)) {
            return 0;
          } else {
            return array[data];
          }
        }
      }
      """;

  /** The negation of a CONJUNCTION: a disjunction, and a disjunction proves nothing. */
  private static final String NEGATED_CONJUNCTION =
      """
      class Rcv4 {
        int go(int data) {
          int[] array = new int[5];
          if (!(data >= 0 && data < array.length)) {
            return array[data];
          }
          return 0;
        }
      }
      """;

  /** A NAME that holds the negated value, and holds something else on another path. */
  private static final String NEGATED_VALUE_IN_A_NAME =
      """
      class Rcv5 {
        int go(int data, boolean cond) {
          int[] array = new int[5];
          boolean b;
          if (cond) {
            b = (data < 0);
          } else {
            b = false;
          }
          if (!b) {
            return array[data];
          }
          return 0;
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

  @Test
  void aPlainLowerBoundGuardIsSilent() throws Exception {
    assertThat(scan(PLAIN_GUARD, "Rcv1.java"))
        .as("CWE-129: `data >= 0` proves the index is not negative")
        .isEmpty();
  }

  @Test
  void theSameGuardWrittenAsANegationIsSilent() throws Exception {
    assertThat(scan(NEGATED_GUARD, "Rcv2.java"))
        .as("CWE-129: `!(data < 0)` proves the same thing as `data >= 0`")
        .isEmpty();
  }

  @Test
  void theNegationsOtherArmStillFires() throws Exception {
    assertThat(scan(NEGATED_GUARD_ELSE, "Rcv3.java"))
        .as("CWE-129: reaching the else arm means `data < 0`, so the index IS negative")
        .isNotEmpty();
  }

  @Test
  void theNegationOfAConjunctionProvesNothing() throws Exception {
    assertThat(scan(NEGATED_CONJUNCTION, "Rcv4.java"))
        .as(
            "CWE-129: `!(data >= 0 && data < array.length)` is a disjunction, and a disjunction"
                + " says nothing about either bound")
        .isNotEmpty();
  }

  @Test
  void aNameThatHoldsTheNegatedValueProvesNothing() throws Exception {
    assertThat(scan(NEGATED_VALUE_IN_A_NAME, "Rcv5.java"))
        .as(
            "CWE-129: the name holds the comparison on one path and something else on another,"
                + " so `!b` says nothing about the index")
        .isNotEmpty();
  }
}
