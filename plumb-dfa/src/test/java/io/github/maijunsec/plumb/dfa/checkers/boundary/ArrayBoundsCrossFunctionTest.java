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
 * CWE-129: the length of an array that arrives from another function.
 *
 * <p>The two halves of the out-of-bounds question live on opposite sides of a call. The CALLEE
 * knows which index it uses; the CALLER knows how long the array it passes is. Neither side knows
 * both, so a rule that needs both has to have one side tell the other -- and before this, neither
 * side did: a function that wrote past the end of an array it had been given scanned clean.
 *
 * <p>These cases pin the two directions of the answer. The index that reaches the length fires, at
 * the call, because that is where both halves are known. The index that stays inside does not fire.
 * The array whose length the caller does not know does not fire either -- the rule cannot claim an
 * index is out of bounds when it does not know how long the array is -- and neither does a callee
 * nobody calls.
 */
class ArrayBoundsCrossFunctionTest {

  /** The callee writes past the end of the array it was given. */
  private static final String STATIC_CALLEE_REACHES_PAST_THE_END =
      """
      class Xf1 {
        static void write(int[] data) {
          data[4] = 0;
        }
        void go() {
          write(new int[4]);
        }
      }
      """;

  /** The same shape, with the index inside the array. */
  private static final String STATIC_CALLEE_STAYS_INSIDE =
      """
      class Xf2 {
        static void write(int[] data) {
          data[3] = 0;
        }
        void go() {
          write(new int[4]);
        }
      }
      """;

  /** The same shape, through an INSTANCE method: the receiver sits in the first slot. */
  private static final String INSTANCE_CALLEE_REACHES_PAST_THE_END =
      """
      class Xf3 {
        void write(int[] data) {
          data[4] = 0;
        }
        void go() {
          write(new int[4]);
        }
      }
      """;

  /** The callee nobody calls: the length is not known where the index is used. */
  private static final String CALLEE_WITH_NO_CALLER =
      """
      class Xf4 {
        void write(int[] data) {
          data[4] = 0;
        }
      }
      """;

  /** The caller does not know the length of the array it passes either. */
  private static final String CALLER_DOES_NOT_KNOW_THE_LENGTH =
      """
      class Xf5 {
        void write(int[] data) {
          data[4] = 0;
        }
        void go(int[] data) {
          write(data);
        }
      }
      """;

  /** The callee indexes a COPY of the parameter's array: it is the same array. */
  private static final String A_COPY_OF_THE_PARAMETER =
      """
      class Xf6 {
        void write(int[] data) {
          int[] copy = data;
          copy[4] = 0;
        }
        void go() {
          write(new int[4]);
        }
      }
      """;

  /**
   * The caller passes an array that may be either of two lengths.
   *
   * <p>The length is a fact about ONE allocation, and this variable holds two of them: the rule
   * cannot claim the index is out of bounds when the array may well be the long one.
   */
  private static final String THE_CALLER_PASSES_AN_ARRAY_OF_TWO_LENGTHS =
      """
      class Xf7 {
        void write(int[] data) {
          data[4] = 0;
        }
        void go(boolean flag) {
          write(flag ? new int[1] : new int[9]);
        }
      }
      """;

  /** The same shape in one function: the variable holds two arrays there too. */
  private static final String ONE_FUNCTION_TWO_LENGTHS =
      """
      class Xf8 {
        void go(boolean flag) {
          int[] data = flag ? new int[1] : new int[9];
          data[4] = 0;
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
  void anIndexThatReachesTheLengthOfTheArrayTheCallerPassesFires() throws Exception {
    assertThat(upperBound(scan(STATIC_CALLEE_REACHES_PAST_THE_END, "Xf1.java")))
        .as(
            "CWE-129: the callee writes at index 4 of a four-element array, and the caller is"
                + " where both halves are known")
        .isNotEmpty();
  }

  @Test
  void anIndexThatStaysInsideTheArrayTheCallerPassesIsSilent() throws Exception {
    assertThat(scan(STATIC_CALLEE_STAYS_INSIDE, "Xf2.java"))
        .as("CWE-129: an index of 3 into a four-element array is in range")
        .isEmpty();
  }

  @Test
  void anInstanceMethodThatReachesTheLengthFires() throws Exception {
    assertThat(upperBound(scan(INSTANCE_CALLEE_REACHES_PAST_THE_END, "Xf3.java")))
        .as(
            "CWE-129: the receiver sits in the first argument slot, and the array is in the"
                + " second -- the rule must not read the receiver as the array")
        .isNotEmpty();
  }

  @Test
  void aCalleeNobodyCallsIsSilent() throws Exception {
    assertThat(scan(CALLEE_WITH_NO_CALLER, "Xf4.java"))
        .as("CWE-129: nobody calls it, so nobody knows how long the array is")
        .isEmpty();
  }

  @Test
  void aCallWhoseArrayLengthIsNotKnownIsSilent() throws Exception {
    assertThat(scan(CALLER_DOES_NOT_KNOW_THE_LENGTH, "Xf5.java"))
        .as("CWE-129: the caller does not know the length either, so neither half is known")
        .isEmpty();
  }

  @Test
  void aCopyOfTheParametersArrayIsTheSameArray() throws Exception {
    assertThat(upperBound(scan(A_COPY_OF_THE_PARAMETER, "Xf6.java")))
        .as("CWE-129: a copy of the parameter's array is that array")
        .isNotEmpty();
  }

  @Test
  void anArrayThatMayBeEitherOfTwoLengthsIsSilent() throws Exception {
    assertThat(scan(THE_CALLER_PASSES_AN_ARRAY_OF_TWO_LENGTHS, "Xf7.java"))
        .as(
            "CWE-129: the array the caller passes may be the long one, so its length is not"
                + " known and the rule cannot claim the index is out of bounds")
        .isEmpty();
  }

  @Test
  void aVariableThatHoldsTwoArraysOfTwoLengthsHasNoLength() throws Exception {
    assertThat(scan(ONE_FUNCTION_TWO_LENGTHS, "Xf8.java"))
        .as(
            "CWE-129: the length is a fact about one allocation, and this variable holds two of"
                + " them")
        .isEmpty();
  }
}
