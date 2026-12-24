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
 * CWE-129: the LENGTH of an array is a value the program can use.
 *
 * <p>{@code int n = data.length;} is ordinary code, and the program uses {@code n} as a number. The
 * length is a fact about the allocation, and the allocation is known in the function that made it
 * -- so the number is known too.
 *
 * <p>These cases pin the answers that must come and the answers that must not:
 *
 * <ul>
 *   <li>the index IS the length and the array is that long -- it fires, and it fires because the
 *       index reaches the end;
 *   <li>the index IS the length and the array is longer -- it is silent, and the silence is the
 *       point: the length of an array is never negative, so "the index may be negative" was a
 *       finding about a number that cannot be negative;
 *   <li>the length of an array in a FIELD -- it is known, because the field holds the array and the
 *       field was filled here;
 *   <li>a COPY of the length -- it is the same number;
 *   <li>the length of an array this function did NOT allocate -- it is unknown, and the rule says
 *       nothing.
 * </ul>
 */
class ArrayBoundsLengthValueTest {

  /** The index is the length, and the array is exactly that long. */
  private static final String THE_LENGTH_IS_THE_INDEX =
      """
      class Lv1 {
        void go() {
          int[] a = new int[4];
          int n = a.length;
          int[] b = new int[4];
          b[n] = 1;
        }
      }
      """;

  /** The index is the length, and the array is longer: the index is inside it. */
  private static final String THE_LENGTH_IS_INSIDE_THE_ARRAY =
      """
      class Lv2 {
        void go() {
          int[] a = new int[4];
          int n = a.length;
          int[] b = new int[10];
          b[n] = 1;
        }
      }
      """;

  /** The array is in a field, and its length is read out of the field. */
  private static final String THE_LENGTH_OF_AN_ARRAY_IN_A_FIELD =
      """
      class Lv3 {
        static class Holder {
          int[] data;
        }

        void go() {
          Holder h = new Holder();
          h.data = new int[4];
          int n = h.data.length;
          int[] b = new int[10];
          b[n] = 1;
        }
      }
      """;

  /** A copy of the length is the same number. */
  private static final String A_COPY_OF_THE_LENGTH_IS_THE_LENGTH =
      """
      class Lv4 {
        void go() {
          int[] a = new int[4];
          int n = a.length;
          int m = n;
          int[] b = new int[10];
          b[m] = 1;
        }
      }
      """;

  /** The array came from another function, so its length is not known here. */
  private static final String THE_LENGTH_OF_AN_ARRAY_FROM_ELSEWHERE =
      """
      class Lv5 {
        void use(int[] data) {
          int n = data.length;
          int[] b = new int[10];
          b[n] = 1;
        }

        void go() {
          use(new int[4]);
        }
      }
      """;

  /** The length is put in a field and read back out of it. */
  private static final String THE_LENGTH_IN_A_FIELD =
      """
      class Lv6 {
        static class Holder {
          int n;
        }

        void go() {
          int[] a = new int[4];
          Holder h = new Holder();
          h.n = a.length;
          int[] b = new int[4];
          b[h.n] = 1;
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
  void theLengthIsTheIndexAndItReachesTheEnd() throws Exception {
    List<Finding> found = scan(THE_LENGTH_IS_THE_INDEX, "Lv1.java");
    assertThat(found)
        .as(
            "CWE-129: the index is the length of a four-element array, and it indexes a"
                + " four-element array -- so it is one past the end")
        .isNotEmpty();
    assertThat(found.get(0).flow())
        .as("the reason is the upper bound: the index reaches the length")
        .contains(">=");
  }

  @Test
  void theLengthIsInsideTheLongerArrayAndIsSilent() throws Exception {
    assertThat(scan(THE_LENGTH_IS_INSIDE_THE_ARRAY, "Lv2.java"))
        .as(
            "CWE-129: the index is the length of a four-element array and it indexes a"
                + " ten-element array -- so it is inside it, and a length is never negative")
        .isEmpty();
  }

  @Test
  void theLengthOfAnArrayInAFieldIsKnown() throws Exception {
    assertThat(scan(THE_LENGTH_OF_AN_ARRAY_IN_A_FIELD, "Lv3.java"))
        .as(
            "CWE-129: the array is in a field that was filled here, so its length is known and the"
                + " index is inside the ten-element array")
        .isEmpty();
  }

  @Test
  void aCopyOfTheLengthIsTheLength() throws Exception {
    assertThat(scan(A_COPY_OF_THE_LENGTH_IS_THE_LENGTH, "Lv4.java"))
        .as("CWE-129: the copy holds the same number, so the index is inside the ten-element array")
        .isEmpty();
  }

  @Test
  void theLengthOfAnArrayFromElsewhereIsUnknown() throws Exception {
    assertThat(scan(THE_LENGTH_OF_AN_ARRAY_FROM_ELSEWHERE, "Lv5.java"))
        .as(
            "CWE-129: the array was allocated in another function, so its length is not known here,"
                + " and the rule cannot claim anything about the index")
        .isEmpty();
  }

  @Test
  void theLengthInAFieldIsTheLength() throws Exception {
    List<Finding> found = scan(THE_LENGTH_IN_A_FIELD, "Lv6.java");
    assertThat(found)
        .as(
            "CWE-129: the length was put in a field and read back out of it, so the index is the"
                + " length of a four-element array and it indexes a four-element array -- so it is"
                + " one past the end")
        .isNotEmpty();
    assertThat(found.get(0).flow())
        .as("the reason is the upper bound: the index reaches the length")
        .contains(">=");
  }
}
