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
 * CWE-129: the length travels with the array through a NESTED field.
 *
 * <p>A place is a path, not a receiver and a field. The front end reads {@code outer.inner} into a
 * temporary, and it reads it into a different temporary each time -- so the write of {@code
 * outer.inner.data} and the read of it land in two variables that share nothing but the name of a
 * temporary. Keyed by the receiver's name, the tracker saw two places where the program has one,
 * and the length did not travel: an index that reached the end of the array was not reported.
 *
 * <p>These cases pin the answers that must come and the answers that must not:
 *
 * <ul>
 *   <li>the array is put in a nested field and read back, and the index reaches the end -- it
 *       fires;
 *   <li>the same program with an index that stays inside -- it is silent;
 *   <li>the chain is three deep -- it fires, because the path does not stop at one step;
 *   <li>two objects with two different lengths in the same nested field, and the access is on the
 *       LONGER one -- it is silent, because the root is part of the path;
 *   <li>the middle field is replaced -- it is silent, because the length belonged to the old
 *       object;
 *   <li>the outer variable is reassigned -- it is silent, for the same reason;
 *   <li>a nested field filled by ANOTHER method -- it is silent, because the length is not known
 *       here.
 * </ul>
 */
class ArrayBoundsNestedFieldLengthTest {

  /** The array is put in a nested field and read back, and the index reaches the end. */
  private static final String THE_NESTED_FIELD_CARRIES_THE_LENGTH =
      """
      class Nf1 {
        static class Inner {
          int[] data;
        }

        static class Outer {
          Inner inner;
        }

        void go() {
          Outer outer = new Outer();
          outer.inner = new Inner();
          outer.inner.data = new int[4];
          int index = 4;
          outer.inner.data[index] = 1;
        }
      }
      """;

  /** The same shape, with the index inside the array. */
  private static final String THE_INDEX_STAYS_INSIDE =
      """
      class Nf2 {
        static class Inner {
          int[] data;
        }

        static class Outer {
          Inner inner;
        }

        void go() {
          Outer outer = new Outer();
          outer.inner = new Inner();
          outer.inner.data = new int[4];
          int index = 3;
          outer.inner.data[index] = 1;
        }
      }
      """;

  /** The chain is three deep, so the path is longer than one step. */
  private static final String THE_CHAIN_IS_THREE_DEEP =
      """
      class Nf3 {
        static class Data {
          int[] data;
        }

        static class Middle {
          Data data;
        }

        static class Outer {
          Middle middle;
        }

        void go() {
          Outer outer = new Outer();
          outer.middle = new Middle();
          outer.middle.data = new Data();
          outer.middle.data.data = new int[4];
          int index = 4;
          outer.middle.data.data[index] = 1;
        }
      }
      """;

  /** Two objects, two lengths in the same nested field, and the access is on the longer one. */
  private static final String TWO_OBJECTS_KEEP_THEIR_OWN_LENGTH =
      """
      class Nf4 {
        static class Inner {
          int[] data;
        }

        static class Outer {
          Inner inner;
        }

        void go() {
          Outer a = new Outer();
          a.inner = new Inner();
          a.inner.data = new int[10];
          Outer b = new Outer();
          b.inner = new Inner();
          b.inner.data = new int[4];
          a.inner.data[8] = 1;
        }
      }
      """;

  /** The middle field is replaced, so the length belonged to an object that is gone. */
  private static final String A_REPLACED_MIDDLE_FIELD_FORGETS_ITS_MEMBERS =
      """
      class Nf5 {
        static class Inner {
          int[] data;
        }

        static class Outer {
          Inner inner;
        }

        void go() {
          Outer outer = new Outer();
          outer.inner = new Inner();
          outer.inner.data = new int[4];
          outer.inner = new Inner();
          outer.inner.data[8] = 1;
        }
      }
      """;

  /** The outer variable is reassigned, so the length belonged to an object that is gone. */
  private static final String A_REASSIGNED_ROOT_FORGETS_ITS_PLACES =
      """
      class Nf6 {
        static class Inner {
          int[] data;
        }

        static class Outer {
          Inner inner;
        }

        void go() {
          Outer outer = new Outer();
          outer.inner = new Inner();
          outer.inner.data = new int[4];
          outer = new Outer();
          outer.inner.data[8] = 1;
        }
      }
      """;

  /** The nested field is filled by another method, so the length is not known here. */
  private static final String A_NESTED_FIELD_FILLED_BY_ANOTHER_METHOD =
      """
      class Nf7 {
        static class Inner {
          int[] data;

          void fill() {
            data = new int[4];
          }
        }

        static class Outer {
          Inner inner;
        }

        void go() {
          Outer outer = new Outer();
          outer.inner = new Inner();
          outer.inner.fill();
          int index = 4;
          outer.inner.data[index] = 1;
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
  void theNestedFieldCarriesTheLength() throws Exception {
    assertThat(upperBound(scan(THE_NESTED_FIELD_CARRIES_THE_LENGTH, "Nf1.java")))
        .as(
            "CWE-129: the array was put in outer.inner.data with a length of 4, and the index is 4"
                + " -- the place is a path, so the write and the read are one place")
        .isNotEmpty();
  }

  @Test
  void anIndexThatStaysInsideTheNestedFieldIsSilent() throws Exception {
    assertThat(scan(THE_INDEX_STAYS_INSIDE, "Nf2.java"))
        .as("CWE-129: an index of 3 into a four-element array is in range")
        .isEmpty();
  }

  @Test
  void theChainThreeDeepCarriesTheLength() throws Exception {
    assertThat(upperBound(scan(THE_CHAIN_IS_THREE_DEEP, "Nf3.java")))
        .as(
            "CWE-129: the array was put in outer.middle.data.data with a length of 4, and the"
                + " index is 4 -- the path does not stop at one step")
        .isNotEmpty();
  }

  @Test
  void twoObjectsKeepTheirOwnNestedLength() throws Exception {
    assertThat(scan(TWO_OBJECTS_KEEP_THEIR_OWN_LENGTH, "Nf4.java"))
        .as(
            "CWE-129: the array that is read is the ten-element one, so an index of 8 is inside it"
                + " -- the root is part of the path")
        .isEmpty();
  }

  @Test
  void aReplacedMiddleFieldForgetsItsMembers() throws Exception {
    assertThat(scan(A_REPLACED_MIDDLE_FIELD_FORGETS_ITS_MEMBERS, "Nf5.java"))
        .as(
            "CWE-129: the middle field was replaced, so the length of the old object's array says"
                + " nothing about the new one")
        .isEmpty();
  }

  @Test
  void aReassignedRootForgetsItsPlaces() throws Exception {
    assertThat(scan(A_REASSIGNED_ROOT_FORGETS_ITS_PLACES, "Nf6.java"))
        .as(
            "CWE-129: the root was reassigned, so the length of the old object's array says"
                + " nothing about the new one")
        .isEmpty();
  }

  @Test
  void aNestedFieldFilledByAnotherMethodHasNoLengthHere() throws Exception {
    assertThat(scan(A_NESTED_FIELD_FILLED_BY_ANOTHER_METHOD, "Nf7.java"))
        .as(
            "CWE-129: the array was allocated in another method, so its length is not known here,"
                + " and the rule cannot claim the index is out of bounds")
        .isEmpty();
  }
}
