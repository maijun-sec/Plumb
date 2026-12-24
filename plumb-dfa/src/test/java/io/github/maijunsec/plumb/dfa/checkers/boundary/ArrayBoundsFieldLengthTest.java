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
 * CWE-129: the length travels with the array through a field.
 *
 * <p>A field is a place, and the length is a fact about the array that is in it. The tracker used
 * to stop at the field: a read of {@code holder.data} gave the reader a variable whose length was
 * unknown, so an index that reached past the end of that array was not reported.
 *
 * <p>These cases pin the four ways the answer can go, and the four ways it must NOT:
 *
 * <ul>
 *   <li>the array is put in a field and read back, and the index reaches the end -- it fires;
 *   <li>the same program with an index that stays inside -- it is silent;
 *   <li>the field of {@code this}, written and read in one method -- it fires;
 *   <li>two objects with two different lengths in the same field name, and the access is on the
 *       LONGER one -- it is silent, because the receiver is part of the key;
 *   <li>a receiver that is reassigned -- it is silent, because the length belonged to the old
 *       object;
 *   <li>a field filled by ANOTHER method -- it is silent, because the length is not known here.
 * </ul>
 */
class ArrayBoundsFieldLengthTest {

  /** The array is put in a field and read back, and the index reaches the end. */
  private static final String THE_FIELD_CARRIES_THE_LENGTH =
      """
      class Fl1 {
        static class Holder {
          int[] data;
        }

        void go() {
          Holder holder = new Holder();
          holder.data = new int[4];
          int index = 4;
          holder.data[index] = 1;
        }
      }
      """;

  /** The same shape, with the index inside the array. */
  private static final String THE_INDEX_STAYS_INSIDE =
      """
      class Fl2 {
        static class Holder {
          int[] data;
        }

        void go() {
          Holder holder = new Holder();
          holder.data = new int[4];
          int index = 3;
          holder.data[index] = 1;
        }
      }
      """;

  /** The field belongs to {@code this}, and both the write and the read are in one method. */
  private static final String THE_FIELD_OF_THIS_CARRIES_THE_LENGTH =
      """
      class Fl3 {
        int[] data;

        void go() {
          data = new int[4];
          int index = 4;
          data[index] = 1;
        }
      }
      """;

  /** Two objects, two lengths in the same field name, and the access is on the longer one. */
  private static final String TWO_OBJECTS_KEEP_THEIR_OWN_LENGTH =
      """
      class Fl4 {
        static class Holder {
          int[] data;
        }

        void go() {
          Holder a = new Holder();
          a.data = new int[10];
          Holder b = new Holder();
          b.data = new int[4];
          a.data[8] = 1;
        }
      }
      """;

  /** The receiver is reassigned, so the length belonged to an object that is gone. */
  private static final String A_REASSIGNED_RECEIVER_FORGETS_ITS_FIELDS =
      """
      class Fl5 {
        static class Holder {
          int[] data;
        }

        void go() {
          Holder h = new Holder();
          h.data = new int[4];
          h = new Holder();
          h.data[8] = 1;
        }
      }
      """;

  /** The field is filled by another method, so the length is not known here. */
  private static final String A_FIELD_FILLED_BY_ANOTHER_METHOD =
      """
      class Fl6 {
        static class Holder {
          int[] data;

          void fill() {
            data = new int[4];
          }
        }

        void go() {
          Holder holder = new Holder();
          holder.fill();
          int index = 4;
          holder.data[index] = 1;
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
  void theFieldCarriesTheLength() throws Exception {
    assertThat(upperBound(scan(THE_FIELD_CARRIES_THE_LENGTH, "Fl1.java")))
        .as("CWE-129: the array was put in the field with a length of 4, and the index is 4")
        .isNotEmpty();
  }

  @Test
  void anIndexThatStaysInsideTheFieldIsSilent() throws Exception {
    assertThat(scan(THE_INDEX_STAYS_INSIDE, "Fl2.java"))
        .as("CWE-129: an index of 3 into a four-element array is in range")
        .isEmpty();
  }

  @Test
  void theFieldOfThisCarriesTheLength() throws Exception {
    assertThat(upperBound(scan(THE_FIELD_OF_THIS_CARRIES_THE_LENGTH, "Fl3.java")))
        .as("CWE-129: the field of this holds the array, and the index reaches past its end")
        .isNotEmpty();
  }

  @Test
  void twoObjectsKeepTheirOwnLength() throws Exception {
    assertThat(scan(TWO_OBJECTS_KEEP_THEIR_OWN_LENGTH, "Fl4.java"))
        .as(
            "CWE-129: the array that is read is the ten-element one, so an index of 8 is inside it"
                + " -- the receiver is part of the key")
        .isEmpty();
  }

  @Test
  void aReassignedReceiverForgetsItsFields() throws Exception {
    assertThat(scan(A_REASSIGNED_RECEIVER_FORGETS_ITS_FIELDS, "Fl5.java"))
        .as(
            "CWE-129: the receiver was reassigned, so the length of the old object's array says"
                + " nothing about the new one")
        .isEmpty();
  }

  @Test
  void aFieldFilledByAnotherMethodHasNoLengthHere() throws Exception {
    assertThat(scan(A_FIELD_FILLED_BY_ANOTHER_METHOD, "Fl6.java"))
        .as(
            "CWE-129: the array was allocated in another method, so its length is not known here,"
                + " and the rule cannot claim the index is out of bounds")
        .isEmpty();
  }
}
