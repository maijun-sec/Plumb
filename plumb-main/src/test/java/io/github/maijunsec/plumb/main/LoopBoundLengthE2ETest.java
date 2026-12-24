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
package io.github.maijunsec.plumb.main;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A loop that counts to the LENGTH of an array, in every language.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys.
 *
 * <p><b>What was wrong.</b> The length of an array is a number the program can compare with, and
 * the loop {@code for (int i = 0; i < items.length; i++)} compares with it on every step. The
 * checker that tracks the lengths knew the number, and it never reached the interval lattice, so
 * the comparison could not narrow the counter. The loop's bound was a number nobody had, and an
 * index that leaves the array on the last step was not reported.
 *
 * <p><b>Why the languages needed three cases.</b> The length has two spellings. Python asks for it
 * with a call -- {@code len(items)} -- and Java and TypeScript read it off the array -- {@code
 * items.length}. The call and the field read are different instructions, and a fix that knows one
 * of them knows nothing about the other.
 *
 * <p><b>What the cases claim.</b> One program per language, each with an array of four elements and
 * an index that leaves it on the last step. The control for each of them is the same program with
 * an index that stays inside.
 */
@DisplayName("A loop that counts to the length of an array")
class LoopBoundLengthE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-boundary-array-out-of-bounds";

  /** The index leaves the array on the last step of the loop. */
  private static final String PYTHON_LEAVES_THE_ARRAY =
      """
      items = [1, 2, 3, 4]
      for i in range(len(items)):
          items[i + 1] = 9
      """;

  /** The same program with an index that stays inside. */
  private static final String PYTHON_INSIDE =
      """
      items = [1, 2, 3, 4]
      for i in range(len(items)):
          items[i] = 9
      """;

  /** The length is put in a variable, and the loop counts to the variable. */
  private static final String PYTHON_LENGTH_IN_A_VARIABLE =
      """
      items = [1, 2, 3, 4]
      n = len(items)
      for i in range(n):
          items[i + 1] = 9
      """;

  /** The counter walks a longer array than the one it indexes. */
  private static final String PYTHON_TWO_ARRAYS =
      """
      small = [1, 2]
      big = [1, 2, 3, 4]
      for i in range(len(big)):
          small[i] = 9
      """;

  /** The index leaves the array on the last step of the loop. */
  private static final String JAVA_LEAVES_THE_ARRAY =
      """
      class Prog {
        void go() {
          int[] items = new int[4];
          for (int i = 0; i < items.length; i++) {
            items[i + 1] = 9;
          }
        }
      }
      """;

  /** The same program with an index that stays inside. */
  private static final String JAVA_INSIDE =
      """
      class Prog {
        void go() {
          int[] items = new int[4];
          for (int i = 0; i < items.length; i++) {
            items[i] = 9;
          }
        }
      }
      """;

  /** The index leaves the array on the last step of the loop. */
  private static final String TS_LEAVES_THE_ARRAY =
      """
      function go(): void {
        const items: number[] = [1, 2, 3, 4];
        for (let i = 0; i < items.length; i++) {
          items[i + 1] = 9;
        }
      }
      """;

  /** The same program with an index that stays inside. */
  private static final String TS_INSIDE =
      """
      function go(): void {
        const items: number[] = [1, 2, 3, 4];
        for (let i = 0; i < items.length; i++) {
          items[i] = 9;
        }
      }
      """;

  @Test
  @DisplayName("Python: the loop counts to the length, and the index leaves the array")
  void pythonTheIndexLeavesTheArray() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("loop_bound_length.py", PYTHON_LEAVES_THE_ARRAY);

    assertThat(ndjson)
        .as(
            "the loop counts to the length of a four-element list, and the index is the counter"
                + " plus one -- so on the last step the index is the length, which is one past the"
                + " end")
        .contains(RULE);
  }

  @Test
  @DisplayName("Python: the index IS the counter, and it stays inside")
  void pythonTheIndexIsTheCounter() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("loop_bound_length_inside.py", PYTHON_INSIDE);

    assertThat(ndjson)
        .as(
            "the counter stops below the length of the four-element list, so the index is inside"
                + " it")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("Python: the length in a variable is the same length")
  void pythonTheLengthInAVariable() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("loop_bound_length_variable.py", PYTHON_LENGTH_IN_A_VARIABLE);

    assertThat(ndjson)
        .as(
            "the variable holds the length of a four-element list, and the loop counts to it -- so"
                + " the index leaves the list on the last step")
        .contains(RULE);
  }

  @Test
  @DisplayName("Python: the counter walks a longer array than the one it indexes")
  void pythonTheCounterWalksALongerArray() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("loop_bound_two_arrays.py", PYTHON_TWO_ARRAYS);

    assertThat(ndjson)
        .as(
            "the loop counts to the length of the four-element list, and the index goes into the"
                + " two-element one -- so the index reaches past its end")
        .contains(RULE);
  }

  @Test
  @DisplayName("Java: the loop counts to the length, and the index leaves the array")
  void javaTheIndexLeavesTheArray() throws Exception {
    String ndjson = scan("LoopBoundLength.java", JAVA_LEAVES_THE_ARRAY);

    assertThat(ndjson)
        .as(
            "the loop counts to the length of a four-element array, and the index is the counter"
                + " plus one -- so on the last step the index is the length, which is one past the"
                + " end")
        .contains(RULE);
  }

  @Test
  @DisplayName("Java: the index IS the counter, and it stays inside")
  void javaTheIndexIsTheCounter() throws Exception {
    String ndjson = scan("LoopBoundLengthInside.java", JAVA_INSIDE);

    assertThat(ndjson)
        .as("the counter stops below the length of the four-element array, so the index is inside")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("TypeScript: the loop counts to the length, and the index leaves the array")
  void tsTheIndexLeavesTheArray() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("loop_bound_length.ts", TS_LEAVES_THE_ARRAY);

    assertThat(ndjson)
        .as(
            "the loop counts to the length of a four-element array, and the index is the counter"
                + " plus one -- so on the last step the index is the length, which is one past the"
                + " end")
        .contains(RULE);
  }

  @Test
  @DisplayName("TypeScript: the index IS the counter, and it stays inside")
  void tsTheIndexIsTheCounter() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("loop_bound_length_inside.ts", TS_INSIDE);

    assertThat(ndjson)
        .as("the counter stops below the length of the four-element array, so the index is inside")
        .doesNotContain(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the boundary checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-loop-bound-length");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the boundary one these claims are about. The families
      // are switched off by NAME rather than one flag at a time, because a flag added later
      // defaults to ON: a style rule that fires on the fixture would put a CWE of its own in the
      // NDJSON, and the claim would be reading somebody else's finding.
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      // The boundary checkers live behind the taint gate, and the array-bounds rule behind the
      // array-bounds one, so both have to be on for the rule under test to run at all.
      cfg.runTaint = true;
      cfg.runArrayBounds = true;
      int rc = new ScanRunner(cfg).run();
      assertThat(rc).as("the scan must succeed").isEqualTo(0);
      return Files.exists(outFile) ? Files.readString(outFile) : "";
    } finally {
      deleteRecursively(dir);
    }
  }

  /** Whether the Python front end can run here. */
  private static boolean pythonAvailable() {
    return PythonSidecarClient.locatePython() != null
        && PythonSidecarClient.locateScript(null) != null;
  }

  /** Whether the TypeScript front end can run here. */
  private static boolean tsAvailable() {
    return TsSidecarClient.locateNode() != null && TsSidecarClient.locateScript(null) != null;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      var paths = walk.sorted(Comparator.reverseOrder()).toList();
      for (Path path : paths) {
        try {
          Files.deleteIfExists(path);
        } catch (Exception ignored) {
          // best effort: a file that cannot be deleted must not fail the test
        }
      }
    } catch (Exception ignored) {
      // best effort
    }
  }
}
