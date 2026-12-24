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
 * A loop whose counter walks farther than the array it indexes, in every language.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys.
 *
 * <p><b>What was wrong.</b> The counter of a loop is raised AFTER the access that uses it, and the
 * engine walks every block once, so the values the counter was assigned do not say how far it
 * counted -- they say it started at zero. The loop's own condition says the rest: the counter walks
 * up to the bound, so the bound is a value the counter takes. Without that, a loop that counts to
 * four and writes into a two-element array was not reported, in Java and in TypeScript alike.
 *
 * <p><b>Why Python is here too.</b> Python was already right, because the front end hands the
 * engine a counter whose values are known. The Python case is the control that shows the shape was
 * the shape, and not the language.
 *
 * <p><b>What the cases claim.</b> One program per language, each with a counter that reaches past
 * the end of the array it writes into. The control for each of them is the same program with the
 * counter that stops at the array's own length.
 */
@DisplayName("A loop whose counter walks farther than the array it indexes")
class LoopCounterBoundE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-boundary-array-out-of-bounds";

  /** The counter counts to the length of another array, and writes into a shorter one. */
  private static final String JAVA_COUNTER_WALKS_PAST_THE_END =
      """
      class Prog {
        void go() {
          int[] small = new int[2];
          int[] big = new int[4];
          for (int i = 0; i < big.length; i++) {
            small[i] = 9;
          }
        }
      }
      """;

  /** The counter counts to a constant, and writes into a shorter array. */
  private static final String JAVA_CONSTANT_BOUND =
      """
      class Prog {
        void go() {
          int[] small = new int[2];
          for (int i = 0; i < 4; i++) {
            small[i] = 9;
          }
        }
      }
      """;

  /** The counter counts to the length of the array it writes into. */
  private static final String JAVA_SAME_ARRAY =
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

  /** The counter counts to the length of another array, and writes into a shorter one. */
  private static final String TS_COUNTER_WALKS_PAST_THE_END =
      """
      function go(): void {
        const small: number[] = [1, 2];
        const big: number[] = [1, 2, 3, 4];
        for (let i = 0; i < big.length; i++) {
          small[i] = 9;
        }
      }
      """;

  /** The counter counts to the length of the array it writes into. */
  private static final String TS_SAME_ARRAY =
      """
      function go(): void {
        const items: number[] = [1, 2, 3, 4];
        for (let i = 0; i < items.length; i++) {
          items[i] = 9;
        }
      }
      """;

  /** The counter counts to the length of another list, and writes into a shorter one. */
  private static final String PYTHON_COUNTER_WALKS_PAST_THE_END =
      """
      small = [1, 2]
      big = [1, 2, 3, 4]
      for i in range(len(big)):
          small[i] = 9
      """;

  @Test
  @DisplayName("Java: the counter counts to another array's length, and it reaches past the end")
  void javaTheCounterWalksPastTheEnd() throws Exception {
    String ndjson = scan("LoopCounterBound.java", JAVA_COUNTER_WALKS_PAST_THE_END);

    assertThat(ndjson)
        .as(
            "the loop counts to the length of a four-element array, and the index goes into the"
                + " two-element one -- so the counter reaches past the end of the small one")
        .contains(RULE);
  }

  @Test
  @DisplayName("Java: the counter counts to a constant, and it reaches past the end")
  void javaTheConstantBound() throws Exception {
    String ndjson = scan("LoopCounterBoundConstant.java", JAVA_CONSTANT_BOUND);

    assertThat(ndjson)
        .as(
            "the loop counts to 4, and the index goes into the two-element array -- so the counter"
                + " reaches past its end")
        .contains(RULE);
  }

  @Test
  @DisplayName("Java: the counter counts to the array's own length, and it stays inside")
  void javaTheSameArray() throws Exception {
    String ndjson = scan("LoopCounterBoundSame.java", JAVA_SAME_ARRAY);

    assertThat(ndjson)
        .as(
            "the counter stops below the length of the four-element array, so the index is inside"
                + " it")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName(
      "TypeScript: the counter counts to another array's length, and it reaches past the end")
  void tsTheCounterWalksPastTheEnd() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("loop_counter_bound.ts", TS_COUNTER_WALKS_PAST_THE_END);

    assertThat(ndjson)
        .as(
            "the loop counts to the length of a four-element array, and the index goes into the"
                + " two-element one -- so the counter reaches past the end of the small one")
        .contains(RULE);
  }

  @Test
  @DisplayName("TypeScript: the counter counts to the array's own length, and it stays inside")
  void tsTheSameArray() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("loop_counter_bound_same.ts", TS_SAME_ARRAY);

    assertThat(ndjson)
        .as(
            "the counter stops below the length of the four-element array, so the index is inside"
                + " it")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("Python: the counter counts to another list's length, and it reaches past the end")
  void pythonTheCounterWalksPastTheEnd() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("loop_counter_bound.py", PYTHON_COUNTER_WALKS_PAST_THE_END);

    assertThat(ndjson)
        .as(
            "the loop counts to the length of a four-element list, and the index goes into the"
                + " two-element one -- so the counter reaches past the end of the small one")
        .contains(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the boundary checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-loop-counter-bound");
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
