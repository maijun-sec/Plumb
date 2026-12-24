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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Python counts a range, and the counter is the index.
 *
 * <p><b>What was wrong.</b> {@code for i in range(len(items))} is the shape every Python program
 * that walks a list uses. The side car lowered it through the iteration protocol, so the loop
 * variable was whatever {@code __next__} handed back -- a number the analysis knows nothing about.
 * The rule that asks "can this index be negative?" then had to answer "yes", and it reported {@code
 * (i < -4)} about a program that cannot fail: the counter of a range starts at zero.
 *
 * <p><b>What the engine does now.</b> A {@code range} holds numbers, so the loop counts them: the
 * counter starts at the range's start, grows by its step, and stops before its stop. The counter IS
 * the value the loop variable holds, so the index is a number the analysis knows.
 *
 * <p><b>What the cases claim.</b>
 *
 * <ol>
 *   <li>An index that is the counter of a range is not reported.
 *   <li>A range that is LONGER than the array IS reported -- the error is real there.
 *   <li>An index that leaves the array IS reported, above it and below it.
 * </ol>
 */
@DisplayName("Python: the counter of a range is the index")
class PythonRangeLoopIndexE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String BOUNDS_RULE = "dfa-boundary-array-out-of-bounds";

  /** The index is the counter of the range. */
  private static final String COUNTER_IS_THE_INDEX =
      """
      items = [1, 2, 3, 4]
      for i in range(len(items)):
          items[i] = 9
      """;

  /** The range is longer than the array. */
  private static final String RANGE_BEYOND_THE_ARRAY =
      """
      items = [1, 2, 3, 4]
      for i in range(6):
          items[i] = 9
      """;

  /** The index leaves the array above it. */
  private static final String INDEX_ABOVE_THE_ARRAY =
      """
      items = [1, 2, 3, 4]
      for i in range(len(items)):
          items[i + 10] = 9
      """;

  /** The index leaves the array below it. */
  private static final String INDEX_BELOW_THE_ARRAY =
      """
      items = [1, 2, 3, 4]
      for i in range(len(items)):
          items[i - 10] = 9
      """;

  @Test
  @DisplayName("Python: the counter of a range is not reported")
  void theCounterOfARangeIsNotReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("counter.py", COUNTER_IS_THE_INDEX);

    assertThat(ndjson)
        .as(
            "the counter of a range starts at zero and grows by one, so items[i] is inside the"
                + " four-element list -- reporting it says the program cannot pass")
        .doesNotContain(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Python: a range longer than the array is reported")
  void aRangeLongerThanTheArrayIsReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("beyond.py", RANGE_BEYOND_THE_ARRAY);

    assertThat(ndjson)
        .as(
            "range(6) counts six values and the list holds four, so items[4] is an IndexError --"
                + " the silence above could be a checker that never ran")
        .contains(BOUNDS_RULE)
        .contains("(i >= 4)")
        .doesNotContain("(i < -4)");
  }

  @Test
  @DisplayName("Python: an index that leaves the array above it is reported")
  void anIndexThatLeavesTheArrayAboveItIsReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("above.py", INDEX_ABOVE_THE_ARRAY);

    assertThat(ndjson)
        .as("items[i + 10] is ten past the end of a four-element list -- an IndexError")
        .contains(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Python: an index that leaves the array below it is reported")
  void anIndexThatLeavesTheArrayBelowItIsReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("below.py", INDEX_BELOW_THE_ARRAY);

    assertThat(ndjson)
        .as(
            "items[i - 10] is below minus the length of the list -- an IndexError, and the"
                + " lower bound of a Python index is minus the length")
        .contains(BOUNDS_RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the boundary and the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-python-range-loop");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the two these claims are about. The families are
      // switched off by NAME rather than one flag at a time, because a flag added later defaults
      // to ON: a style rule that fires on the fixture would put a CWE of its own in the NDJSON, and
      // the claim would be reading somebody else's finding.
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
