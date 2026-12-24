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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.plumb.main;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The program has already decided; the rule asked anyway.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys.
 *
 * <p><b>What the defect was.</b> The array upper bound asks whether the index can reach past the
 * end of the array, and it read the index's value from the join of every value the index was ever
 * given. That join carries two things the program does not have: the values that were overwritten
 * before the access, and the arms whose condition the program had already decided against.
 *
 * <p><b>What the cases claim.</b> One program per language and per shape, each with a control that
 * is the same program with an index that really is past the end. A shape the front end lowers in a
 * way the engine cannot read is not claimed here: the compound condition is one of those, and the
 * test says so rather than pretending otherwise.
 */
@DisplayName("The program has already decided; the rule asked anyway")
class DecidedConditionE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-boundary-array-out-of-bounds";

  /** The index is overwritten before the access, so the value 7 is dead. */
  private static final String JAVA_OVERWRITTEN =
      """
      class Overwritten {
        void go() {
          int[] data = new int[4];
          int index = 7;
          index = 2;
          data[index] = 7;
        }
      }
      """;

  /** The compound condition cannot hold, so the arm cannot run. */
  private static final String JAVA_COMPOUND_GUARD =
      """
      class CompoundGuard {
        void go() {
          int[] data = new int[4];
          int index = 7;
          if (index >= 0 && index < 4) {
            data[index] = 7;
          }
        }
      }
      """;

  /** Nothing overwrites the index, so the access really is past the end. */
  private static final String JAVA_OUT_OF_BOUNDS =
      """
      class OutOfBounds {
        void go() {
          int[] data = new int[4];
          int index = 7;
          data[index] = 7;
        }
      }
      """;

  /** Two arms write different indexes, so the paths disagree and the join decides. */
  private static final String JAVA_TWO_ARMS =
      """
      class TwoArms {
        void go(boolean flag) {
          int[] data = new int[4];
          int index = 2;
          if (flag) {
            index = 7;
          }
          data[index] = 7;
        }
      }
      """;

  /** The same overwritten shape, in Python. */
  private static final String PYTHON_OVERWRITTEN =
      """
      def go():
          data = [0, 0, 0, 0]
          index = 7
          index = 2
          data[index] = 7
      """;

  /** The Python control: the index really is past the end. */
  private static final String PYTHON_OUT_OF_BOUNDS =
      """
      def go():
          data = [0, 0, 0, 0]
          index = 7
          data[index] = 7
      """;

  /** The same overwritten shape, in PHP. */
  private static final String PHP_OVERWRITTEN =
      """
      <?php

      function go() {
          $data = array(0, 0, 0, 0);
          $index = 7;
          $index = 2;
          $data[$index] = 7;
      }
      """;

  /** The PHP control: the index really is past the end. */
  private static final String PHP_OUT_OF_BOUNDS =
      """
      <?php

      function go() {
          $data = array(0, 0, 0, 0);
          $index = 7;
          $data[$index] = 7;
      }
      """;

  /** The same overwritten shape, in TypeScript. */
  private static final String TS_OVERWRITTEN =
      """
      function go(): void {
        const data: number[] = [0, 0, 0, 0];
        let index = 7;
        index = 2;
        data[index] = 7;
      }
      """;

  /** The TypeScript control: the index really is past the end. */
  private static final String TS_OUT_OF_BOUNDS =
      """
      function go(): void {
        const data: number[] = [0, 0, 0, 0];
        const index = 7;
        data[index] = 7;
      }
      """;

  @Test
  @DisplayName("Java: an index that was overwritten is not reported")
  void javaAnIndexThatWasOverwrittenIsNotReported() throws Exception {
    String ndjson = scan("java_overwritten.java", JAVA_OVERWRITTEN);

    assertThat(ndjson)
        .as(
            "the index is 2 when the array is written to -- the 7 was overwritten before the"
                + " program got here, and a value that is no longer there is not a finding")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("Java: a compound condition that cannot hold leaves its arm unreported")
  void javaACompoundConditionThatCannotHoldLeavesItsArmUnreported() throws Exception {
    String ndjson = scan("java_compound_guard.java", JAVA_COMPOUND_GUARD);

    assertThat(ndjson)
        .as(
            "the index is 7, so the second half of the condition cannot hold -- the arm cannot run,"
                + " and the access inside it is not a finding")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("Java: an index that really is past the end is still reported")
  void javaAnIndexThatIsPastTheEndIsStillReported() throws Exception {
    String ndjson = scan("java_out_of_bounds.java", JAVA_OUT_OF_BOUNDS);

    assertThat(ndjson).as("the array has four elements and the index is 7").contains(RULE);
  }

  @Test
  @DisplayName("Java: two arms that write different indexes are still reported")
  void javaTwoArmsThatWriteDifferentIndexesAreStillReported() throws Exception {
    String ndjson = scan("java_two_arms.java", JAVA_TWO_ARMS);

    assertThat(ndjson)
        .as(
            "one arm writes 7 and the other writes 2 -- on the path where it is 7 the access is"
                + " past the end, so the finding is real")
        .contains(RULE);
  }

  @Test
  @DisplayName("Python: an index that was overwritten is not reported")
  void pythonAnIndexThatWasOverwrittenIsNotReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python interpreter");
    String ndjson = scan("python_overwritten.py", PYTHON_OVERWRITTEN);

    assertThat(ndjson).as("the index is 2 when the array is written to").doesNotContain(RULE);
  }

  @Test
  @DisplayName("Python: an index that really is past the end is still reported")
  void pythonAnIndexThatIsPastTheEndIsStillReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python interpreter");
    String ndjson = scan("python_out_of_bounds.py", PYTHON_OUT_OF_BOUNDS);

    assertThat(ndjson).as("the list has four elements and the index is 7").contains(RULE);
  }

  @Test
  @DisplayName("PHP: an index that was overwritten is not reported")
  void phpAnIndexThatWasOverwrittenIsNotReported() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String ndjson = scan("php_overwritten.php", PHP_OVERWRITTEN);

    assertThat(ndjson).as("the index is 2 when the array is written to").doesNotContain(RULE);
  }

  @Test
  @DisplayName("PHP: an index that really is past the end is still reported")
  void phpAnIndexThatIsPastTheEndIsStillReported() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String ndjson = scan("php_out_of_bounds.php", PHP_OUT_OF_BOUNDS);

    assertThat(ndjson).as("the array has four elements and the index is 7").contains(RULE);
  }

  @Test
  @DisplayName("TypeScript: an index that was overwritten is not reported")
  void typescriptAnIndexThatWasOverwrittenIsNotReported() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_overwritten.ts", TS_OVERWRITTEN);

    assertThat(ndjson).as("the index is 2 when the array is written to").doesNotContain(RULE);
  }

  @Test
  @DisplayName("TypeScript: an index that really is past the end is still reported")
  void typescriptAnIndexThatIsPastTheEndIsStillReported() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_out_of_bounds.ts", TS_OUT_OF_BOUNDS);

    assertThat(ndjson).as("the array has four elements and the index is 7").contains(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the boundary checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-decided-condition");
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
      // defaults to ON: a style rule that fires on the fixture would put a CWE of its own in
      // the NDJSON, and the claim would be reading somebody else's finding.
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

  /** Whether the PHP front end can run here. */
  private static boolean phpAvailable() {
    return PhpSidecarClient.locateNode() != null && PhpSidecarClient.locateScript(null) != null;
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
