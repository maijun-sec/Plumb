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

import io.github.maijunsec.plumb.tac.frontend.arkts.ArktsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The LENGTH of an array is a value the program can use, in every language.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys.
 *
 * <p><b>Why the languages needed four cases.</b> The length is spelled three ways: Java reads the
 * member "length" on the array, the script side cars read the attribute of the same name in the
 * receiver's NAMESPACE, and Python and PHP ask for it with a CALL ({@code len(data)} and {@code
 * count($data)}) because they have no member to read.
 *
 * <p><b>What the cases claim.</b> One program per language: the length is read into a variable, and
 * that variable indexes a LONGER array -- so the index is inside it and the rule has nothing to
 * say. The control beside it indexes an array of exactly that length, so the index is one past the
 * end.
 */
@DisplayName("The length of an array is a value the program can use")
class ArrayLengthValueE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-boundary-array-out-of-bounds";

  /** The length is read into a variable, and that variable indexes a longer array. */
  private static final String PYTHON_INSIDE =
      """
      class Holder:
          def go(self):
              a = [1, 2, 3, 4]
              n = len(a)
              b = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
              b[n] = 7
      """;

  /** The same program, indexing an array of exactly that length. */
  private static final String PYTHON_AT_END =
      """
      class Holder:
          def go(self):
              a = [1, 2, 3, 4]
              n = len(a)
              b = [1, 2, 3, 4]
              b[n] = 7
      """;

  /** The length is read into a MODULE-level variable -- the module's own name. */
  private static final String PYTHON_MODULE_INSIDE =
      """
      a = [1, 2, 3, 4]
      n = len(a)
      b = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
      b[n] = 7
      """;

  /** The same program, indexing an array of exactly that length. */
  private static final String PYTHON_MODULE_AT_END =
      """
      a = [1, 2, 3, 4]
      n = len(a)
      b = [1, 2, 3, 4]
      b[n] = 7
      """;

  /** The length is read into a variable, and that variable indexes a longer array. */
  private static final String TS_INSIDE =
      """
      class Holder {
        go(): void {
          const a = [1, 2, 3, 4];
          const n = a.length;
          const b = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
          b[n] = 7;
        }
      }
      """;

  /** The same program, indexing an array of exactly that length. */
  private static final String TS_AT_END =
      """
      class Holder {
        go(): void {
          const a = [1, 2, 3, 4];
          const n = a.length;
          const b = [1, 2, 3, 4];
          b[n] = 7;
        }
      }
      """;

  /** The length is read into a variable, and that variable indexes a longer array. */
  private static final String PHP_INSIDE =
      """
      <?php

      class Holder
      {
          public function go()
          {
              $a = [1, 2, 3, 4];
              $n = count($a);
              $b = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
              $b[$n] = 7;
          }
      }
      """;

  /** The same program, indexing an array of exactly that length. */
  private static final String PHP_AT_END =
      """
      <?php

      class Holder
      {
          public function go()
          {
              $a = [1, 2, 3, 4];
              $n = count($a);
              $b = [1, 2, 3, 4];
              $b[$n] = 7;
          }
      }
      """;

  /** A count of the program's OWN -- a function it declares itself. */
  private static final String PHP_OWN_COUNT =
      """
      <?php

      function count($items)
      {
          return -1;
      }

      class Holder
      {
          public function go()
          {
              $a = [1, 2, 3, 4];
              $n = count($a);
              $b = [1, 2, 3, 4];
              $b[$n] = 7;
          }
      }
      """;

  /** The length is read into a variable, and that variable indexes a longer array. */
  private static final String ARKTS_INSIDE =
      """
      class Holder {
        go(): void {
          const a = [1, 2, 3, 4];
          const n = a.length;
          const b = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
          b[n] = 7;
        }
      }
      """;

  /** The same program, indexing an array of exactly that length. */
  private static final String ARKTS_AT_END =
      """
      class Holder {
        go(): void {
          const a = [1, 2, 3, 4];
          const n = a.length;
          const b = [1, 2, 3, 4];
          b[n] = 7;
        }
      }
      """;

  @Test
  @DisplayName("Python: the length is a number the program can use")
  void pythonTheLengthIsANumber() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String inside = scan("length_value_inside.py", PYTHON_INSIDE);
    String atEnd = scan("length_value_at_end.py", PYTHON_AT_END);

    assertThat(inside)
        .as("the index is the length of a four-element array and it indexes a ten-element array")
        .doesNotContain(RULE);
    assertThat(atEnd)
        .as("the index is the length of a four-element array and it indexes a four-element array")
        .contains(RULE);
  }

  @Test
  @DisplayName("Python: the length survives at the module level")
  void pythonTheLengthSurvivesAtTheModuleLevel() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String inside = scan("length_value_module_inside.py", PYTHON_MODULE_INSIDE);
    String atEnd = scan("length_value_module_at_end.py", PYTHON_MODULE_AT_END);

    assertThat(inside)
        .as(
            "the module keeps the length in a name of its own, so the index that reads it back is"
                + " still the length of a four-element array, and it indexes a ten-element array")
        .doesNotContain(RULE);
    assertThat(atEnd)
        .as(
            "the module keeps the length in a name of its own, so the index that reads it back is"
                + " still the length of a four-element array, and it indexes a four-element array")
        .contains(RULE);
  }

  @Test
  @DisplayName("TypeScript: the length is a number the program can use")
  void tsTheLengthIsANumber() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String inside = scan("length_value_inside.ts", TS_INSIDE);
    String atEnd = scan("length_value_at_end.ts", TS_AT_END);

    assertThat(inside)
        .as("the index is the length of a four-element array and it indexes a ten-element array")
        .doesNotContain(RULE);
    assertThat(atEnd)
        .as("the index is the length of a four-element array and it indexes a four-element array")
        .contains(RULE);
  }

  @Test
  @DisplayName("PHP: the length is a number the program can use")
  void phpTheLengthIsANumber() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String inside = scan("length_value_inside.php", PHP_INSIDE);
    String atEnd = scan("length_value_at_end.php", PHP_AT_END);

    assertThat(inside)
        .as("the index is the length of a four-element array and it indexes a ten-element array")
        .doesNotContain(RULE);
    assertThat(atEnd)
        .as("the index is the length of a four-element array and it indexes a four-element array")
        .contains(RULE);
  }

  @Test
  @DisplayName("ArkTS: the length is a number the program can use")
  void arktsTheLengthIsANumber() throws Exception {
    assumeTrue(arktsAvailable(), "the ArkTS front end needs a Node interpreter");
    String inside = scan("length_value_inside.ets", ARKTS_INSIDE);
    String atEnd = scan("length_value_at_end.ets", ARKTS_AT_END);

    assertThat(inside)
        .as("the index is the length of a four-element array and it indexes a ten-element array")
        .doesNotContain(RULE);
    assertThat(atEnd)
        .as("the index is the length of a four-element array and it indexes a four-element array")
        .contains(RULE);
  }

  @Test
  @DisplayName("PHP: a count of the program's own is not the builtin's length")
  void phpACountOfTheProgramsOwnIsNotTheBuiltinsLength() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String out = scan("length_value_own_count.php", PHP_OWN_COUNT);

    assertThat(out)
        .as(
            "the program's own count returns a negative number, so the index may be negative --"
                + " and a rule that claimed it was the BUILTIN's length would suppress that and"
                + " report the upper bound instead")
        .contains(RULE);
    assertThat(out)
        .as("the length was not claimed, so the upper bound was not reported")
        .doesNotContain(">=");
  }

  /**
   * Runs a scan over one source file, with everything but the boundary checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-array-length-value");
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

  /** Whether the ArkTS front end can run here. */
  private static boolean arktsAvailable() {
    return ArktsSidecarClient.locateNode() != null && ArktsSidecarClient.locateScript(null) != null;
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
