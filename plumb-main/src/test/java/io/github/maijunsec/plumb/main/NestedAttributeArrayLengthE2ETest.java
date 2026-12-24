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
 * The array's length travels with the array through a NESTED attribute, in every language.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys.
 *
 * <p><b>What the defect was.</b> A place is a PATH, and the front end does not name a path the way
 * the program does. It reads {@code outer.inner} into a TEMPORARY, and it reads it into a DIFFERENT
 * temporary each time -- so the write of {@code outer.inner.data} and the read of it land in two
 * variables that share nothing but the name of a temporary. A tracker that keyed a place by the
 * receiver's variable name therefore saw two places where the program has one, and the length did
 * not travel: an index of 4 into the four-element array was not reported.
 *
 * <p><b>Why the languages needed four cases.</b> The place has two spellings, one per front end.
 * Java's front end writes an attribute as a FIELDSTORE and reads it as a FIELDLOAD; the side cars
 * keep an attribute in the receiver's NAMESPACE and address it by name, as an ARRAYSTORE and an
 * ARRAYLOAD whose index is the name. The same program is therefore a field in one language and a
 * keyed access in another, and a tracker that knows only one of them is silent in the other.
 *
 * <p><b>What the cases claim.</b> One program per language, each with an array in an attribute OF
 * an attribute, filled and read in the same function, and an index that reaches past the end. The
 * control for each of them is the same program with an index that stays inside.
 */
@DisplayName("The array's length travels with the array through a nested attribute")
class NestedAttributeArrayLengthE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-boundary-array-out-of-bounds";

  /** The array is put in a nested attribute and read back, and the index reaches the end. */
  private static final String PYTHON_OUT_OF_BOUNDS =
      """
      class Inner:
          def __init__(self):
              self.data = [0, 0, 0, 0]


      class Outer:
          def __init__(self):
              self.inner = Inner()


      class Holder:
          def go(self):
              o = Outer()
              o.inner.data = [0, 0, 0, 0]
              o.inner.data[4] = 7
      """;

  /** The same program with an index that stays inside. */
  private static final String PYTHON_INSIDE =
      """
      class Inner:
          def __init__(self):
              self.data = [0, 0, 0, 0]


      class Outer:
          def __init__(self):
              self.inner = Inner()


      class Holder:
          def go(self):
              o = Outer()
              o.inner.data = [0, 0, 0, 0]
              o.inner.data[3] = 7
      """;

  /** The array is put in a nested attribute and read back, and the index reaches the end. */
  private static final String TS_OUT_OF_BOUNDS =
      """
      class Inner {
        data: number[] = [];
      }

      class Outer {
        inner: Inner = new Inner();
      }

      class Holder {
        go(): void {
          const o = new Outer();
          o.inner.data = [0, 0, 0, 0];
          o.inner.data[4] = 7;
        }
      }
      """;

  /** The same program with an index that stays inside. */
  private static final String TS_INSIDE =
      """
      class Inner {
        data: number[] = [];
      }

      class Outer {
        inner: Inner = new Inner();
      }

      class Holder {
        go(): void {
          const o = new Outer();
          o.inner.data = [0, 0, 0, 0];
          o.inner.data[3] = 7;
        }
      }
      """;

  /** The array is put in a nested attribute and read back, and the index reaches the end. */
  private static final String PHP_OUT_OF_BOUNDS =
      """
      <?php

      class Inner
      {
          public $data;
      }

      class Outer
      {
          public $inner;
      }

      class Holder
      {
          public function go()
          {
              $o = new Outer();
              $o->inner->data = [0, 0, 0, 0];
              $o->inner->data[4] = 7;
          }
      }
      """;

  /** The same program with an index that stays inside. */
  private static final String PHP_INSIDE =
      """
      <?php

      class Inner
      {
          public $data;
      }

      class Outer
      {
          public $inner;
      }

      class Holder
      {
          public function go()
          {
              $o = new Outer();
              $o->inner->data = [0, 0, 0, 0];
              $o->inner->data[3] = 7;
          }
      }
      """;

  /** The array is put in a nested attribute and read back, and the index reaches the end. */
  private static final String ARKTS_OUT_OF_BOUNDS =
      """
      class Inner {
        data: number[] = [];
      }

      class Outer {
        inner: Inner = new Inner();
      }

      class Holder {
        go(): void {
          const o = new Outer();
          o.inner.data = [0, 0, 0, 0];
          o.inner.data[4] = 7;
        }
      }
      """;

  /** The same program with an index that stays inside. */
  private static final String ARKTS_INSIDE =
      """
      class Inner {
        data: number[] = [];
      }

      class Outer {
        inner: Inner = new Inner();
      }

      class Holder {
        go(): void {
          const o = new Outer();
          o.inner.data = [0, 0, 0, 0];
          o.inner.data[3] = 7;
        }
      }
      """;

  @Test
  @DisplayName("Python: the nested attribute's array knows its length")
  void pythonTheNestedAttributesArrayKnowsItsLength() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("nested_attribute_length.py", PYTHON_OUT_OF_BOUNDS);

    assertThat(ndjson)
        .as(
            "the array was filled with four elements and put in o.inner.data, and the index is 4"
                + " -- so the length has to travel with the array")
        .contains(RULE);
  }

  @Test
  @DisplayName("Python: an index that stays inside the nested attribute is silent")
  void pythonAnIndexThatStaysInsideIsSilent() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("nested_attribute_length_inside.py", PYTHON_INSIDE);

    assertThat(ndjson)
        .as("an index of 3 into a four-element array is in range")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("TypeScript: the nested attribute's array knows its length")
  void tsTheNestedAttributesArrayKnowsItsLength() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("nested_attribute_length.ts", TS_OUT_OF_BOUNDS);

    assertThat(ndjson)
        .as(
            "the array was filled with four elements and put in o.inner.data, and the index is 4"
                + " -- so the length has to travel with the array")
        .contains(RULE);
  }

  @Test
  @DisplayName("TypeScript: an index that stays inside the nested attribute is silent")
  void tsAnIndexThatStaysInsideIsSilent() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("nested_attribute_length_inside.ts", TS_INSIDE);

    assertThat(ndjson)
        .as("an index of 3 into a four-element array is in range")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("PHP: the nested attribute's array knows its length")
  void phpTheNestedAttributesArrayKnowsItsLength() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String ndjson = scan("nested_attribute_length.php", PHP_OUT_OF_BOUNDS);

    assertThat(ndjson)
        .as(
            "the array was filled with four elements and put in $o->inner->data, and the index is 4"
                + " -- so the length has to travel with the array")
        .contains(RULE);
  }

  @Test
  @DisplayName("PHP: an index that stays inside the nested attribute is silent")
  void phpAnIndexThatStaysInsideIsSilent() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String ndjson = scan("nested_attribute_length_inside.php", PHP_INSIDE);

    assertThat(ndjson)
        .as("an index of 3 into a four-element array is in range")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("ArkTS: the nested attribute's array knows its length")
  void arktsTheNestedAttributesArrayKnowsItsLength() throws Exception {
    assumeTrue(arktsAvailable(), "the ArkTS front end needs a Node interpreter");
    String ndjson = scan("nested_attribute_length.ets", ARKTS_OUT_OF_BOUNDS);

    assertThat(ndjson)
        .as(
            "the array was filled with four elements and put in o.inner.data, and the index is 4"
                + " -- so the length has to travel with the array")
        .contains(RULE);
  }

  @Test
  @DisplayName("ArkTS: an index that stays inside the nested attribute is silent")
  void arktsAnIndexThatStaysInsideIsSilent() throws Exception {
    assumeTrue(arktsAvailable(), "the ArkTS front end needs a Node interpreter");
    String ndjson = scan("nested_attribute_length_inside.ets", ARKTS_INSIDE);

    assertThat(ndjson)
        .as("an index of 3 into a four-element array is in range")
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
    Path dir = Files.createTempDirectory("plumb-nested-attribute-array-length");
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
