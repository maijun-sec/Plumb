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
 * A key that names an entry is not a position, as a real scan.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys.
 *
 * <p><b>What was wrong.</b> A dictionary written with a key that came from the user was reported as
 * an unchecked array index. A dictionary's key is a NAME and not a POSITION, so there is no index
 * that can leave the array, and CWE-129 says nothing about a mapping.
 *
 * <p><b>Why the front end had to change with it.</b> The rule asks whether the key is a string, and
 * the key is a NAME the program bound to a value: {@code key = input()}. The front end knew the
 * value was a string -- the call's result was typed -- and the name did not carry the type over. So
 * the name was UNKNOWN, the rule could not say anything, and it reported. A change in the engine
 * alone would have changed nothing.
 *
 * <p><b>What the cases claim.</b> One program per language, each with a key that came from the
 * user. The controls are the same programs with an integer key, which IS a position.
 */
@DisplayName("A key that names an entry is not a position")
class DictKeyE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-unchecked-array-index";

  /** The dictionary is written with a key that came from the user. */
  private static final String PYTHON_DICT_WRITE =
      """
      table = {"a": 1}
      key = input()
      table[key] = 9
      """;

  /** The list is written with an integer that came from the user. */
  private static final String PYTHON_LIST_INTEGER_INDEX =
      """
      items = [1, 2, 3]
      index = int(input())
      items[index] = 9
      """;

  /** The array is written with an index that came from the user. */
  private static final String TS_ARRAY_WRITE =
      """
      function go(items: number[]): void {
        const index = Number(read());
        items[index] = 9;
      }
      function read(): string {
        return require("fs").readFileSync(0, "utf-8");
      }
      """;

  @Test
  @DisplayName("Python: the key of a dictionary is not an index")
  void pythonTheKeyOfADictionaryIsNotAnIndex() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("dict_key.py", PYTHON_DICT_WRITE);

    assertThat(ndjson)
        .as(
            "the key names an entry of the dictionary, and a name is not a position -- so there is"
                + " no index that can leave the array")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("Python: an integer key is still a position")
  void pythonAnIntegerKeyIsStillAPosition() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("dict_key_integer.py", PYTHON_LIST_INTEGER_INDEX);

    assertThat(ndjson)
        .as("the key is an integer, so it IS a position, and the analysis cannot rule it out")
        .contains(RULE);
  }

  @Test
  @DisplayName("TypeScript: an array is still indexed by an index")
  void tsAnArrayIsStillIndexedByAnIndex() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("dict_key.ts", TS_ARRAY_WRITE);

    assertThat(ndjson)
        .as("a TypeScript array is indexed by an integer, and the index came from outside")
        .contains(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint rules on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-dict-key");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the taint one these claims are about. The families
      // are switched off by NAME rather than one flag at a time, because a flag added later
      // defaults to ON: a style rule that fires on the fixture would put a CWE of its own in the
      // NDJSON, and the claim would be reading somebody else's finding.
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      cfg.runTaint = true;
      // The rule under test is the taint rule for an UNCHECKED INDEX, and it sits behind the
      // array-bounds gate: with that gate off the rule is never registered, and the "the rule
      // must report" cases would pass for the wrong reason.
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
