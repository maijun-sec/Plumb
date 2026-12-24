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
 * A Python value type cannot be absent, as a real scan.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's kind of a
 * value and the engine's kind of it are the same kind.
 *
 * <p><b>What was wrong.</b> A Python program that read a line and called a method on it was
 * reported as a null dereference (CWE-476). The value came from a built-in, and a built-in's result
 * in Python is a value that cannot be None.
 *
 * <p><b>What the cases claim.</b> The text is silent and the absent value is reported: a str cannot
 * be None, and None is None.
 */
@DisplayName("A Python value type cannot be absent")
class PythonValueTypeIsNotNullE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /** A text the built-in returns, and a method call on it. */
  private static final String PYTHON_INPUT_THEN_STRIP =
      """
      text = input()
      text.strip()
      """;

  /** The absent value itself. */
  private static final String PYTHON_NONE_THEN_STRIP =
      """
      text = None
      text.strip()
      """;

  /** A program that takes the built-in's name for its own. */
  private static final String PYTHON_SHADOWED_BUILTIN_THEN_STRIP =
      """
      def input():
          return None


      text = input()
      text.strip()
      """;

  @Test
  @DisplayName("Python: the text a built-in returns is not absent")
  void pythonTheTextABuiltinReturnsIsNotAbsent() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("input_then_strip.py", PYTHON_INPUT_THEN_STRIP);

    assertThat(ndjson)
        .as(
            "a str is a value and None is a value of its own type, so there is nothing absent"
                + " about the receiver and CWE-476 says nothing about it")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("Python: the absent value itself is still absent")
  void pythonTheAbsentValueItselfIsStillAbsent() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("none_then_strip.py", PYTHON_NONE_THEN_STRIP);

    assertThat(ndjson)
        .as("None is None, and a method call on it is a dereference of nothing")
        .contains(RULE);
  }

  @Test
  @DisplayName("Python: a built-in the program takes the name of is the program's own")
  void pythonABuiltinTheProgramTakesTheNameOfIsTheProgramsOwn() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("shadowed_builtin.py", PYTHON_SHADOWED_BUILTIN_THEN_STRIP);

    assertThat(ndjson)
        .as(
            "the program declares its own input(), so the language's table of the built-in says"
                + " nothing about what this call returns, and the doubt stays")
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
    Path dir = Files.createTempDirectory("plumb-python-value-type");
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
