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
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The end-to-end proof that a tainted value FORMATTED into a string reaches the command sink.
 *
 * <p><b>Why this shape is its own case.</b> A value that reaches a sink directly is the easiest
 * shape there is, and a value that reaches it through a CONCATENATION is nearly as easy: the
 * concatenation is a binary operator, and the operator's operands are the values themselves. A
 * value that reaches it through a FORMATTER is a third thing, and each language spells it its own
 * way -- and in three of them the taint stopped on the way.
 *
 * <p><b>The three shapes, and where each one stopped.</b>
 *
 * <ol>
 *   <li><b>Python's {@code %}.</b> The side car lowers {@code "fmt %s" % (value,)} to a
 *       concatenation, and the value reaches the operator inside a TUPLE: the taint is on an
 *       ELEMENT of the tuple and the tuple itself is clean. The engine's binary-operator rule
 *       looked at the operands' own labels, so it saw two clean values and the taint stopped there.
 *   <li><b>Kotlin's {@code format}.</b> The call is named after the PACKAGE that declares the
 *       function ({@code kotlin.text.format}), and the semantics table carried the JVM class name
 *       instead ({@code kotlin.text.StringsKt.format}). A call the table does not know is a call
 *       that carries no taint through, so the taint stopped at the call.
 *   <li><b>Scala's {@code String.format}.</b> The compiler encodes the values of a Java varargs
 *       parameter as a SEQUENCE, and the Scala front end could not lower a sequence: the argument
 *       was dropped, so the call carried only the format string and the taint never entered it.
 * </ol>
 *
 * <p><b>Why this test is a scan and not a translator test.</b> A translator test proves the
 * translator emits a CALL. It does not prove the emitted CALL reaches the taint engine, and it does
 * not prove the catalogue recognises the sink. Break any link of the chain -- the file is not
 * discovered, the front end is not selected, the value is not a source, the sink is not named --
 * and this test fails.
 *
 * <p><b>The controls.</b> Every language has a control: the same shape with a value the program
 * itself provides. A front end that made every formatted value a source would pass the positive
 * case and fail the control.
 */
class FormattedIntoCommandScanE2ETest {

  /** The command-injection CWE the catalogue reports. */
  private static final String COMMAND_CWE = "CWE-78";

  /** Python: the value is formatted with {@code %} into the command. */
  private static final String PYTHON_FORMATTED =
      """
      import os
      import subprocess


      def run():
          subprocess.run("ls %s" % (os.environ.get("CMD", ""),), shell=True)
      """;

  /** Python: the same shape with a value the program itself provides. */
  private static final String PYTHON_FORMATTED_CLEAN =
      """
      import os
      import subprocess


      def run():
          subprocess.run("ls %s" % ("la",), shell=True)
      """;

  /** Kotlin: the value is formatted into the command. */
  private static final String KOTLIN_FORMATTED =
      """
      class Vulnerable {
        fun run() {
          Runtime.getRuntime().exec(String.format("ls %s", System.getenv("CMD")))
        }
      }
      """;

  /** Kotlin: the same shape with a value the program itself provides. */
  private static final String KOTLIN_FORMATTED_CLEAN =
      """
      class Benign {
        fun run() {
          Runtime.getRuntime().exec(String.format("ls %s", "la"))
        }
      }
      """;

  /** Scala: the value is formatted into the command. */
  private static final String SCALA_FORMATTED =
      """
      object Vulnerable {
        def run(): Unit = {
          Runtime.getRuntime().exec(String.format("ls %s", System.getenv("CMD")))
        }
      }
      """;

  /** Scala: the same shape with a value the program itself provides. */
  private static final String SCALA_FORMATTED_CLEAN =
      """
      object Benign {
        def run(): Unit = {
          Runtime.getRuntime().exec(String.format("ls %s", "la"))
        }
      }
      """;

  @Test
  @DisplayName("Python: a value formatted with % into a command is reported")
  void pythonFormattedValueReachingTheCommandIsReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("vulnerable.py", PYTHON_FORMATTED);

    assertThat(ndjson)
        .as(
            "the formatted value is inside the command the program runs, so it is a command"
                + " injection")
        .contains(COMMAND_CWE);
  }

  @Test
  @DisplayName("Python: a value the program provides is not reported")
  void pythonFormattedCleanValueIsNotReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("benign.py", PYTHON_FORMATTED_CLEAN);

    assertThat(ndjson)
        .as(
            "a value the program itself provides is not a source, so the command is not an"
                + " injection")
        .doesNotContain(COMMAND_CWE);
  }

  @Test
  @DisplayName("Kotlin: a value formatted into a command is reported")
  void kotlinFormattedValueReachingTheCommandIsReported() throws Exception {
    String ndjson = scan("Vulnerable.kt", KOTLIN_FORMATTED);

    assertThat(ndjson)
        .as(
            "the formatted value is inside the command the program runs, so it is a command"
                + " injection")
        .contains(COMMAND_CWE);
  }

  @Test
  @DisplayName("Kotlin: a value the program provides is not reported")
  void kotlinFormattedCleanValueIsNotReported() throws Exception {
    String ndjson = scan("Benign.kt", KOTLIN_FORMATTED_CLEAN);

    assertThat(ndjson)
        .as(
            "a value the program itself provides is not a source, so the command is not an"
                + " injection")
        .doesNotContain(COMMAND_CWE);
  }

  @Test
  @DisplayName("Scala: a value formatted into a command is reported")
  void scalaFormattedValueReachingTheCommandIsReported() throws Exception {
    String ndjson = scan("Vulnerable.scala", SCALA_FORMATTED);

    assertThat(ndjson)
        .as(
            "the formatted value is inside the command the program runs, so it is a command"
                + " injection")
        .contains(COMMAND_CWE);
  }

  @Test
  @DisplayName("Scala: a value the program provides is not reported")
  void scalaFormattedCleanValueIsNotReported() throws Exception {
    String ndjson = scan("Benign.scala", SCALA_FORMATTED_CLEAN);

    assertThat(ndjson)
        .as(
            "a value the program itself provides is not a source, so the command is not an"
                + " injection")
        .doesNotContain(COMMAND_CWE);
  }

  /**
   * Runs a scan over one source file, with every check family off except the taint one.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-formatted-command-e2e");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the taint one. The families are switched off by NAME
      // rather than one flag at a time, because a flag added later defaults to ON: a style rule
      // that fires on the fixture would put a CWE of its own in the NDJSON, and the claim would be
      // reading somebody else's finding.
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
      List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
      for (Path path : paths) {
        try {
          Files.deleteIfExists(path);
        } catch (Exception ignore) {
          // Best effort.
        }
      }
    } catch (Exception ignore) {
      // Best effort.
    }
  }
}
