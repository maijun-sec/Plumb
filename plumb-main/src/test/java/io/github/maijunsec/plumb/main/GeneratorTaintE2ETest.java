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

import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A generator's value reaches the sink the driver feeds.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys.
 *
 * <p><b>What the defect was.</b> A generator hands its values to whoever drives it, and the driver
 * is usually another function. The value was put in the generator's own output slot -- a local --
 * and a local is not a thing anything outside the function can name. The driver read the value out
 * of the iterator, the iterator held nothing the analysis could see, and the data stopped at the
 * generator: a program that read the environment in a generator and wrote it into a command scanned
 * clean, in every language that has generators.
 *
 * <p><b>What the cases claim.</b> One program per language, each with a control that is the same
 * program with a value the program itself wrote: the rule must fire on the first and stay silent on
 * the second.
 */
@DisplayName("A generator's value reaches the sink the driver feeds")
class GeneratorTaintE2ETest {

  /** The rule that fires when tainted data reaches a command. */
  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /** A TypeScript program whose generator produces a value from outside the program. */
  private static final String TS_TAINTED =
      """
      export function* gen(): Generator<string> {
        yield process.env.PATH!;
      }

      export function drive(): void {
        for (const x of gen()) {
          exec(x);
        }
      }
      """;

  /** The same program with a value the program itself wrote. */
  private static final String TS_CLEAN =
      """
      export function* gen(): Generator<string> {
        yield "constant";
      }

      export function drive(): void {
        for (const x of gen()) {
          exec(x);
        }
      }
      """;

  /** A Python program whose generator produces a value from outside the program. */
  private static final String PY_TAINTED =
      """
      import os


      def gen():
          yield os.environ["PATH"]


      def drive():
          for x in gen():
              os.system(x)
      """;

  /** The same program with a value the program itself wrote. */
  private static final String PY_CLEAN =
      """
      import os


      def gen():
          yield "constant"


      def drive():
          for x in gen():
              os.system(x)
      """;

  /** A PHP program whose generator produces a value from outside the program. */
  private static final String PHP_TAINTED =
      """
      <?php
      function gen() {
          yield $_GET['x'];
      }

      function drive() {
          foreach (gen() as $x) {
              system($x);
          }
      }
      """;

  /** The same program with a value the program itself wrote. */
  private static final String PHP_CLEAN =
      """
      <?php
      function gen() {
          yield 'constant';
      }

      function drive() {
          foreach (gen() as $x) {
              system($x);
          }
      }
      """;

  @Test
  @DisplayName("TypeScript: the value a generator produces reaches the command")
  void typescriptTheValueAGeneratorProducesReachesTheCommand() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("app.ts", TS_TAINTED);

    assertThat(ndjson)
        .as(
            "the generator's value has to cross the call boundary: the driver reads it out of the"
                + " envelope the generator hands back")
        .contains(COMMAND_RULE);
  }

  @Test
  @DisplayName("TypeScript: a generator of a value the program wrote is not reported")
  void typescriptAGeneratorOfAValueTheProgramWroteIsNotReported() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("app.ts", TS_CLEAN);

    assertThat(ndjson)
        .as("the value never came from outside the program")
        .doesNotContain(COMMAND_RULE);
  }

  @Test
  @DisplayName("Python: the value a generator produces reaches the command")
  void pythonTheValueAGeneratorProducesReachesTheCommand() throws Exception {
    assumeTrue(pyAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("app.py", PY_TAINTED);

    assertThat(ndjson)
        .as(
            "the generator's value has to cross the call boundary: the driver reads it out of the"
                + " envelope the generator hands back")
        .contains(COMMAND_RULE);
  }

  @Test
  @DisplayName("Python: a generator of a value the program wrote is not reported")
  void pythonAGeneratorOfAValueTheProgramWroteIsNotReported() throws Exception {
    assumeTrue(pyAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("app.py", PY_CLEAN);

    assertThat(ndjson)
        .as("the value never came from outside the program")
        .doesNotContain(COMMAND_RULE);
  }

  @Test
  @DisplayName("PHP: the value a generator produces reaches the command")
  void phpTheValueAGeneratorProducesReachesTheCommand() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String ndjson = scan("app.php", PHP_TAINTED);

    assertThat(ndjson)
        .as(
            "the generator's value has to cross the call boundary: the driver reads it out of the"
                + " envelope the generator hands back")
        .contains(COMMAND_RULE);
  }

  @Test
  @DisplayName("PHP: a generator of a value the program wrote is not reported")
  void phpAGeneratorOfAValueTheProgramWroteIsNotReported() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String ndjson = scan("app.php", PHP_CLEAN);

    assertThat(ndjson)
        .as("the value never came from outside the program")
        .doesNotContain(COMMAND_RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-generator-taint");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the taint one these claims are about. The families are
      // switched off by NAME rather than one flag at a time, because a flag added later defaults
      // to ON: a style rule that fires on the fixture would put a CWE of its own in the NDJSON,
      // and the claim would be reading somebody else's finding.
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

  /** Whether the TypeScript front end can run here. */
  private static boolean tsAvailable() {
    return TsSidecarClient.locateNode() != null && TsSidecarClient.locateScript(null) != null;
  }

  /** Whether the Python front end can run here. */
  private static boolean pyAvailable() {
    return PythonSidecarClient.locatePython() != null
        && PythonSidecarClient.locateScript(null) != null;
  }

  /** Whether the PHP front end can run here. */
  private static boolean phpAvailable() {
    return PhpSidecarClient.locateNode() != null && PhpSidecarClient.locateScript(null) != null;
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
