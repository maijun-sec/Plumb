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
 * A call on a construction reaches the method it names.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys, and that is the whole question here.
 *
 * <p><b>What the defect was.</b> The receiver of {@code Child().run()} is a construction, and the
 * front end did not read a type out of one: the call named no class, so its key addressed every
 * method of that name in every class. The catalogue cannot claim such a key and the summary cache
 * cannot resolve it, so what the method returned never reached the caller.
 *
 * <p><b>What the cases claim.</b> The same method, called on a fresh object, hands its value to the
 * caller just as the variable form does. The controls are the method that returns a constant, which
 * has to stay silent, and the variable form, which has to keep working.
 */
@DisplayName("A call on a construction reaches the method it names")
class PythonConstructorReceiverE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-command-injection";

  /**
   * A method called on a construction, and the method returns the environment.
   *
   * <p>The second class is what makes this a witness: two classes declare a method of the same
   * name, so the key that names no class holds both of them and is not published at all. Without
   * the second class the bare key would answer the lookup anyway, and the case would pass with or
   * without the fix -- which is not a witness.
   */
  private static final String PY_CONSTRUCTION =
      """
      import os


      class Child:
          def run(self):
              return os.environ.get('CMD')


      class Other:
          def run(self):
              return 'safe'


      def handle():
          os.system(Child().run())
      """;

  /** The control: the same shape, but the method returns a constant. */
  private static final String PY_CONSTRUCTION_CLEAN =
      """
      class Child:
          def run(self):
              return 'safe'


      class Other:
          def run(self):
              return 'safe'


      def handle():
          os.system(Child().run())
      """;

  /** The second control: the same method, reached through a variable. */
  private static final String PY_VARIABLE =
      """
      import os


      class Child:
          def run(self):
              return os.environ.get('CMD')


      class Other:
          def run(self):
              return 'safe'


      def handle():
          child = Child()
          os.system(child.run())
      """;

  @Test
  @DisplayName("a method called on a construction reaches the sink")
  void aMethodCalledOnAConstructionReachesTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("construction.py", PY_CONSTRUCTION);

    assertThat(ndjson)
        .as(
            "the construction names the class, so the call names the method, so the value the"
                + " method hands back crosses the call and reaches the command -- and the second"
                + " class of the same method name is what stops the key that names no class from"
                + " answering the lookup on its own")
        .contains(RULE);
    assertThat(ndjson).contains("CWE-78");
  }

  @Test
  @DisplayName("a construction whose method returns a constant is not reported")
  void aConstructionWhoseMethodReturnsAConstantIsNotReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("construction_clean.py", PY_CONSTRUCTION_CLEAN);

    assertThat(ndjson)
        .as(
            "the method returns a constant the program itself wrote, so the command the caller"
                + " runs is the program's own text and there is nothing to report")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("the same method through a variable still reaches the sink")
  void theSameMethodThroughAVariableStillReachesTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("variable.py", PY_VARIABLE);

    assertThat(ndjson)
        .as(
            "the control for the case above: the variable's type was already answered, and it has"
                + " to keep working")
        .contains(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-python-constructor-receiver");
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
