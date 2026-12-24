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
 * A call that makes an object cannot hand back an absent one, as a real scan.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's CLASS and
 * the engine's CLASS are the same class.
 *
 * <p><b>What was wrong.</b> A dictionary the constructor made was reported as a value that might be
 * null. The rule doubts every value that arrives from a call, and a call to a BUILT-IN TYPE breaks
 * that premise: {@code dict()} makes a dictionary, and an object that is made is not absent.
 *
 * <p><b>Why the front end had to change with it.</b> The engine cannot work this out on its own: a
 * call looks the same whatever it made. The front end knows, so it says so -- the call carries the
 * class it built -- and the engine reads that.
 *
 * <p><b>What the cases claim.</b> One program per language. The controls are a call the analysis
 * knows nothing about and a call of a name the module declares itself: both keep the doubt, because
 * neither made an object the analysis can vouch for.
 */
@DisplayName("A call that makes an object cannot hand back an absent one")
class ConstructedObjectE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /** The dictionary the constructor makes, then subscripts. */
  private static final String PYTHON_DICT_CONSTRUCTOR =
      """
      table = dict()
      table["a"] = 1
      """;

  /** A call the analysis knows nothing about. */
  private static final String PYTHON_UNKNOWN_CALL =
      """
      def fetch():
          return input()

      value = fetch()
      first = value[0]
      print(first)
      """;

  /** A call of a name the MODULE declares itself, spelled like a built-in type. */
  private static final String PYTHON_MODULE_DECLARES_ITS_OWN =
      """
      def dict():
          return 1

      value = dict()
      first = value[0]
      print(first)
      """;

  /** A Java method whose result may be null. */
  private static final String JAVA_CALL_RESULT =
      """
      class Prog {
        void go() {
          String text = read();
          System.out.println(text.length());
        }
        String read() {
          return "x";
        }
      }
      """;

  @Test
  @DisplayName("Python: the dictionary the constructor made is not null")
  void pythonTheDictionaryTheConstructorMadeIsNotNull() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("constructed_dict.py", PYTHON_DICT_CONSTRUCTOR);

    assertThat(ndjson)
        .as(
            "the call MADE a dictionary, and an object that is made is not the absent value the"
                + " rule doubts")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("Python: a call the analysis knows nothing about is still doubted")
  void pythonACallTheAnalysisKnowsNothingAboutIsStillDoubted() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("unknown_call.py", PYTHON_UNKNOWN_CALL);

    assertThat(ndjson)
        .as(
            "the call built nothing the analysis can see, so the result may be absent -- and the"
                + " result is the container of a subscript")
        .contains(RULE);
  }

  @Test
  @DisplayName("Python: a call of a name the module declares itself is still doubted")
  void pythonACallOfANameTheModuleDeclaresItselfIsStillDoubted() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("module_declares.py", PYTHON_MODULE_DECLARES_ITS_OWN);

    assertThat(ndjson)
        .as(
            "the module declares a function of that name, so the built-in is not the one being"
                + " called -- and the call made nothing the analysis can vouch for")
        .contains(RULE);
  }

  @Test
  @DisplayName("Java: a method's result is still doubted")
  void javaAMethodsResultIsStillDoubted() throws Exception {
    String ndjson = scan("CallResult.java", JAVA_CALL_RESULT);

    assertThat(ndjson)
        .as("a Java method returns null often enough, so its result is still doubted")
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
    Path dir = Files.createTempDirectory("plumb-constructed");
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
