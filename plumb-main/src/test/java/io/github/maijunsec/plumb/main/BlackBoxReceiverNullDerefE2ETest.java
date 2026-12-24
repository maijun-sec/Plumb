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
 * The receiver of a black-box call is dereferenced by that call, as a real scan.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's BLACK BOX
 * and the engine's black box are the same thing.
 *
 * <p><b>What was wrong.</b> A Python program that used a value from a call as the receiver of a
 * member call produced no null-dereference finding at all: the Python front end lowers a call whose
 * callee it cannot resolve as a black box, and the rule ignored every black box in a language the
 * API catalogue does not cover. The same shape in Java was reported.
 *
 * <p><b>What the cases claim.</b> The member call on a value from a call is reported, and the
 * control -- a free call whose argument may be null -- is not.
 */
@DisplayName("The receiver of a black-box call is dereferenced by that call")
class BlackBoxReceiverNullDerefE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /** A member call on a value that came from a call. */
  private static final String PYTHON_MEMBER_CALL =
      """
      def fetch():
          return input()

      value = fetch()
      print(value.upper())
      """;

  /** A free call whose argument may be null: an argument is not a receiver. */
  private static final String PYTHON_FREE_CALL =
      """
      def fetch():
          return input()

      value = fetch()
      print(value)
      """;

  /** A Java method's result, used as a receiver. */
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
  @DisplayName("Python: the receiver of a member call may be null")
  void pythonTheReceiverOfAMemberCallMayBeNull() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("member_call.py", PYTHON_MEMBER_CALL);

    assertThat(ndjson)
        .as(
            "the value came from a call, so it may be absent, and the member call dereferences it"
                + " -- whatever the callee is")
        .contains(RULE);
  }

  @Test
  @DisplayName("Python: the argument of a free call is not a receiver")
  void pythonTheArgumentOfAFreeCallIsNotAReceiver() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("free_call.py", PYTHON_FREE_CALL);

    assertThat(ndjson)
        .as("the receiver slot holds the owner's name for a call that has no receiver")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("Java: a method's result is still reported as a receiver")
  void javaAMethodsResultIsStillReportedAsAReceiver() throws Exception {
    String ndjson = scan("CallResult.java", JAVA_CALL_RESULT);

    assertThat(ndjson)
        .as("a Java method returns null often enough, so the receiver may be absent")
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
    Path dir = Files.createTempDirectory("plumb-blackbox-receiver");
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
