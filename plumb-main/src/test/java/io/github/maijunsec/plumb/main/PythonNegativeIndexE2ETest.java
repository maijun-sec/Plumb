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
 * Python counts a negative index from the END of the sequence.
 *
 * <p><b>What was wrong.</b> The rule that asks "can this index be negative?" asks one question for
 * every language, and in Python the question is the wrong one. {@code items[-1]} is the last
 * element of the list and it is legal; {@code items[-5]} of a four-element list is an {@code
 * IndexError}. So the lower bound of a Python index is minus the LENGTH, not zero, and a rule that
 * asks "can it be negative?" says yes about almost every Python program that indexes a sequence.
 *
 * <p>The bound is a fact about the LENGTH, so it can only be asked when the length is known. A
 * dictionary, a list read from a file, a parameter -- the analysis cannot work out how long they
 * are, and a rule that cannot say something does not report it.
 *
 * <p><b>What the cases claim.</b>
 *
 * <ol>
 *   <li>A negative index that is inside the sequence is not reported.
 *   <li>A negative index below minus the length IS reported -- the error is real there.
 *   <li>An index the program does not know is still reported: the silence above is the length's
 *       doing, not the checker's absence.
 *   <li>A dictionary's key is not a position, and a dictionary's length is not known.
 *   <li>The same program in Java is still reported: a negative index is an error there.
 * </ol>
 */
@DisplayName("Python: a negative index counts from the end of the sequence")
class PythonNegativeIndexE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String BOUNDS_RULE = "dfa-boundary-array-out-of-bounds";

  /** A negative index inside a list of four. */
  private static final String NEGATIVE_INDEX_INSIDE =
      """
      items = [1, 2, 3, 4]
      items[-1] = 9
      """;

  /** A negative index below minus the length of the list. */
  private static final String NEGATIVE_INDEX_BELOW_THE_LENGTH =
      """
      items = [1, 2, 3, 4]
      items[-5] = 9
      """;

  /** An index the program does not know. */
  private static final String UNKNOWN_INDEX =
      """
      items = [1, 2, 3, 4]
      index = int(input())
      items[index] = 9
      """;

  /** A dictionary written with a variable key. */
  private static final String DICTIONARY_WITH_A_VARIABLE_KEY =
      """
      table = {"a": 1}
      key = input()
      table[key] = 9
      """;

  /** The same shape in Java, where a negative index is an error. */
  private static final String JAVA_NEGATIVE_INDEX =
      """
      class Prog {
        void go() {
          int[] data = new int[4];
          data[-1] = 1;
        }
      }
      """;

  @Test
  @DisplayName("Python: a negative index inside the sequence is not reported")
  void aNegativeIndexInsideTheSequenceIsNotReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("inside.py", NEGATIVE_INDEX_INSIDE);

    assertThat(ndjson)
        .as(
            "items[-1] is the LAST element of a four-element list -- Python counts a negative index"
                + " from the end, so the index is not out of bounds")
        .doesNotContain(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Python: a negative index below minus the length is reported")
  void aNegativeIndexBelowMinusTheLengthIsReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("below.py", NEGATIVE_INDEX_BELOW_THE_LENGTH);

    assertThat(ndjson)
        .as(
            "items[-5] of a four-element list is an IndexError -- the lower bound is minus the"
                + " length, and this index is below it")
        .contains(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Python: an index the program does not know is still reported")
  void anIndexTheProgramDoesNotKnowIsStillReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("unknown.py", UNKNOWN_INDEX);

    assertThat(ndjson)
        .as(
            "nothing proved the index to be in range, so the rule has something to say -- without"
                + " this case the silence above could be a checker that never ran")
        .contains(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Python: a dictionary's key is not a position")
  void aDictionariesKeyIsNotAPosition() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("dictionary.py", DICTIONARY_WITH_A_VARIABLE_KEY);

    assertThat(ndjson)
        .as(
            "the key of a dictionary is not an index into a sequence, and the length of a"
                + " dictionary is not something the analysis can work out -- so the rule has"
                + " nothing to say about it")
        .doesNotContain(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Java: a negative index is still reported")
  void aNegativeIndexIsStillReportedInJava() throws Exception {
    String ndjson = scan("Prog.java", JAVA_NEGATIVE_INDEX);

    assertThat(ndjson)
        .as(
            "Java has no negative index: data[-1] is an ArrayIndexOutOfBoundsException -- so the"
                + " lower bound of an index there is still zero")
        .contains(BOUNDS_RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the boundary and the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-python-negative-index");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the two these claims are about. The families are
      // switched off by NAME rather than one flag at a time, because a flag added later defaults
      // to ON: a style rule that fires on the fixture would put a CWE of its own in the NDJSON, and
      // the claim would be reading somebody else's finding.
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
