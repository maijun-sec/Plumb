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
 * The null-dereference rule on a real Python program: the iterator is not a doubt.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: it would answer whether the
 * checker reacts to an instruction it was handed. Only a scan over a real file tells whether the
 * FRONT END lowers the iteration into the shape the checker reasons about, and only a scan tells a
 * missing finding from a missing rule.
 *
 * <p><b>What the cases claim.</b>
 *
 * <ol>
 *   <li>The value an iterator factory hands back is there by construction, so the rule must not
 *       doubt it. A method that returned nothing would not be an iterator at all.
 *   <li>The rule still fires on an ordinary call's result, which is the premise the rule rests on.
 * </ol>
 *
 * <p><b>Why the shape is a list held in a field.</b> A {@code for} over a name whose type the front
 * end cannot resolve is lowered through the language's own iteration protocol -- {@code __iter__}
 * and {@code __next__} -- so the value the rule has an opinion about is the one the protocol
 * produced. That is why the fixture keeps the list in a field: the field's type is not written
 * down, so the protocol branch is the one that runs, and the iterator is the value in question.
 *
 * <p><b>Why the fixture also carries a tainted element.</b> The program has a true finding of its
 * own -- the environment value reaches a command -- and that finding has to survive. A change that
 * silenced the whole file would satisfy the first case and lose the second.
 */
@DisplayName("The null-dereference rule on a real Python program")
class IteratorFactoryNullDerefE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /**
   * A list held in a field, and a loop over it.
   *
   * <p>The list's type is not written down anywhere, so the front end lowers the loop through the
   * iteration protocol rather than through an array load -- and the value the rule then doubts is
   * the iterator.
   */
  private static final String PY_ITERATOR =
      """
      import os


      class Holder:
          def __init__(self):
              self.items = [os.environ.get('CMD')]


      def handle():
          holder = Holder()
          for item in holder.items:
              os.system(item)
      """;

  /**
   * The control: an ordinary call whose result is dereferenced.
   *
   * <p>Nothing says the call returns a value, so the result may be absent, and the rule has to
   * report the dereference of it. The shape is the SAME loop as the case above -- the difference is
   * where the container came from. Here it came from a call, so the CONTAINER may be absent; there
   * it is a field, so only the iterator the loop made out of it is in question.
   */
  private static final String PY_ORDINARY_CALL =
      """
      def lookup():
          return ['a', 'b']


      def handle():
          items = lookup()
          for item in items:
              print(item)
      """;

  @Test
  @DisplayName("the iterator an iteration protocol produced is not reported as maybe absent")
  void pythonIteratorIsNotDoubted() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("iterator.py", PY_ITERATOR);

    assertThat(ndjson)
        .as(
            "the iterator is MADE by the call: a method that returned nothing would not be an"
                + " iterator, so the finding would land on the one value in the loop that cannot be"
                + " absent")
        .doesNotContain(RULE);

    assertThat(ndjson)
        .as(
            "the program still has a true finding of its own -- the environment value reaches a"
                + " command -- and silencing the whole file would satisfy the case above while"
                + " losing this one")
        .contains("CWE-78");
  }

  @Test
  @DisplayName("an ordinary call's result is still reported as maybe absent")
  void pythonOrdinaryCallResultIsStillDoubted() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("ordinary.py", PY_ORDINARY_CALL);

    assertThat(ndjson)
        .as(
            "the control for the case above: the rule's premise is that a value which came from a"
                + " call may be absent, because the callee is unknown. A rule that stopped"
                + " reporting would look exactly like a rule that got more precise")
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
    Path dir = Files.createTempDirectory("plumb-iterator-factory");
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
      List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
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
