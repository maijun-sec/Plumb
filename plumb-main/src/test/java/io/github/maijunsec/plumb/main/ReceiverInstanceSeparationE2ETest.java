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
 * Two objects of ONE class are two locations.
 *
 * <p><b>Why this claim lives here.</b> A receiver of a method is the object the method was called
 * on, and a class with two objects has two of them. The engine has to say WHICH object a method was
 * called on, or every property of every object of that class is one slot -- and then the value one
 * object holds reaches the other.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside: "no finding". Only
 * a scan over a real file tells the two apart, and only a scan tells a missing finding from a
 * missing rule.
 *
 * <p><b>What the cases claim.</b> For each language, a program with TWO objects of one class, where
 * one object holds an environment value and the OTHER object's property is logged. The second
 * object still holds the empty string it was built with, so nothing about it is untrusted. Each
 * claim is paired with the program that has ONE object, which MUST be reported: a fix that
 * separates the objects by refusing to report anything would satisfy the first claim and lose a
 * real finding.
 */
@DisplayName("Two objects of one class are two locations")
class ReceiverInstanceSeparationE2ETest {

  /**
   * Two TypeScript objects of one class: the first holds the environment value, the second is
   * logged.
   */
  private static final String TS_TWO_INSTANCES =
      """
      export class NoticeBoard {
        private headline: string = '';

        saveHeadline(value: string): void {
          this.headline = value;
        }

        printHeadline(): void {
          console.log(this.headline);
        }
      }

      export function publishOther(): void {
        const first = new NoticeBoard();
        const second = new NoticeBoard();
        first.saveHeadline(process.env.HEADLINE as string);
        second.printHeadline();
      }
      """;

  /** One TypeScript object of one class: it holds the environment value and it is logged. */
  private static final String TS_ONE_INSTANCE =
      """
      export class SingleBoard {
        private title: string = '';

        keepTitle(value: string): void {
          this.title = value;
        }

        showTitle(): void {
          console.log(this.title);
        }
      }

      export function publishSame(): void {
        const only = new SingleBoard();
        only.keepTitle(process.env.HEADLINE as string);
        only.showTitle();
      }
      """;

  /** The same two shapes in Python, where the receiver is `self`. */
  private static final String PY_TWO_INSTANCES =
      """
      import os


      class MemoBox:
          def __init__(self):
              self.headline = ''

          def save_headline(self, value):
              self.headline = value

          def print_headline(self):
              print(self.headline)


      def publish_other():
          first = MemoBox()
          second = MemoBox()
          first.save_headline(os.environ.get('HEADLINE', ''))
          second.print_headline()
      """;

  /** One Python object of one class: it holds the environment value and it is printed. */
  private static final String PY_ONE_INSTANCE =
      """
      import os


      class SingleMemo:
          def __init__(self):
              self.title = ''

          def keep_title(self, value):
              self.title = value

          def show_title(self):
              print(self.title)


      def publish_same():
          only = SingleMemo()
          only.keep_title(os.environ.get('HEADLINE', ''))
          only.show_title()
      """;

  /** The same two shapes in Java, where the sink is `PrintStream.println`. */
  private static final String JAVA_TWO_INSTANCES =
      """
      public class BodyBoard {

        static class Card {
          private String body = "";

          void saveBody(String value) {
            this.body = value;
          }

          void showBody() {
            System.out.println(this.body);
          }
        }

        public static void publishOther() {
          Card first = new Card();
          Card second = new Card();
          first.saveBody(System.getenv("HEADLINE"));
          second.showBody();
        }
      }
      """;

  /** One Java object of one class: it holds the environment value and it is printed. */
  private static final String JAVA_ONE_INSTANCE =
      """
      public class SingleCard {

        static class Note {
          private String body = "";

          void keepBody(String value) {
            this.body = value;
          }

          void printBody() {
            System.out.println(this.body);
          }
        }

        public static void publishSame() {
          Note only = new Note();
          only.keepBody(System.getenv("HEADLINE"));
          only.printBody();
        }
      }
      """;

  @Test
  @DisplayName("two TypeScript objects of one class do not share one slot")
  void twoTypeScriptObjectsDoNotShareOneSlot() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsTwo.ts", TS_TWO_INSTANCES);

    assertThat(ndjson)
        .as(
            "the SECOND object never held the environment value -- it still holds the empty string"
                + " it was built with -- so the two objects have to be told apart, and the receiver"
                + " of the call is what tells them apart")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("one TypeScript object of one class is still reported")
  void oneTypeScriptObjectIsStillReported() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsOne.ts", TS_ONE_INSTANCE);

    assertThat(ndjson)
        .as(
            "the control for the case above: ONE object holds the environment value and logs it, so"
                + " the report has to be there -- separating the objects cannot be done by refusing"
                + " to report")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("two Python objects of one class do not share one slot")
  void twoPythonObjectsDoNotShareOneSlot() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_two.py", PY_TWO_INSTANCES);

    assertThat(ndjson)
        .as(
            "the same shape in Python, where the receiver is `self`: it is the method's first"
                + " PARAMETER rather than a local, so the receiver's objects land on a different"
                + " formal than they do in the other languages")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("one Python object of one class is still reported")
  void onePythonObjectIsStillReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_one.py", PY_ONE_INSTANCE);

    assertThat(ndjson)
        .as("the control for the case above: one object, one tainted attribute, one sink")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("two Java objects of one class do not share one slot")
  void twoJavaObjectsDoNotShareOneSlot() throws Exception {
    String ndjson = scan("BodyBoard.java", JAVA_TWO_INSTANCES);

    assertThat(ndjson)
        .as(
            "the same shape in Java: the second object's field still holds the empty string it was"
                + " built with, so the field of the first object must not reach it")
        .doesNotContain("CWE-200");
  }

  @Test
  @DisplayName("one Java object of one class is still reported")
  void oneJavaObjectIsStillReported() throws Exception {
    String ndjson = scan("SingleCard.java", JAVA_ONE_INSTANCE);

    assertThat(ndjson)
        .as(
            "the control for the case above: one object, one tainted field, one sink. The rule that"
                + " watches `PrintStream.println` in Java is the data-leak one, so the CWE is"
                + " CWE-200")
        .contains("CWE-200");
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-instance-separation");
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
      // The rule that watches `PrintStream.println` in Java is the SENSITIVE DATA LEAK one, and
      // it has its own switch: switching every family off would leave the Java case with no
      // rule at all, and a missing rule and a missing finding look the same.
      cfg.runSensitiveDataLeak = true;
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
  private static boolean nodeAvailable() {
    return io.github.maijunsec.plumb.tac.frontend.sidecar.NodeRuntime.locate() != null;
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
