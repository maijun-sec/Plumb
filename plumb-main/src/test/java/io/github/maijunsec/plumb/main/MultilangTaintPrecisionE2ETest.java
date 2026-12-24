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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The script languages' own readings of the same shapes, measured through a real scan.
 *
 * <p><b>Why these claims live here.</b> A front end's own test proves the front end lowers the
 * source; it does NOT prove the ANALYSIS says something about the result. The two failures look the
 * same from the outside -- both are "no finding" -- so only a scan can tell them apart. Every case
 * here therefore runs the real scan over a real file and reads the NDJSON.
 *
 * <p><b>What the cases claim.</b>
 *
 * <ol>
 *   <li>A TypeScript value that a class stores in a field and another method reads is still tainted
 *       at the sink. The receiver of a method is the object the method was called on, and without
 *       the class on it the engine cannot tell that the receiver of one method and the receiver of
 *       another are the same object.
 *   <li>A Python string built with {@code %} is a FORMATTING, not a division: the right-hand
 *       operand is not a divisor, so there is no divisor that could be zero.
 *   <li>A Python modulo IS a division: the same operator on numbers still divides.
 *   <li>The receiver of a Python method is not untrusted input: a value read out of an object the
 *       program built carries what was stored there, not what an attacker sent.
 * </ol>
 *
 * <p>Each claim is paired with the shape that must stay silent, and the silence is the half that
 * catches a rule that fires on everything.
 */
@DisplayName("The script languages: the same shapes, measured through a real scan")
class MultilangTaintPrecisionE2ETest {

  /**
   * A TypeScript class whose field holds an environment value and whose other method logs it.
   *
   * <p>The class name is {@code Report}, and so is the Python one below: two classes of the same
   * name in two languages of one project.
   *
   * <p><b>Why the file has an ENTRY POINT.</b> The call graph is what says which function is
   * analysed first, and a file whose functions nobody calls has no root: the engine then picks an
   * order of its own, and the order that puts the reader before the writer may or may not come up.
   * The entry point gives the graph a root, so the order is the one a real program has -- which is
   * the order this case is about.
   */
  private static final String TS_MIXED =
      """
      export class Report {
        private payload: string = '';

        setPayload(): void {
          this.payload = process.env.NAME as string;
        }

        render(): void {
          console.log(this.payload);
        }
      }

      export function handle(): void {
        const r = new Report();
        r.setPayload();
        r.render();
      }
      """;

  /** The same shape in Python, in a class of the same name, with the same entry point. */
  private static final String PY_MIXED =
      """
      import os


      class Report:
          def __init__(self):
              self.payload = ''

          def set_payload(self):
              self.payload = os.environ.get('NAME')

          def render(self):
              print(self.payload)


      def handle():
          r = Report()
          r.set_payload()
          r.render()
      """;

  /** A TypeScript class: the field holds an environment value, another method logs it. */
  private static final String TS_FIELD =
      """
      export class Report {
        private payload: string = '';

        setPayload(): void {
          this.payload = process.env.NAME as string;
        }

        showReport(): void {
          console.log(this.payload);
        }
      }
      """;

  /** The control: the field holds a literal, so the logged value is a constant. */
  private static final String TS_FIELD_CONSTANT =
      """
      export class Notice {
        private payload: string = '';

        setPayload(): void {
          this.payload = 'safe';
        }

        showReport(): void {
          console.log(this.payload);
        }
      }
      """;

  /** A Python string built with the % operator. */
  private static final String PY_FORMAT =
      """
      import os


      def handle():
          name = os.environ.get('NAME')
          message = 'user: %s' % name
          print(message)
      """;

  /** The control: the same operator on two numbers IS a division. */
  private static final String PY_MODULO =
      """
      import os


      def handle(a: int) -> int:
          b = int(os.environ.get('N'))
          return a % b
      """;

  /** The control: the receiver of a Python method is not untrusted input. */
  private static final String PY_RECEIVER =
      """
      class Notice:
          def __init__(self):
              self.payload = 'safe'

          def show(self):
              print(self.payload)
      """;

  /**
   * Two TypeScript classes with a property of the same name; only one holds an environment value.
   */
  private static final String TS_CROSS_CLASS =
      """
      export class Tainted {
        private payload: string = '';

        storeValue(): void {
          this.payload = process.env.NAME as string;
        }
      }

      export class Untouched {
        private payload: string = '';

        showValue(): void {
          console.log(this.payload);
        }
      }
      """;

  /** The same shape in Python: two classes, one attribute name, one environment value. */
  private static final String PY_CROSS_CLASS =
      """
      import os


      class Tainted:
          def __init__(self):
              self.payload = ''

          def store_value(self):
              self.payload = os.environ.get('NAME')


      class Untouched:
          def __init__(self):
              self.payload = ''

          def show_value(self):
              print(self.payload)
      """;

  @Test
  @DisplayName("a TypeScript field taint reaches the sink in another method")
  void tsFieldTaintCrossesTheMethodBoundary() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("Report.ts", TS_FIELD);

    assertThat(ndjson)
        .as(
            "the environment value is stored in a field and read by another method of the same"
                + " class, so the taint has to survive the field and the method boundary")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript field that holds a literal is not reported")
  void tsFieldThatHoldsALiteralIsNotReported() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("Notice.ts", TS_FIELD_CONSTANT);

    assertThat(ndjson)
        .as("the logged value is a constant, so there is nothing to report")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a Python % formatting is not a division")
  void pythonStringFormattingIsNotADivision() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("format.py", PY_FORMAT);

    assertThat(ndjson)
        .as(
            "'user: %s' % name is a formatting: the right-hand side is a value the format"
                + " describes, not a divisor, so there is no divisor that could be zero")
        .doesNotContain("CWE-369");
  }

  @Test
  @DisplayName("a Python modulo is still a division")
  void pythonModuloIsStillADivision() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("modulo.py", PY_MODULO);

    assertThat(ndjson)
        .as("a % b divides, and the divisor comes from the environment, so it can be zero")
        .contains("CWE-369");
  }

  @Test
  @DisplayName("the receiver of a Python method is not untrusted input")
  void pythonReceiverIsNotUntrustedInput() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("receiver.py", PY_RECEIVER);

    assertThat(ndjson)
        .as(
            "the printed value is a constant the program itself wrote; the receiver is the object"
                + " the method was called on, not something an attacker sent")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript property of one class does not taint another class's property")
  void tsCrossClassPropertiesDoNotContaminate() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("Cross.ts", TS_CROSS_CLASS);

    assertThat(ndjson)
        .as(
            "the two classes declare a property of the same name, and only one of them holds an"
                + " environment value: the class that logs its own property logs a constant, so"
                + " the receiver's class is what tells the two properties apart")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a Python attribute of one class does not taint another class's attribute")
  void pythonCrossClassAttributesDoNotContaminate() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("cross.py", PY_CROSS_CLASS);

    assertThat(ndjson)
        .as(
            "the same shape in Python: two classes, one attribute name, and the class that prints"
                + " holds a constant")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a mixed project keeps the true finding of every language")
  void mixedProjectKeepsEveryLanguagesFinding() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    Map<String, String> sources = new LinkedHashMap<>();
    sources.put("Report.ts", TS_MIXED);
    sources.put("report.py", PY_MIXED);
    String ndjson = scanDirectory(sources);

    assertThat(countFindings(ndjson))
        .as(
            "the two classes have the same name and each language reads the field the other"
                + " language's class writes: the taint has to reach each language's own sink, and"
                + " neither language's finding may be lost because the other language is in the"
                + " same project")
        .isEqualTo(2);
  }

  /**
   * Runs a scan over a directory of source files, with everything but the taint and the division
   * checkers on.
   *
   * @param sources the files to write, keyed by name
   * @return the NDJSON the scan produced
   */
  private static String scanDirectory(Map<String, String> sources) throws Exception {
    Path dir = Files.createTempDirectory("plumb-multilang-mixed");
    for (Map.Entry<String, String> source : sources.entrySet()) {
      Files.writeString(dir.resolve(source.getKey()), source.getValue());
    }
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(dir);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      cfg.runTaint = true;
      cfg.runDivByZero = true;
      int rc = new ScanRunner(cfg).run();
      assertThat(rc).as("the scan must succeed").isEqualTo(0);
      return Files.exists(outFile) ? Files.readString(outFile) : "";
    } finally {
      deleteRecursively(dir);
    }
  }

  /**
   * The number of findings in an NDJSON.
   *
   * @param ndjson the scan output
   * @return the number of lines that carry a rule id
   */
  private static int countFindings(String ndjson) {
    int count = 0;
    for (String line : ndjson.split("\n")) {
      if (line.contains("\"rule_id\"")) count++;
    }
    return count;
  }

  /**
   * Runs a scan over one source file, with everything but the taint and the division checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-multilang-precision");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the two these claims are about.
      //
      // The families are switched off by NAME rather than one flag at a time,
      // because a flag added later defaults to ON: a style rule or a
      // credential rule that fires on the fixture would put a CWE of its own
      // in the NDJSON, and the claim would be reading somebody else's finding.
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      cfg.runTaint = true;
      cfg.runDivByZero = true;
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
        } catch (java.io.IOException ignored) {
          // best effort: the temp directory is disposable anyway
        }
      }
    } catch (java.io.IOException ignored) {
      // best effort: the temp directory is disposable anyway
    }
  }
}
