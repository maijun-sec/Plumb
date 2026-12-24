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
 * The value of a keyed entry survives the container it was written into.
 *
 * <p><b>Why this claim lives here.</b> A map holds its entries in its own STATE rather than in an
 * expression edge, so a value written into one and read back out of the other travels through the
 * container. The engine has to recognise the write as a write -- and the spellings differ: Java
 * says {@code put}, the script languages say {@code set}, and Python says neither, because there an
 * entry is a subscript.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside: "no finding". Only
 * a scan over a real file tells the two apart, and only a scan tells a missing finding from a
 * missing rule.
 *
 * <p><b>What the cases claim.</b> For each language, a program whose environment value is written
 * into a keyed entry and read back out of it. Each claim is paired with the program that holds a
 * constant instead, which MUST stay silent.
 */
@DisplayName("The value of a keyed entry survives the container")
class KeyedEntryValueE2ETest {

  /** TypeScript: the environment value is written into a map entry and read back out. */
  private static final String TS_MAP_ENTRY =
      """
      export function tsMapEntry(): void {
        const entries = new Map<string, string>();
        entries.set('headline', process.env.HEADLINE as string);
        console.log(entries.get('headline'));
      }
      """;

  /** TypeScript: the same shape with a constant -- the control. */
  private static final String TS_MAP_ENTRY_CLEAN =
      """
      export function tsMapEntryClean(): void {
        const entries = new Map<string, string>();
        entries.set('headline', 'a constant headline');
        console.log(entries.get('headline'));
      }
      """;

  /** JavaScript: the same shape. */
  private static final String JS_MAP_ENTRY =
      """
      function jsMapEntry() {
        const entries = new Map();
        entries.set('headline', process.env.HEADLINE);
        console.log(entries.get('headline'));
      }
      """;

  /** JavaScript: the same shape with a constant -- the control. */
  private static final String JS_MAP_ENTRY_CLEAN =
      """
      function jsMapEntryClean() {
        const entries = new Map();
        entries.set('headline', 'a constant headline');
        console.log(entries.get('headline'));
      }
      """;

  /** Python: the same shape, where the entry is a subscript rather than a call. */
  private static final String PY_MAP_ENTRY =
      """
      import os


      def py_map_entry():
          entries = {}
          entries['headline'] = os.environ.get('HEADLINE', '')
          print(entries['headline'])
      """;

  /** Python: the same shape with a constant -- the control. */
  private static final String PY_MAP_ENTRY_CLEAN =
      """
      import os


      def py_map_entry_clean():
          entries = {}
          entries['headline'] = 'a constant headline'
          print(entries['headline'])
      """;

  /** Java: the same shape, where the write is spelled `put`. */
  private static final String JAVA_MAP_ENTRY =
      """
      import java.util.HashMap;
      import java.util.Map;
      import java.util.logging.Logger;

      public class JavaMapEntry {

        private static final Logger LOG = Logger.getLogger(JavaMapEntry.class.getName());

        public static void logMapEntry() {
          Map<String, String> entries = new HashMap<>();
          entries.put("headline", System.getenv("HEADLINE"));
          LOG.info(entries.get("headline"));
        }
      }
      """;

  /** Java: the same shape with a constant -- the control. */
  private static final String JAVA_MAP_ENTRY_CLEAN =
      """
      import java.util.HashMap;
      import java.util.Map;
      import java.util.logging.Logger;

      public class JavaMapEntryClean {

        private static final Logger LOG = Logger.getLogger(JavaMapEntryClean.class.getName());

        public static void logMapEntryClean() {
          Map<String, String> entries = new HashMap<>();
          entries.put("headline", "a constant headline");
          LOG.info(entries.get("headline"));
        }
      }
      """;

  @Test
  @DisplayName("a TypeScript map entry carries the value back out")
  void typeScriptMapEntryCarriesTheValue() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsMapEntry.ts", TS_MAP_ENTRY);

    assertThat(ndjson)
        .as(
            "`set` is the script languages' spelling of the same write a Java map calls `put`, so"
                + " the engine has to recognise it as a write into the container's state -- and the"
                + " read that fetches the value back out has to see that same write")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript map entry holding a constant stays silent")
  void typeScriptMapEntryConstantStaysSilent() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsMapEntryClean.ts", TS_MAP_ENTRY_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the entry holds a literal")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a JavaScript map entry carries the value back out")
  void javaScriptMapEntryCarriesTheValue() throws Exception {
    assumeTrue(nodeAvailable(), "the JavaScript front end needs Node on the PATH");
    String ndjson = scan("JsMapEntry.js", JS_MAP_ENTRY);

    assertThat(ndjson)
        .as("the same shape in JavaScript, where a map is a keyed namespace too")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a JavaScript map entry holding a constant stays silent")
  void javaScriptMapEntryConstantStaysSilent() throws Exception {
    assumeTrue(nodeAvailable(), "the JavaScript front end needs Node on the PATH");
    String ndjson = scan("JsMapEntryClean.js", JS_MAP_ENTRY_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the entry holds a literal")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a Python subscripted entry carries the value back out")
  void pythonMapEntryCarriesTheValue() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_map_entry.py", PY_MAP_ENTRY);

    assertThat(ndjson)
        .as(
            "the same shape in Python, where the entry is a subscript rather than a call: the"
                + " spelling is different and the mechanism is different, and the value still has"
                + " to survive the container")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a Python subscripted entry holding a constant stays silent")
  void pythonMapEntryConstantStaysSilent() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_map_entry_clean.py", PY_MAP_ENTRY_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the entry holds a literal")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a Java map entry carries the value back out")
  void javaMapEntryCarriesTheValue() throws Exception {
    String ndjson = scan("JavaMapEntry.java", JAVA_MAP_ENTRY);

    assertThat(ndjson)
        .as(
            "the same shape in Java, where the write is spelled `put`: the engine has to"
                + " recognise every spelling of the same write, not one language's")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a Java map entry holding a constant stays silent")
  void javaMapEntryConstantStaysSilent() throws Exception {
    String ndjson = scan("JavaMapEntryClean.java", JAVA_MAP_ENTRY_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the entry holds a literal")
        .doesNotContain("CWE-117");
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-keyed-entry-value");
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

  /** Whether the JavaScript front end can run here. */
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
