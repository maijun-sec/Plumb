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

import io.github.maijunsec.plumb.tac.frontend.go.GoProjectDiscovery;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Go's path operations keep the name the catalogue knows.
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> Python's {@code os.path.join} and Node's {@code path.join}
 * are in the catalogue -- and Go's own two path modules were not, except for the two entries that
 * ask the filesystem ({@code filepath.Glob} and {@code filepath.Walk}). The Go front end names
 * every one of those calls correctly already -- the key of the builder is {@code
 * path/filepath.Join/1} and the key of the normaliser is {@code path/filepath.Clean/1} -- but no
 * catalogue entry matched those keys, so no rule could claim them, and a program that built a path
 * on a path the user controlled scanned clean.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own call produced,
 * at the call's own line: the builder, the normaliser, the absolutiser, the directory builder, and
 * the same operations in the other path module. And the guards have to stay quiet: a call whose
 * argument is a literal carries a clean value into it, and the operations that hand over NO path --
 * the one that gives a component, and the one that computes a new path out of two -- are not named.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL. It does not prove that the emitted CALL carries the key the catalogue
 * matches, that the catalogue recognises it, or that the taint engine reaches it. Break any link of
 * the chain -- the file is not discovered, the front end is not selected, the parameter is not a
 * source, the sink is not named -- and this test fails.
 */
@DisplayName("Go's path operations keep the name the catalogue knows")
class GoPathOperationsScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the call. */
  private static final int SINK_LINE = 6;

  /** The builder: the counterpart of Python's os.path.join and Node's path.join. */
  private static final String FILEPATH_JOIN =
      """
      package main

      import "path/filepath"

      func joinPath(base string, name string) string {
      \treturn filepath.Join(base, name)
      }
      """;

  /** The normaliser: the counterpart of Node's path.normalize. */
  private static final String FILEPATH_CLEAN =
      """
      package main

      import "path/filepath"

      func cleanPath(p string) string {
      \treturn filepath.Clean(p)
      }
      """;

  /** The directory builder: the counterpart of Node's path.dirname. */
  private static final String FILEPATH_DIR =
      """
      package main

      import "path/filepath"

      func dirPath(p string) string {
      \treturn filepath.Dir(p)
      }
      """;

  /** The builder of the OTHER path module: the one that works on slash-separated paths. */
  private static final String PATH_JOIN =
      """
      package main

      import "path"

      func joinSlash(base string, name string) string {
      \treturn path.Join(base, name)
      }
      """;

  /** The call the catalogue has named for a long time: it must not lose what it had. */
  private static final String OS_READ_FILE =
      """
      package main

      import "os"

      func readFile(p string) {
      \tos.ReadFile(p)
      }
      """;

  /** The same shape, whose argument the program chose: the value that reaches it is clean. */
  private static final String LITERAL_ARGUMENT =
      """
      package main

      import "path/filepath"

      func joinLiteral() string {
      \treturn filepath.Join("prefix", "name")
      }
      """;

  /**
   * The operation that gives a COMPONENT, not a path: it hands over no path, so it is not named.
   */
  private static final String FILEPATH_BASE =
      """
      package main

      import "path/filepath"

      func basePath(p string) string {
      \treturn filepath.Base(p)
      }
      """;

  /** The operation that computes a NEW path out of two: it hands over neither of them. */
  private static final String FILEPATH_REL =
      """
      package main

      import "path/filepath"

      func relPath(base string, p string) (string, error) {
      \treturn filepath.Rel(base, p)
      }
      """;

  @Test
  @DisplayName("the builder reports the sink")
  void theBuilderReportsTheSink() throws Exception {
    assumeTrue(goAvailable());
    String ndjson = scan(FILEPATH_JOIN);

    assertThat(ndjson)
        .as("a path built on a path the program did not choose is a path defect")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the normaliser reports the sink")
  void theNormaliserReportsTheSink() throws Exception {
    assumeTrue(goAvailable());
    String ndjson = scan(FILEPATH_CLEAN);

    assertThat(ndjson)
        .as("cleaning the path up does not make it the program's own path")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the directory builder reports the sink")
  void theDirectoryBuilderReportsTheSink() throws Exception {
    assumeTrue(goAvailable());
    String ndjson = scan(FILEPATH_DIR);

    assertThat(ndjson)
        .as("the directory under the path the program did not choose is the same defect")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the other path module's builder reports the sink")
  void theOtherPathModulesBuilderReportsTheSink() throws Exception {
    assumeTrue(goAvailable());
    String ndjson = scan(PATH_JOIN);

    assertThat(ndjson)
        .as("one shape, one name: the builder of the other module is the same builder")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the call the catalogue already named still reports the sink")
  void theCallTheCatalogueAlreadyNamedStillReportsTheSink() throws Exception {
    assumeTrue(goAvailable());
    String ndjson = scan(OS_READ_FILE);

    assertThat(ndjson).as("the other spelling must not lose what it had").contains(PATH_RULE);
  }

  @Test
  @DisplayName("a call whose argument is a literal reports nothing")
  void aCallWhoseArgumentIsALiteralReportsNothing() throws Exception {
    assumeTrue(goAvailable());
    String ndjson = scan(LITERAL_ARGUMENT);

    assertThat(ndjson)
        .as("a clean value that reaches the call is not a finding")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("the operation that gives a component reports nothing")
  void theOperationThatGivesAComponentReportsNothing() throws Exception {
    assumeTrue(goAvailable());
    String ndjson = scan(FILEPATH_BASE);

    assertThat(ndjson)
        .as("a component is not a path: the operation hands over no path, so it is not named")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("the operation that computes a new path reports nothing")
  void theOperationThatComputesANewPathReportsNothing() throws Exception {
    assumeTrue(goAvailable());
    String ndjson = scan(FILEPATH_REL);

    assertThat(ndjson)
        .as("the operation hands over neither of the two paths it takes: it computes a new one")
        .doesNotContain(PATH_RULE);
  }

  /**
   * Runs a scan over one Go module, with everything but the taint checkers on.
   *
   * @param source the Go source
   * @return the NDJSON the scan produced
   */
  private static String scan(String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-go-path-operations-e2e");
    Path module = dir.resolve("demo");
    Files.createDirectories(module);
    // A Go project is a MODULE: the discovery walks up to the nearest go.mod and
    // takes every package inside it.
    Files.writeString(module.resolve("go.mod"), "module example.com/demo\n\ngo 1.21\n");
    Path input = module.resolve("main.go");
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the taint one these claims are about. The
      // families are switched off by NAME rather than one flag at a time, because a
      // flag added later defaults to ON: a style rule that fires on the fixture
      // would put a CWE of its own in the NDJSON, and the claim would be reading
      // somebody else's finding.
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

  /**
   * The locations of the path-traversal findings in an NDJSON scan output.
   *
   * <p>NDJSON is one JSON object per line, so a record that mentions the rule is a finding of that
   * kind. Its OWN {@code "line"} is the first one in the record -- the emitter writes it before the
   * trace, and the trace's nodes carry their own line numbers, so taking the first is what isolates
   * the finding's location from its steps.
   *
   * @param ndjson the scan output
   * @return the location of every finding that carries the path-traversal rule
   */
  private static List<Integer> findingLines(String ndjson) {
    Pattern linePattern = Pattern.compile("\"line\":(\\d+)");
    List<Integer> lines = new ArrayList<>();
    for (String record : ndjson.split("\\R")) {
      if (!record.contains(PATH_RULE)) {
        continue;
      }
      Matcher matcher = linePattern.matcher(record);
      if (matcher.find()) {
        lines.add(Integer.parseInt(matcher.group(1)));
      }
    }
    return lines;
  }

  /** Whether the Go front end can run here. */
  private static boolean goAvailable() {
    return GoProjectDiscovery.toolchainRootOf() != null;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      var paths = walk.sorted(Comparator.reverseOrder()).toList();
      for (Path path : paths) {
        try {
          Files.deleteIfExists(path);
        } catch (Exception ignored) {
          // Best effort: a file that cannot be deleted must not fail the test.
        }
      }
    } catch (Exception ignored) {
      // Best effort.
    }
  }
}
