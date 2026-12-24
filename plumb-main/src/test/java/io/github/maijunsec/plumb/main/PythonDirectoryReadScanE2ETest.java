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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Python's directory reads keep the name the catalogue knows.
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> Go's {@code os.ReadDir} is in the catalogue and Node's
 * {@code fs.readdir} is in it too, so Python was the odd one out: {@code os.listdir}, {@code
 * os.scandir} and {@code os.walk} were not named at all. The front end names those calls correctly
 * already -- the key of the listing call is {@code os.listdir/1} -- but no catalogue entry matched
 * that key, so no rule could claim it, and a program that listed a directory on a path the user
 * controlled scanned clean.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own call produced,
 * at the call's own line: the listing, the listing under the import spelling, the directory read
 * that hands back entries, and the walk. And the guards have to stay quiet: a call whose argument
 * is a literal carries a clean value into it.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL. It does not prove that the emitted CALL carries the key the catalogue
 * matches, that the catalogue recognises it, or that the taint engine reaches it. Break any link of
 * the chain -- the file is not discovered, the front end is not selected, the parameter is not a
 * source, the sink is not named -- and this test fails.
 */
@DisplayName("Python's directory reads keep the name the catalogue knows")
class PythonDirectoryReadScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the call. */
  private static final int SINK_LINE = 5;

  /** The directory read. */
  private static final String OS_LISTDIR =
      """
      import os


      def list_dir(base: str, name: str) -> None:
          os.listdir(base + "/" + name)
      """;

  /** The same call, imported by its own name. */
  private static final String OS_LISTDIR_FROM_IMPORT =
      """
      from os import listdir


      def list_dir(base: str, name: str) -> None:
          listdir(base + "/" + name)
      """;

  /** The directory read that hands back entries. */
  private static final String OS_SCANDIR =
      """
      import os


      def list_dir(base: str, name: str) -> None:
          os.scandir(base + "/" + name)
      """;

  /** The walk: the same read, over the tree under it. */
  private static final String OS_WALK =
      """
      import os


      def list_tree(base: str, name: str) -> None:
          os.walk(base + "/" + name)
      """;

  /** The builder the catalogue has named for a long time: it must not lose what it had. */
  private static final String OS_PATH_JOIN =
      """
      import os


      def build(base: str, name: str) -> str:
          return os.path.join(base, name)
      """;

  /** The call the catalogue has named for a long time. */
  private static final String BUILTINS_OPEN =
      """
      def read(base: str, name: str) -> None:
          open(base + "/" + name)
      """;

  /** The same shape, whose argument the program chose: the value that reaches it is clean. */
  private static final String LITERAL_ARGUMENT =
      """
      import os


      def list_dir() -> None:
          os.listdir("prefix")
      """;

  @Test
  @DisplayName("the directory read reports the sink")
  void theDirectoryReadReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("list_dir.py", OS_LISTDIR);

    assertThat(ndjson)
        .as("a listing on a path the program did not choose is a path defect")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the directory read under the import spelling reports the sink")
  void theDirectoryReadUnderTheImportSpellingReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("list_dir_from_import.py", OS_LISTDIR_FROM_IMPORT);

    assertThat(ndjson)
        .as("one call, one name: the catalogue has to claim it however it is reached")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the directory read that hands back entries reports the sink")
  void theDirectoryReadThatHandsBackEntriesReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("scan_dir.py", OS_SCANDIR);

    assertThat(ndjson)
        .as("the entries come out of the path the program did not choose")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the walk reports the sink")
  void theWalkReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("walk_tree.py", OS_WALK);

    assertThat(ndjson)
        .as("the tree under the path the program did not choose is the same defect")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the builder the catalogue already named still reports the sink")
  void theBuilderTheCatalogueAlreadyNamedStillReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("build.py", OS_PATH_JOIN);

    assertThat(ndjson).as("the other spelling must not lose what it had").contains(PATH_RULE);
  }

  @Test
  @DisplayName("the call the catalogue already named still reports the sink")
  void theCallTheCatalogueAlreadyNamedStillReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("read.py", BUILTINS_OPEN);

    assertThat(ndjson).as("the other spelling must not lose what it had").contains(PATH_RULE);
  }

  @Test
  @DisplayName("a call whose argument is a literal reports nothing")
  void aCallWhoseArgumentIsALiteralReportsNothing() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("list_dir_literal.py", LITERAL_ARGUMENT);

    assertThat(ndjson)
        .as("a clean value that reaches the call is not a finding")
        .doesNotContain(PATH_RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-python-directory-read-e2e");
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
          // Best effort: a file that cannot be deleted must not fail the test.
        }
      }
    } catch (Exception ignored) {
      // Best effort.
    }
  }
}
