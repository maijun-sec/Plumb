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
 * Python's path module's other operations keep the name the catalogue knows.
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> The catalogue named the path module's BUILDER -- {@code
 * os.path.join} -- and not the other operations of that module that carry a path into a path.
 * Node's {@code path.normalize} and {@code path.dirname} are in the catalogue, and so are Go's own
 * path operations, so Python was the odd one out. The front end names those calls correctly already
 * -- the key of the directory builder is {@code os.path.dirname/1} and the key of the normaliser is
 * {@code os.path.normpath/1} -- but no catalogue entry matched those keys, so no rule could claim
 * them, and a program that derived a path on a path the user controlled scanned clean.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own call produced,
 * at the call's own line: the directory builder, the normaliser, the absolutiser, the symlink
 * resolver, and the same builder under the platform module's own name. And the guards have to stay
 * quiet: a call whose argument is a literal carries a clean value into it, and the operations that
 * hand over NO path -- the one that gives a component, and the one that computes a new path out of
 * two -- are not named.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL. It does not prove that the emitted CALL carries the key the catalogue
 * matches, that the catalogue recognises it, or that the taint engine reaches it. Break any link of
 * the chain -- the file is not discovered, the front end is not selected, the parameter is not a
 * source, the sink is not named -- and this test fails.
 */
@DisplayName("Python's path module's other operations keep the name the catalogue knows")
class PythonPathOperationsScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the call. */
  private static final int SINK_LINE = 5;

  /** The directory builder: the counterpart of Node's path.dirname and Go's filepath.Dir. */
  private static final String OS_PATH_DIRNAME =
      """
      import os


      def dir_path(p: str) -> str:
          return os.path.dirname(p)
      """;

  /** The normaliser: the counterpart of Node's path.normalize and Go's filepath.Clean. */
  private static final String OS_PATH_NORMPATH =
      """
      import os


      def norm_path(p: str) -> str:
          return os.path.normpath(p)
      """;

  /** The absolutiser: the counterpart of Go's filepath.Abs. */
  private static final String OS_PATH_ABSPATH =
      """
      import os


      def abs_path(p: str) -> str:
          return os.path.abspath(p)
      """;

  /** The symlink resolver: the counterpart of Go's filepath.EvalSymlinks. */
  private static final String OS_PATH_REALPATH =
      """
      import os


      def real_path(p: str) -> str:
          return os.path.realpath(p)
      """;

  /** The same builder under the platform module's own name: os.path IS posixpath on POSIX. */
  private static final String POSIXPATH_DIRNAME =
      """
      import posixpath


      def dir_path(p: str) -> str:
          return posixpath.dirname(p)
      """;

  /** The builder the catalogue has named for a long time: it must not lose what it had. */
  private static final String OS_PATH_JOIN =
      """
      import os


      def build(base: str, name: str) -> str:
          return os.path.join(base, name)
      """;

  /** The same shape, whose argument the program chose: the value that reaches it is clean. */
  private static final String LITERAL_ARGUMENT =
      """
      import os


      def dir_path() -> str:
          return os.path.dirname("prefix")
      """;

  /**
   * The operation that gives a COMPONENT, not a path: it hands over no path, so it is not named.
   */
  private static final String OS_PATH_BASENAME =
      """
      import os


      def base_path(p: str) -> str:
          return os.path.basename(p)
      """;

  /** The operation that computes a NEW path out of two: it hands over neither of them. */
  private static final String OS_PATH_RELPATH =
      """
      import os


      def rel_path(base: str, p: str) -> str:
          return os.path.relpath(base, p)
      """;

  @Test
  @DisplayName("the directory builder reports the sink")
  void theDirectoryBuilderReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("dir_path.py", OS_PATH_DIRNAME);

    assertThat(ndjson)
        .as("a directory on a path the program did not choose is a path defect")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the normaliser reports the sink")
  void theNormaliserReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("norm_path.py", OS_PATH_NORMPATH);

    assertThat(ndjson)
        .as("cleaning the path up does not make it the program's own path")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the absolutiser reports the sink")
  void theAbsolutiserReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("abs_path.py", OS_PATH_ABSPATH);

    assertThat(ndjson)
        .as("an absolute path is still a path the program did not choose")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the symlink resolver reports the sink")
  void theSymlinkResolverReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("real_path.py", OS_PATH_REALPATH);

    assertThat(ndjson)
        .as("the path the links resolve to is still a path the program did not choose")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the builder under the platform module's own name reports the sink")
  void theBuilderUnderThePlatformModulesOwnNameReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("posix_dir_path.py", POSIXPATH_DIRNAME);

    assertThat(ndjson)
        .as("one shape, one name: the platform spelling is the same builder")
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
  @DisplayName("a call whose argument is a literal reports nothing")
  void aCallWhoseArgumentIsALiteralReportsNothing() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("dir_path_literal.py", LITERAL_ARGUMENT);

    assertThat(ndjson)
        .as("a clean value that reaches the call is not a finding")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("the operation that gives a component reports nothing")
  void theOperationThatGivesAComponentReportsNothing() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("base_path.py", OS_PATH_BASENAME);

    assertThat(ndjson)
        .as("a component is not a path: the operation hands over no path, so it is not named")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("the operation that computes a new path reports nothing")
  void theOperationThatComputesANewPathReportsNothing() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs Python 3");
    String ndjson = scan("rel_path.py", OS_PATH_RELPATH);

    assertThat(ndjson)
        .as("the operation hands over neither of the two paths it takes: it computes a new one")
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
    Path dir = Files.createTempDirectory("plumb-python-path-operations-e2e");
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
      // to ON: a style rule that fires on the fixture would put a CWE of its own in the NDJSON, and
      // the claim would be reading somebody else's finding.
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
