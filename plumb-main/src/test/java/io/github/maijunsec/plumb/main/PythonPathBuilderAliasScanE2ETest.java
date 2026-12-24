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
 * The path builder reports the sink it reaches, under every name it is called by (Python).
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> Python ships its path builder in {@code posixpath} and
 * {@code ntpath}; {@code os.path} IS one of them, chosen by the platform. The catalogue named the
 * builder once, as {@code os.path.join}, so a program that imported the module by its own name --
 * {@code import posixpath} -- called the builder under a name no rule could claim. The sink was
 * silent, and the reading said nothing about the file: it looked clean.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own sink produced,
 * at the sink's own line -- whichever of the three names the builder is called by. And the guard
 * has to stay quiet: a sink that reads a literal carries a clean value into it and must report
 * nothing.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL. It does not prove that the emitted CALL reaches the taint engine, and it
 * does not prove that the catalogue recognises the sink. Break any link of the chain -- the file is
 * not discovered, the front end is not selected, the parameter is not a source, the sink is not
 * named -- and this test fails.
 */
@DisplayName("The path builder reports the sink it reaches, under every name (Python)")
class PythonPathBuilderAliasScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the sink. */
  private static final int SINK_LINE = 5;

  /** The builder under the name the catalogue already knew. */
  private static final String OS_PATH_JOIN =
      """
      import os


      def build(base, name):
          return os.path.join(base, name)
      """;

  /** The same builder under the module Python ships it in. */
  private static final String POSIXPATH_JOIN =
      """
      import posixpath


      def build(base, name):
          return posixpath.join(base, name)
      """;

  /** The same builder under the other module of the pair. */
  private static final String NTPATH_JOIN =
      """
      import ntpath


      def build(base, name):
          return ntpath.join(base, name)
      """;

  /** The builder imported by its own name: the spelling a program writes. */
  private static final String IMPORTED_JOIN =
      """
      from posixpath import join


      def build(base, name):
          return join(base, name)
      """;

  /** The same shape, whose sink reads literals: the value that reaches the sink is clean. */
  private static final String CLEAN_VALUE =
      """
      import posixpath


      def build(base):
          return posixpath.join("prefix", "ok.txt")
      """;

  /**
   * The same shape under the name the catalogue already knew.
   *
   * <p>A parameter is a source at the function's boundary, so a tainted value reaches the sink here
   * and the finding is reported -- under the known name it always was. This is the shape the alias
   * has to agree with: one shape, one behaviour, every name.
   */
  private static final String OS_PATH_CLEAN_VALUE =
      """
      import os


      def build(base):
          return os.path.join(base, "ok.txt")
      """;

  /**
   * The same shape under the module's own name.
   *
   * <p>This is the twin of {@link #OS_PATH_CLEAN_VALUE}: the same source under the other name. A
   * parameter is a source at the function's boundary, so the tainted value reaches the sink -- and
   * the alias has to report exactly what the known name reports.
   */
  private static final String POSIXPATH_CLEAN_VALUE =
      """
      import posixpath


      def build(base):
          return posixpath.join(base, "ok.txt")
      """;

  @Test
  @DisplayName("the builder under the name the catalogue knew still reports the sink")
  void theBuilderUnderTheNameTheCatalogueKnewStillReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("os_path_join.py", OS_PATH_JOIN);

    assertThat(ndjson)
        .as("the one spelling that always worked has to keep working")
        .contains(PATH_RULE);
  }

  @Test
  @DisplayName("the builder under the module's own name reports the sink")
  void theBuilderUnderTheModulesOwnNameReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("posixpath_join.py", POSIXPATH_JOIN);

    assertThat(ndjson)
        .as(
            "one builder, three spellings: the catalogue has to name the builder under every name a"
                + " program calls it by")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the sink")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the builder under the other module of the pair reports the sink")
  void theBuilderUnderTheOtherModuleOfThePairReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("ntpath_join.py", NTPATH_JOIN);

    assertThat(ndjson).as("the pair is one builder on two platforms").contains(PATH_RULE);
  }

  @Test
  @DisplayName("the builder imported by its own name reports the sink")
  void theBuilderImportedByItsOwnNameReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("imported_join.py", IMPORTED_JOIN);

    assertThat(ndjson)
        .as("a name the program imports stands for the module it names")
        .contains(PATH_RULE);
  }

  @Test
  @DisplayName("a builder whose sink reads a literal reports nothing")
  void aBuilderWhoseSinkReadsALiteralReportsNothing() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("clean_value.py", CLEAN_VALUE);

    assertThat(ndjson)
        .as("a clean value that reaches the sink is not a finding")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("the same shape under the known name reports the sink")
  void theSameShapeUnderTheKnownNameReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("os_path_clean_value.py", OS_PATH_CLEAN_VALUE);

    assertThat(ndjson)
        .as(
            "a parameter is a source at the function's boundary, so a tainted value reaches the"
                + " sink -- and the alias has to agree with the name the catalogue knew")
        .contains(PATH_RULE);
  }

  @Test
  @DisplayName("the same shape under the module's own name reports the sink")
  void theSameShapeUnderTheModulesOwnNameReportsTheSink() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("posixpath_clean_value.py", POSIXPATH_CLEAN_VALUE);

    assertThat(ndjson)
        .as("one shape, one behaviour, every name: the alias reports what the known name reports")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the sink")
        .containsExactly(SINK_LINE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-python-path-builder-e2e");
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
