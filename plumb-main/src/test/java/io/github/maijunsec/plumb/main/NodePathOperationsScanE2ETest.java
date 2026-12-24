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

import io.github.maijunsec.plumb.tac.frontend.arkts.ArktsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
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
 * The path module's other path-carrying operations keep the name the catalogue knows (TypeScript).
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> The catalogue named the path module's BUILDER -- {@code
 * path.join} -- and not the other operations that take a path and give a path back: the other
 * builder ({@code path.resolve}), the normaliser ({@code path.normalize}) and the directory builder
 * ({@code path.dirname}). They are the same defect -- a path the program did not choose -- and a
 * {@code ..} in the program's path survives all of them, so the path the program ends up with is
 * still a path the program did not choose. No catalogue entry matched those keys, so no rule could
 * claim them, and the program scanned clean.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own call produced,
 * at the call's own line: the other builder, the normaliser and the directory builder. And the
 * guards have to stay quiet: an operation whose arguments are literals carries a clean value into
 * it, and an operation that gives a COMPONENT -- {@code path.basename} -- hands over a name rather
 * than a path, so there is no path for the catalogue to name.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL. It does not prove that the emitted CALL carries the key the catalogue
 * matches, that the catalogue recognises it, or that the taint engine reaches it. Break any link of
 * the chain -- the file is not discovered, the front end is not selected, the parameter is not a
 * source, the sink is not named -- and this test fails.
 */
@DisplayName("The path module's other path-carrying operations keep the name the catalogue knows")
class NodePathOperationsScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the call. */
  private static final int SINK_LINE = 4;

  /** The other builder: it composes a path out of path parts. */
  private static final String PATH_RESOLVE =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.resolve(base, name)
      }
      """;

  /** The other builder, through the module's POSIX half. */
  private static final String PATH_POSIX_RESOLVE =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.posix.resolve(base, name)
      }
      """;

  /** The other builder, as a NAMED import. */
  private static final String PATH_NAMED_IMPORT_RESOLVE =
      """
      import { resolve } from "node:path"

      export function build(base: string, name: string): string {
          return resolve(base, name)
      }
      """;

  /** The normaliser: it cleans a path up without changing WHICH path the program chose. */
  private static final String PATH_NORMALIZE =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.normalize(base + "/" + name)
      }
      """;

  /** The directory builder: everything up to the last separator, and a `..` survives it. */
  private static final String PATH_DIRNAME =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.dirname(base + "/" + name)
      }
      """;

  /** The builder the catalogue has named for a long time: it must not lose what it had. */
  private static final String PATH_JOIN =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.join(base, name)
      }
      """;

  /** The same shape, whose arguments the program chose: the value that reaches it is clean. */
  private static final String LITERAL_ARGUMENTS =
      """
      import path from "node:path"

      export function build(): string {
          return path.resolve("prefix", "ok.txt")
      }
      """;

  /** The operation that gives a COMPONENT: a name, not a path. */
  private static final String PATH_BASENAME =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.basename(base + "/" + name)
      }
      """;

  @Test
  @DisplayName("the other builder reports the sink")
  void theOtherBuilderReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_resolve.ts", PATH_RESOLVE);

    assertThat(ndjson)
        .as("a path composed out of the user's parts is a path the program did not choose")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the other builder reached through the POSIX half reports the sink")
  void theOtherBuilderReachedThroughThePosixHalfReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_posix_resolve.ts", PATH_POSIX_RESOLVE);

    assertThat(ndjson)
        .as("one operation, one name: the catalogue has to claim it however it is reached")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the other builder reached as a named import reports the sink")
  void theOtherBuilderReachedAsANamedImportReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_named_resolve.ts", PATH_NAMED_IMPORT_RESOLVE);

    assertThat(ndjson)
        .as("the named import names the module, and the catalogue knows the module")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the normaliser reports the sink")
  void theNormaliserReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_normalize.ts", PATH_NORMALIZE);

    assertThat(ndjson)
        .as("cleaning a path up does not change which path the program chose")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the directory builder reports the sink")
  void theDirectoryBuilderReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_dirname.ts", PATH_DIRNAME);

    assertThat(ndjson)
        .as("everything up to the last separator is still the user's path, `..` included")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the builder the catalogue already named still reports the sink")
  void theBuilderTheCatalogueAlreadyNamedStillReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_join.ts", PATH_JOIN);

    assertThat(ndjson).as("the other spelling must not lose what it had").contains(PATH_RULE);
  }

  @Test
  @DisplayName("an operation whose arguments are literals reports nothing")
  void anOperationWhoseArgumentsAreLiteralsReportsNothing() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_literal.ts", LITERAL_ARGUMENTS);

    assertThat(ndjson)
        .as("a clean value that reaches the operation is not a finding")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("an operation that gives a component reports nothing")
  void anOperationThatGivesAComponentReportsNothing() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_basename.ts", PATH_BASENAME);

    assertThat(ndjson)
        .as("a name is not a path, so there is no path for the catalogue to name")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("ArkTS: the other builder reports the sink")
  void arktsTheOtherBuilderReportsTheSink() throws Exception {
    assumeTrue(arktsAvailable(), "the ArkTS front end needs a Node interpreter");
    String ndjson = scan("ets_resolve.ets", PATH_RESOLVE);

    assertThat(ndjson)
        .as("the catalogue is shared, so the ArkTS front end carries the same claim")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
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
    Path dir = Files.createTempDirectory("plumb-node-path-operations-e2e");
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

  /** Whether the TypeScript front end can run here. */
  private static boolean tsAvailable() {
    return TsSidecarClient.locateNode() != null && TsSidecarClient.locateScript(null) != null;
  }

  /** Whether the ArkTS front end can run here. */
  private static boolean arktsAvailable() {
    return ArktsSidecarClient.locateNode() != null && ArktsSidecarClient.locateScript(null) != null;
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
