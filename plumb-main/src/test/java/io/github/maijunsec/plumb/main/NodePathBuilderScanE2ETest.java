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
 * The path builder reports the sink it reaches, under every name it is called by (TypeScript).
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> The sink catalogue named the calls that OPEN a file --
 * {@code fs.readFile} and its kin -- but nothing that BUILDS a path. A program that assembled a
 * path with {@code path.join} and handed it on, or returned it, had no sink to report at, so the
 * reading said nothing about the file and the file looked clean. The taint already flowed THROUGH
 * the builder to a call the catalogue does name; what was missing was the builder itself.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own builder
 * produced, at the builder's own line -- whichever of the names Node publishes the builder under.
 * And the guard has to stay quiet: a builder that reads literals carries a clean value into it and
 * must report nothing.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL. It does not prove that the emitted CALL reaches the taint engine, and it
 * does not prove that the catalogue recognises the sink. Break any link of the chain -- the file is
 * not discovered, the front end is not selected, the parameter is not a source, the sink is not
 * named -- and this test fails.
 */
@DisplayName("The path builder reports the sink it reaches, under every name (TypeScript)")
class NodePathBuilderScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the sink. */
  private static final int SINK_LINE = 4;

  /** The builder under the module's own name. */
  private static final String PATH_JOIN =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.join(base, name)
      }
      """;

  /** The builder imported by its own name: the spelling a program writes. */
  private static final String IMPORTED_JOIN =
      """
      import { join } from "node:path"

      export function build(base: string, name: string): string {
          return join(base, name)
      }
      """;

  /** The POSIX half of the pair. */
  private static final String POSIX_JOIN =
      """
      import { posix } from "node:path"

      export function build(base: string, name: string): string {
          return posix.join(base, name)
      }
      """;

  /** The Windows half of the pair. */
  private static final String WIN32_JOIN =
      """
      import { win32 } from "node:path"

      export function build(base: string, name: string): string {
          return win32.join(base, name)
      }
      """;

  /** The module without the {@code node:} prefix. */
  private static final String BARE_JOIN =
      """
      import path from "path"

      export function build(base: string, name: string): string {
          return path.join(base, name)
      }
      """;

  /** The same shape, whose builder reads literals: the value that reaches the builder is clean. */
  private static final String CLEAN_VALUE =
      """
      import path from "node:path"

      export function build(base: string): string {
          return path.join("prefix", "ok.txt")
      }
      """;

  /** The known sink, with the path the program assembles: the call the catalogue already names. */
  private static final String FS_READ_FILE =
      """
      import { readFile } from "node:fs"

      export function read(base: string, name: string): string {
          return readFile(base + "/" + name)
      }
      """;

  @Test
  @DisplayName("the builder under the module's own name reports the sink")
  void theBuilderUnderTheModulesOwnNameReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_path_join.ts", PATH_JOIN);

    assertThat(ndjson)
        .as("one builder, every name: the catalogue has to name it under the name the program uses")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the builder")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the builder imported by its own name reports the sink")
  void theBuilderImportedByItsOwnNameReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_imported_join.ts", IMPORTED_JOIN);

    assertThat(ndjson)
        .as("a name the program imports stands for the module it names")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the builder")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the POSIX half of the pair reports the sink")
  void thePosixHalfOfThePairReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_posix_join.ts", POSIX_JOIN);

    assertThat(ndjson).as("the pair is one builder on two platforms").contains(PATH_RULE);
  }

  @Test
  @DisplayName("the Windows half of the pair reports the sink")
  void theWindowsHalfOfThePairReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_win32_join.ts", WIN32_JOIN);

    assertThat(ndjson).as("the pair is one builder on two platforms").contains(PATH_RULE);
  }

  @Test
  @DisplayName("the module without the node: prefix reports the sink")
  void theModuleWithoutTheNodePrefixReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_bare_join.ts", BARE_JOIN);

    assertThat(ndjson).as("the same module, spelled the other way").contains(PATH_RULE);
  }

  @Test
  @DisplayName("a builder whose arguments are literals reports nothing")
  void aBuilderWhoseArgumentsAreLiteralsReportsNothing() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_clean_value.ts", CLEAN_VALUE);

    assertThat(ndjson)
        .as("a clean value that reaches the builder is not a finding")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("the call the catalogue already named still reports the sink")
  void theCallTheCatalogueAlreadyNamedStillReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_fs_readfile.ts", FS_READ_FILE);

    assertThat(ndjson).as("naming the builder must not take the fs calls away").contains(PATH_RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-node-path-builder-e2e");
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
