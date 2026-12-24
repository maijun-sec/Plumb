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
 * A module's export, reached through the module object, keeps the name the catalogue knows
 * (TypeScript).
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> The front end resolves the owner of a call in five steps.
 * One of them names a module's export -- but only when the receiver is an IDENTIFIER, which is what
 * a named import binds. The module OBJECT is an identifier too, so {@code path.posix.join(...)} got
 * past that step with a receiver that is a PROPERTY ACCESS, and every other step asks for a class
 * and gets none: the call key was then the bare method name, no catalogue could claim it, and the
 * program scanned clean. The same export reached two ways reached the catalogue under two names --
 * and under the second one, no catalogue could claim it at all.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own call produced,
 * at the call's own line: the builder reached through the module object, and the file the module
 * opens through its own {@code promises} export. And the guards have to stay quiet: a property
 * access on something that is not a module has no owner to invent, and a builder that reads
 * literals carries a clean value into it.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL. It does not prove that the emitted CALL carries the key the catalogue
 * matches, that the catalogue recognises it, or that the taint engine reaches it. Break any link of
 * the chain -- the file is not discovered, the front end is not selected, the parameter is not a
 * source, the owner is lost, the sink is not named -- and this test fails.
 */
@DisplayName(
    "A module's export, reached through the module object, keeps the name the catalogue knows")
class ModuleExportOwnerScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the call. */
  private static final int SINK_LINE = 4;

  /** The POSIX half of the pair, reached through the module object. */
  private static final String POSIX_DOT_JOIN =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.posix.join(base, name)
      }
      """;

  /** The Windows half of the pair, reached the same way. */
  private static final String WIN32_DOT_JOIN =
      """
      import path from "node:path"

      export function build(base: string, name: string): string {
          return path.win32.join(base, name)
      }
      """;

  /** The file the module opens, through the module's own {@code promises} export. */
  private static final String FS_PROMISES_READ_FILE =
      """
      import fs from "node:fs"

      export function read(base: string, name: string): string {
          return fs.promises.readFile(base + "/" + name)
      }
      """;

  /** The same builder under the import spelling: the owner the front end already resolved. */
  private static final String POSIX_NAMED_IMPORT =
      """
      import { posix } from "node:path"

      export function build(base: string, name: string): string {
          return posix.join(base, name)
      }
      """;

  /** A property access on something that is NOT a module: the same shape, no module behind it. */
  private static final String OBJECT_PROPERTY =
      """
      const tools = {
          posix: {
              join: (a: string, b: string): string => a + "/" + b,
          },
      }

      export function build(base: string, name: string): string {
          return tools.posix.join(base, name)
      }
      """;

  /** The same shape, whose builder reads literals: the value that reaches the builder is clean. */
  private static final String CLEAN_VALUE =
      """
      import path from "node:path"

      export function build(base: string): string {
          return path.posix.join("prefix", "ok.txt")
      }
      """;

  @Test
  @DisplayName("the POSIX half reached through the module object reports the sink")
  void thePosixHalfReachedThroughTheModuleObjectReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_posix_dot_join.ts", POSIX_DOT_JOIN);

    assertThat(ndjson)
        .as("one export, one name: the catalogue has to claim it however it is reached")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the Windows half reached through the module object reports the sink")
  void theWindowsHalfReachedThroughTheModuleObjectReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_win32_dot_join.ts", WIN32_DOT_JOIN);

    assertThat(ndjson).as("the pair is one builder on two platforms").contains(PATH_RULE);
  }

  @Test
  @DisplayName("the file the module opens through its promises export reports the sink")
  void theFileTheModuleOpensThroughItsPromisesExportReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_fs_promises_readfile.ts", FS_PROMISES_READ_FILE);

    assertThat(ndjson)
        .as("the catalogue has named this call for a long time; the receiver lost its name")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the same builder under the import spelling still reports the sink")
  void theSameBuilderUnderTheImportSpellingStillReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_posix_named_import.ts", POSIX_NAMED_IMPORT);

    assertThat(ndjson).as("the other spelling must not lose what it had").contains(PATH_RULE);
  }

  @Test
  @DisplayName("a property access on something that is not a module reports nothing")
  void aPropertyAccessOnSomethingThatIsNotAModuleReportsNothing() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_object_property.ts", OBJECT_PROPERTY);

    assertThat(ndjson)
        .as("there is no module behind this receiver, so no owner may be invented for it")
        .doesNotContain(PATH_RULE);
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
  @DisplayName("ArkTS: the POSIX half reached through the module object reports the sink")
  void arktsThePosixHalfReachedThroughTheModuleObjectReportsTheSink() throws Exception {
    assumeTrue(arktsAvailable(), "the ArkTS front end needs a Node interpreter");
    String ndjson = scan("ets_posix_dot_join.ets", POSIX_DOT_JOIN);

    assertThat(ndjson)
        .as("the ArkTS front end is a fork of the TypeScript one, and it has to carry the same fix")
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
    Path dir = Files.createTempDirectory("plumb-module-export-owner-e2e");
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
