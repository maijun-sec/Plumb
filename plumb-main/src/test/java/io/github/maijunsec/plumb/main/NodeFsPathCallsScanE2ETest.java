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
 * The fs calls that NAME a path keep the name the catalogue knows (TypeScript).
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> The catalogue named the fs calls that OPEN a file --
 * readFile, writeFile, unlink, createReadStream -- and did not name the calls that name a PATH: the
 * directory listing, the stat, the link read, the handle, the copy. They are the same defect -- a
 * path the program did not choose -- and the front end had named every one of those calls correctly
 * all along: the call key said {@code node:fs.readdir/2} and {@code node:fs.stat/2}. No catalogue
 * entry matched those keys, so no rule could claim them, and a program that listed a directory on a
 * path the user controlled scanned clean.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own call produced,
 * at the call's own line: the directory listing, the metadata call, the listing reached through the
 * module's {@code promises} export, the listing reached as a named import, and the copy -- whose
 * two paths are both the caller's. And the guards have to stay quiet: a call whose argument is a
 * literal carries a clean value into it, and a method of the same name on a class of its own is not
 * a filesystem.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL. It does not prove that the emitted CALL carries the key the catalogue
 * matches, that the catalogue recognises it, or that the taint engine reaches it. Break any link of
 * the chain -- the file is not discovered, the front end is not selected, the parameter is not a
 * source, the sink is not named -- and this test fails.
 */
@DisplayName("The fs calls that name a path keep the name the catalogue knows")
class NodeFsPathCallsScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the call. */
  private static final int SINK_LINE = 4;

  /** The directory listing: the call that names a path and does not open a file. */
  private static final String FS_READDIR =
      """
      import fs from "node:fs"

      export function list(base: string, name: string): void {
          fs.readdir(base + "/" + name)
      }
      """;

  /** The metadata call: the file's own facts, asked for by path. */
  private static final String FS_STAT =
      """
      import fs from "node:fs"

      export function stat(base: string, name: string): void {
          fs.stat(base + "/" + name)
      }
      """;

  /** The same listing, through the module's own {@code promises} export. */
  private static final String FS_PROMISES_READDIR =
      """
      import fs from "node:fs"

      export function list(base: string, name: string): void {
          fs.promises.readdir(base + "/" + name)
      }
      """;

  /** The same listing, as a NAMED import: the spelling the front end resolves to the module. */
  private static final String FS_NAMED_IMPORT_READDIR =
      """
      import { readdir } from "node:fs"

      export function list(base: string, name: string): void {
          readdir(base + "/" + name)
      }
      """;

  /** The COPY: two paths, the one it reads and the one it writes. */
  private static final String FS_COPY_FILE =
      """
      import fs from "node:fs"

      export function copy(src: string, dest: string): void {
          fs.copyFile(src, dest)
      }
      """;

  /** The call the catalogue has named for a long time: it must not lose what it had. */
  private static final String FS_READ_FILE =
      """
      import fs from "node:fs"

      export function read(base: string, name: string): void {
          fs.readFile(base + "/" + name)
      }
      """;

  /** The same shape, whose argument the program chose: the value that reaches the call is clean. */
  private static final String LITERAL_PATH =
      """
      import fs from "node:fs"

      export function list(): void {
          fs.readdir("prefix")
      }
      """;

  /** A method with the same NAME on a class of its own: not a filesystem. */
  private static final String OBJECT_READDIR =
      """
      class Listing {
          readdir(base: string, name: string): string {
              return base + "/" + name
          }
      }

      export function list(base: string, name: string): string {
          return new Listing().readdir(base, name)
      }
      """;

  @Test
  @DisplayName("the directory listing reports the sink")
  void theDirectoryListingReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_readdir.ts", FS_READDIR);

    assertThat(ndjson)
        .as("a listing on a path the program did not choose is a path defect")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the metadata call reports the sink")
  void theMetadataCallReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_stat.ts", FS_STAT);

    assertThat(ndjson)
        .as("the file's own facts are asked for by path, and the path is the caller's")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the listing reached through the promises export reports the sink")
  void theListingReachedThroughThePromisesExportReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_promises_readdir.ts", FS_PROMISES_READDIR);

    assertThat(ndjson)
        .as("one export, one name: the catalogue has to claim it however it is reached")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the listing reached as a named import reports the sink")
  void theListingReachedAsANamedImportReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_named_readdir.ts", FS_NAMED_IMPORT_READDIR);

    assertThat(ndjson)
        .as("the named import names the module, and the catalogue knows the module")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the copy reports the sink, and both of its paths are the caller's")
  void theCopyReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_copyfile.ts", FS_COPY_FILE);

    assertThat(ndjson)
        .as("the copy reads one path and writes another, and either can be the caller's")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the call")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the call the catalogue already named still reports the sink")
  void theCallTheCatalogueAlreadyNamedStillReportsTheSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_readfile.ts", FS_READ_FILE);

    assertThat(ndjson).as("the other spelling must not lose what it had").contains(PATH_RULE);
  }

  @Test
  @DisplayName("a call whose argument is a literal reports nothing")
  void aCallWhoseArgumentIsALiteralReportsNothing() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_literal.ts", LITERAL_PATH);

    assertThat(ndjson)
        .as("a clean value that reaches the call is not a finding")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("a method of the same name on a class of its own reports nothing")
  void aMethodOfTheSameNameOnAClassOfItsOwnReportsNothing() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_object.ts", OBJECT_READDIR);

    assertThat(ndjson)
        .as("this receiver is a class of its own, not a filesystem, and no owner may be invented")
        .doesNotContain(PATH_RULE);
  }

  @Test
  @DisplayName("ArkTS: the directory listing reports the sink")
  void arktsTheDirectoryListingReportsTheSink() throws Exception {
    assumeTrue(arktsAvailable(), "the ArkTS front end needs a Node interpreter");
    String ndjson = scan("ets_readdir.ets", FS_READDIR);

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
    Path dir = Files.createTempDirectory("plumb-node-fs-path-calls-e2e");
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
