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
 * A local that holds a module reports the sink it reaches (JavaScript).
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> The receiver of the call was a VARIABLE -- {@code const
 * alias = fs;} and then {@code alias.readFileSync(path)} -- and a variable has no class, so every
 * step of the owner's chain that asks for a class came back empty and the call carried NO owner. A
 * call with no owner names every method of that name in every module, so no catalogue rule could
 * claim it, and the file that read a file under a directory the caller chose looked clean.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file must report the finding its own sink produced,
 * at the sink's own line -- whether the module is named directly or through a local. And the guard
 * has to stay quiet: a sink that reads a literal carries a clean value into it and must report
 * nothing.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL with an owner. It does not prove the emitted CALL reaches the taint
 * engine, and it does not prove the catalogue recognises the sink. Break any link of the chain --
 * the file is not discovered, the front end is not selected, the parameter is not a source, the
 * sink is not named -- and this test fails.
 */
@DisplayName("A local that holds a module reports the sink it reaches (JavaScript)")
class JsModuleAliasSinkScanE2ETest {

  /** The path-traversal sink the catalogue names. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The line of the sink. */
  private static final int SINK_LINE = 5;

  /** The module named through a local, whose path reaches the sink. */
  private static final String ALIASED_TAINTED =
      """
      const fs = require("fs");
      const alias = fs;

      export function run(path: string): void {
          alias.readFileSync(path);
      }
      """;

  /** The same module named directly: the control that always worked. */
  private static final String DIRECT_TAINTED =
      """
      const fs = require("fs");

      export function run(path: string): void {
          fs.readFileSync(path);
      }
      """;

  /** The same shape, whose sink reads a literal: the value that reaches the sink is clean. */
  private static final String ALIASED_LITERAL =
      """
      const fs = require("fs");
      const alias = fs;

      export function run(): void {
          alias.readFileSync("/tmp/fixed");
      }
      """;

  @Test
  @DisplayName("a local that holds the module reports the sink")
  void aLocalThatHoldsTheModuleReportsTheSink() throws Exception {
    assumeTrue(jsAvailable(), "the JavaScript front end needs a Node interpreter");
    String ndjson = scan("Vulnerable.js", ALIASED_TAINTED);

    assertThat(ndjson)
        .as(
            "the module's name is what the catalogue matches, and the local that holds it has to"
                + " carry it -- otherwise the sink is never named and the file looks clean")
        .contains(PATH_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the sink")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the module named directly still reports the sink")
  void theModuleNamedDirectlyStillReportsTheSink() throws Exception {
    assumeTrue(jsAvailable(), "the JavaScript front end needs a Node interpreter");
    String ndjson = scan("Direct.js", DIRECT_TAINTED);

    assertThat(ndjson)
        .as(
            "the direct spelling is the one the catalogue was written against, and it has to keep"
                + " working: the two spellings are the same call")
        .contains(PATH_RULE);
  }

  @Test
  @DisplayName("a local that holds the module and a clean value reports nothing")
  void aLocalThatHoldsTheModuleAndACleanValueReportsNothing() throws Exception {
    assumeTrue(jsAvailable(), "the JavaScript front end needs a Node interpreter");
    String ndjson = scan("Benign.js", ALIASED_LITERAL);

    assertThat(ndjson)
        .as("a clean value that reaches the sink is not a finding")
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
    Path dir = Files.createTempDirectory("plumb-js-module-alias-e2e");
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

  /** Whether the JavaScript front end can run here. */
  private static boolean jsAvailable() {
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
