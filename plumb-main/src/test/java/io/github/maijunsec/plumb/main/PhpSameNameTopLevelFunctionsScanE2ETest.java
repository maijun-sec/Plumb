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

import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Two files that each declare a top-level function of the same name are TWO functions, and both are
 * analysed.
 *
 * <p><b>Why this shape is its own case.</b> A top-level function has no class, so its SIGNATURE is
 * its whole identity -- and PHP's own name for a top-level function does not say which FILE
 * declares it. Two files that each declare {@code run()} therefore have the same signature, and an
 * engine that files its per-function state under the signature files the two functions as ONE
 * entry. The merge keeps one of them and drops the other, and the dropped file's body is never
 * analysed: its findings are gone, and the scan says nothing about the file it dropped. A missing
 * finding and safe code look the same.
 *
 * <p><b>PHP agrees that these are two declarations.</b> Two files that declare the same global
 * function name are a redeclaration error at load time -- unless the declaration is behind a {@code
 * function_exists()} guard, which is ordinary code and declares the function once. The guarded
 * shape is the one that matters here: it is valid PHP, it is two files, and the first file's
 * finding was gone.
 *
 * <p><b>The control.</b> A call INTO a global function of another file must still resolve. That is
 * what a fix that gives a top-level function a file-scoped identity puts at risk: the call site
 * spells the callee by PHP's own qualified name, and that name must still reach the callee's body.
 * The last test says so.
 */
@DisplayName("Two files that declare a top-level function of the same name are two functions (PHP)")
class PhpSameNameTopLevelFunctionsScanE2ETest {

  /** The command-injection CWE the catalogue reports. */
  private static final String COMMAND_CWE = "CWE-78";

  /** The file field of an NDJSON finding. */
  private static final Pattern FILE_FIELD = Pattern.compile("\"file\"\\s*:\\s*\"([^\"]*)\"");

  /** A top-level function that reaches the command sink. */
  private static final String PHP_SINK =
      """
      <?php
      function run($cmd) {
          system($cmd);
      }
      """;

  /** A top-level function of the same name that reaches no sink. */
  private static final String PHP_COLLIDER =
      """
      <?php
      function run($cmd) {
          $value = 1 + 2;
          if ($value < 0) {
              print("never");
          }
      }
      """;

  /** The same declaration behind a guard: valid PHP, and the function is declared once. */
  private static final String PHP_GUARDED =
      """
      <?php
      namespace App;
      if (!function_exists('App\\run')) {
          function run($cmd) {
              system($cmd);
          }
      }
      """;

  /** The caller: the value comes from the environment and reaches the callee. */
  private static final String PHP_CALLER =
      """
      <?php
      function run() {
          $cmd = $_ENV["CMD"] ?? "";
          helper($cmd);
      }
      """;

  /** The callee in another file: the sink is in its body. */
  private static final String PHP_CALLEE =
      """
      <?php
      function helper($cmd) {
          system($cmd);
      }
      """;

  @Test
  @DisplayName("two files that declare the same function both report their own finding")
  void twoFilesThatDeclareTheSameFunctionBothReportTheirOwnFinding() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        commandFindingsByFile(scan(Map.of("a.php", PHP_SINK, "b.php", PHP_SINK)));

    assertThat(perFile)
        .as(
            "the two declarations are two functions, so both bodies are analysed and both files"
                + " name their own finding")
        .containsEntry("a.php", 1)
        .containsEntry("b.php", 1);
  }

  @Test
  @DisplayName("the file that lost the merge keeps its own finding")
  void theFileThatLostTheMergeKeepsItsOwnFinding() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        commandFindingsByFile(scan(Map.of("a.php", PHP_SINK, "b.php", PHP_COLLIDER)));

    assertThat(perFile)
        .as(
            "the collider declares a function of the same name and reaches no sink, so the file"
                + " that carries the finding is the one that reports it")
        .containsEntry("a.php", 1)
        .doesNotContainKey("b.php");
  }

  @Test
  @DisplayName("two guarded declarations in the same namespace both report")
  void twoGuardedDeclarationsInTheSameNamespaceBothReport() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        commandFindingsByFile(scan(Map.of("a.php", PHP_GUARDED, "b.php", PHP_GUARDED)));

    assertThat(perFile)
        .as(
            "the guard is what makes the two declarations valid PHP, and it does not make them one"
                + " function: each file declares its own")
        .containsEntry("a.php", 1)
        .containsEntry("b.php", 1);
  }

  @Test
  @DisplayName("a call into a global function of another file still reaches its body")
  void aCallIntoAGlobalFunctionOfAnotherFileStillReachesItsBody() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        commandFindingsByFile(scan(Map.of("helper.php", PHP_CALLEE, "caller.php", PHP_CALLER)));

    assertThat(perFile)
        .as(
            "the call site spells the callee by PHP's own qualified name, and the name still"
                + " reaches the callee's body, so the taint crosses the file boundary")
        .containsEntry("helper.php", 1);
  }

  /**
   * Runs a scan over a directory of PHP files, with every check family off except the taint one.
   *
   * @param files the files to write, by name
   * @return the NDJSON the scan produced
   */
  private static String scan(Map<String, String> files) throws Exception {
    Path dir = Files.createTempDirectory("plumb-php-same-name-function");
    Path outDir = Files.createTempDirectory("plumb-php-same-name-function-out");
    Path outFile = outDir.resolve("out.ndjson");
    try {
      for (Map.Entry<String, String> file : files.entrySet()) {
        Files.writeString(dir.resolve(file.getKey()), file.getValue());
      }
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(dir);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the taint one. The families are switched off by NAME
      // rather than one flag at a time, because a flag added later defaults to ON: a style rule
      // that fires on the fixture would put a CWE of its own in the NDJSON, and the claim would be
      // reading somebody else's finding.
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
      deleteRecursively(outDir);
    }
  }

  /**
   * The command-injection findings of an NDJSON scan, counted by the file they name.
   *
   * @param ndjson the NDJSON the scan produced
   * @return the count per file
   */
  private static Map<String, Integer> commandFindingsByFile(String ndjson) {
    Map<String, Integer> perFile = new LinkedHashMap<>();
    for (String line : ndjson.split("\\R")) {
      if (line.isBlank() || !line.contains(COMMAND_CWE)) continue;
      Matcher matcher = FILE_FIELD.matcher(line);
      if (!matcher.find()) continue;
      String path = matcher.group(1);
      int slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
      String name = slash < 0 ? path : path.substring(slash + 1);
      perFile.merge(name, 1, Integer::sum);
    }
    return perFile;
  }

  /** Whether the PHP front end can run here. */
  private static boolean phpAvailable() {
    return PhpSidecarClient.locateNode() != null && PhpSidecarClient.locateScript(null) != null;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      var paths = walk.sorted(Comparator.reverseOrder()).toList();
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
