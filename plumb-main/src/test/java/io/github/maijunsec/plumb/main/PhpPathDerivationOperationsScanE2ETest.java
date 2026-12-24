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
 * A path that is only DERIVED is still a path.
 *
 * <p><b>Why this shape is its own case.</b> The catalogue names the calls that hand a path to the
 * filesystem -- {@code file_get_contents()}, {@code unlink()} and the rest. It did not name the
 * calls that take a path and hand back a path derived from it: {@code dirname()} and {@code
 * realpath()}. Every other language in the catalogue names that operation -- Node's {@code
 * path.dirname}, Python's {@code os.path.dirname}, Go's {@code filepath.Dir} -- so PHP is the odd
 * one out rather than a deliberate choice.
 *
 * <p><b>What the gap costs.</b> A tainted path that is only ever derived is invisible: the program
 * takes the path from its input, derives the directory that holds it, and never opens the original.
 * Nothing reports, and the scan reads exactly as it would on a safe program. The operation that
 * carries the path is the place the finding belongs, because that operation is the one that names
 * the value the program chose.
 *
 * <p><b>PHP's own spelling of the call.</b> The front end calls the global {@code dirname()} the
 * way PHP writes it: {@code \dirname/1}, with the leading backslash for the global namespace. A
 * call inside a namespace still falls back to the global function, so the key stays the same; a
 * call of a function the namespace declares itself is a DIFFERENT function and is not claimed.
 *
 * <p><b>The controls.</b> The call the catalogue already named must keep reporting, and the
 * operations that hand over no path at all -- a component, an array -- must stay quiet. The
 * operation called with an argument the program chose is not a finding either: there is nothing
 * from the outside in it.
 */
@DisplayName("A path that is only derived is still a path (PHP)")
class PhpPathDerivationOperationsScanE2ETest {

  /** The rule the catalogue reports a path-carrying operation under. */
  private static final Pattern PATH_RULE =
      Pattern.compile("\"rule_id\"\\s*:\\s*\"dfa-taint-path-traversal\"");

  /** The file field of an NDJSON finding. */
  private static final Pattern FILE_FIELD = Pattern.compile("\"file\"\\s*:\\s*\"([^\"]*)\"");

  /** The TARGET: the directory builder, called on a value from the outside. */
  private static final String PHP_DIRNAME =
      """
      <?php
      function dir_of($p) {
          return dirname($p);
      }
      """;

  /** The TARGET: the symlink resolver, called on a value from the outside. */
  private static final String PHP_REALPATH =
      """
      <?php
      function real_of($p) {
          return realpath($p);
      }
      """;

  /** The TARGET: the same call inside a namespace, where PHP falls back to the global one. */
  private static final String PHP_DIRNAME_IN_NAMESPACE =
      """
      <?php
      namespace App;

      function dir_of($p) {
          return dirname($p);
      }
      """;

  /** The TARGET: the same call, imported by its own name. */
  private static final String PHP_DIRNAME_FROM_IMPORT =
      """
      <?php
      use function dirname;

      function dir_of($p) {
          return dirname($p);
      }
      """;

  /** The CONTROL: the call the catalogue has named for a long time. */
  private static final String PHP_FILE_GET_CONTENTS =
      """
      <?php
      function read_of($p) {
          return file_get_contents($p);
      }
      """;

  /** The GUARD: the operation that gives a COMPONENT, not a path. */
  private static final String PHP_BASENAME =
      """
      <?php
      function base_of($p) {
          return basename($p);
      }
      """;

  /** The GUARD: the operation that gives an ARRAY, not a path. */
  private static final String PHP_PATHINFO =
      """
      <?php
      function info_of($p) {
          return pathinfo($p);
      }
      """;

  /** The GUARD: the directory builder, with an argument the program chose. */
  private static final String PHP_DIRNAME_LITERAL =
      """
      <?php
      function dir_of() {
          return dirname("prefix");
      }
      """;

  @Test
  @DisplayName("the directory builder reports the path it derives")
  void theDirectoryBuilderReportsThePathItDerives() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile = pathFindingsByFile(scan(Map.of("Probe.php", PHP_DIRNAME)));

    assertThat(perFile)
        .as(
            "the path comes from the outside and the operation carries it, so the operation is"
                + " where the finding belongs")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("the symlink resolver reports the path it resolves")
  void theSymlinkResolverReportsThePathItResolves() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile = pathFindingsByFile(scan(Map.of("Probe.php", PHP_REALPATH)));

    assertThat(perFile)
        .as(
            "the resolver turns the path from the outside into a path, and the result is still"
                + " that path")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("the same call reports inside a namespace")
  void theSameCallReportsInsideANamespace() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        pathFindingsByFile(scan(Map.of("Probe.php", PHP_DIRNAME_IN_NAMESPACE)));

    assertThat(perFile)
        .as(
            "PHP falls back to the global function when the namespace does not declare one, so"
                + " the call is the same call")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("the same call reports when the function is imported by its own name")
  void theSameCallReportsWhenTheFunctionIsImportedByItsOwnName() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        pathFindingsByFile(scan(Map.of("Probe.php", PHP_DIRNAME_FROM_IMPORT)));

    assertThat(perFile)
        .as("an import changes how the call is written, not which function it is")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("the call the catalogue already named keeps reporting")
  void theCallTheCatalogueAlreadyNamedKeepsReporting() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        pathFindingsByFile(scan(Map.of("Probe.php", PHP_FILE_GET_CONTENTS)));

    assertThat(perFile)
        .as("the operation that hands the path to the filesystem was named before, and it stays")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("an operation that hands over no path stays quiet")
  void anOperationThatHandsOverNoPathStaysQuiet() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        pathFindingsByFile(scan(Map.of("Base.php", PHP_BASENAME, "Info.php", PHP_PATHINFO)));

    assertThat(perFile)
        .as(
            "a component and an array are not paths: naming them as sinks would report every"
                + " program that ends a path in its own name")
        .doesNotContainKeys("Base.php", "Info.php");
  }

  @Test
  @DisplayName("the operation called with an argument the program chose stays quiet")
  void theOperationCalledWithAnArgumentTheProgramChoseStaysQuiet() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        pathFindingsByFile(scan(Map.of("Probe.php", PHP_DIRNAME_LITERAL)));

    assertThat(perFile)
        .as(
            "the argument is a literal the program wrote itself, so there is nothing from the"
                + " outside in it")
        .doesNotContainKey("Probe.php");
  }

  /**
   * Runs a scan over a directory of PHP files, with every check family off except the taint one.
   *
   * @param files the files to write, by name
   * @return the NDJSON the scan produced
   */
  private static String scan(Map<String, String> files) throws Exception {
    Path dir = Files.createTempDirectory("plumb-php-path-derivation");
    Path outDir = Files.createTempDirectory("plumb-php-path-derivation-out");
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
   * The path-traversal findings of an NDJSON scan, counted by the file they name.
   *
   * @param ndjson the NDJSON the scan produced
   * @return the count per file
   */
  private static Map<String, Integer> pathFindingsByFile(String ndjson) {
    Map<String, Integer> perFile = new LinkedHashMap<>();
    for (String line : ndjson.split("\\R")) {
      if (line.isBlank() || !PATH_RULE.matcher(line).find()) continue;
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
