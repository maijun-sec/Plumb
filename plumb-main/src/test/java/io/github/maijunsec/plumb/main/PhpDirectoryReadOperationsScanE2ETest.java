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
 * A directory the program did not choose is still a directory the program did not choose.
 *
 * <p><b>Why this shape is its own case.</b> The catalogue names the calls that hand a path to the
 * filesystem, and the calls that open a FILE at a path. It did not name the calls that read a
 * DIRECTORY at one -- the listing, the opener, the pattern -- nor the iterator classes whose
 * constructor takes the directory. Every other language in the catalogue names that operation --
 * Python's {@code os.listdir}, Go's {@code os.ReadDir}, Node's {@code fs.readdir} -- so PHP is the
 * odd one out rather than a deliberate choice.
 *
 * <p><b>What the gap costs.</b> A directory read on a path the user controls is the same defect as
 * a file read on one: the program is told what the filesystem holds under a path it did not pick.
 * Nothing reports, and the scan reads exactly as it would on a safe program.
 *
 * <p><b>PHP's own spelling of the calls.</b> The front end calls the global functions the way PHP
 * writes them: {@code \scandir/1}, {@code \opendir/1}, {@code \glob/1}, with the leading backslash
 * for the global namespace. The iterator classes are a different shape: their constructor takes the
 * path, and the key says so -- {@code \DirectoryIterator.<init>/1}.
 *
 * <p><b>The controls.</b> The call the catalogue already named must keep reporting, and the
 * function that asks ABOUT a path must stay quiet: it hands back a boolean, not a path. The listing
 * called with an argument the program chose is not a finding either: there is nothing from the
 * outside in it.
 */
@DisplayName("A directory the program did not choose is still reported (PHP)")
class PhpDirectoryReadOperationsScanE2ETest {

  /** The rule the catalogue reports a path-carrying operation under. */
  private static final Pattern PATH_RULE =
      Pattern.compile("\"rule_id\"\\s*:\\s*\"dfa-taint-path-traversal\"");

  /** The file field of an NDJSON finding. */
  private static final Pattern FILE_FIELD = Pattern.compile("\"file\"\\s*:\\s*\"([^\"]*)\"");

  /** The TARGET: the listing. */
  private static final String PHP_SCANDIR =
      """
      <?php
      function list_of($p) {
          return scandir($p);
      }
      """;

  /** The TARGET: the opener. */
  private static final String PHP_OPENDIR =
      """
      <?php
      function open_of($p) {
          return opendir($p);
      }
      """;

  /** The TARGET: the pattern. */
  private static final String PHP_GLOB =
      """
      <?php
      function glob_of($p) {
          return glob($p);
      }
      """;

  /** The TARGET: the iterator class. */
  private static final String PHP_DIRECTORY_ITERATOR =
      """
      <?php
      function iter_of($p) {
          return new DirectoryIterator($p);
      }
      """;

  /** The TARGET: the recursive iterator class. */
  private static final String PHP_RECURSIVE_ITERATOR =
      """
      <?php
      function rec_of($p) {
          return new RecursiveDirectoryIterator($p);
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

  /** The GUARD: the function that asks ABOUT a path and hands back a boolean. */
  private static final String PHP_IS_DIR =
      """
      <?php
      function dir_of($p) {
          return is_dir($p);
      }
      """;

  /** The GUARD: the listing, with an argument the program chose. */
  private static final String PHP_SCANDIR_LITERAL =
      """
      <?php
      function list_of() {
          return scandir("prefix");
      }
      """;

  @Test
  @DisplayName("the listing reports the directory it reads")
  void theListingReportsTheDirectoryItReads() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile = pathFindingsByFile(scan(Map.of("Probe.php", PHP_SCANDIR)));

    assertThat(perFile)
        .as(
            "the directory comes from the outside and the listing carries it, so the listing is"
                + " where the finding belongs")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("the opener reports the directory it opens")
  void theOpenerReportsTheDirectoryItOpens() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile = pathFindingsByFile(scan(Map.of("Probe.php", PHP_OPENDIR)));

    assertThat(perFile)
        .as(
            "the handle is built from a path the program did not choose, and that path is the"
                + " defect")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("the pattern reports the directory it matches")
  void thePatternReportsTheDirectoryItMatches() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile = pathFindingsByFile(scan(Map.of("Probe.php", PHP_GLOB)));

    assertThat(perFile)
        .as(
            "the pattern carries the path, and the paths it matches are under that path -- the"
                + " same shape as Go's filepath.Glob, which the catalogue names")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("the iterator class reports the directory it walks")
  void theIteratorClassReportsTheDirectoryItWalks() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        pathFindingsByFile(scan(Map.of("Probe.php", PHP_DIRECTORY_ITERATOR)));

    assertThat(perFile)
        .as(
            "the constructor takes the path, so the constructor is where the finding belongs --"
                + " the key of that shape says <init>")
        .containsEntry("Probe.php", 1);
  }

  @Test
  @DisplayName("the recursive iterator class reports the directory it walks")
  void theRecursiveIteratorClassReportsTheDirectoryItWalks() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        pathFindingsByFile(scan(Map.of("Probe.php", PHP_RECURSIVE_ITERATOR)));

    assertThat(perFile)
        .as("the recursive class is the same shape as the plain one, and it is named as well")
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
  @DisplayName("the function that only asks about a path stays quiet")
  void theFunctionThatOnlyAsksAboutAPathStaysQuiet() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile = pathFindingsByFile(scan(Map.of("Probe.php", PHP_IS_DIR)));

    assertThat(perFile)
        .as(
            "a boolean is not a path: the program asks whether the path is a directory and hands"
                + " back the answer, not the path")
        .doesNotContainKey("Probe.php");
  }

  @Test
  @DisplayName("the listing called with an argument the program chose stays quiet")
  void theListingCalledWithAnArgumentTheProgramChoseStaysQuiet() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    Map<String, Integer> perFile =
        pathFindingsByFile(scan(Map.of("Probe.php", PHP_SCANDIR_LITERAL)));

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
    Path dir = Files.createTempDirectory("plumb-php-directory-read");
    Path outDir = Files.createTempDirectory("plumb-php-directory-read-out");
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
