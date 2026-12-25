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
import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Asking the filesystem ABOUT a path is the same defect as reading the file at it.
 *
 * <p><b>Why this shape is its own case.</b> The catalogue names the calls that hand a path to the
 * filesystem and the calls that OPEN a FILE at one. It did not name the calls that ask the
 * filesystem ABOUT a path without opening it -- the stat, the stat of a link, the link read, the
 * size, the timestamp, the attributes, the owner -- and it did not name PHP's own reader that hands
 * back the file's LINES, while its sibling {@code file_get_contents} was named. Node's entry names
 * that shape ({@code fs.stat}, {@code fs.lstat}, {@code fs.readlink}) and says why: asked for a
 * file's metadata on a path the user controlled is the same defect. Python, Java and PHP named none
 * of them, so a program that asked the filesystem what is at a path it did not choose scanned
 * clean.
 *
 * <p><b>What the gap costs.</b> The answer comes from wherever the path points, so the program is
 * told about a file outside the tree it meant to look in. Nothing reports, and the scan reads
 * exactly as it would on a safe program.
 *
 * <p><b>The keys are MEASURED, and the finding names them.</b> Each front end was run over a probe
 * that calls every one of these operations, and the callee signature it emitted was read back:
 * Python says {@code os.stat/1} and {@code os.path.getsize/1}, Java says {@code Files.size/1} (the
 * SIMPLE name of the class, which the matcher relaxes the fully qualified form down to), and PHP
 * says {@code \stat/1} (the leading backslash is PHP's own spelling of the global namespace). The
 * tests below pin that spelling: a finding that arrives through another call is not the finding
 * this change is about.
 *
 * <p><b>The controls.</b> The calls the catalogue already named must keep reporting, and the
 * functions that only ask ABOUT a path must stay quiet: a boolean is not a path, and neither is
 * nothing. The calls with an argument the program chose are not findings either: there is nothing
 * from the outside in them.
 */
@DisplayName("Asking the filesystem about a path is reported (Java, Python, PHP)")
class MetadataReadOperationsScanE2ETest {

  /** The rule the catalogue reports a path-carrying operation under. */
  private static final Pattern PATH_RULE =
      Pattern.compile("\"rule_id\"\\s*:\\s*\"dfa-taint-path-traversal\"");

  /** The file field of an NDJSON finding. */
  private static final Pattern FILE_FIELD = Pattern.compile("\"file\"\\s*:\\s*\"([^\"]*)\"");

  /** The message field of an NDJSON finding. */
  private static final Pattern MESSAGE = Pattern.compile("\"message\"\\s*:\\s*\"([^\"]*)\"");

  // ------------------------------------------------------------------ Python

  /** The TARGET: the stat. */
  private static final String PY_STAT =
      """
      import os

      def stat_of(path):
          return os.stat(path)
      """;

  /** The TARGET: the stat of a link. */
  private static final String PY_LSTAT =
      """
      import os

      def lstat_of(path):
          return os.lstat(path)
      """;

  /** The TARGET: the link read -- what it hands back is another path. */
  private static final String PY_READLINK =
      """
      import os

      def link_of(path):
          return os.readlink(path)
      """;

  /** The TARGET: the size. */
  private static final String PY_GETSIZE =
      """
      import os.path

      def size_of(path):
          return os.path.getsize(path)
      """;

  /** The TARGET: the modification time. */
  private static final String PY_GETMTIME =
      """
      import os.path

      def mtime_of(path):
          return os.path.getmtime(path)
      """;

  /** The CONTROL: the listing the catalogue has named for a long time. */
  private static final String PY_LISTDIR =
      """
      import os

      def list_of(path):
          return os.listdir(path)
      """;

  /** The GUARD: the call that asks ABOUT a path and hands back a boolean. */
  private static final String PY_EXISTS =
      """
      import os.path

      def exists_of(path):
          return os.path.exists(path)
      """;

  /** The GUARD: the stat with an argument the program chose. */
  private static final String PY_STAT_LITERAL =
      """
      import os

      def stat_of():
          return os.stat("prefix")
      """;

  // -------------------------------------------------------------------- Java

  /** The TARGET: the size. */
  private static final String JAVA_SIZE =
      """
      import java.io.IOException;
      import java.nio.file.Files;
      import java.nio.file.Path;

      public class Probe {

        /** The size of the file at the path. */
        static long sizeViaFiles(Path p) throws IOException {
          return Files.size(p);
        }
      }
      """;

  /** The TARGET: the modification time. */
  private static final String JAVA_MTIME =
      """
      import java.io.IOException;
      import java.nio.file.Files;
      import java.nio.file.Path;
      import java.nio.file.attribute.FileTime;

      public class Probe {

        /** The modification time of the file at the path. */
        static FileTime mtimeViaFiles(Path p) throws IOException {
          return Files.getLastModifiedTime(p);
        }
      }
      """;

  /** The TARGET: the attributes. */
  private static final String JAVA_ATTRS =
      """
      import java.io.IOException;
      import java.nio.file.Files;
      import java.nio.file.Path;
      import java.nio.file.attribute.BasicFileAttributes;

      public class Probe {

        /** The attributes of the file at the path. */
        static BasicFileAttributes attrsViaFiles(Path p) throws IOException {
          return Files.readAttributes(p, BasicFileAttributes.class);
        }
      }
      """;

  /** The TARGET: the link read -- what it hands back is another path. */
  private static final String JAVA_LINK =
      """
      import java.io.IOException;
      import java.nio.file.Files;
      import java.nio.file.Path;

      public class Probe {

        /** The target of the link at the path. */
        static Path linkViaFiles(Path p) throws IOException {
          return Files.readSymbolicLink(p);
        }
      }
      """;

  /** The TARGET: the owner. */
  private static final String JAVA_OWNER =
      """
      import java.io.IOException;
      import java.nio.file.Files;
      import java.nio.file.Path;
      import java.nio.file.attribute.UserPrincipal;

      public class Probe {

        /** The owner of the file at the path. */
        static UserPrincipal ownerViaFiles(Path p) throws IOException {
          return Files.getOwner(p);
        }
      }
      """;

  /** The CONTROL: the read the catalogue has named for a long time. */
  private static final String JAVA_READ_ALL_BYTES =
      """
      import java.io.IOException;
      import java.nio.file.Files;
      import java.nio.file.Path;

      public class Probe {

        /** The bytes of the file at the path. */
        static byte[] readAllBytesViaFiles(Path p) throws IOException {
          return Files.readAllBytes(p);
        }
      }
      """;

  /** The GUARD: the call that asks ABOUT a path and hands back a boolean. */
  private static final String JAVA_EXISTS =
      """
      import java.nio.file.Files;
      import java.nio.file.Path;

      public class Probe {

        /** Does the path exist. */
        static boolean existsViaFiles(Path p) {
          return Files.exists(p);
        }
      }
      """;

  /** The GUARD: the size with an argument the program chose. */
  private static final String JAVA_SIZE_LITERAL =
      """
      import java.io.IOException;
      import java.nio.file.Files;
      import java.nio.file.Path;

      public class Probe {

        /** The size of a file the program chose. */
        static long sizeOfLiteral() throws IOException {
          return Files.size(Path.of("prefix"));
        }
      }
      """;

  // --------------------------------------------------------------------- PHP

  /** The TARGET: the stat. */
  private static final String PHP_STAT =
      """
      <?php
      function stat_of($p) {
          return stat($p);
      }
      """;

  /** The TARGET: the link read -- what it hands back is another path. */
  private static final String PHP_READLINK =
      """
      <?php
      function link_of($p) {
          return readlink($p);
      }
      """;

  /** The TARGET: the size. */
  private static final String PHP_FILESIZE =
      """
      <?php
      function size_of($p) {
          return filesize($p);
      }
      """;

  /** The TARGET: the modification time. */
  private static final String PHP_FILEMTIME =
      """
      <?php
      function mtime_of($p) {
          return filemtime($p);
      }
      """;

  /** The TARGET: the reader that hands back the file's LINES. */
  private static final String PHP_FILE =
      """
      <?php
      function lines_of($p) {
          return file($p);
      }
      """;

  /** The TARGET: the reader that HASHES the file. */
  private static final String PHP_MD5_FILE =
      """
      <?php
      function hash_of($p) {
          return md5_file($p);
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

  /** The GUARD: the call that asks ABOUT a path and hands back a boolean. */
  private static final String PHP_FILE_EXISTS =
      """
      <?php
      function exists_of($p) {
          return file_exists($p);
      }
      """;

  /** The GUARD: the stat with an argument the program chose. */
  private static final String PHP_STAT_LITERAL =
      """
      <?php
      function stat_of() {
          return stat("prefix");
      }
      """;

  // ------------------------------------------------------------------ Python

  @Test
  @DisplayName("the stat reports the path it asks about (Python)")
  void theStatReportsThePathItAsksAbout() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    assertThat(vias("Probe.py", PY_STAT)).containsExactly("os.stat/1");
  }

  @Test
  @DisplayName("the stat of a link reports the path it asks about (Python)")
  void theStatOfALinkReportsThePathItAsksAbout() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    assertThat(vias("Probe.py", PY_LSTAT)).containsExactly("os.lstat/1");
  }

  @Test
  @DisplayName("the link read reports the path it asks about (Python)")
  void theLinkReadReportsThePathItAsksAbout() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    assertThat(vias("Probe.py", PY_READLINK)).containsExactly("os.readlink/1");
  }

  @Test
  @DisplayName("the size reports the path it asks about (Python)")
  void theSizeReportsThePathItAsksAbout() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    assertThat(vias("Probe.py", PY_GETSIZE)).containsExactly("os.path.getsize/1");
  }

  @Test
  @DisplayName("the modification time reports the path it asks about (Python)")
  void theModificationTimeReportsThePathItAsksAbout() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    assertThat(vias("Probe.py", PY_GETMTIME)).containsExactly("os.path.getmtime/1");
  }

  @Test
  @DisplayName("the listing the catalogue already named keeps reporting (Python)")
  void theListingKeepsReporting() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    assertThat(vias("Probe.py", PY_LISTDIR)).containsExactly("os.listdir/1");
  }

  @Test
  @DisplayName("the call that only asks about a path stays quiet (Python)")
  void theCallThatOnlyAsksAboutAPathStaysQuiet() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    assertThat(pathFindingsByFile(scan(Map.of("Probe.py", PY_EXISTS))))
        .as(
            "a boolean is not a path: the program asks whether the path exists and hands back the"
                + " answer, not the path")
        .doesNotContainKey("Probe.py");
  }

  @Test
  @DisplayName("the stat called with an argument the program chose stays quiet (Python)")
  void theStatCalledWithAnArgumentTheProgramChoseStaysQuiet() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    assertThat(pathFindingsByFile(scan(Map.of("Probe.py", PY_STAT_LITERAL))))
        .as(
            "the argument is a literal the program wrote itself, so there is nothing from the"
                + " outside in it")
        .doesNotContainKey("Probe.py");
  }

  // -------------------------------------------------------------------- Java

  @Test
  @DisplayName("the size reports the path it asks about (Java)")
  void theSizeReportsThePathItAsksAboutInJava() throws Exception {
    assertThat(vias("Probe.java", JAVA_SIZE)).containsExactly("Files.size/1");
  }

  @Test
  @DisplayName("the modification time reports the path it asks about (Java)")
  void theModificationTimeReportsThePathItAsksAboutInJava() throws Exception {
    assertThat(vias("Probe.java", JAVA_MTIME)).containsExactly("Files.getLastModifiedTime/2");
  }

  @Test
  @DisplayName("the attributes report the path they are asked about (Java)")
  void theAttributesReportThePathTheyAreAskedAbout() throws Exception {
    assertThat(vias("Probe.java", JAVA_ATTRS)).containsExactly("Files.readAttributes/3");
  }

  @Test
  @DisplayName("the link read reports the path it asks about (Java)")
  void theLinkReadReportsThePathItAsksAboutInJava() throws Exception {
    assertThat(vias("Probe.java", JAVA_LINK)).containsExactly("Files.readSymbolicLink/1");
  }

  @Test
  @DisplayName("the owner reports the path it is asked about (Java)")
  void theOwnerReportsThePathItIsAskedAbout() throws Exception {
    assertThat(vias("Probe.java", JAVA_OWNER)).containsExactly("Files.getOwner/2");
  }

  @Test
  @DisplayName("the read the catalogue already named keeps reporting (Java)")
  void theReadTheCatalogueAlreadyNamedKeepsReporting() throws Exception {
    assertThat(vias("Probe.java", JAVA_READ_ALL_BYTES)).containsExactly("Files.readAllBytes/1");
  }

  @Test
  @DisplayName("the call that only asks about a path stays quiet (Java)")
  void theCallThatOnlyAsksAboutAPathStaysQuietInJava() throws Exception {
    assertThat(pathFindingsByFile(scan(Map.of("Probe.java", JAVA_EXISTS))))
        .as(
            "a boolean is not a path: the program asks whether the path exists and hands back the"
                + " answer, not the path")
        .doesNotContainKey("Probe.java");
  }

  @Test
  @DisplayName("the size called with an argument the program chose stays quiet (Java)")
  void theSizeCalledWithAnArgumentTheProgramChoseStaysQuiet() throws Exception {
    assertThat(pathFindingsByFile(scan(Map.of("Probe.java", JAVA_SIZE_LITERAL))))
        .as(
            "the argument is a literal the program wrote itself, so there is nothing from the"
                + " outside in it")
        .doesNotContainKey("Probe.java");
  }

  // --------------------------------------------------------------------- PHP

  @Test
  @DisplayName("the stat reports the path it asks about (PHP)")
  void theStatReportsThePathItAsksAboutInPhp() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(vias("Probe.php", PHP_STAT)).containsExactly("\\stat/1");
  }

  @Test
  @DisplayName("the link read reports the path it asks about (PHP)")
  void theLinkReadReportsThePathItAsksAboutInPhp() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(vias("Probe.php", PHP_READLINK)).containsExactly("\\readlink/1");
  }

  @Test
  @DisplayName("the size reports the path it asks about (PHP)")
  void theSizeReportsThePathItAsksAboutInPhp() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(vias("Probe.php", PHP_FILESIZE)).containsExactly("\\filesize/1");
  }

  @Test
  @DisplayName("the modification time reports the path it asks about (PHP)")
  void theModificationTimeReportsThePathItAsksAboutInPhp() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(vias("Probe.php", PHP_FILEMTIME)).containsExactly("\\filemtime/1");
  }

  @Test
  @DisplayName("the reader that hands back the lines reports the path it reads (PHP)")
  void theReaderThatHandsBackTheLinesReportsThePathItReads() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(vias("Probe.php", PHP_FILE)).containsExactly("\\file/1");
  }

  @Test
  @DisplayName("the reader that hashes the file reports the path it reads (PHP)")
  void theReaderThatHashesTheFileReportsThePathItReads() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(vias("Probe.php", PHP_MD5_FILE)).containsExactly("\\md5_file/1");
  }

  @Test
  @DisplayName("the call the catalogue already named keeps reporting (PHP)")
  void theCallTheCatalogueAlreadyNamedKeepsReporting() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(vias("Probe.php", PHP_FILE_GET_CONTENTS)).containsExactly("\\file_get_contents/1");
  }

  @Test
  @DisplayName("the call that only asks about a path stays quiet (PHP)")
  void theCallThatOnlyAsksAboutAPathStaysQuietInPhp() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(pathFindingsByFile(scan(Map.of("Probe.php", PHP_FILE_EXISTS))))
        .as(
            "a boolean is not a path: the program asks whether the path exists and hands back the"
                + " answer, not the path")
        .doesNotContainKey("Probe.php");
  }

  @Test
  @DisplayName("the stat called with an argument the program chose stays quiet (PHP)")
  void theStatCalledWithAnArgumentTheProgramChoseStaysQuietInPhp() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    assertThat(pathFindingsByFile(scan(Map.of("Probe.php", PHP_STAT_LITERAL))))
        .as(
            "the argument is a literal the program wrote itself, so there is nothing from the"
                + " outside in it")
        .doesNotContainKey("Probe.php");
  }

  // ------------------------------------------------------------------ helpers

  /**
   * The calls the path findings of one file went through, in the order they were reported.
   *
   * @param file the file to scan
   * @param source the source to write into it
   * @return the callee keys, one per finding
   */
  private static List<String> vias(String file, String source) throws Exception {
    List<String> keys = new java.util.ArrayList<>();
    for (String line : scan(Map.of(file, source)).split("\\R")) {
      if (line.isBlank() || !PATH_RULE.matcher(line).find()) continue;
      Matcher matcher = MESSAGE.matcher(line);
      if (!matcher.find()) continue;
      String message = matcher.group(1);
      int at = message.lastIndexOf(" via ");
      if (at < 0) continue;
      // The NDJSON carries the message escaped, so PHP's own spelling of the
      // global namespace arrives as two backslashes and has to be read back.
      keys.add(message.substring(at + " via ".length()).replace("\\\\", "\\"));
    }
    return keys;
  }

  /**
   * Runs a scan over a directory of source files, with every check family off except the taint one.
   *
   * @param files the files to write, by name
   * @return the NDJSON the scan produced
   */
  private static String scan(Map<String, String> files) throws Exception {
    Path dir = Files.createTempDirectory("plumb-metadata-read");
    Path outDir = Files.createTempDirectory("plumb-metadata-read-out");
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

  /** Whether the Python front end can run here. */
  private static boolean pythonAvailable() {
    return PythonSidecarClient.locatePython() != null
        && PythonSidecarClient.locateScript(null) != null;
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
