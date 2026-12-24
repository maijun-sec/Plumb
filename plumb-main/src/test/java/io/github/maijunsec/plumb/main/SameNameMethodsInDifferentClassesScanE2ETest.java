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
 * The end-to-end proof that two methods of the same name and the same parameters, in two different
 * classes, do NOT share one analysis.
 *
 * <p><b>Why this shape is its own case.</b> A JVM method's SIGNATURE does not name the class that
 * declares it -- the class is the ENCLOSING class, and the signature is {@code name(params):ret}.
 * So two classes that declare {@code run():void} have the same signature, and an engine that files
 * its per-function state under the signature files the two methods as ONE entry. The one that was
 * registered last wins, and the other method's facts become unreachable: the engine looked up the
 * function, found the WRONG one, and asked it for the caller's own variables -- so a field path
 * through them did not resolve, the taint stopped, and a finding that was there was GONE. The scan
 * does not say why: a missing finding and safe code look the same.
 *
 * <p><b>Why the finding needs the facts of its OWN method.</b> The shape is a value that reaches
 * the sink through a field of a field. Reading {@code outer.inner.cmd} needs to know what object
 * {@code outer} holds -- a fact about the method that allocated it and nobody else's. So the
 * finding is exactly the shape that a shared per-function state destroys, and exactly the shape
 * that a per-method state keeps.
 *
 * <p><b>The order matters, and the tests pin both orders.</b> The shared entry belonged to whoever
 * was registered last, so the finding is lost when the OTHER class comes later in the scan and kept
 * when it comes earlier. A fix that only made the order irrelevant would be enough; a fix that
 * separated the two methods is better, and the second test says so.
 *
 * <p><b>The controls.</b> The collider is a method of the same name and the same parameters that
 * does nothing: an engine that reported everything would report it too. And two classes that both
 * carry the finding must both report it: an engine that kept only one of them would pass the first
 * test and fail this one.
 */
class SameNameMethodsInDifferentClassesScanE2ETest {

  /** The command-injection CWE the catalogue reports. */
  private static final String COMMAND_CWE = "CWE-78";

  /** The file field of an NDJSON finding. */
  private static final Pattern FILE_FIELD = Pattern.compile("\"file\"\\s*:\\s*\"([^\"]*)\"");

  /**
   * A class whose method reaches the command sink through a field of a field.
   *
   * <p>The class name is a parameter, because the two classes of a test are the same shape in two
   * files, and the two files are the same shape in two classes.
   */
  private static final String JAVA_FINDING =
      """
      package probe;

      public class %s {
          static class Inner {
              String cmd;
          }

          static class Outer {
              Inner inner = new Inner();
          }

          public static void run() throws Exception {
              Outer outer = new Outer();
              outer.inner.cmd = System.getenv("CMD");
              Runtime.getRuntime().exec(outer.inner.cmd);
          }
      }
      """;

  /** A class whose method has the same name and the same parameters, and does nothing. */
  private static final String JAVA_COLLIDER =
      """
      package probe;

      public class %s {
          public static void run() throws Exception {
              int value = 1 + 2;
              if (value < 0) {
                  System.out.println("never");
              }
          }
      }
      """;

  @Test
  @DisplayName("Java: a finding keeps its own facts when another class declares the same method")
  void aFindingKeepsItsOwnFactsWhenAnotherClassDeclaresTheSameMethod() throws Exception {
    // The finding's class is registered FIRST and the collider LAST: the shared entry belonged to
    // the collider, so the finding was the one that lost its facts.
    Map<String, Integer> perFile =
        commandFindingsByFile(
            scan(
                Map.of(
                    "Alpha.java", String.format(JAVA_FINDING, "Alpha"),
                    "Beta.java", String.format(JAVA_COLLIDER, "Beta"))));

    assertThat(perFile)
        .as(
            "the finding's class holds its own object, so the field path through it resolves and"
                + " the value reaches the sink")
        .containsEntry("Alpha.java", 1);
  }

  @Test
  @DisplayName("Java: the finding keeps its facts whichever class is registered last")
  void aFindingKeepsItsFactsWhicheverClassIsRegisteredLast() throws Exception {
    // The other order: the collider is registered FIRST and the finding's class LAST.
    Map<String, Integer> perFile =
        commandFindingsByFile(
            scan(
                Map.of(
                    "Aaa.java", String.format(JAVA_COLLIDER, "Aaa"),
                    "Zeta.java", String.format(JAVA_FINDING, "Zeta"))));

    assertThat(perFile)
        .as("the order of the files cannot decide whether a finding is reported")
        .containsEntry("Zeta.java", 1);
  }

  @Test
  @DisplayName("Java: two classes with the same method name both report their own finding")
  void twoClassesWithTheSameMethodNameBothReportTheirOwnFinding() throws Exception {
    Map<String, Integer> perFile =
        commandFindingsByFile(
            scan(
                Map.of(
                    "Alpha.java", String.format(JAVA_FINDING, "Alpha"),
                    "Beta.java", String.format(JAVA_FINDING, "Beta"))));

    assertThat(perFile)
        .as("two classes that both carry the finding report it twice, once each")
        .containsEntry("Alpha.java", 1)
        .containsEntry("Beta.java", 1);
  }

  @Test
  @DisplayName("Java: the colliding method on its own is not reported")
  void theCollidingMethodOnItsOwnIsNotReported() throws Exception {
    Map<String, Integer> perFile =
        commandFindingsByFile(scan(Map.of("Beta.java", String.format(JAVA_COLLIDER, "Beta"))));

    assertThat(perFile)
        .as("a method that does nothing reaches no sink, so there is nothing to report")
        .doesNotContainKey("Beta.java");
  }

  /**
   * Runs a scan over a directory of Java files, with every check family off except the taint one.
   *
   * @param files the files to write, by name
   * @return the NDJSON the scan produced
   */
  private static String scan(Map<String, String> files) throws Exception {
    Path dir = Files.createTempDirectory("plumb-same-name-methods-e2e");
    Path outDir = Files.createTempDirectory("plumb-same-name-methods-e2e-out");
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

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
      for (Path path : paths) {
        try {
          Files.deleteIfExists(path);
        } catch (Exception ignore) {
          // Best effort.
        }
      }
    } catch (Exception ignore) {
      // Best effort.
    }
  }
}
