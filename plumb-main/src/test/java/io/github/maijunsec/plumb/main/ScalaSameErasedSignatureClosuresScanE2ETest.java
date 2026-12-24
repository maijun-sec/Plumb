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
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Two files that each declare a closure of the same ERASED signature are two functions, and both
 * are analysed.
 *
 * <p><b>Why this shape is its own case.</b> A closure has no name a reader can use: the compiler
 * lifts a lambda into a synthetic class named after the local value it is bound to, and the method
 * that carries the body is named {@code $anonfun}. Both names repeat, so two closures whose erased
 * signature is the same were ONE function to the engine. The merged program keeps one function per
 * key, so one of the two was dropped -- its body was never analysed, the sink inside it was never
 * named, and the file that held it looked clean.
 *
 * <p><b>What a report has to say about that.</b> The file that lost the closure must still report
 * the finding its own sink produced. A missing finding and clean code look the same, so the test
 * counts the findings per file rather than counting them altogether.
 */
@DisplayName(
    "Two files that declare a closure of the same erased signature are two functions (Scala)")
class ScalaSameErasedSignatureClosuresScanE2ETest {

  /** The command-injection CWE the catalogue reports. */
  private static final String COMMAND_CWE = "CWE-78";

  /** The file field of an NDJSON finding. */
  private static final Pattern FILE_FIELD = Pattern.compile("\"file\"\\s*:\\s*\"([^\"]*)\"");

  /** A closure of the type {@code String => Unit} whose body reaches the command sink. */
  private static final String CLOSURE =
      """
      package probe

      object Probe%s {
        def run(cmd: String): Unit = {
          val action: String => Unit = value => Runtime.getRuntime().exec(value)
          action(cmd)
        }
      }
      """;

  /** A closure of the same type that reaches no sink. */
  private static final String CLOSURE_WITHOUT_SINK =
      """
      package probe

      object Probe%s {
        def run(cmd: String): Unit = {
          val action: String => Unit = value => {
            val total = 1 + 2
            if (total < 0) {
              print("never")
            }
          }
          action(cmd)
        }
      }
      """;

  @Test
  @DisplayName("two files that declare a closure of the same type both report their own finding")
  void twoFilesThatDeclareAClosureOfTheSameTypeBothReportTheirOwnFinding() throws Exception {
    Map<String, Integer> perFile =
        commandFindingsByFile(scan(Map.of("a.scala", closure("A"), "b.scala", closure("B"))));

    assertThat(perFile)
        .as(
            "the two closures are two functions, so both bodies are analysed and both files name"
                + " their own finding")
        .containsEntry("a.scala", 1)
        .containsEntry("b.scala", 1);
  }

  @Test
  @DisplayName("the file whose closure lost the merge keeps its own finding")
  void theFileWhoseClosureLostTheMergeKeepsItsOwnFinding() throws Exception {
    Map<String, Integer> perFile =
        commandFindingsByFile(
            scan(Map.of("a.scala", closure("A"), "b.scala", closureWithoutSink("B"))));

    assertThat(perFile)
        .as(
            "the collider declares a closure of the same type and reaches no sink, so the file"
                + " that carries the finding is the one that reports it")
        .containsEntry("a.scala", 1)
        .doesNotContainKey("b.scala");
  }

  /**
   * A closure of the given type in an object of the given name.
   *
   * @param name the object's name
   * @return the file's text
   */
  private static String closure(String name) {
    return String.format(CLOSURE, name);
  }

  /**
   * A closure of the given type that reaches no sink, in an object of the given name.
   *
   * @param name the object's name
   * @return the file's text
   */
  private static String closureWithoutSink(String name) {
    return String.format(CLOSURE_WITHOUT_SINK, name);
  }

  /**
   * Runs a scan over a directory of Scala files, with every check family off except the taint one.
   *
   * @param files the files to write, by name
   * @return the NDJSON the scan produced
   */
  private static String scan(Map<String, String> files) throws Exception {
    Path dir = Files.createTempDirectory("plumb-scala-same-erased-closure");
    Path outDir = Files.createTempDirectory("plumb-scala-same-erased-closure-out");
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
