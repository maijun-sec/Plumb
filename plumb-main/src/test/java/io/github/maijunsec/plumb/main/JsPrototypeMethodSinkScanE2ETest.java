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
 * A method assigned onto a prototype reports the sink inside it (JavaScript).
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> {@code Runner.prototype.run = function (cmd) { ... }} is how
 * JavaScript was written before ES6, and it is still how a lot of JavaScript is written. The side
 * car lowered the right-hand side of the assignment as a VALUE, the value branch said "a function
 * used as a value has no TAC lowering", and the body was gone -- so the sink inside the method was
 * never looked for, and the file that held it looked clean.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file that holds the method must report the finding
 * its own sink produced, at the sink's own line. And the guard has to stay quiet: a method whose
 * sink reads a literal carries a clean value into the sink and must report nothing.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL with an owner. It does not prove the emitted CALL reaches the taint
 * engine, and it does not prove the catalogue recognises the sink. Break any link of the chain --
 * the file is not discovered, the front end is not selected, the parameter is not a source, the
 * sink is not named -- and this test fails.
 */
@DisplayName("A method assigned onto a prototype reports the sink inside it (JavaScript)")
class JsPrototypeMethodSinkScanE2ETest {

  /** The command-injection sink the catalogue names. */
  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /** The line of the sink inside the method's body. */
  private static final int SINK_LINE = 4;

  /** A method assigned onto a prototype, whose parameter reaches a sink. */
  private static final String PROTOTYPE_TAINTED =
      """
      function Runner() {}

      Runner.prototype.run = function (cmd) {
          require("child_process").exec(cmd);
      };
      """;

  /** The same method, whose sink reads a literal: the value that reaches the sink is clean. */
  private static final String PROTOTYPE_LITERAL =
      """
      function Runner() {}

      Runner.prototype.run = function () {
          require("child_process").exec("ls");
      };
      """;

  /** The same body written as a method of the class body: the control that always worked. */
  private static final String CLASS_METHOD_TAINTED =
      """
      class Runner {
          run(cmd) {
              require("child_process").exec(cmd);
          }
      }
      """;

  @Test
  @DisplayName("a method assigned onto a prototype reports the sink inside it")
  void aMethodAssignedOntoAPrototypeReportsTheSinkInsideIt() throws Exception {
    assumeTrue(jsAvailable(), "the JavaScript front end needs a Node interpreter");
    String ndjson = scan("Vulnerable.js", PROTOTYPE_TAINTED);

    assertThat(ndjson)
        .as(
            "the body of the method is code: the parameter is the trust boundary, and the sink in"
                + " the body has to be named and reached")
        .contains(COMMAND_RULE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the sink inside the method")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the same method called with a clean value reports nothing")
  void theSameMethodCalledWithACleanValueReportsNothing() throws Exception {
    assumeTrue(jsAvailable(), "the JavaScript front end needs a Node interpreter");
    String ndjson = scan("Benign.js", PROTOTYPE_LITERAL);

    assertThat(ndjson)
        .as("a clean value that reaches the sink is not a finding")
        .doesNotContain(COMMAND_RULE);
  }

  @Test
  @DisplayName("the same body written as a class method still reports the sink")
  void theSameBodyWrittenAsAClassMethodStillReportsTheSink() throws Exception {
    assumeTrue(jsAvailable(), "the JavaScript front end needs a Node interpreter");
    String ndjson = scan("ClassMethod.js", CLASS_METHOD_TAINTED);

    assertThat(ndjson)
        .as(
            "the class body always worked, and it must keep working: the two shapes are the same"
                + " method, so they have to reach the same rule")
        .contains(COMMAND_RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-js-prototype-method-e2e");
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
   * The locations of the command-injection findings in an NDJSON scan output.
   *
   * <p>NDJSON is one JSON object per line, so a record that mentions the rule is a finding of that
   * kind. Its OWN {@code "line"} is the first one in the record -- the emitter writes it before the
   * trace, and the trace's nodes carry their own line numbers, so taking the first is what isolates
   * the finding's location from its steps.
   *
   * @param ndjson the scan output
   * @return the location of every finding that carries the command-injection rule
   */
  private static List<Integer> findingLines(String ndjson) {
    Pattern linePattern = Pattern.compile("\"line\":(\\d+)");
    List<Integer> lines = new ArrayList<>();
    for (String record : ndjson.split("\\R")) {
      if (!record.contains(COMMAND_RULE)) {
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
