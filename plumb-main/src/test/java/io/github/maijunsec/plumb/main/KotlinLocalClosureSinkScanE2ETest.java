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
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A closure bound to a LOCAL variable reports the sink inside it (Kotlin).
 *
 * <p><b>WHY THIS SHAPE WAS SILENT.</b> A lambda's parameter usually carries no type of its own, and
 * for a lambda bound to a local variable there is nothing outside it that says what the parameter
 * is: the local's type is inferred FROM the lambda. The compiler cannot infer it either when the
 * body's only use of the parameter is an overloaded call -- it has no overload to pick. So the call
 * inside the body did not resolve, so it had no owner, and the catalogue's families are anchored to
 * a qualified name: the sink was never named, and the closure reported nothing at all.
 *
 * <p><b>WHAT THE REPORT HAS TO SAY NOW.</b> The file that holds the closure must report the finding
 * its own sink produced, at the sink's own line. And the guard has to stay quiet: a closure called
 * with a literal carries a clean value into the sink and must report nothing.
 *
 * <p><b>WHY THIS TEST IS A SCAN AND NOT A TRANSLATOR TEST.</b> A translator test proves the
 * translator emits a CALL with an owner. It does not prove the emitted CALL reaches the taint
 * engine, and it does not prove the catalogue recognises the sink. Break any link of the chain --
 * the file is not discovered, the front end is not selected, the parameter is not a source, the
 * sink is not named -- and this test fails.
 */
@DisplayName("A closure bound to a local variable reports the sink inside it (Kotlin)")
class KotlinLocalClosureSinkScanE2ETest {

  /** The command-injection sink the catalogue names. */
  private static final String COMMAND_CWE = "CWE-78";

  /** The line of the sink inside the closure's body. */
  private static final int SINK_LINE = 4;

  /** A closure whose parameter type is left to the compiler, called with a tainted argument. */
  private static final String CLOSURE_TAINTED =
      """
      package probe

      fun run(cmd: String) {
          val action = { value -> Runtime.getRuntime().exec(value) }
          action(cmd)
      }
      """;

  /** The same closure, called with a literal: the value that reaches the sink is clean. */
  private static final String CLOSURE_LITERAL =
      """
      package probe

      fun run() {
          val action = { value -> Runtime.getRuntime().exec(value) }
          action("ls")
      }
      """;

  /** The same closure with the parameter's type spelled out. */
  private static final String CLOSURE_TYPED =
      """
      package probe

      fun run(cmd: String) {
          val action = { value: String -> Runtime.getRuntime().exec(value) }
          action(cmd)
      }
      """;

  @Test
  @DisplayName("a closure whose parameter type the compiler infers reports the sink inside it")
  void aClosureWhoseParameterTypeTheCompilerInfersReportsTheSinkInsideIt() throws Exception {
    String ndjson = scan("Vulnerable.kt", CLOSURE_TAINTED);

    assertThat(ndjson)
        .as(
            "the sink inside the closure must be named and reached: the closure's parameter is"
                + " bound at the call site, where the tainted argument arrives")
        .contains(COMMAND_CWE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the sink inside the closure")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("the same closure called with a literal reports nothing")
  void theSameClosureCalledWithALiteralReportsNothing() throws Exception {
    String ndjson = scan("Benign.kt", CLOSURE_LITERAL);

    assertThat(ndjson)
        .as("a clean value that reaches the sink is not a finding")
        .doesNotContain(COMMAND_CWE);
  }

  @Test
  @DisplayName("the closure with the parameter's type spelled out still reports the sink")
  void theClosureWithTheParametersTypeSpelledOutStillReportsTheSink() throws Exception {
    String ndjson = scan("Vulnerable.kt", CLOSURE_TYPED);

    assertThat(ndjson)
        .as("the spelled-out type must keep working: the fix only adds the calls that had no owner")
        .contains(COMMAND_CWE);

    assertThat(findingLines(ndjson))
        .as("the finding must be located at the sink inside the closure")
        .containsExactly(SINK_LINE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checker disabled.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-kotlin-local-closure-e2e");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // The taint checker is the one under test. Everything else is off, so a
      // finding can only have come from the taint chain.
      cfg.runTaint = true;
      cfg.runStyle = false;
      cfg.runDivByZero = false;
      cfg.runResourceLeak = false;
      cfg.runNullDeref = false;
      cfg.runHardcodedCred = false;
      cfg.runIntOverflow = false;
      cfg.runArrayBounds = false;
      cfg.runWeakCrypto = false;
      cfg.runInsecureRandom = false;
      cfg.runPredictableSeed = false;
      cfg.runPredictableKey = false;
      cfg.runStaticApiKey = false;
      cfg.runInsecureComms = false;
      cfg.runCorsMisconfig = false;
      cfg.runInsecureCookie = false;
      cfg.runBadShift = false;
      cfg.runInfiniteLoop = false;
      cfg.runConstantCondition = false;
      cfg.runUncheckedReturn = false;
      cfg.runIncorrectReturn = false;
      cfg.runThreadRun = false;
      cfg.runStringEquality = false;
      cfg.runCatchGeneric = false;
      cfg.runObsoleteFunction = false;
      cfg.runSensitiveDataLeak = false;
      cfg.runFieldHardcodedPassword = false;
      cfg.runMissingAuthorization = false;
      cfg.runMissingInputValidation = false;
      cfg.runInformationExposure = false;
      cfg.runErrorMessageInfoLeak = false;
      cfg.runCommentInfoLeak = false;
      cfg.runTryCatchFinally = false;
      cfg.runOffByOne = false;
      cfg.runEqualsCalledOnNull = false;
      cfg.runCompareWithSelf = false;
      cfg.runXxe = false;
      cfg.runReturnFromFinally = false;
      cfg.runEmptyCatchHandler = false;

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
   * <p>NDJSON is one JSON object per line, so a record that mentions the CWE is a finding of that
   * class. Its OWN {@code "line"} is the first one in the record -- the emitter writes it before
   * the trace, and the trace's nodes carry their own line numbers, so taking the first is what
   * isolates the finding's location from its steps.
   *
   * @param ndjson the scan output
   * @return the location of every finding that carries the command-injection CWE
   */
  private static List<Integer> findingLines(String ndjson) {
    Pattern linePattern = Pattern.compile("\"line\":(\\d+)");
    List<Integer> lines = new ArrayList<>();
    for (String record : ndjson.split("\\R")) {
      if (!record.contains(COMMAND_CWE)) {
        continue;
      }
      Matcher matcher = linePattern.matcher(record);
      if (matcher.find()) {
        lines.add(Integer.parseInt(matcher.group(1)));
      }
    }
    return lines;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      var paths = walk.sorted(java.util.Comparator.reverseOrder()).toList();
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
