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
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The end-to-end proof that a closure the program RETURNS reaches the ANALYSIS.
 *
 * <p><b>Why this shape is its own case.</b> A closure is lowered into a function of its own, and
 * the engine binds that function's parameters from the CALLS to it. A closure the program returns
 * is never called in the program: its parameters are bound nowhere, and the boundary of the
 * function it was written in is the only trust boundary there is.
 *
 * <p>Two things used to hide that shape. The first was the call that stands for the closure's
 * CREATION: it passed a placeholder for the closure's own parameters, and the engine read the
 * placeholder as a value it could prove clean -- so every call site of that parameter "passed
 * something clean", the parameter was not a source, and the sink inside the closure was never
 * reached. The second was the parameter's TYPE: a lambda's parameter usually carries no type of its
 * own, and without the type the call inside the closure does not resolve, so the sink is not even
 * NAMED.
 *
 * <p><b>Why this test is a scan and not a translator test.</b> A translator test proves the
 * translator emits a CALL. It does not prove the emitted CALL reaches the taint engine, and it does
 * not prove the catalogue recognises the sink. Break any link of the chain -- the file is not
 * discovered, the front end is not selected, the parameter is not a source, the sink is not named
 * -- and this test fails.
 *
 * <p><b>The controls.</b> The second test is the one that keeps the first honest: a closure that IS
 * called, with a value the program itself provides, must report nothing. A front end that made
 * every closure parameter a source would pass the first test and fail this one.
 */
class KotlinReturnedClosureScanE2ETest {

  /** The command-injection sink the catalogue names. */
  private static final String COMMAND_CWE = "CWE-78";

  /** The line of the sink inside the returned closure's body. */
  private static final int SINK_LINE = 3;

  /** A closure the program RETURNS; its parameter reaches the sink inside it. */
  private static final String RETURNED_CLOSURE =
      """
      class Vulnerable {
        fun makeHandler(): (String) -> Unit {
          return { cmd -> Runtime.getRuntime().exec(cmd) }
        }
      }
      """;

  /** The same closure, but CALLED with a value the program itself provides. */
  private static final String CLOSURE_CALLED_WITH_A_LITERAL =
      """
      class Benign {
        fun run() {
          val action = { cmd: String -> Runtime.getRuntime().exec(cmd) }
          action("ls")
        }
      }
      """;

  /** A returned closure whose body reaches NOTHING. */
  private static final String RETURNED_CLOSURE_REACHING_NOTHING =
      """
      class Benign {
        fun makeHandler(): (String) -> Unit {
          return { cmd -> cmd.length }
        }
      }
      """;

  /**
   * Runs a scan over one source file, with everything but the taint checker disabled.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-kotlin-returned-closure-e2e");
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

  @Test
  @DisplayName("a closure the program returns is reported at the sink inside it")
  void returnedClosureReachingTheSinkIsReported() throws Exception {
    String ndjson = scan("Vulnerable.kt", RETURNED_CLOSURE);

    assertThat(ndjson)
        .as("the returned closure's parameter is a source, so the sink inside it is reported")
        .contains(COMMAND_CWE);

    // The finding must be located at the sink INSIDE the closure's body. Without
    // this, a finding produced anywhere in the file would satisfy the assertion
    // above -- and the point of the test is that the closure's body is analysed.
    assertThat(findingLines(ndjson))
        .as("the finding must be located at the sink inside the returned closure")
        .containsExactly(SINK_LINE);
  }

  @Test
  @DisplayName("a closure called with a value the program provides is not reported")
  void closureCalledWithALiteralIsNotReported() throws Exception {
    String ndjson = scan("Benign.kt", CLOSURE_CALLED_WITH_A_LITERAL);

    assertThat(ndjson)
        .as("a closure whose every call site passes a value the program provides is not a source")
        .doesNotContain(COMMAND_CWE);
  }

  @Test
  @DisplayName("a returned closure that reaches no sink is not reported")
  void returnedClosureReachingNothingIsNotReported() throws Exception {
    String ndjson = scan("Benign.kt", RETURNED_CLOSURE_REACHING_NOTHING);

    assertThat(ndjson)
        .as("lowering the closure must not invent findings for a value that reaches no sink")
        .doesNotContain(COMMAND_CWE);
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
    java.util.regex.Pattern linePattern = java.util.regex.Pattern.compile("\"line\":(\\d+)");
    List<Integer> lines = new java.util.ArrayList<>();
    for (String record : ndjson.split("\\R")) {
      if (!record.contains(COMMAND_CWE)) {
        continue;
      }
      java.util.regex.Matcher matcher = linePattern.matcher(record);
      if (matcher.find()) {
        lines.add(Integer.parseInt(matcher.group(1)));
      }
    }
    return lines;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      List<Path> paths = walk.sorted(java.util.Comparator.reverseOrder()).toList();
      for (Path path : paths) {
        Files.deleteIfExists(path);
      }
    } catch (Exception ignore) {
      // Best effort.
    }
  }
}
