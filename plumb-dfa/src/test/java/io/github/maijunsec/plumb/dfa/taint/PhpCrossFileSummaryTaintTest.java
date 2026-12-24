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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.checkers.taint.CommandInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.php.PhpTacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A call the front end could not model still has a callee, and the callee's summary says what it
 * does.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The PHP front end lowers a file with the declarations of THAT file only. A call to a function
 * declared in another file therefore arrives as {@code UNINTERPRETED}: the engine is told "there is
 * a call here" and not "what it does". The conservative answer -- assume the callee hands its
 * arguments' taint on -- is a guess, and it is wrong in both directions.
 *
 * <p>It overstates the call for a callee that does NOT pass its argument on. The caller's value is
 * called tainted when the callee threw it away, and the sink downstream reports a vulnerability
 * that is not there.
 *
 * <p>It understates the call for a callee that produces a tainted value of its OWN. The caller's
 * argument says nothing about that result, so the taint never crosses the call and the sink in the
 * caller is blind to it.
 *
 * <p>The global store knows the whole project, and the callee's summary is the truth about the
 * call. The taint engine has to read it.
 *
 * <h2>Why the program below is the right shape</h2>
 *
 * <p>The helper lives in ANOTHER file, so the call arrives as UNINTERPRETED. The sink is in the
 * caller, and the value it runs is what came out of the helper. Nothing but the callee's summary
 * can carry that.
 *
 * <p>The caller is handed to the engine FIRST, on purpose: the summary is published when the callee
 * has been analysed, so a caller that is analysed before its callee reads a summary that does not
 * exist yet, and the taint stops at the call boundary.
 *
 * <p>The scan runs on the SEQUENTIAL sweep. The parallel worklist depends on the same call graph,
 * but it depends on it as a SCHEDULE: a caller that waits for its callee is guaranteed to read the
 * callee's summary, and a caller that does not wait reads it only if the callee happened to finish
 * first. That is a race, and a race cannot be a witness.
 */
@DisplayName("A call the front end could not model is decided by the callee's summary")
class PhpCrossFileSummaryTaintTest {

  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /** The helper: it returns what the request carried, from a source of its own. */
  private static final String HELPER_READS_THE_REQUEST =
      """
      <?php
      namespace App\\Support;

      class Helper
      {
          public function fetch(string $key): string
          {
              return $_GET[$key];
          }
      }
      """;

  /** The same helper, with the request replaced by a constant. */
  private static final String HELPER_RETURNS_A_CONSTANT =
      """
      <?php
      namespace App\\Support;

      class Helper
      {
          public function fetch(string $key): string
          {
              return 'ls';
          }
      }
      """;

  /** The helper: it hands its argument on. */
  private static final String HELPER_PASSES_THE_ARGUMENT_ON =
      """
      <?php
      namespace App\\Support;

      class Helper
      {
          public function pass(string $value): string
          {
              return $value;
          }
      }
      """;

  /** The helper: it throws its argument away. */
  private static final String HELPER_THROWS_THE_ARGUMENT_AWAY =
      """
      <?php
      namespace App\\Support;

      class Helper
      {
          public function pass(string $value): string
          {
              return 'ls';
          }
      }
      """;

  /** The caller: it runs what the helper returned, and it passes a constant. */
  private static final String CALLER_RUNS_THE_RESULT =
      """
      <?php
      namespace App\\Http;

      use App\\Support\\Helper;

      class Caller
      {
          public function handle(): void
          {
              $v = Helper::fetch('cmd');
              system($v);
          }
      }
      """;

  /** The caller: it runs what the helper returned, and it passes its own tainted value. */
  private static final String CALLER_RUNS_THE_RESULT_OF_A_TAINTED_ARGUMENT =
      """
      <?php
      namespace App\\Http;

      use App\\Support\\Helper;

      class Caller
      {
          public function handle(string $in): void
          {
              $v = Helper::pass($in);
              system($v);
          }
      }
      """;

  @Test
  @DisplayName("a tainted value the callee produced of its own reaches the caller's sink")
  void aTaintedValueTheCalleeProducedReachesTheCallersSink(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    List<Finding> findings = scan(directory, CALLER_RUNS_THE_RESULT, HELPER_READS_THE_REQUEST);

    assertThat(findings)
        .as(
            "the helper reads the request and hands it back, so the value the caller runs is the"
                + " request: only the callee's summary can carry that taint across the call")
        .isNotEmpty();
    assertThat(findings.get(0).dataflowHead())
        .as(
            "the taint has to come through the callee's summary: the caller's own argument is a"
                + " constant, so the black-box guess cannot have carried it")
        .contains("callee-ret");
  }

  @Test
  @DisplayName("a value the callee produced from a constant stays clean")
  void aValueTheCalleeProducedFromAConstantStaysClean(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    List<Finding> findings = scan(directory, CALLER_RUNS_THE_RESULT, HELPER_RETURNS_A_CONSTANT);

    assertThat(findings)
        .as("the helper returns a constant, so there is nothing untrusted to run")
        .isEmpty();
  }

  @Test
  @DisplayName("a value the callee threw away stays clean")
  void aValueTheCalleeThrewAwayStaysClean(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    List<Finding> findings =
        scan(
            directory,
            CALLER_RUNS_THE_RESULT_OF_A_TAINTED_ARGUMENT,
            HELPER_THROWS_THE_ARGUMENT_AWAY);

    assertThat(findings)
        .as(
            "the helper ignores its argument and returns a constant, so the command the caller"
                + " runs is a constant: the tainted argument never reaches it")
        .isEmpty();
  }

  @Test
  @DisplayName("a value the callee passed on is still tainted")
  void aValueTheCalleePassedOnIsStillTainted(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    List<Finding> findings =
        scan(
            directory, CALLER_RUNS_THE_RESULT_OF_A_TAINTED_ARGUMENT, HELPER_PASSES_THE_ARGUMENT_ON);

    assertThat(findings)
        .as("the helper hands the caller's value back, so the command the caller runs is untrusted")
        .isNotEmpty();
  }

  /**
   * Run two files through the front end, then through the engine.
   *
   * <p>The CALLER's program is handed to the engine first, so that a caller analysed before its
   * callee reads a summary that does not exist yet.
   */
  private static List<Finding> scan(Path directory, String callerSource, String helperSource)
      throws IOException {
    Path callerFile = directory.resolve("App.php");
    Path helperFile = directory.resolve("Helper.php");
    Files.writeString(callerFile, callerSource);
    Files.writeString(helperFile, helperSource);

    TacFrontend frontend = new PhpTacFrontend();
    List<TacProgram> programs = new ArrayList<>();
    for (Path file : List.of(callerFile, helperFile)) {
      TacFrontend.ParseResult result = frontend.parse(Files.readString(file), file, null);
      assertThat(result.problems()).as("the source must lower without a problem").isEmpty();
      TacProgram program = new TacProgram(file, file.getFileName().toString());
      for (TacFunction function : result.functions()) {
        program.addFunction(function);
      }
      programs.add(program);
    }

    EngineConfig config = ConfigLoader.loadFromClasspath();
    DfaChecker checker = new CommandInjectionChecker();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null).runWithGlobalStore(programs, 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (COMMAND_RULE.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /** Whether the PHP front end can run here. */
  private static boolean phpAvailable() {
    Path node = PhpSidecarClient.locateNode();
    Path script = PhpSidecarClient.locateScript(null);
    if (node == null || script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("php-parser"));
  }
}
