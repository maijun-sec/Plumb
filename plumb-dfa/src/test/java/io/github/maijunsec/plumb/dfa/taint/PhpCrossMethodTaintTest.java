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
 * A tainted value has to cross a PHP method boundary.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The engine learns what a callee does with its parameters from the callee's SUMMARY, and a
 * summary is published when the callee has been analysed. The analysis order comes from the call
 * graph's reverse post-order, and a node only takes part in that order when the engine can resolve
 * the node id back to a function.
 *
 * <p>A PHP callee's node id was a bare signature, because the builder decided "is this id already a
 * merged key?" by looking for {@code "::"} in it -- and PHP writes a member of a class as {@code
 * Ns\Class::member}. So every PHP callee was skipped by the order and swept in afterwards, at the
 * end of the program. The caller was analysed first, read a summary that did not exist yet, and the
 * taint stopped at the call boundary.
 *
 * <h2>Why the program below is the right shape</h2>
 *
 * <p>The helper does nothing dangerous: it returns its parameter. The sink is in the CALLER, and
 * the value it runs comes out of the helper. Nothing but the summary can carry the taint across, so
 * the finding is there only when the callee was analysed first.
 *
 * <p>The control is the same program with a literal argument. The helper's parameter is then filled
 * with a literal at every call site, so it is clean, and there is nothing to carry.
 *
 * <p>The scan runs on the SEQUENTIAL sweep. The parallel worklist depends on the same call graph,
 * but it depends on it as a SCHEDULE: a caller that waits for its callee is guaranteed to read the
 * callee's summary, and a caller that does not wait reads it only if the callee happened to finish
 * first. That is a race, and a race cannot be a witness. The sequential sweep is deterministic: the
 * call graph decides which functions take part in the analysis order, and the ones it cannot
 * resolve are swept in at the end, in source order.
 */
@DisplayName("A tainted value crosses a PHP method boundary")
class PhpCrossMethodTaintTest {

  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /**
   * The caller runs a command whose text came out of the helper.
   *
   * <p>The helper is declared in the same file, so the PHP front end emits a CALL for it -- a call
   * the global call graph has to resolve. The helper is declared AFTER the caller on purpose: the
   * order the source is written in is the order the sequential sweep uses, so a caller that comes
   * first is a caller that is analysed before its callee.
   */
  private static final String PHP_TAINTED =
      """
      <?php
      namespace App\\Http;

      class Caller
      {
          public function handle(string $in): void
          {
              $v = Helper::pass($in);
              system($v);
          }
      }

      class Helper
      {
          public function pass(string $value): string
          {
              return $value;
          }
      }
      """;

  /** The same program, with a literal in place of the tainted value. */
  private static final String PHP_LITERAL =
      """
      <?php
      namespace App\\Http;

      class Caller
      {
          public function handle(): void
          {
              $v = Helper::pass('ls');
              system($v);
          }
      }

      class Helper
      {
          public function pass(string $value): string
          {
              return $value;
          }
      }
      """;

  @Test
  @DisplayName("a value that came out of another method is still tainted at the sink")
  void aValueThatCameOutOfAnotherMethodIsStillTaintedAtTheSink(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_TAINTED);

    List<Finding> findings = scan(PHP_TAINTED, file);

    assertThat(findings)
        .as(
            "the helper returns the caller's value, and the caller runs it: the taint has to"
                + " cross the call boundary")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a literal that came out of another method is not tainted")
  void aLiteralThatCameOutOfAnotherMethodIsNotTainted(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_LITERAL);

    List<Finding> findings = scan(PHP_LITERAL, file);

    assertThat(findings)
        .as("the helper's parameter is filled with a literal at every call site, so it is clean")
        .isEmpty();
  }

  /** Run the source through the front end, then through the engine. */
  private static List<Finding> scan(String source, Path file) {
    TacFrontend frontend = new PhpTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    EngineConfig config = ConfigLoader.loadFromClasspath();
    DfaChecker checker = new CommandInjectionChecker();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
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
