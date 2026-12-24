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

import io.github.maijunsec.plumb.dfa.checkers.taint.NullDerefFromReturnDfaChecker;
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
 * A PHP program can dereference a value that came back empty.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>Measured against BenchProctor's PHP suites, CWE-476 was at zero: not one finding in 1440
 * cases. The rule was not wrong -- it was never reached. It learned that a value may be null from a
 * CALL, and the PHP side car emits CALL only for a callee declared in the analysed code. Every
 * library call in a PHP program is a black box, so it arrives as UNINTERPRETED, and a language
 * whose third-party calls are all black boxes had no nullable value at all. The rule reported
 * nothing because it had nothing to report about.
 *
 * <h2>Why the three programs below are the right three</h2>
 *
 * <p>The corpus is built so that the vulnerable program and the safe one differ by a null guard and
 * nothing else, so a rule that cannot read the guard cannot tell them apart. The three programs
 * here are that pair plus the control that keeps the rule honest:
 *
 * <ul>
 *   <li>the first reads a row and dereferences it -- the row may be empty;
 *   <li>the second is the same program with a null check that returns early -- the check is what
 *       makes the dereference safe, and it is read off the branch's FALSE edge, because the code
 *       after the {@code if} is reached only when the value is NOT null;
 *   <li>the third is a fluent chain -- {@code DB::table(..)->where(..)->first()} -- where each call
 *       hands the previous one's result straight on. Those intermediates are temporaries, and a
 *       rule that reported them would flag every chain in every file and say nothing about the
 *       value the program actually holds.
 * </ul>
 */
@DisplayName("PHP can dereference a value that came back empty")
class PhpNullDerefTest {

  private static final String RULE = "dfa-taint-null-deref-from-return";

  /**
   * A controller that reads a row and reads a field out of it.
   *
   * <p>{@code first()} returns null when no row matches, and the program reads a field of the
   * result without asking.
   */
  private static final String PHP_UNGUARDED =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Support\\Facades\\DB;

      class ProbeController
      {
          public function __invoke()
          {
              $row = DB::table('users')->where('id', 7)->first();
              $name = $row->name;
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The same program, with the check that makes it safe.
   *
   * <p>The code after the {@code if} is reached only when the row is not null, so the dereference
   * there cannot be null.
   */
  private static final String PHP_GUARDED =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Support\\Facades\\DB;

      class ProbeController
      {
          public function __invoke()
          {
              $row = DB::table('users')->where('id', 7)->first();
              if ($row === null) { return response()->json(['error' => 'not found'], 404); }
              $name = $row->name;
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * A fluent chain whose result is never dereferenced.
   *
   * <p>The control. Every link of the chain hands its result to the next one as the receiver, and
   * the receiver of a black-box call is not necessarily dereferenced at all.
   */
  private static final String PHP_CHAIN =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Support\\Facades\\DB;

      class ProbeController
      {
          public function __invoke()
          {
              $rows = DB::table('users')->where('id', 7)->get();
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * A controller that reads a row and reads a field of it.
   *
   * <p>The database's row read says "there is no row" with FALSE, not with null. A program that
   * checks {@code $row === false} has checked for it; a program that checks {@code $row === null}
   * has not.
   */
  private static final String PHP_FALSE_SENTINEL =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Doctrine\\DBAL\\Connection;

      class ProbeController
      {
          public function __invoke(Connection $conn)
          {
              $row = $conn->fetchAssociative('SELECT name FROM users WHERE id = ?', [7]);
              $name = $row['name'];
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /** The same program, with the check against false. */
  private static final String PHP_FALSE_SENTINEL_GUARDED =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Doctrine\\DBAL\\Connection;

      class ProbeController
      {
          public function __invoke(Connection $conn)
          {
              $row = $conn->fetchAssociative('SELECT name FROM users WHERE id = ?', [7]);
              if ($row === false) { return response()->json(['error' => 'not found'], 404); }
              $name = $row['name'];
              return response()->json(['ok' => 1]);
          }
      }
      """;

  @Test
  @DisplayName("a row that may be empty is dereferenced")
  void aRowThatMayBeEmptyIsDereferenced(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_UNGUARDED);

    List<Finding> findings = scan(PHP_UNGUARDED, file);

    assertThat(hasFinding(findings))
        .as("the row may be empty, and the program reads a field of it")
        .isTrue();
  }

  @Test
  @DisplayName("a null check on the row silences the rule")
  void aNullCheckOnTheRowSilencesTheRule(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARDED);

    List<Finding> findings = scan(PHP_GUARDED, file);

    assertThat(hasFinding(findings))
        .as("the code after the check is reached only when the row is not null")
        .isFalse();
  }

  @Test
  @DisplayName("a fluent chain is not a dereference of a value the program holds")
  void aFluentChainIsNotADereferenceOfAValueTheProgramHolds(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_CHAIN);

    List<Finding> findings = scan(PHP_CHAIN, file);

    assertThat(hasFinding(findings))
        .as("the chain's intermediates are temporaries the program never holds")
        .isFalse();
  }

  @Test
  @DisplayName("a row that may be absent is dereferenced")
  void aRowThatMayBeAbsentIsDereferenced(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_FALSE_SENTINEL);

    List<Finding> findings = scan(PHP_FALSE_SENTINEL, file);

    assertThat(hasFinding(findings))
        .as("the row may be absent, and the program reads a field of it")
        .isTrue();
  }

  @Test
  @DisplayName("a check against false silences the rule")
  void aCheckAgainstFalseSilencesTheRule(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_FALSE_SENTINEL_GUARDED);

    List<Finding> findings = scan(PHP_FALSE_SENTINEL_GUARDED, file);

    assertThat(hasFinding(findings))
        .as("the row read says 'no row' with false, and the program checked for it")
        .isFalse();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param source the source text
   * @param file the file the source came from
   * @return the findings the engine reported
   */
  private static List<Finding> scan(String source, Path file) {
    TacFrontend frontend = new PhpTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    EngineConfig config = ConfigLoader.loadFromClasspath();
    DfaChecker checker = new NullDerefFromReturnDfaChecker();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (RULE.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /** Whether the rule reported anything. */
  private static boolean hasFinding(List<Finding> findings) {
    return !findings.isEmpty();
  }

  /**
   * Whether the PHP front end can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the package the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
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
