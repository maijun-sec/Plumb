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
 * The allow-list a PHP membership test asks for.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>PHP asks a collection about a value with a FUNCTION: {@code in_array($value, ['ls', 'cat'],
 * true)}. The collection is an array the program wrote down, and the function answers whether the
 * value is one of the elements. When the program REJECTS the value the answer is "no", the value is
 * one of the program's own words, and the caller does not choose it.
 *
 * <pre>
 *   if (!in_array((string) $data, ['ls', 'cat', 'date'], true)) { return forbidden(); }
 *   $allowedBin = (string) $data;
 *   shell_exec('bash -c "grep -r ' . $allowedBin . ' /var/app/logs"');
 * </pre>
 *
 * <p>The value that reaches the command line is one of three words the program wrote down, and none
 * of them is a shell metacharacter, so the command the shell runs is the command the program named.
 *
 * <h2>Why the CAST does not hide the bound</h2>
 *
 * <p>The idiom casts before it tests: {@code in_array((string) $data, ...)}. The text of the value
 * is what the collection holds, and the value the sink receives is the text of the same value, so
 * the bound belongs to the value the cast was taken of -- and every copy of that value carries it
 * onwards.
 *
 * <h2>Why the controls matter</h2>
 *
 * <p>Each guarded program has an unguarded twin, so the source and the sink are known to work and
 * the check is the only difference. The third program asks the array about a DIFFERENT value, and
 * the fourth asks it about a collection the program computed -- in both cases the value that
 * reaches the sink is still the caller's, so the finding has to stay.
 */
@DisplayName("Taint: the allow-list a PHP membership test asks for")
class PhpInArrayMembershipTest {

  private static final String COMMAND_INJECTION = "dfa-taint-command-injection";

  /** The program that asks the array whether it holds the value. */
  private static final String PHP_GUARDED =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('cmd');
              $data = (string) $userInput;
              if (!in_array($data, ['ls', 'cat', 'date'], true)) {
                  return response()->json(['error' => 'forbidden'], 403);
              }
              $allowedBin = (string) $data;
              shell_exec('bash -c "grep -r ' . $allowedBin . ' /var/app/logs"');
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /** The same program without the check. */
  private static final String PHP_UNGUARDED =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('cmd');
              $data = (string) $userInput;
              $allowedBin = (string) $data;
              shell_exec('bash -c "grep -r ' . $allowedBin . ' /var/app/logs"');
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The check asks the array about ANOTHER value.
   *
   * <p>The control for the value: the array holds a word of the program's own, but the word is not
   * the one the command line receives.
   */
  private static final String PHP_GUARD_ON_OTHER_VALUE =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('cmd');
              $data = (string) $userInput;
              $scheme = (string) $request->input('scheme');
              if (!in_array($scheme, ['ls', 'cat', 'date'], true)) {
                  return response()->json(['error' => 'forbidden'], 403);
              }
              $allowedBin = (string) $data;
              shell_exec('bash -c "grep -r ' . $allowedBin . ' /var/app/logs"');
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The collection holds a value the program computed.
   *
   * <p>The control for the bound: the array is not made of the program's own words, so it says
   * nothing about the caller.
   */
  private static final String PHP_GUARD_OVER_COMPUTED_VALUES =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('cmd');
              $data = (string) $userInput;
              $allowed = [$data . '.bak', 'cat', 'date'];
              if (!in_array($data, $allowed, true)) {
                  return response()->json(['error' => 'forbidden'], 403);
              }
              $allowedBin = (string) $data;
              shell_exec('bash -c "grep -r ' . $allowedBin . ' /var/app/logs"');
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /** A value the array holds is one of the program's own words. */
  @Test
  @DisplayName("a membership test suppresses the command finding in PHP")
  void aMembershipTestSuppressesTheCommandFindingInPhp(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARDED);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the value is one of the program's own words").isEmpty();
  }

  /** The same proof, without the check: the command line names what the caller said. */
  @Test
  @DisplayName("the command finding is found in PHP when nothing asked the array")
  void theCommandFindingIsFoundInPhpWhenNothingAskedTheArray(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_UNGUARDED);

    List<Finding> findings = scan(file);

    assertThat(findings)
        .as("the source and the sink work; the check is the only difference")
        .isNotEmpty();
  }

  /**
   * A membership test about another value proves nothing.
   *
   * <p>The array held a word of the program's own, but not the word the command line receives.
   */
  @Test
  @DisplayName("a membership test about another value proves nothing")
  void aMembershipTestAboutAnotherValueProvesNothing(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARD_ON_OTHER_VALUE);

    List<Finding> findings = scan(file);

    assertThat(findings).as("only the tested value was the program's own word").isNotEmpty();
  }

  /**
   * A collection the program computed proves nothing.
   *
   * <p>The bound is the collection's elements, so a collection holding a value the caller chose
   * gives the engine nothing to bound the value with.
   */
  @Test
  @DisplayName("a collection the program computed proves nothing")
  void aCollectionTheProgramComputedProvesNothing(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARD_OVER_COMPUTED_VALUES);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the array holds a value the caller chose").isNotEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param file the file the source came from
   * @return the findings the command-injection rule reported
   */
  private static List<Finding> scan(Path file) {
    String source;
    try {
      source = Files.readString(file);
    } catch (IOException ex) {
      throw new java.io.UncheckedIOException(ex);
    }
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
      if (COMMAND_INJECTION.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /**
   * Whether the PHP front end can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the package the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   *
   * @return true when the front end can run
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
