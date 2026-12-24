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

import io.github.maijunsec.plumb.dfa.checkers.taint.ArrayIndexChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.TrustBoundaryViolationChecker;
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
 * A value that was cast to a number does not carry a payload into a string sink.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>Measured against BenchProctor's PHP suites, the corpus carries a family of trust-boundary
 * cases: the program reads the request and writes what it read into a store the program later
 * trusts -- a session, a cache. The rule that names that boundary had no PHP section at all, so
 * every one of those cases was invisible.
 *
 * <pre>
 *   $data = (float) $userInput;
 *   $processed = (string) $data;
 *   session(['data' => (string) $processed]);
 * </pre>
 *
 * <p>The cast is what makes it safe. A number cannot carry a payload into a session: whatever the
 * client sent, what lands in the session is a number's text.
 *
 * <h2>Why the engine got it wrong</h2>
 *
 * <p>The kind of a tainted value -- string, number, handle -- used to be read off the DESTINATION
 * variable's type. A cast to a number says so, and the fact was numeric there. The next copy took
 * it into a variable with no type, which said "unknown", and "unknown" widened the fact back to
 * "might be anything". The copy after that cast the number back to a string, and a string fact
 * again: the payload came back riding on the number's text.
 *
 * <p>The fact is kept rather than dropped, because a number is still the attacker's number: a sink
 * that asks about numbers must still see it.
 */
@DisplayName("a value cast to a number carries no payload into a string sink")
class PhpNumericCastTest {

  private static final String TRUST_BOUNDARY = "dfa-taint-trust-boundary-violation";
  private static final String ARRAY_INDEX = "dfa-taint-unchecked-array-index";

  /**
   * A controller that writes what it read from the request into the session.
   *
   * <p>The control: the value reaches the session as it was read, so the session holds what the
   * client sent.
   */
  private static final String PHP_UNGUARDED =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->header('X-Custom-Header', '');
              $data = (string) $userInput;
              session(['data' => (string) $data]);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The same program, with the value cast to a number on the way.
   *
   * <p>What lands in the session is the text of a number, whatever the client sent.
   */
  private static final String PHP_NUMERIC_CAST =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->header('X-Custom-Header', '');
              $data = (float) $userInput;
              $processed = (string) $data;
              session(['data' => (string) $processed]);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The number cast, used as an array index.
   *
   * <p>The control for the other side of the pair: a number that was cast to one is still the
   * attacker's number, so a sink that asks about numbers must still see it. The value here is a
   * number and the sink wants a number, so the finding stands.
   */
  private static final String PHP_NUMERIC_INDEX =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->header('X-Custom-Header', '');
              $index = (int) $userInput;
              $items = ['a', 'b', 'c'];
              $value = $items[$index];
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * A store that holds a number AND the client's text.
   *
   * <p>The control for the join: the number is stored first, and the number carries no payload --
   * but the string that follows it does. The store's kind is the join of the two, so the string
   * must still be reported.
   */
  private static final String PHP_NUMBER_AND_STRING =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->header('X-Custom-Header', '');
              $number = (float) $userInput;
              session(['n' => (string) $number, 's' => (string) $userInput]);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  @Test
  @DisplayName("what the client sent reaches the session")
  void whatTheClientSentReachesTheSession(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_UNGUARDED);

    List<Finding> findings =
        scan(PHP_UNGUARDED, file, TRUST_BOUNDARY, new TrustBoundaryViolationChecker());

    assertThat(hasFinding(findings)).as("the session holds what the client sent").isTrue();
  }

  @Test
  @DisplayName("a value cast to a number does not reach the session")
  void aValueCastToANumberDoesNotReachTheSession(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_NUMERIC_CAST);

    List<Finding> findings =
        scan(PHP_NUMERIC_CAST, file, TRUST_BOUNDARY, new TrustBoundaryViolationChecker());

    assertThat(hasFinding(findings))
        .as("what lands in the session is the text of a number, not the client's text")
        .isFalse();
  }

  @Test
  @DisplayName("a value cast to a number is still the client's number")
  void aValueCastToANumberIsStillTheClientsNumber(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_NUMERIC_INDEX);

    List<Finding> findings = scan(PHP_NUMERIC_INDEX, file, ARRAY_INDEX, new ArrayIndexChecker());

    assertThat(hasFinding(findings))
        .as("the index is still chosen by the client, and the array is not proven in range")
        .isTrue();
  }

  @Test
  @DisplayName("a store that holds a number and the client's text still reports the text")
  void aStoreThatHoldsANumberAndTheClientsTextStillReportsTheText(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_NUMBER_AND_STRING);

    List<Finding> findings =
        scan(PHP_NUMBER_AND_STRING, file, TRUST_BOUNDARY, new TrustBoundaryViolationChecker());

    assertThat(hasFinding(findings))
        .as("the number carries no payload, but the text beside it does")
        .isTrue();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param source the source text
   * @param file the file the source came from
   * @param ruleId the rule the findings are filtered by
   * @param checker the checker that watches the rule
   * @return the findings the engine reported for that rule
   */
  private static List<Finding> scan(String source, Path file, String ruleId, DfaChecker checker) {
    TacFrontend frontend = new PhpTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (ruleId.equals(finding.ruleId())) {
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
