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

import io.github.maijunsec.plumb.dfa.checkers.taint.PathTraversalChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.XPathInjectionChecker;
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
 * An allowlist guard neutralises the value it checked.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>Checking a value against an allowlist and returning when it does not match is the defence the
 * corpus's safe variants use, and it is the defence a reviewer would call correct:
 *
 * <pre>
 *   if (!preg_match('#^[a-zA-Z0-9 _.\#~\-]+$#', $data)) {
 *       return response()-&gt;json(['error' =&gt; 'invalid'], 400);
 *   }
 *   $content = file_get_contents('/var/app/data/' . $data);
 * </pre>
 *
 * <p>The value cannot leave the directory the program meant to open: it has no separator in it. The
 * rule reported the finding anyway, because the engine had no way to know what the pattern admits.
 *
 * <h2>Why the guard has to REJECT and LEAVE</h2>
 *
 * <p>The bound only holds on the path that reaches the sink, and the only path that reaches the
 * sink is the one the check passed -- because the other one returns. A check that logs and carries
 * on proves nothing: the value that reaches the sink may be the one the check rejected. That is the
 * difference the second control pins.
 *
 * <h2>Why the CHARACTERS are what matter</h2>
 *
 * <p>A path traversal needs a separator and an XPath injection needs to leave the string literal it
 * is embedded in. An allowlist that admits neither cannot express either attack. An allowlist that
 * admits the separator does not help at all, and the third control says so.
 */
@DisplayName("an allowlist guard neutralises the value it checked")
class PhpRegexGuardTest {

  private static final String PATH_TRAVERSAL = "dfa-taint-path-traversal";
  private static final String XPATH_INJECTION = "dfa-taint-xpath-injection";

  /**
   * The allowlist guard, and the path the value is opened at.
   *
   * <p>The case: the value carries no separator, so the path it names is a file beside the one the
   * program meant to open.
   */
  private static final String PHP_GUARDED_PATH =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x');
              $data = (string) $userInput;
              if (!preg_match('#^[a-zA-Z0-9 _.\\#~\\-]+$#', $data)) {
                  return response()->json(['error' => 'invalid'], 400);
              }
              $processed = $data;
              $content = file_get_contents('/var/app/data/' . $processed);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The same program without the guard.
   *
   * <p>The control for the case: without the check the value reaches the sink, so the source and
   * the sink are known to work and the guard is the only difference.
   */
  private static final String PHP_UNGUARDED_PATH =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x');
              $data = (string) $userInput;
              $processed = $data;
              $content = file_get_contents('/var/app/data/' . $processed);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * A guard that logs and carries on.
   *
   * <p>The control for the shape of the guard: the check does not stop the program, so the value
   * that reaches the sink may be the one the check rejected.
   */
  private static final String PHP_GUARD_THAT_CONTINUES =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x');
              $data = (string) $userInput;
              if (!preg_match('#^[a-zA-Z0-9 _.\\#~\\-]+$#', $data)) {
                  $data = 'fallback';
              }
              $processed = $data;
              $content = file_get_contents('/var/app/data/' . $processed);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * An allowlist that admits the separator.
   *
   * <p>The control for the bound: the characters the attack needs are still reachable, so the check
   * does not remove the attack.
   */
  private static final String PHP_GUARD_THAT_ADMITS_THE_SEPARATOR =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x');
              $data = (string) $userInput;
              if (!preg_match('#^[a-zA-Z0-9 /]+$#', $data)) {
                  return response()->json(['error' => 'invalid'], 400);
              }
              $processed = $data;
              $content = file_get_contents('/var/app/data/' . $processed);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The allowlist guard, and the XPath expression the value is embedded in.
   *
   * <p>The case for the other family: the value carries no quote, so it cannot leave the string
   * literal the expression puts it in.
   */
  private static final String PHP_GUARDED_XPATH =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x');
              $data = (string) $userInput;
              if (!preg_match('#^[a-zA-Z0-9 _.%~\\-]+$#', $data)) {
                  return response()->json(['error' => 'invalid'], 400);
              }
              $processed = $data;
              $doc = new \\DOMDocument();
              $doc->load('/var/app/data/users.xml');
              $xpath = new \\DOMXPath($doc);
              $nodes = $xpath->query("//user[@name='" . $processed . "']");
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The same program without the guard.
   *
   * <p>The control for the XPath case.
   */
  private static final String PHP_UNGUARDED_XPATH =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x');
              $data = (string) $userInput;
              $processed = $data;
              $doc = new \\DOMDocument();
              $doc->load('/var/app/data/users.xml');
              $xpath = new \\DOMXPath($doc);
              $nodes = $xpath->query("//user[@name='" . $processed . "']");
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The sink inside the branch the guard rejects.
   *
   * <p>The bound the guard establishes holds on the path the guard LET THROUGH. The path it
   * rejected is the one where the value is still whatever the client sent, so the sink there is
   * exactly the finding the guard was written to prevent -- and it has to keep it.
   */
  private static final String PHP_SINK_IN_THE_REJECTED_BRANCH =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x');
              $data = (string) $userInput;
              if (!preg_match('#^[a-zA-Z0-9 _.\\#~\\-]+$#', $data)) {
                  $content = file_get_contents('/var/app/data/' . $data);
                  return response()->json(['error' => 'invalid'], 400);
              }
              $processed = $data;
              $content = file_get_contents('/var/app/data/' . $processed);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  @Test
  @DisplayName("an allowlisted value does not open a path the client chose")
  void anAllowlistedValueDoesNotOpenAPathTheClientChose(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARDED_PATH);

    List<Finding> findings =
        scan(PHP_GUARDED_PATH, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the value carries no separator, so it cannot leave the directory")
        .isFalse();
  }

  @Test
  @DisplayName("the value opens a path when nothing checked it")
  void theValueOpensAPathWhenNothingCheckedIt(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_UNGUARDED_PATH);

    List<Finding> findings =
        scan(PHP_UNGUARDED_PATH, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the source and the sink work; the guard is the only difference")
        .isTrue();
  }

  @Test
  @DisplayName("a guard that carries on proves nothing")
  void aGuardThatCarriesOnProvesNothing(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARD_THAT_CONTINUES);

    List<Finding> findings =
        scan(PHP_GUARD_THAT_CONTINUES, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the check did not stop the program, so the value may be the rejected one")
        .isTrue();
  }

  @Test
  @DisplayName("an allowlist that admits the separator proves nothing")
  void anAllowlistThatAdmitsTheSeparatorProvesNothing(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARD_THAT_ADMITS_THE_SEPARATOR);

    List<Finding> findings =
        scan(PHP_GUARD_THAT_ADMITS_THE_SEPARATOR, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the separator is still reachable, so the traversal is still expressible")
        .isTrue();
  }

  @Test
  @DisplayName("an allowlisted value does not become part of an XPath expression")
  void anAllowlistedValueDoesNotBecomePartOfAnXPathExpression(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARDED_XPATH);

    List<Finding> findings =
        scan(PHP_GUARDED_XPATH, file, XPATH_INJECTION, new XPathInjectionChecker());

    assertThat(hasFinding(findings))
        .as("the value carries no quote, so it cannot leave the string literal")
        .isFalse();
  }

  @Test
  @DisplayName("the value becomes part of an XPath expression when nothing checked it")
  void theValueBecomesPartOfAnXPathExpressionWhenNothingCheckedIt(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_UNGUARDED_XPATH);

    List<Finding> findings =
        scan(PHP_UNGUARDED_XPATH, file, XPATH_INJECTION, new XPathInjectionChecker());

    assertThat(hasFinding(findings))
        .as("the source and the sink work; the guard is the only difference")
        .isTrue();
  }

  @Test
  @DisplayName("a sink in the branch the guard rejected keeps its finding")
  void aSinkInTheBranchTheGuardRejectedKeepsItsFinding(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_SINK_IN_THE_REJECTED_BRANCH);

    List<Finding> findings =
        scan(PHP_SINK_IN_THE_REJECTED_BRANCH, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the value is still the client's on the path the guard rejected")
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
