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

import io.github.maijunsec.plumb.dfa.checkers.taint.SsrfChecker;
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
 * The URL a PHP program puts into a Guzzle request.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>Guzzle builds the request first and sends it second, so the URL is not an argument of the call
 * that reaches the network:
 *
 * <pre>
 *   $outbound = new \GuzzleHttp\Psr7\Request('GET', (string) $userInput);
 *   $upstream = $http->send($outbound);
 * </pre>
 *
 * <p>The URL is in the REQUEST, and the request is built by a constructor whose second argument is
 * the URL. The client that sends it takes the request OBJECT, so there is no string argument there
 * to look at -- the catalogue entry has to name the constructor.
 *
 * <h2>Why the argument index is pinned</h2>
 *
 * <p>The constructor's FIRST argument is the HTTP method, so the URL is the second one. An entry
 * that named the first argument would report the method -- and the method is the program's own
 * word, so that entry would report nothing at all.
 *
 * <h2>Why the name is pinned</h2>
 *
 * <p>The source says {@code new \GuzzleHttp\Psr7\Request(...)} and the side car says {@code
 * GuzzleHttp\Psr7\Request.<init>/2}: a class with a namespace loses the marker that says "the root
 * namespace", while a class IN the root namespace keeps it ({@code \SoapClient.<init>/1}). An entry
 * written with the source's spelling would never match.
 *
 * <h2>Why the controls matter</h2>
 *
 * <p>The program that puts the caller's value somewhere else shows that the request's own URL is
 * what the finding is about. The curl program shows the rule is alive and that the difference
 * between the two programs is the sink, not the rule.
 */
@DisplayName("Taint: the URL a PHP program puts into a Guzzle request")
class PhpGuzzleSsrfTest {

  private static final String SSRF = "dfa-taint-ssrf";

  /** The caller chooses the URL and the program puts it into the request. */
  private static final String PHP_GUZZLE =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('url');
              $url = (string) $userInput;
              $outbound = new \\GuzzleHttp\\Psr7\\Request('GET', $url);
              $http = new \\GuzzleHttp\\Client(['timeout' => 5]);
              $upstream = $http->send($outbound);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /** The same program, with the request's URL the program's own word. */
  private static final String PHP_GUZZLE_PROGRAM_URL =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('url');
              $outbound = new \\GuzzleHttp\\Psr7\\Request('GET', 'http://example.com/fixed');
              $http = new \\GuzzleHttp\\Client(['timeout' => 5]);
              $upstream = $http->send($outbound);
              return response()->json(['ok' => 1, 'echo' => $userInput]);
          }
      }
      """;

  /** The same caller's value, reaching the network by another sink. */
  private static final String PHP_CURL =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('url');
              $url = (string) $userInput;
              $handle = \\curl_init($url);
              $http = new \\GuzzleHttp\\Client(['timeout' => 5]);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The caller chooses the URL, and the program checks its host against a list before it uses it.
   *
   * <p>Two things about this program make it interesting.
   *
   * <p>The guard is a CHAIN of tests, and the chain is read by a dataflow over the control-flow
   * graph -- so the branch tests a value that several assignments wrote to, and the analysis has to
   * work out what that value holds on the path that reaches the sink. A function with a LOOP in it
   * makes that analysis walk back over the same merge again and again; when the walk could not
   * settle it gave up and established nothing, and the check the program wrote was as if it were
   * not there.
   *
   * <p>The list the host is checked against is a list of LITERAL hosts. A value that matched it is
   * one of the program's own words, so the caller did not choose where the request goes.
   */
  private static final String PHP_ALLOWLISTED_HOST =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->header('Origin', '');
              $pending = explode(',', $userInput);
              $data = '';
              while (count($pending)) { $data = array_shift($pending); }
              $scheme = strtolower((string) parse_url($data, PHP_URL_SCHEME));
              $host = parse_url($data, PHP_URL_HOST) ?: '';
              if (!in_array($scheme, ['http', 'https'], true) || !preg_match('#^(api\\.corp\\.lan|cdn\\.shopcdn\\.io)$#', $host)) {
                  return response()->json(['error' => 'forbidden host'], 403);
              }
              $targetUrl = $data;
              $outbound = new \\GuzzleHttp\\Psr7\\Request('GET', (string)$targetUrl);
              $http = new \\GuzzleHttp\\Client(['timeout' => 5]);
              $upstream = $http->send($outbound);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The same program, with a check on the host that does NOT name the hosts.
   *
   * <p>This is the control: it says that the difference between the two programs is the LIST the
   * check names and not the loop, the chain or the rule. A pattern that admits any word says
   * nothing about where the request may go -- the caller still chooses the host.
   */
  private static final String PHP_ANY_HOST =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->header('Origin', '');
              $pending = explode(',', $userInput);
              $data = '';
              while (count($pending)) { $data = array_shift($pending); }
              $scheme = strtolower((string) parse_url($data, PHP_URL_SCHEME));
              $host = parse_url($data, PHP_URL_HOST) ?: '';
              if (!in_array($scheme, ['http', 'https'], true) || !preg_match('#^[a-z0-9.-]+$#', $host)) {
                  return response()->json(['error' => 'forbidden host'], 403);
              }
              $targetUrl = $data;
              $outbound = new \\GuzzleHttp\\Psr7\\Request('GET', (string)$targetUrl);
              $http = new \\GuzzleHttp\\Client(['timeout' => 5]);
              $upstream = $http->send($outbound);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  @Test
  @DisplayName("a caller's URL in a Guzzle request is a server-side request forgery")
  void aCallersUrlInAGuzzleRequestIsAServerSideRequestForgery(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUZZLE);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the request names the host the caller chose").isNotEmpty();
  }

  @Test
  @DisplayName("a request whose URL the program wrote is not")
  void aRequestWhoseUrlTheProgramWroteIsNot(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUZZLE_PROGRAM_URL);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the request names the host the program wrote").isEmpty();
  }

  @Test
  @DisplayName("the rule is alive: the same value through another sink is found")
  void theRuleIsAliveTheSameValueThroughAnotherSinkIsFound(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_CURL);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the sink is the difference, not the rule").isNotEmpty();
  }

  @Test
  @DisplayName("a request whose host the program checked against a list is not")
  void aRequestWhoseHostTheProgramCheckedAgainstAListIsNot(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_ALLOWLISTED_HOST);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the program said where the request may go").isEmpty();
  }

  @Test
  @DisplayName("the rule is alive: the same program without the check is found")
  void theRuleIsAliveTheSameProgramWithoutTheCheckIsFound(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_ANY_HOST);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the check is the difference, not the loop").isNotEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param file the file the source came from
   * @return the findings the server-side-request-forgery rule reported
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
    DfaChecker checker = new SsrfChecker();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (SSRF.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /**
   * Whether the PHP front end can run here.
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
