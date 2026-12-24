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

import io.github.maijunsec.plumb.dfa.checkers.taint.OpenRedirectChecker;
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
 * The host allow-list, in PHP.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>A program that checks the HOST of a URL against a list of literal host names has said
 * something exact: the request does not go where the caller said. The idiom is the corpus's safe
 * variant of the open redirect:
 *
 * <pre>
 *   $host = parse_url($data, PHP_URL_HOST) ?: '';
 *   if (!in_array($scheme, ['http', 'https'], true)
 *           || preg_match('/[\x00-\x20\\]/', (string) $data)
 *           || !preg_match('#^(api\.corp\.lan|cdn\.shopcdn\.io)$#', $host)) {
 *       return response()-&gt;json(['error' =&gt; 'forbidden host'], 403);
 *   }
 *   return redirect($data);
 * </pre>
 *
 * <p>The engine already knew how to read an anchored alternation of plain literals as "the value is
 * one of the program's own words". What it did not know is that the value the allow-list named is
 * the HOST of the URL the sink consumes -- and the check and the sink are about two different
 * variables, so the proof has to travel with the SOURCE they both come from.
 *
 * <h2>Why PHP needs its own reading of the URL PARSER</h2>
 *
 * <p>The other two script languages hand the parser a URL and get an OBJECT back, and the host is
 * an attribute of that object. PHP's own parser hands the COMPONENT back directly: the component
 * the program asked for is the LAST argument, and the host is what the call returns.
 *
 * <p>And PHP has no separate class for its standard library: every one of its library calls arrives
 * as a call the front end could not model, so the read of the host has to happen on that path too.
 * A read that only happens on the modelled-call path reads nothing at all in PHP.
 *
 * <h2>Why the controls matter</h2>
 *
 * <p>Each guarded program has an unguarded twin, so the source and the sink are known to work and
 * the guard is the only difference. The third program checks something that is NOT the host -- the
 * scheme -- and it must keep its finding: a bound about the scheme says nothing about where the
 * request goes.
 */
@DisplayName("Taint: the host allow-list in PHP")
class PhpHostAllowlistDestinationTest {

  private static final String REDIRECT_RULE = "dfa-taint-open-redirect";

  /**
   * The allow-list of hosts.
   *
   * <p>Written as an ordinary string and substituted into the program text, because the program
   * text is itself a string and the backslashes would have to be counted twice.
   */
  private static final String HOST_ALLOWLIST = "#^(api\\.corp\\.lan|cdn\\.shopcdn\\.io)$#";

  /**
   * The program that checks the host before it redirects.
   *
   * <p>The shape is the corpus's own: the host is read out of the parsed URL with PHP's own parser,
   * and the check is the last operand of an {@code or} chain.
   */
  private static final String PHP_GUARDED =
      ("""
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('url');
              $data = (string) $userInput;
              $host = parse_url($data, PHP_URL_HOST) ?: '';
              if (!preg_match("@HOSTS@", $host)) {
                  return response()->json(['error' => 'forbidden host'], 403);
              }
              $targetUrl = $data;
              return redirect($targetUrl);
          }
      }
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST);

  /** The same program without the host check. */
  private static final String PHP_UNGUARDED =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('url');
              $data = (string) $userInput;
              $host = parse_url($data, PHP_URL_HOST) ?: '';
              $targetUrl = $data;
              return redirect($targetUrl);
          }
      }
      """;

  /**
   * The same program with the allow-list on the SCHEME.
   *
   * <p>The control for the host: the guard established that some value is one of the program's own
   * words, but the host -- the thing that says where the request goes -- was never checked.
   */
  private static final String PHP_GUARD_ON_OTHER_VALUE =
      ("""
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('url');
              $data = (string) $userInput;
              $scheme = parse_url($data, PHP_URL_SCHEME) ?: '';
              if (!preg_match("@HOSTS@", $scheme)) {
                  return response()->json(['error' => 'forbidden host'], 403);
              }
              $targetUrl = $data;
              return redirect($targetUrl);
          }
      }
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST);

  /**
   * The corpus's own shape: the host check is the last operand of an {@code or} chain, so the
   * branch tests a variable that several assignments wrote to.
   */
  private static final String PHP_GUARDED_IN_A_CHAIN =
      ("""
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('url');
              $data = (string) $userInput;
              $scheme = strtolower((string) parse_url($data, PHP_URL_SCHEME));
              $host = parse_url($data, PHP_URL_HOST) ?: '';
              if (!in_array($scheme, ['http', 'https'], true) || preg_match('/[\\x00-\\x20\\\\]/', (string) $data) || !preg_match("@HOSTS@", $host)) {
                  return response()->json(['error' => 'forbidden host'], 403);
              }
              $targetUrl = $data;
              return redirect($targetUrl);
          }
      }
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST);

  /** A host the program checked against an allow-list is not a destination the caller chose. */
  @Test
  @DisplayName("a host allow-list suppresses the redirect finding in PHP")
  void aHostAllowlistSuppressesTheRedirectFindingInPhp(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARDED);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the allow-list says where the browser may go").isEmpty();
  }

  /** The same proof, without the allow-list: the browser is sent where the caller said. */
  @Test
  @DisplayName("the redirect is found in PHP when nothing checked the host")
  void theRedirectIsFoundInPhpWhenNothingCheckedTheHost(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_UNGUARDED);

    List<Finding> findings = scan(file);

    assertThat(findings)
        .as("the source and the sink work; the guard is the only difference")
        .isNotEmpty();
  }

  /**
   * An allow-list on the scheme says nothing about the host.
   *
   * <p>The control for the host: the guard established that some value is one of the program's own
   * words, but the host -- the thing that says where the request goes -- was never checked.
   */
  @Test
  @DisplayName("an allow-list on the scheme does not suppress the redirect finding in PHP")
  void anAllowlistOnTheSchemeDoesNotSuppressTheRedirectFindingInPhp(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARD_ON_OTHER_VALUE);

    List<Finding> findings = scan(file);

    assertThat(findings).as("only the host says where the browser goes").isNotEmpty();
  }

  /**
   * The host check inside an {@code or} chain.
   *
   * <p>The corpus's own shape, and the hard one: the branch tests a variable that several
   * assignments wrote to, so the proof needs the value of that variable at the branch.
   */
  @Test
  @DisplayName(
      "a host allow-list suppresses the redirect finding in PHP when the check is one operand of a"
          + " chain")
  void aHostAllowlistSuppressesTheRedirectFindingInPhpWhenTheCheckIsOneOperandOfAChain(
      @TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARDED_IN_A_CHAIN);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the allow-list says where the browser may go").isEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param file the file the source came from
   * @return the findings the open-redirect rule reported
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
    DfaChecker checker = new OpenRedirectChecker();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (REDIRECT_RULE.equals(finding.ruleId())) {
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
