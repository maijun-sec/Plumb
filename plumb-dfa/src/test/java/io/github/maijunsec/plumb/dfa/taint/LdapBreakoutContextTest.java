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

import io.github.maijunsec.plumb.dfa.checkers.taint.LdapInjectionChecker;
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
 * An allow-list that keeps the LDAP syntax out of the value.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The LDAP family asks a different question from the trust-boundary family: it does not ask "was
 * the value validated", it asks "can the attack still be WRITTEN DOWN". A bound answers that
 * question only when the engine knows which characters the attack needs -- and the LDAP syntax has
 * its own:
 *
 * <ul>
 *   <li>{@code *} -- the wildcard. A filter that may hold it matches every entry.
 *   <li>{@code (} and {@code )} -- the brackets that open and close an expression.
 *   <li>{@code \} -- the escape, which writes the brackets in a form a bound does not exclude.
 * </ul>
 *
 * <p>So the program below, which admits none of them, cannot widen the filter:
 *
 * <pre>
 *   if (!preg_match('#^[a-zA-Z0-9 _.\#%\-]+$#', $data)) {
 *       return response()-&gt;json(['error' =&gt; 'invalid'], 400);
 *   }
 *   $entries = ldap_search($ldap, 'ou=people,dc=example,dc=com', '(uid=' . $processed . ')');
 * </pre>
 *
 * <h2>Why the third program matters</h2>
 *
 * <p>The first two pin that the finding goes away and that it is there to begin with. The third
 * pins that it goes away for the RIGHT reason: an allow-list that admits the wildcard leaves the
 * attack expressible, and the finding has to stay. Without it, a bound of any kind would look like
 * a fix.
 */
@DisplayName("Taint: an allow-list that keeps the LDAP syntax out of the value")
class LdapBreakoutContextTest {

  private static final String LDAP_INJECTION = "dfa-taint-ldap-injection";

  /** The program that keeps the LDAP syntax out of the value. */
  private static final String PHP_GUARDED =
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
              if (!preg_match('#^[a-zA-Z0-9 _.\\#%\\-]+$#', $data)) {
                  return response()->json(['error' => 'invalid'], 400);
              }
              $processed = $data;
              $ldap = ldap_connect(getenv('LDAP_URL') ?: 'ldap://directory:1389');
              $entries = ldap_search($ldap, 'ou=people,dc=example,dc=com', '(uid=' . $processed . ')');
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
              $userInput = $request->input('x');
              $data = (string) $userInput;
              $processed = $data;
              $ldap = ldap_connect(getenv('LDAP_URL') ?: 'ldap://directory:1389');
              $entries = ldap_search($ldap, 'ou=people,dc=example,dc=com', '(uid=' . $processed . ')');
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * An allow-list that admits the wildcard.
   *
   * <p>The control for the bound: the filter can still be widened, so the attack is still
   * expressible and the finding has to stay.
   */
  private static final String PHP_GUARD_THAT_ADMITS_THE_WILDCARD =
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
              if (!preg_match('#^[a-zA-Z0-9 *.\\#%\\-]+$#', $data)) {
                  return response()->json(['error' => 'invalid'], 400);
              }
              $processed = $data;
              $ldap = ldap_connect(getenv('LDAP_URL') ?: 'ldap://directory:1389');
              $entries = ldap_search($ldap, 'ou=people,dc=example,dc=com', '(uid=' . $processed . ')');
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /** A value that carries none of the LDAP syntax cannot widen the filter. */
  @Test
  @DisplayName("an allow-list that keeps the LDAP syntax out of the value suppresses the finding")
  void anAllowlistThatKeepsTheLdapSyntaxOutOfTheValueSuppressesTheFinding(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARDED);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the filter cannot be widened by the value").isEmpty();
  }

  /** The same proof, without the check: the filter is the caller's. */
  @Test
  @DisplayName("the LDAP injection is found when nothing kept the syntax out of the value")
  void theLdapInjectionIsFoundWhenNothingKeptTheSyntaxOutOfTheValue(@TempDir Path directory)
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
   * An allow-list that admits the wildcard proves nothing.
   *
   * <p>The filter can still be widened, so the attack is still expressible.
   */
  @Test
  @DisplayName("an allow-list that admits the wildcard proves nothing")
  void anAllowlistThatAdmitsTheWildcardProvesNothing(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_GUARD_THAT_ADMITS_THE_WILDCARD);

    List<Finding> findings = scan(file);

    assertThat(findings)
        .as("the wildcard still reaches the filter, so the filter can still be widened")
        .isNotEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param file the file the source came from
   * @return the findings the LDAP rule reported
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
    DfaChecker checker = new LdapInjectionChecker();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (LDAP_INJECTION.equals(finding.ruleId())) {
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
