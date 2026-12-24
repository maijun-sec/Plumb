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
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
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
 * The LDAP breakout context, on the entry the PYTHON front end reaches.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The LDAP family asks whether the attack can still be WRITTEN DOWN, not whether the value was
 * validated. A character class that excludes every character the LDAP syntax needs therefore
 * removes the finding -- but only if the engine knows the characters, and it knows them per ENTRY,
 * because the entries of one family do not all receive the value in the same context.
 *
 * <p>The Python client object is a local variable, so the catalogue cannot know its owner: the
 * method name alone is what the engine's callee key carries. That entry is the one this test pins.
 *
 * <h2>Why the shape is a character class and not an alternation</h2>
 *
 * <p>An anchored alternation of plain literals names the WHOLE values, so the tainted part is one
 * of the program's own words and the finding goes away whatever the sink is -- that is the case
 * {@code PyRegexGuardTest} already pins. A character class says something weaker: the value may
 * hold any of these characters. That is a character bound, and the family's own question has to be
 * asked about it -- which is what the breakout context is for.
 *
 * <h2>Why the third program keeps its finding</h2>
 *
 * <p>The control is a character class that admits the LDAP wildcard. A value that may hold the
 * wildcard can widen the filter it sits in, so the bound does not close the attack and the finding
 * stays.
 */
@DisplayName("Taint: the LDAP breakout context on the Python entry")
class PythonLdapBreakoutContextTest {

  private static final String LDAP_RULE = "dfa-taint-ldap-injection";

  /** The allowlist, as a character class, and the filter the value reaches. */
  private static final String PY_CHARACTER_CLASS =
      """
      import re
      import ldap
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^[a-zA-Z0-9 _.#%\\-]+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          conn = ldap.initialize('ldap://directory:1389')
          conn.search('dc=example,dc=com', '(uid=' + str(processed) + ')', ldap.SCOPE_SUBTREE)
          return JsonResponse({"saved": True})
      """;

  /** The same program without the check. */
  private static final String PY_UNGUARDED =
      """
      import re
      import ldap
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          processed = data
          conn = ldap.initialize('ldap://directory:1389')
          conn.search('dc=example,dc=com', '(uid=' + str(processed) + ')', ldap.SCOPE_SUBTREE)
          return JsonResponse({"saved": True})
      """;

  /**
   * The character class admits the LDAP wildcard.
   *
   * <p>The control for the bound: a value that may hold the wildcard can widen the filter it sits
   * in, so the bound does not close the attack.
   */
  private static final String PY_CLASS_WITH_THE_WILDCARD =
      """
      import re
      import ldap
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^[a-zA-Z0-9 _.#*%\\-]+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          conn = ldap.initialize('ldap://directory:1389')
          conn.search('dc=example,dc=com', '(uid=' + str(processed) + ')', ldap.SCOPE_SUBTREE)
          return JsonResponse({"saved": True})
      """;

  /** A value that carries none of the characters the LDAP syntax needs cannot attack there. */
  @Test
  @DisplayName("a character class that excludes the LDAP characters removes the finding")
  void aCharacterClassThatExcludesTheLdapCharactersRemovesTheFinding(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs its runtime");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_CHARACTER_CLASS);

    List<Finding> findings = scan(PY_CHARACTER_CLASS, file);

    assertThat(findings).as("the filter cannot be widened by the value").isEmpty();
  }

  /** The same proof, without the check: the filter carries what the caller sent. */
  @Test
  @DisplayName("the filter is reached when nothing checked the value")
  void theFilterIsReachedWhenNothingCheckedTheValue(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs its runtime");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_UNGUARDED);

    List<Finding> findings = scan(PY_UNGUARDED, file);

    assertThat(findings)
        .as("the source and the sink work; the check is the only difference")
        .isNotEmpty();
  }

  /**
   * A character class that admits the wildcard proves nothing.
   *
   * <p>The value may hold the character that widens the filter, so the bound does not close the
   * attack.
   */
  @Test
  @DisplayName("a character class that admits the wildcard keeps the finding")
  void aCharacterClassThatAdmitsTheWildcardKeepsTheFinding(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs its runtime");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_CLASS_WITH_THE_WILDCARD);

    List<Finding> findings = scan(PY_CLASS_WITH_THE_WILDCARD, file);

    assertThat(findings).as("the wildcard is what widens the filter").isNotEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param source the source text
   * @param file the file the source came from
   * @return the findings the LDAP rule reported
   */
  private static List<Finding> scan(String source, Path file) {
    TacFrontend frontend = new PythonTacFrontend();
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
      if (LDAP_RULE.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /**
   * Whether the Python front end can run here.
   *
   * @return true when the front end can run
   */
  private static boolean pythonAvailable() {
    return PythonRuntime.locate() != null;
  }
}
