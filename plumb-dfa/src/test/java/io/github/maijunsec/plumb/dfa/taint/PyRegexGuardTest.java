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
import io.github.maijunsec.plumb.dfa.checkers.taint.SqlInjectionChecker;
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
 * The allowlist guard, in Python.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>Checking a value against an allowlist and leaving the program when it does not match is the
 * defence the corpus's safe variants use:
 *
 * <pre>
 *   if not re.fullmatch("^(asc|desc|name|created)$", str(data)):
 *       return JsonResponse({'error': 'forbidden'}, status=400)
 *   processed = data
 *   cursor.execute('SELECT * FROM users ORDER BY ' + str(processed))
 * </pre>
 *
 * <p>The rule reported the finding anyway, because the engine had no way to know what the pattern
 * admits. The shape of the guard is the same one PHP uses, and PHP's own guard was already read --
 * but Python's matcher is a CALL and not an UNINTERPRETED instruction, so the tracker never saw it.
 *
 * <h2>Why the PATTERN decides, and not the check</h2>
 *
 * <p>Three shapes are read, and they are read differently.
 *
 * <p>An anchored alternation of plain literals admits those literals and nothing else, so the value
 * that reached the sink is one of the PROGRAM'S OWN words: the caller does not choose it and there
 * is no payload in it. That is a fact about the value, so it removes the finding whatever the sink
 * is -- the first control says so for the SQL sink and the fifth for the LDAP one.
 *
 * <p>A character class admits any word, so the caller chooses the word. The characters are then all
 * the engine knows, and the family still has to be asked whether its attack survives them -- and
 * the third control says so: a character class over a statement is NOT a defence the engine can
 * prove.
 *
 * <p>A repeated alternation is the same: {@code ^(asc|desc)+$} admits "ascdesc", which is none of
 * the alternatives, so the value is not one of the program's own words -- and the fourth control
 * says so.
 *
 * <h2>Why the source is run through the front end</h2>
 *
 * <p>A test that writes the TAC by hand proves the tracker against the TAC the test wrote down. The
 * front end is what decides the TAC the engine sees, and it is what changed here: Python's matcher
 * arrives as a CALL, the value the guard tests is the TEXT of the value -- {@code str(x)} -- and
 * the guard's bound belongs to {@code x}. So the source is lowered by the real front end here, and
 * the TAC this test exercises is the TAC the product sees.
 *
 * <h2>Why the sinks are the ones the catalogue already knows</h2>
 *
 * <p>The two sinks here are the ones the catalogue names for Python today: a cursor whose type the
 * front end cannot resolve, and the search of an LDAP connection. The corpus's own helper module --
 * {@code app_runtime.db.execute} -- is a different shape, and whether the catalogue should name it
 * is the catalogue's own question, not this one's.
 *
 * <h2>Why it SKIPS</h2>
 *
 * <p>The Python front end is a side car and the side car needs a Python 3 runtime. A machine
 * without one is missing an environment, not carrying a broken product.
 */
@DisplayName("Taint: the allowlist guard in Python")
class PyRegexGuardTest {

  private static final String SQL_RULE = "dfa-taint-sql-injection";
  private static final String LDAP_RULE = "dfa-taint-ldap-injection";

  /**
   * The allowlist, and the statement the value runs.
   *
   * <p>The value is one of the program's own words, so the statement carries no payload.
   */
  private static final String PY_GUARDED_SQL =
      """
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^(asc|desc|name|created)$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          cursor = get_cursor()
          cursor.execute('SELECT * FROM users ORDER BY ' + str(processed))
          return JsonResponse({"saved": True})
      """;

  /**
   * The same program without the guard.
   *
   * <p>The control for the case: without the check the value reaches the sink, so the source and
   * the sink are known to work and the guard is the only difference.
   */
  private static final String PY_UNGUARDED_SQL =
      """
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          processed = data
          cursor = get_cursor()
          cursor.execute('SELECT * FROM users ORDER BY ' + str(processed))
          return JsonResponse({"saved": True})
      """;

  /**
   * A character class, and the statement the value runs.
   *
   * <p>The control for the bound: the characters the attack needs are still reachable, and the
   * caller still chooses the word.
   */
  private static final String PY_CHARACTER_CLASS_SQL =
      """
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^[a-zA-Z0-9_.#\\-]+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          cursor = get_cursor()
          cursor.execute('SELECT * FROM users ORDER BY ' + str(processed))
          return JsonResponse({"saved": True})
      """;

  /**
   * A repeated alternation, and the statement the value runs.
   *
   * <p>The control for the bound: the pattern admits "ascdesc", which is none of the alternatives,
   * so the value is not one of the program's own words and the engine cannot claim it is.
   */
  private static final String PY_REPEATED_ALTERNATION_SQL =
      """
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^(asc|desc)+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          cursor = get_cursor()
          cursor.execute('SELECT * FROM users ORDER BY ' + str(processed))
          return JsonResponse({"saved": True})
      """;

  /**
   * The allowlist, and the filter the value reaches.
   *
   * <p>The case for the other family: the value is one of the program's own words, so it carries no
   * filter syntax either.
   */
  private static final String PY_GUARDED_LDAP =
      """
      import re
      import ldap
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^(asc|desc|name|created)$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          conn = ldap.initialize('ldap://directory:1389')
          conn.search('dc=example,dc=com', '(uid=' + str(processed) + ')', ldap.SCOPE_SUBTREE)
          return JsonResponse({"saved": True})
      """;

  /**
   * The same program without the guard.
   *
   * <p>The control for the LDAP case.
   */
  private static final String PY_UNGUARDED_LDAP =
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

  @Test
  @DisplayName("an allowlisted value does not run a statement")
  void anAllowlistedValueDoesNotRunAStatement(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_GUARDED_SQL);

    List<Finding> findings = scan(PY_GUARDED_SQL, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings)
        .as("the value is one of the program's own words, so there is no payload in it")
        .isEmpty();
  }

  @Test
  @DisplayName("the value runs a statement when nothing checked it")
  void theValueRunsAStatementWhenNothingCheckedIt(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_UNGUARDED_SQL);

    List<Finding> findings = scan(PY_UNGUARDED_SQL, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings)
        .as("the source and the sink work; the guard is the only difference")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a character class over a statement is not a defence the engine can prove")
  void aCharacterClassOverAStatementIsNotADefenceTheEngineCanProve(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_CHARACTER_CLASS_SQL);

    List<Finding> findings =
        scan(PY_CHARACTER_CLASS_SQL, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings)
        .as("the caller still chooses the word, and the statement takes any word")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a repeated alternation admits a value the pattern does not name")
  void aRepeatedAlternationAdmitsAValueThePatternDoesNotName(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_REPEATED_ALTERNATION_SQL);

    List<Finding> findings =
        scan(PY_REPEATED_ALTERNATION_SQL, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings)
        .as("the pattern admits 'ascdesc', which is none of the alternatives")
        .isNotEmpty();
  }

  @Test
  @DisplayName("an allowlisted value does not become part of a filter")
  void anAllowlistedValueDoesNotBecomePartOfAFilter(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_GUARDED_LDAP);

    List<Finding> findings = scan(PY_GUARDED_LDAP, file, LDAP_RULE, new LdapInjectionChecker());

    assertThat(findings)
        .as("the value is one of the program's own words, so it carries no filter syntax")
        .isEmpty();
  }

  @Test
  @DisplayName("the value becomes part of a filter when nothing checked it")
  void theValueBecomesPartOfAFilterWhenNothingCheckedIt(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_UNGUARDED_LDAP);

    List<Finding> findings = scan(PY_UNGUARDED_LDAP, file, LDAP_RULE, new LdapInjectionChecker());

    assertThat(findings)
        .as("the source and the sink work; the guard is the only difference")
        .isNotEmpty();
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
    TacFrontend frontend = new PythonTacFrontend();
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

  /** Whether the Python front end can run here. */
  private static boolean pythonAvailable() {
    return PythonRuntime.locate() != null;
  }
}
