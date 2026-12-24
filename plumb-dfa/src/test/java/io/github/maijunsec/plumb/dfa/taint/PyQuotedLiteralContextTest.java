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
 * The tainted value's PLACE in the statement text.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>A tainted value that reaches a SQL sink is an injection only if it can change the STATEMENT.
 * Whether it can depends on where the value sits in the text, and the engine did not know:
 *
 * <pre>
 *   db.execute("SELECT * FROM users WHERE id = '" + str(processed) + "'")
 * </pre>
 *
 * <p>The value is inside a quoted literal. It can only change the statement by LEAVING that
 * literal, and leaving it needs the quote -- so an allowlist that excludes the quote removes the
 * attack, and a program that doubles the quote removes it as well. The engine asked the family
 * instead, and the family has no characters of its own: a SQL statement accepts an alphanumeric
 * payload, so a character bound proved nothing and the finding stayed.
 *
 * <p>The same value as the statement's own text is a different case:
 *
 * <pre>
 *   db.execute("SELECT * FROM users WHERE id = " + str(processed))
 * </pre>
 *
 * <p>There the value IS part of the statement, an alphanumeric payload is still a payload, and the
 * allowlist proves nothing. The controls below pin both.
 *
 * <h2>Why the source is run through the front end</h2>
 *
 * <p>Same reason as the guard test beside it: the front end decides the TAC the engine sees, and
 * the shape of the concatenation -- which side of the string the value is on, and whether the quote
 * was doubled -- is decided there.
 *
 * <h2>Why the shell is beside them</h2>
 *
 * <p>The place of the value decides the question only for a sink that receives QUOTED TEXT. A SQL
 * statement is quoted text: inside a string literal the characters are the string, and the quote is
 * the only way out. A shell command line is not: inside double quotes the shell still expands
 * {@code $(...)} and backticks, so the value there does not need the quote to attack, and a guard
 * that excludes the quote says nothing about it. The last control pins that boundary: the same
 * shape, in a command, is still reported.
 *
 * <h2>Why it SKIPS</h2>
 *
 * <p>The Python front end is a side car and the side car needs a Python 3 runtime. A machine
 * without one is missing an environment, not carrying a broken product.
 */
@DisplayName("Taint: the tainted value's place in the statement text")
class PyQuotedLiteralContextTest {

  private static final String SQL_RULE = "dfa-taint-sql-injection";

  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /**
   * The value is inside a quoted literal, and a guard keeps the quote out of it.
   *
   * <p>The literal the value sits in is ended by a quote, and the guard excludes the quote, so the
   * value cannot end it.
   */
  private static final String GUARDED_INSIDE_LITERAL =
      """
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^[a-zA-Z0-9_.#\\-]+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          cursor = get_cursor()
          cursor.execute("SELECT * FROM users WHERE id = '" + str(processed) + "'")
          return JsonResponse({"saved": True})
      """;

  /**
   * The same guard, and the same value, but the value is the statement's own text.
   *
   * <p>Nothing quotes it, so the statement takes any word the guard lets through.
   */
  private static final String GUARDED_AS_STATEMENT_TEXT =
      """
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^[a-zA-Z0-9_.#\\-]+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          cursor = get_cursor()
          cursor.execute("SELECT * FROM users WHERE id = " + str(processed))
          return JsonResponse({"saved": True})
      """;

  /**
   * A guard that lets the quote through, and the value inside a quoted literal.
   *
   * <p>The value can end the literal, so the guard is not a defence.
   */
  private static final String GUARD_ADMITTING_THE_QUOTE_INSIDE_LITERAL =
      """
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^[a-zA-Z0-9_.#\\-'\\"]+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          cursor = get_cursor()
          cursor.execute("SELECT * FROM users WHERE id = '" + str(processed) + "'")
          return JsonResponse({"saved": True})
      """;

  /**
   * The value is inside a quoted literal, and the program doubled the quote before putting it
   * there.
   *
   * <p>A doubled quote is an escaped quote: the value carries no quote that can end the literal.
   */
  private static final String DOUBLED_QUOTE_INSIDE_LITERAL =
      """
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          processed = data
          cursor = get_cursor()
          cursor.execute('SELECT * FROM users WHERE id = "' + str(processed).replace('"', '""') + '"')
          return JsonResponse({"saved": True})
      """;

  /**
   * The same value in the same literal, without the doubling.
   *
   * <p>The value carries a quote that can end the literal, so it changes the statement.
   */
  private static final String UNDOUBLED_QUOTE_INSIDE_LITERAL =
      """
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          processed = data
          cursor = get_cursor()
          cursor.execute('SELECT * FROM users WHERE id = "' + str(processed) + '"')
          return JsonResponse({"saved": True})
      """;

  /**
   * The value is inside a shell's double quotes, and the guard keeps the quote out of it.
   *
   * <p>The guard is what a shell needs, and it is not enough: the shell still expands {@code
   * $(...)} and backticks INSIDE double quotes, so the value does not need the quote to attack. The
   * quote is not what confines the value here, so the confinement the SQL family gets does not
   * apply.
   */
  private static final String GUARDED_INSIDE_SHELL_DOUBLE_QUOTES =
      """
      import os
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^[a-zA-Z0-9_$ ]+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          os.system('grep -r "' + str(processed) + '" /var/app/logs')
          return JsonResponse({"saved": True})
      """;

  @Test
  @DisplayName("a value that cannot end the literal it is in does not run the statement")
  void aValueThatCannotEndTheLiteralItIsInDoesNotRunTheStatement(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, GUARDED_INSIDE_LITERAL);

    List<Finding> findings =
        scan(GUARDED_INSIDE_LITERAL, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings)
        .as("the value is inside a literal and the guard keeps the quote out of it")
        .isEmpty();
  }

  @Test
  @DisplayName("the same value as the statement's own text runs the statement")
  void theSameValueAsTheStatementsOwnTextRunsTheStatement(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, GUARDED_AS_STATEMENT_TEXT);

    List<Finding> findings =
        scan(GUARDED_AS_STATEMENT_TEXT, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings)
        .as("nothing quotes the value, so the statement takes any word the guard lets through")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a guard that lets the quote through is not a defence inside a literal")
  void aGuardThatLetsTheQuoteThroughIsNotADefenceInsideALiteral(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, GUARD_ADMITTING_THE_QUOTE_INSIDE_LITERAL);

    List<Finding> findings =
        scan(GUARD_ADMITTING_THE_QUOTE_INSIDE_LITERAL, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings)
        .as("the value can end the literal, so the guard is not a defence")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a doubled quote cannot end the literal it is in")
  void aDoubledQuoteCannotEndTheLiteralItIsIn(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, DOUBLED_QUOTE_INSIDE_LITERAL);

    List<Finding> findings =
        scan(DOUBLED_QUOTE_INSIDE_LITERAL, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings)
        .as("the program doubled the quote, so the value cannot end the literal")
        .isEmpty();
  }

  @Test
  @DisplayName("a quote that was not doubled ends the literal")
  void aQuoteThatWasNotDoubledEndsTheLiteral(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, UNDOUBLED_QUOTE_INSIDE_LITERAL);

    List<Finding> findings =
        scan(UNDOUBLED_QUOTE_INSIDE_LITERAL, file, SQL_RULE, new SqlInjectionChecker());

    assertThat(findings).as("the value carries a quote that can end the literal").isNotEmpty();
  }

  @Test
  @DisplayName("a shell's double quotes do not confine the value they hold")
  void aShellsDoubleQuotesDoNotConfineTheValueTheyHold(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, GUARDED_INSIDE_SHELL_DOUBLE_QUOTES);

    List<Finding> findings =
        scan(GUARDED_INSIDE_SHELL_DOUBLE_QUOTES, file, COMMAND_RULE, new CommandInjectionChecker());

    assertThat(findings)
        .as("the shell expands $(...) inside double quotes, so the quote confines nothing")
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
