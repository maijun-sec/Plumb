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

import io.github.maijunsec.plumb.dfa.checkers.taint.XssInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A template that escapes what it renders cannot carry a tag into the page.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>Jinja2 escapes every value it renders: {@code {{ value }}} writes the value's text, with the
 * markup characters turned into entities. A value that reaches such a template is therefore not
 * markup, however tainted it is -- and a finding that says the client's text reached the page is
 * not there.
 *
 * <p>The template is also the only thing that can answer the question. The same value is safe in
 * one template and dangerous in another: {@code {{ value|safe }}} turns the escaping off, and then
 * the very same value carries the tag.
 *
 * <h2>Why the control matters</h2>
 *
 * <p>The fix must not be "a template is not a sink". The template that turns the escaping off is a
 * sink, and the finding on it must stay. What decides is the template, not the call.
 */
@DisplayName("a template that escapes everything cannot carry a tag")
class TemplateEscapingTest {

  /** The rule that asks whether the client's text reached the page. */
  private static final String XSS_RULE = "dfa-taint-xss-injection";

  /** A template whose value is rendered escaped. */
  private static final String PY_ESCAPED =
      """
      from flask import Flask, request, render_template_string

      app = Flask(__name__)

      @app.route("/x")
      def x():
          data = request.args.get("payload", "")
          return render_template_string('<div>{{ value }}</div>', value=str(data))
      """;

  /** The same shape, with the escaping turned off. */
  private static final String PY_UNESCAPED =
      """
      from flask import Flask, request, render_template_string

      app = Flask(__name__)

      @app.route("/x")
      def x():
          data = request.args.get("payload", "")
          return render_template_string('<div>{{ value|safe }}</div>', value=str(data))
      """;

  /** A page that is not a template: the value reaches it as it is. */
  private static final String PY_PLAIN_PAGE =
      """
      from django.http import HttpResponse


      def handler():
          data = socket.recv(1024)
          return HttpResponse("<div>" + data + "</div>")
      """;

  @Test
  @DisplayName("a template that renders everything escaped is decided")
  void aTemplateThatRendersEverythingEscapedIsDecided() {
    assertThat(TemplateEscaping.escapesEverything("<div>{{ value }}</div>")).isTrue();
    assertThat(TemplateEscaping.escapesEverything("{{ $comment }}")).isTrue();
    assertThat(TemplateEscaping.escapesEverything("")).isFalse();
    assertThat(TemplateEscaping.escapesEverything(null)).isFalse();
  }

  @Test
  @DisplayName("a template that turns the escaping off is not decided")
  void aTemplateThatTurnsTheEscapingOffIsNotDecided() {
    // Jinja2's filter that marks a value as already-safe.
    assertThat(TemplateEscaping.escapesEverything("<div>{{ value|safe }}</div>")).isFalse();
    // Blade's unescaped echo.
    assertThat(TemplateEscaping.escapesEverything("<div>{!! $comment !!}</div>")).isFalse();
    // Twig's filter that turns the escaping off.
    assertThat(TemplateEscaping.escapesEverything("<div>{{ comment|raw }}</div>")).isFalse();
    // A statement block can include what the caller chose, which is not an escaping question.
    assertThat(TemplateEscaping.escapesEverything("{% include name %}")).isFalse();
  }

  @Test
  @DisplayName("an escaped template does not carry the client's text into the page")
  void anEscapedTemplateDoesNotCarryTheClientsTextIntoThePage(@TempDir Path directory)
      throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_ESCAPED, directory);

    assertThat(findings)
        .as("the template escapes the value, so there is no tag to carry")
        .isEmpty();
  }

  @Test
  @DisplayName("a template that turns the escaping off still carries the client's text")
  void aTemplateThatTurnsTheEscapingOffStillCarriesTheClientsText(@TempDir Path directory)
      throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_UNESCAPED, directory);

    assertThat(findings)
        .as("the template renders the value as it is, so the tag reaches the page")
        .hasSize(1);
  }

  @Test
  @DisplayName("a page that is not a template still carries the client's text")
  void aPageThatIsNotATemplateStillCarriesTheClientsText(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_PLAIN_PAGE, directory);

    assertThat(findings)
        .as("the fix is about the template, and must not touch the other sinks")
        .hasSize(1);
  }

  /**
   * Run a Python source through the front end, then through the engine.
   *
   * @param source the source text
   * @param directory the directory the file goes in
   * @return the findings of the page rule
   */
  private static List<Finding> scanPython(String source, Path directory) throws Exception {
    Path file = directory.resolve("app.py");
    Files.writeString(file, source);

    TacFrontend.ParseResult result = new PythonTacFrontend().parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }

    List<DfaChecker> checkers = List.of(new XssInjectionChecker());
    FindingReporter reporter =
        new DfaEngine(ConfigLoader.loadFromClasspath(), checkers, "global", null)
            .runWithGlobalStore(List.of(program), 1);

    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (XSS_RULE.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /**
   * Whether the python front end can run here.
   *
   * <p>The side car needs a python runtime; without one the first request would fail and the
   * witness would pass for the wrong reason.
   */
  private static boolean pythonAvailable() {
    return io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime.locate() != null;
  }
}
