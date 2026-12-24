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

import io.github.maijunsec.plumb.dfa.checkers.taint.IntOverflowChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.XssInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.config.SinkFamily;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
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
 * The Python response APIs that render a value into the page.
 *
 * <p><b>Why the family was mute.</b> The XSS family had exactly ONE Python entry -- Django's {@code
 * mark_safe} -- and the three frameworks the corpus is written in each write the page their own
 * way: Django returns an {@code HttpResponse}, FastAPI returns an {@code HTMLResponse} or a {@code
 * StreamingResponse}, and Flask renders a template string. None of those was in the catalogue, so a
 * tainted value that reached the page was reported by nothing: 0 of the 60 vulnerable files
 * produced a finding.
 *
 * <p><b>Why the keys are written the way they are.</b> A Python call arrives with the MODULE in the
 * first argument slot, as a string constant, so user argument 0 is the second slot. The catalogue
 * names the position by the user argument index, which is the index space the argument table uses
 * for a keyword argument too -- that is how Flask's template values are named.
 *
 * <p><b>What is NOT a sink.</b> A JSON response is not rendered as markup: the browser shows it as
 * data, so a tainted value in one is not an XSS defect. {@code JSONResponse} is deliberately absent
 * from the family, and there is a witness for that.
 */
@DisplayName("Taint: the Python response APIs that render a value into the page")
class PythonXssSinkTest {

  private static final String RULE = "dfa-taint-xss-injection";

  /** Django returns the page as the body of an {@code HttpResponse}. */
  private static final String DJANGO_RESPONSE =
      """
      import socket
      from django.http import HttpResponse


      def handler():
          data = socket.recv(1024)
          return HttpResponse("<div>" + data + "</div>")
      """;

  /** Django marks a value safe, which puts it into the page as markup. */
  private static final String DJANGO_MARK_SAFE =
      """
      import socket
      from django.utils.safestring import mark_safe
      from django.http import HttpResponse


      def handler():
          data = socket.recv(1024)
          return HttpResponse(mark_safe(data))
      """;

  /** FastAPI returns the page as the body of an {@code HTMLResponse}. */
  private static final String FASTAPI_HTML_RESPONSE =
      """
      import socket
      from fastapi.responses import HTMLResponse


      def handler():
          data = socket.recv(1024)
          return HTMLResponse("<div>" + data + "</div>")
      """;

  /** The streaming response carries a SEQUENCE of chunks rather than one body. */
  private static final String STREAMING_RESPONSE =
      """
      import socket
      from starlette.responses import StreamingResponse


      def handler():
          data = socket.recv(1024)
          return StreamingResponse(iter(["<div>" + data + "</div>"]))
      """;

  /** Flask renders the values it is given into the template. */
  private static final String FLASK_TEMPLATE =
      """
      import socket
      from flask import render_template_string


      def handler():
          data = socket.recv(1024)
          return render_template_string("<div>{{ value|safe }}</div>", value=data)
      """;

  /** The JSON response is data, not markup: the browser does not render it as a page. */
  private static final String JSON_RESPONSE =
      """
      import socket
      from fastapi.responses import JSONResponse


      def handler():
          data = socket.recv(1024)
          return JSONResponse({"value": data})
      """;

  /** The page the program wrote itself carries nothing the caller chose. */
  private static final String CONSTANT_PAGE =
      """
      import socket
      from django.http import HttpResponse


      def handler():
          data = socket.recv(1024)
          return HttpResponse("<div>constant</div>")
      """;

  /**
   * A value the program checked against an allowlist before it reached the page.
   *
   * <p>The allowlist admits letters, digits and a handful of punctuation marks, so the value cannot
   * carry a tag, a quote or a call.
   */
  private static final String GUARDED_VALUE =
      """
      import socket
      import re
      from django.http import HttpResponse


      def handler():
          data = socket.recv(1024)
          if not re.fullmatch("^[a-zA-Z0-9 _.#%\\-]+$", data):
              return HttpResponse("forbidden")
          processed = data
          return HttpResponse("<div>" + str(processed) + "</div>")
      """;

  /**
   * The same allowlist, but one that still admits the {@code <} that starts a tag.
   *
   * <p>This is the control for the guarded case: a bound that leaves the attack one character short
   * is not a proof, and the finding has to stay.
   */
  private static final String GUARDED_VALUE_THAT_STILL_ADMITS_A_TAG =
      """
      import socket
      import re
      from django.http import HttpResponse


      def handler():
          data = socket.recv(1024)
          if not re.fullmatch("^[a-zA-Z0-9 <]+$", data):
              return HttpResponse("forbidden")
          processed = data
          return HttpResponse("<div>" + str(processed) + "</div>")
      """;

  /** A value the program cleaned with a sanitiser before it reached the page. */
  private static final String SANITISED_VALUE =
      """
      import socket
      import bleach
      from starlette.responses import StreamingResponse


      def handler():
          data = socket.recv(1024)
          processed = bleach.clean(data)
          return StreamingResponse(iter(['<div>' + str(processed) + '</div>']), media_type='text/html')
      """;

  /** The same page, with the sanitiser left out. */
  private static final String UNSANITISED_VALUE =
      """
      import socket
      from starlette.responses import StreamingResponse


      def handler():
          data = socket.recv(1024)
          processed = data
          return StreamingResponse(iter(['<div>' + str(processed) + '</div>']), media_type='text/html')
      """;

  /**
   * A page the program built out of its own text, with nothing the caller chose in it.
   *
   * <p>The concatenation is here on purpose: the arithmetic rule marks an arithmetic result, and
   * the mark has to stay out of the other rules' way.
   */
  private static final String PAGE_OF_LITERALS =
      """
      from starlette.responses import StreamingResponse


      def handler():
          body = "<div>" + "constant" + "</div>"
          return StreamingResponse(iter([body]))
      """;

  private List<Finding> scan(String source, Path file) {
    return scan(source, file, List.of(new XssInjectionChecker()));
  }

  /**
   * Scan with a chosen set of rules.
   *
   * <p>The rules share the location-keyed taint store, so the set matters: a rule that keeps its
   * own bookkeeping in the shared store can hand another rule a value it believes is untrusted.
   *
   * @param source the program
   * @param file the file the program is written to
   * @param checkers the rules to run
   * @return the XSS findings
   */
  private List<Finding> scan(
      String source, Path file, List<io.github.maijunsec.plumb.dfa.engine.DfaChecker> checkers) {
    TacFrontend.ParseResult result = new PythonTacFrontend().parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }

    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, checkers, "global", null).runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (RULE.equals(finding.ruleId())) out.add(finding);
    }
    return out;
  }

  private static boolean hasFinding(List<Finding> findings, String callee) {
    for (Finding finding : findings) {
      if (finding.message().contains(callee)) return true;
    }
    return false;
  }

  // ------------------------------------------------------------------ the catalogue

  @Test
  @DisplayName("the catalogue names the Python APIs that render a value into the page")
  void theCatalogueNamesThePythonApisThatRenderAValueIntoThePage() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    SinkFamily family = config.sinkFamilies().byName("xss.sinks").orElseThrow();

    for (String signature :
        List.of(
            "django.http.HttpResponse/1",
            "fastapi.responses.HTMLResponse/1",
            "starlette.responses.HTMLResponse/1",
            "fastapi.responses.StreamingResponse/1",
            "starlette.responses.StreamingResponse/1",
            "flask.render_template_string/1")) {
      assertThat(family.matches(signature, SourceLanguage.PYTHON3))
          .as("%s renders what the program hands it", signature)
          .isTrue();
    }
  }

  @Test
  @DisplayName("Django's mark_safe is named by the module Django keeps it in")
  void djangosMarkSafeIsNamedByTheModuleDjangoKeepsItIn() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    SinkFamily family = config.sinkFamilies().byName("xss.sinks").orElseThrow();

    assertThat(family.matches("django.utils.safestring.mark_safe/1", SourceLanguage.PYTHON3))
        .as("every Django since 1.8 imports mark_safe from django.utils.safestring")
        .isTrue();
    assertThat(family.matches("django.utils.html.mark_safe/1", SourceLanguage.PYTHON3))
        .as("django.utils.html was the wrapper Django removed in 1.8")
        .isTrue();
  }

  @Test
  @DisplayName("a JSON response is data, not markup")
  void aJsonResponseIsDataNotMarkup() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    SinkFamily family = config.sinkFamilies().byName("xss.sinks").orElseThrow();

    assertThat(family.matches("fastapi.responses.JSONResponse/0", SourceLanguage.PYTHON3))
        .as("the browser shows a JSON response as data")
        .isFalse();
  }

  @Test
  @DisplayName("the family is scoped to Python")
  void theFamilyIsScopedToPython() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    SinkFamily family = config.sinkFamilies().byName("xss.sinks").orElseThrow();

    assertThat(family.matches("django.http.HttpResponse/1", SourceLanguage.JAVA))
        .as("a Java program has no django.http module")
        .isFalse();
  }

  // ------------------------------------------------- through the real front end

  @Test
  @DisplayName("a tainted value reaches the page Django renders")
  void aTaintedValueReachesThePageDjangoRenders(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, DJANGO_RESPONSE);

    List<Finding> findings = scan(DJANGO_RESPONSE, file);

    assertThat(hasFinding(findings, "django.http.HttpResponse"))
        .as("the bytes that arrived are in the page the browser renders")
        .isTrue();
  }

  @Test
  @DisplayName("a value Django marks safe reaches the page as markup")
  void aValueDjangoMarksSafeReachesThePageAsMarkup(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, DJANGO_MARK_SAFE);

    List<Finding> findings = scan(DJANGO_MARK_SAFE, file);

    assertThat(hasFinding(findings, "mark_safe"))
        .as("the bytes that arrived are marked as markup")
        .isTrue();
  }

  @Test
  @DisplayName("a tainted value reaches the page FastAPI renders")
  void aTaintedValueReachesThePageFastApiRenders(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, FASTAPI_HTML_RESPONSE);

    List<Finding> findings = scan(FASTAPI_HTML_RESPONSE, file);

    assertThat(hasFinding(findings, "HTMLResponse"))
        .as("the bytes that arrived are in the page the browser renders")
        .isTrue();
  }

  @Test
  @DisplayName("a tainted value reaches the chunks a streaming response renders")
  void aTaintedValueReachesTheChunksAStreamingResponseRenders(@TempDir Path directory)
      throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, STREAMING_RESPONSE);

    List<Finding> findings = scan(STREAMING_RESPONSE, file);

    assertThat(hasFinding(findings, "StreamingResponse"))
        .as("the bytes that arrived are in the chunk the browser renders")
        .isTrue();
  }

  @Test
  @DisplayName("a tainted value reaches the template Flask renders")
  void aTaintedValueReachesTheTemplateFlaskRenders(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, FLASK_TEMPLATE);

    List<Finding> findings = scan(FLASK_TEMPLATE, file);

    assertThat(hasFinding(findings, "render_template_string"))
        .as("the bytes that arrived are in the page the browser renders")
        .isTrue();
  }

  @Test
  @DisplayName("a tainted value in a JSON response is not a page defect")
  void aTaintedValueInAJsonResponseIsNotAPageDefect(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, JSON_RESPONSE);

    List<Finding> findings = scan(JSON_RESPONSE, file);

    assertThat(findings).as("the browser shows a JSON response as data").isEmpty();
  }

  @Test
  @DisplayName("a page the program wrote itself carries nothing the caller chose")
  void aPageTheProgramWroteItselfCarriesNothing(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, CONSTANT_PAGE);

    List<Finding> findings = scan(CONSTANT_PAGE, file);

    assertThat(findings).as("the page is the program's own text").isEmpty();
  }

  // ------------------------------------------------- the program's own check

  @Test
  @DisplayName("a value the program checked against an allowlist leaves no room for an attack")
  void aGuardedValueLeavesNoRoomForAnAttack(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, GUARDED_VALUE);

    List<Finding> findings = scan(GUARDED_VALUE, file);

    assertThat(findings)
        .as("the allowlist admits no tag, no quote and no call, so there is no attack to write")
        .isEmpty();
  }

  @Test
  @DisplayName("an allowlist that still admits a tag is not a proof")
  void aBoundThatStillAdmitsATagIsNotAProof(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, GUARDED_VALUE_THAT_STILL_ADMITS_A_TAG);

    List<Finding> findings = scan(GUARDED_VALUE_THAT_STILL_ADMITS_A_TAG, file);

    assertThat(findings)
        .as("the value may still carry a tag, so the finding has to stay")
        .hasSize(1);
  }

  // -------------------------------------------- the sanitiser and the leak

  @Test
  @DisplayName("a value the program cleaned is not untrusted again")
  void aSanitisedValueIsNotUntrustedAgain(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, SANITISED_VALUE);

    List<Finding> findings =
        scan(SANITISED_VALUE, file, List.of(new IntOverflowChecker(), new XssInjectionChecker()));

    assertThat(findings)
        .as(
            "the sanitiser makes the value safe, and the arithmetic rule's bookkeeping may not"
                + " hand it back as untrusted")
        .isEmpty();
  }

  @Test
  @DisplayName("the same page without the sanitiser is reported")
  void theSamePageWithoutTheSanitiserIsReported(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, UNSANITISED_VALUE);

    List<Finding> findings =
        scan(UNSANITISED_VALUE, file, List.of(new IntOverflowChecker(), new XssInjectionChecker()));

    assertThat(findings)
        .as("without the sanitiser the value reaches the page as it was received")
        .hasSize(1);
  }

  @Test
  @DisplayName("a page of the program's own text is not a page defect")
  void aPageOfTheProgramsOwnTextIsNotAPageDefect(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, PAGE_OF_LITERALS);

    List<Finding> findings =
        scan(PAGE_OF_LITERALS, file, List.of(new IntOverflowChecker(), new XssInjectionChecker()));

    assertThat(findings)
        .as("the page is made of the program's own words, whatever the arithmetic rule marks")
        .isEmpty();
  }
}
