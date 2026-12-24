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
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.config.SinkFamily;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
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
 * The response that is written to, rather than returned.
 *
 * <p><b>Why the corpus missed them.</b> A framework response can carry the page in its CONSTRUCTOR
 * -- {@code HttpResponse(body)} -- or receive it later through a WRITE: {@code resp.write(body)}.
 * The second form is how the corpus writes a page whose body is built first, and the front end
 * names the receiver of that write by the type it could not resolve, so the call arrived as {@code
 * <unknown>.write/1}. The catalogue is written against real owners, so nothing matched it, and the
 * defect was not reported at all.
 *
 * <p><b>Why the owner is readable.</b> The program says what the receiver is: {@code resp =
 * HttpResponse()} names a class the corpus imports, and {@code resp.stream.write(...)} names the
 * stream OF that response. The engine reads that out of the assignments, so the call is matched
 * under the owner the program stated.
 *
 * <p><b>What is NOT reported.</b> A write whose receiver the program never types is not a finding:
 * the engine cannot say what is being written to, and a guess would be a finding about an API
 * nobody can name. There is a witness for that too.
 */
@DisplayName("Taint: the page a Python response is written to")
class PythonResponseWriteSinkTest {

  private static final String RULE = "dfa-taint-xss-injection";

  /** Django writes the body into the response it built. */
  private static final String DJANGO_WRITE =
      """
      import socket
      from django.http import HttpResponse


      def handler():
          data = socket.recv(1024)
          resp = HttpResponse(content_type="text/html")
          resp.write("<div>" + data + "</div>")
          return resp
      """;

  /** Flask writes the body through the stream of the response it built. */
  private static final String FLASK_STREAM_WRITE =
      """
      import socket
      from flask import Response


      def handler():
          data = socket.recv(1024)
          resp = Response(mimetype="text/html")
          resp.stream.write("<div>" + data + "</div>")
          return resp
      """;

  /** The receiver's type the program never states. */
  private static final String UNKNOWN_RECEIVER =
      """
      import socket


      def make_response():
          return object()


      def handler():
          data = socket.recv(1024)
          resp = make_response()
          resp.write("<div>" + data + "</div>")
          return resp
      """;

  /** A page the program wrote itself. */
  private static final String PAGE_OF_LITERALS =
      """
      from django.http import HttpResponse


      def handler():
          resp = HttpResponse(content_type="text/html")
          resp.write("<div>hello</div>")
          return resp
      """;

  // ------------------------------------------------------------ through the real front end

  @Test
  @DisplayName("a tainted value reaches the page Django writes into")
  void aTaintedValueReachesThePageDjangoWritesInto(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, DJANGO_WRITE);

    List<Finding> findings = scan(DJANGO_WRITE, file);

    assertThat(findings)
        .as("the bytes that arrived are written into the page the browser renders")
        .hasSize(1);
    assertThat(findings.get(0).message())
        .as("the finding names the call that wrote the page")
        .contains(".write");
  }

  @Test
  @DisplayName("a tainted value reaches the page Flask writes through the stream of")
  void aTaintedValueReachesThePageFlaskWritesThroughTheStreamOf(@TempDir Path directory)
      throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, FLASK_STREAM_WRITE);

    List<Finding> findings = scan(FLASK_STREAM_WRITE, file);

    assertThat(findings)
        .as("the bytes that arrived are written into the page the browser renders")
        .hasSize(1);
    assertThat(findings.get(0).message())
        .as("the finding names the call that wrote the page")
        .contains(".write");
  }

  @Test
  @DisplayName("a write to a receiver the program never types is not a finding")
  void aWriteToAReceiverTheProgramNeverTypesIsNotAFinding(@TempDir Path directory)
      throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, UNKNOWN_RECEIVER);

    List<Finding> findings = scan(UNKNOWN_RECEIVER, file);

    assertThat(findings)
        .as("the engine cannot say what is written to, so it claims nothing")
        .isEmpty();
  }

  @Test
  @DisplayName("a page of the program's own text is not a page defect")
  void aPageOfTheProgramsOwnTextIsNotAPageDefect(@TempDir Path directory) throws IOException {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, PAGE_OF_LITERALS);

    List<Finding> findings = scan(PAGE_OF_LITERALS, file);

    assertThat(findings).as("nothing the caller chose reaches the page").isEmpty();
  }

  // ------------------------------------------------------------------ the catalogue

  @Test
  @DisplayName("the catalogue names the writes that put the page into a response")
  void theCatalogueNamesTheWritesThatPutThePageIntoAResponse() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    SinkFamily family = config.sinkFamilies().byName("xss.sinks").orElseThrow();

    for (String signature :
        List.of("django.http.HttpResponse.write/1", "flask.Response.stream.write/1")) {
      assertThat(family.matches(signature, SourceLanguage.PYTHON3))
          .as("%s writes what the program hands it into the page", signature)
          .isTrue();
    }
  }

  @Test
  @DisplayName("the write is not a sink in another language")
  void theWriteIsNotASinkInAnotherLanguage() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    SinkFamily family = config.sinkFamilies().byName("xss.sinks").orElseThrow();

    assertThat(family.matches("django.http.HttpResponse.write/1", SourceLanguage.JAVA))
        .as("a Java program has no django.http module")
        .isFalse();
  }

  // ------------------------------------------------------------------ the helpers

  private List<Finding> scan(String source, Path file) {
    return scan(source, file, List.of(new XssInjectionChecker()));
  }

  private List<Finding> scan(String source, Path file, List<DfaChecker> checkers) {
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
}
