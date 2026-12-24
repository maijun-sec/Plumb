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
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.SinkFamilyRegistry;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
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
 * Data that arrives from outside the program is a source, however the program holds it.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>A source family names a CALL, and the catalogue can only name a call the way the front end
 * spells it. When the front end began to read the OWNER of a call, a family written for the
 * owner-less spelling stopped firing: the call that reads a database row arrived as {@code
 * __type.query/2} instead of {@code query/2}, and the family matched neither. The value was clean
 * from the start, and a row that carries whatever an earlier request stored reached the page
 * unwatched.
 *
 * <p>The same shape hides in three more places: the body of a fetched response is read off the
 * response object rather than returned by the fetch call; a message that arrived over a queue is
 * read by a method whose name is all the front end knows; and a request's body is a METHOD on the
 * request object, so the variable list that names {@code request.form} cannot name the call.
 *
 * <h2>Why the negative controls matter</h2>
 *
 * <p>A pattern that names a method and accepts any owner is broad, and broadness has to be paid
 * for. The DOM's {@code document.query} is not a database read, a framework's {@code res.json(
 * payload)} sends a payload out rather than reading anything in, and neither belongs to another
 * language's catalogue. Each of those is asserted here, because a source rule that fires on the
 * wrong call is a finding that is not there.
 */
@DisplayName("data that arrives from outside the program is a source")
class UntrustedDataSourceTest {

  private static final SinkFamilyRegistry CATALOGUE =
      ConfigLoader.loadFromClasspath().sinkFamilies();

  /** The rule that reports a tainted value reaching a command sink. */
  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /** Whether the engine recognises the callee as a source. */
  private static boolean engineSaysSource(String callee, SourceLanguage language) {
    return InputSourcePatterns.defaults().matches(callee, CATALOGUE, language);
  }

  /**
   * A row read through a handle whose type the front end could not name.
   *
   * <p>The spelling is read off the TAC the script side car builds: {@code const { db } = shared}
   * gives the handle an anonymous type, so the call arrives as {@code __type.query/2}.
   */
  @Test
  @DisplayName("a row read through an unnamed handle is a source")
  void aRowReadThroughAnUnnamedHandleIsASource() {
    for (SourceLanguage language :
        List.of(SourceLanguage.TYPESCRIPT, SourceLanguage.JAVASCRIPT, SourceLanguage.ARKTS)) {
      assertThat(engineSaysSource("__type.query/2", language))
          .as("the database row is untrusted input for " + language)
          .isTrue();
      assertThat(engineSaysSource("Pool.query/2", language))
          .as("the database row is untrusted input for " + language + ", named handle too")
          .isTrue();
      assertThat(engineSaysSource("query/2", language))
          .as("the owner-less spelling is still the same read for " + language)
          .isTrue();
    }
  }

  /**
   * The DOM's query is not a database read.
   *
   * <p>{@code document.query('#id')} returns an element. The element's text is not a row, and a
   * selector is not attacker data, so the DOM owner is refused.
   */
  @Test
  @DisplayName("a DOM query is not a database row")
  void aDomQueryIsNotADatabaseRow() {
    for (SourceLanguage language :
        List.of(SourceLanguage.TYPESCRIPT, SourceLanguage.JAVASCRIPT, SourceLanguage.ARKTS)) {
      assertThat(engineSaysSource("document.query/1", language))
          .as("the DOM's query is not a row for " + language)
          .isFalse();
      assertThat(engineSaysSource("Document.query/1", language))
          .as("the DOM's query is not a row for " + language + ", capitalised too")
          .isFalse();
    }
  }

  /**
   * The body of a fetched response is the source, and the fetch call is not.
   *
   * <p>The untrusted value is what the response carries, and the program reads it off the response
   * object. The fetch response's own getters take no argument, which is what tells them apart from
   * the framework's {@code res.json(payload)}, which takes one and sends a payload out.
   */
  @Test
  @DisplayName("the body of a fetched response is a source")
  void theBodyOfAFetchedResponseIsASource() {
    for (SourceLanguage language :
        List.of(SourceLanguage.TYPESCRIPT, SourceLanguage.JAVASCRIPT, SourceLanguage.ARKTS)) {
      assertThat(engineSaysSource("Response.json/0", language))
          .as("the fetched body is untrusted input for " + language)
          .isTrue();
      assertThat(engineSaysSource("Response.text/0", language))
          .as("the fetched body is untrusted input for " + language + ", as text too")
          .isTrue();
      assertThat(engineSaysSource("json/1", language))
          .as("the framework's outgoing json(payload) reads nothing in for " + language)
          .isFalse();
    }
  }

  /**
   * A message that arrived over a queue is a source.
   *
   * <p>The spelling is read off the TAC the script side car builds for {@code
   * require("./shared").mq .receive("app-events")}: {@code __object.receive/1}.
   */
  @Test
  @DisplayName("a message queue receive is a source")
  void aMessageQueueReceiveIsASource() {
    for (SourceLanguage language :
        List.of(SourceLanguage.TYPESCRIPT, SourceLanguage.JAVASCRIPT, SourceLanguage.ARKTS)) {
      assertThat(engineSaysSource("__object.receive/1", language))
          .as("the message is untrusted input for " + language)
          .isTrue();
      assertThat(engineSaysSource("mq.receive/1", language))
          .as("the message is untrusted input for " + language + ", named handle too")
          .isTrue();
    }
  }

  /**
   * A request's body is a source, and it is a CALL.
   *
   * <p>The spelling is read off the TAC the Python side car builds for {@code await
   * request.body()}: {@code Request.body/0}. The variable list that names {@code request.form}
   * cannot name it, because the body is read by a method.
   */
  @Test
  @DisplayName("the body of a request is a source")
  void theBodyOfARequestIsASource() {
    assertThat(engineSaysSource("Request.body/0", SourceLanguage.PYTHON3))
        .as("the request body is untrusted input for python")
        .isTrue();
    assertThat(engineSaysSource("Request.form/0", SourceLanguage.PYTHON3))
        .as("the uploaded form is untrusted input for python")
        .isTrue();
  }

  /**
   * The script families do not leak into another language.
   *
   * <p>The control. A Java program that reads a row is not reading a script language's database
   * client, and a Java program that calls {@code receive} is not reading a queue.
   */
  @Test
  @DisplayName("the script families do not leak into another language")
  void theScriptFamiliesDoNotLeakIntoAnotherLanguage() {
    assertThat(engineSaysSource("__type.query/2", SourceLanguage.JAVA))
        .as("a Java row read is not the script family's source")
        .isFalse();
    assertThat(engineSaysSource("Response.json/0", SourceLanguage.JAVA))
        .as("a Java response is not the script family's source")
        .isFalse();
    assertThat(engineSaysSource("__object.receive/1", SourceLanguage.JAVA))
        .as("a Java receive is not the script family's source")
        .isFalse();
  }

  /**
   * A program that runs what the request body holds.
   *
   * <p>The end-to-end direction: the rule has to fire, not merely the catalogue to match.
   */
  private static final String PY_REQUEST_BODY =
      """
      import os

      from fastapi import Request


      async def handler(request: Request):
          raw = await request.body()
          os.system(raw)
      """;

  @Test
  @DisplayName("the body of a request reaches the sink")
  void theBodyOfARequestReachesTheSink(@TempDir Path directory) throws Exception {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, PY_REQUEST_BODY);

    TacFrontend.ParseResult result = new PythonTacFrontend().parse(PY_REQUEST_BODY, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    FindingReporter reporter =
        new DfaEngine(
                ConfigLoader.loadFromClasspath(),
                List.of(new CommandInjectionChecker()),
                "global",
                null)
            .runWithGlobalStore(List.of(program), 1);

    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (COMMAND_RULE.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }

    assertThat(findings)
        .as("the request body is the caller's, so it reaches the command sink")
        .hasSize(1);
  }
}
