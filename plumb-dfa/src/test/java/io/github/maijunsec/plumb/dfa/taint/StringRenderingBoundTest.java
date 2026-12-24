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
 * The bound a guard establishes has to survive a string rendering.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>Python's {@code str(x)} is "the text of x", and the guard idiom tests exactly that:
 *
 * <pre>
 *   if not re.fullmatch("^(asc|desc|name|created)$", str(data)):
 *       return jsonify({'error': 'forbidden'}), 403
 *   processed = data
 *   os.system('echo ' + str(processed))
 * </pre>
 *
 * <p>The bound the guard establishes is about the TEXT, so it belongs to {@code x} -- the value
 * whose text it is -- and the value the sink receives is the same text. A bound that is lost at the
 * rendering is a bound that stops counting halfway through the program, and the finding the guard
 * was written to prevent comes back.
 *
 * <p>The bound is an ALTERNATION of plain literals here, so it names the whole values: the tainted
 * part is one of the PROGRAM'S OWN words and there is no payload in it whatever the sink is. That
 * is what makes the test's sink a command sink -- a command line takes any word, so only the
 * stronger claim removes the finding.
 */
@DisplayName("Taint: a bound survives a string rendering")
class StringRenderingBoundTest {

  /** The rule that asks whether the client's text reached a command line. */
  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /** The allowlist guard, and the command the value reaches. */
  private static final String PY_RENDERED =
      """
      import os
      import re
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          if not re.fullmatch("^(asc|desc|name|created)$", str(data)):
              return jsonify({'error': 'forbidden'}), 403
          processed = data
          os.system('echo ' + str(processed))
          return jsonify({"result": "success"})
      """;

  /** The same program without the guard. */
  private static final String PY_UNGUARDED =
      """
      import os
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          processed = data
          os.system('echo ' + str(processed))
          return jsonify({"result": "success"})
      """;

  @Test
  @DisplayName("a rendered value keeps the bound the guard gave it")
  void aRenderedValueKeepsTheBoundTheGuardGaveIt(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_RENDERED, directory);

    assertThat(findings)
        .as("the value that reached the command line is one of the program's own words")
        .isEmpty();
  }

  @Test
  @DisplayName("a rendered value with no guard still reaches the command line")
  void aRenderedValueWithNoGuardStillReachesTheCommandLine(@TempDir Path directory)
      throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_UNGUARDED, directory);

    assertThat(findings)
        .as("the source and the sink work; the guard is the only difference")
        .isNotEmpty();
  }

  /**
   * Run a Python source through the front end, then through the engine.
   *
   * @param source the source text
   * @param directory the directory the file goes in
   * @return the findings of the command rule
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

    List<DfaChecker> checkers = List.of(new CommandInjectionChecker());
    FindingReporter reporter =
        new DfaEngine(ConfigLoader.loadFromClasspath(), checkers, "global", null)
            .runWithGlobalStore(List.of(program), 1);

    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (COMMAND_RULE.equals(finding.ruleId())) {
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
