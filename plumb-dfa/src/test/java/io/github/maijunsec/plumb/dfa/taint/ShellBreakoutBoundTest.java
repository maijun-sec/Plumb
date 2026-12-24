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
 * A bound that excludes the shell's characters closes a command injection -- when the value is a
 * PIECE of the command line.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>A shell reads the text it is given, and the characters that let the text do something the
 * program did not ask for are its metacharacters: the separators, the pipe, the substitution, the
 * redirections and the quotes. A bound that excludes all of them leaves the value no room to attack
 * with, and the finding the guard was written to prevent does not come back.
 *
 * <p>The bound reaches the sink only when it travels with the value, and the value is often
 * rendered on the way -- {@code os.system('echo ' + str(processed))}. The rendering keeps the
 * bound, and the bound is asked of the characters at the sink.
 *
 * <h2>Why the fragment question is pinned too</h2>
 *
 * <p>The space is not one of the shell's characters: it separates the words of a command. That is
 * only true for a value that is a PIECE of the command line -- a piece can add words to the command
 * the program named. A value that IS the whole command line names the command, and no bound on its
 * characters says anything about that. So the engine asks where the value sits before it lets the
 * shell's characters speak, and the program that hands the whole command line keeps its finding.
 */
@DisplayName("Taint: a bound that excludes the shell's characters closes a command injection")
class ShellBreakoutBoundTest {

  /** The rule that asks whether the client's text reached a command line. */
  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /** The allowlist that admits no shell metacharacter. */
  private static final String GUARD =
      "          if not re.fullmatch(\"^[a-zA-Z0-9 _.%\\\\-]+$\", data):\n"
          + "              return jsonify({'error': 'forbidden'}), 403\n";

  /** The same program with the bound, and the value as a piece of the command line. */
  private static final String PY_BOUND_FRAGMENT =
      """
      import os
      import re
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          if not re.fullmatch("^[a-zA-Z0-9 _.%\\-]+$", data):
              return jsonify({'error': 'forbidden'}), 403
          processed = data
          os.system('echo ' + str(processed))
          return jsonify({"result": "success"})
      """;

  /** The same program without the bound. */
  private static final String PY_UNBOUND =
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

  /** The bound, and the value as the WHOLE command line. */
  private static final String PY_BOUND_WHOLE =
      """
      import os
      import re
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          if not re.fullmatch("^[a-zA-Z0-9 _.%\\-]+$", data):
              return jsonify({'error': 'forbidden'}), 403
          processed = data
          os.system(str(processed))
          return jsonify({"result": "success"})
      """;

  /** The bound a pydantic field declares, checked by the model the program validates with. */
  private static final String PY_PYDANTIC =
      """
      import os
      from flask import Flask, request, jsonify
      from pydantic import Field, ValidationError, create_model

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          try:
              create_model('_InputModel', value=(str, Field(pattern="^[a-zA-Z0-9 _.%\\\\-]+$")))(value=str(data))
          except ValidationError:
              return jsonify({'error': 'invalid input'}), 400
          processed = data
          os.system('echo ' + str(processed))
          return jsonify({"result": "success"})
      """;

  @Test
  @DisplayName("a bound that excludes the shell's characters removes the finding")
  void aBoundThatExcludesTheShellCharactersRemovesTheFinding(@TempDir Path directory)
      throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_BOUND_FRAGMENT, directory);

    assertThat(findings)
        .as("the value carries no separator, no pipe and no substitution")
        .isEmpty();
  }

  @Test
  @DisplayName("the same program without the bound still reaches the command line")
  void theSameProgramWithoutTheBoundStillReachesTheCommandLine(@TempDir Path directory)
      throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_UNBOUND, directory);

    assertThat(findings)
        .as("the source and the sink work; the bound is the only difference")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a bound on the WHOLE command line keeps the finding")
  void aBoundOnTheWholeCommandLineKeepsTheFinding(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_BOUND_WHOLE, directory);

    assertThat(findings)
        .as("the value names the command itself, and a bound on its characters says nothing")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a pattern a pydantic field declares removes the finding")
  void aPatternAPydanticFieldDeclaresRemovesTheFinding(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_PYDANTIC, directory);

    assertThat(findings)
        .as("the model validated the text before the command line was built")
        .isEmpty();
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
