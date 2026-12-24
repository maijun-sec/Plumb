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

import io.github.maijunsec.plumb.dfa.checkers.taint.PathTraversalChecker;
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
 * The set allowlist: a value the program checks against a list of its OWN words.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The idiom is the Python form of the allowlist the corpus's safe variants use:
 *
 * <pre>
 *   allowed = {'config.json', 'index.html', 'readme.md'}
 *   if data not in allowed:
 *       return jsonify({'error': 'forbidden'}), 403
 *   checked_path = '/var/app/data/' + data
 *   os.unlink(checked_path)
 * </pre>
 *
 * <p>On the path that reaches the sink the value is one of the program's own words: the caller has
 * no say in it at all, so there is no payload to put in it. That is a fact about the VALUE rather
 * than about the sink family, and it is stronger than a bound on the characters -- so it removes
 * the finding whatever the sink is.
 *
 * <h2>Why the ENGINE has to read the membership test</h2>
 *
 * <p>Python's front end cannot represent a membership operator: the IR's comparison operators are
 * the ones every language shares, and {@code x in items} is not one of them. The front end
 * therefore lowers a membership test to an EQUALITY test against the collection, and the engine
 * reads an equality against a collection the program built as a membership test.
 *
 * <h2>Why the polarity matters</h2>
 *
 * <p>The bound holds on the path that CONTINUES, and only when that path means "the value is one of
 * the collection's elements". A guard whose rejecting branch RETURNS says that; a guard whose
 * rejecting branch falls through says nothing, because the value may be the rejected one. Both
 * directions are pinned here, because a bound claimed in the wrong direction is a false negative.
 */
@DisplayName("Taint: the set allowlist guard")
class ValidationGuardSetAllowlistTest {

  /** The rule that asks whether the client's text reached a file path. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /**
   * The allowlist, and the path the value reaches.
   *
   * <p>The rejecting branch returns, so the only path that reaches the sink is the one on which the
   * value was one of the program's own words.
   */
  private static final String PY_GUARDED =
      """
      import os
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          allowed = {'config.json', 'index.html', 'readme.md'}
          if data not in allowed:
              return jsonify({'error': 'forbidden'}), 403
          checked_path = '/var/app/data/' + data
          os.unlink(checked_path)
          return jsonify({"saved": True})
      """;

  /**
   * The same program without the allowlist.
   *
   * <p>The control: without the check the value reaches the sink, so the source and the sink are
   * known to work and the guard is the only difference.
   */
  private static final String PY_UNGUARDED =
      """
      import os
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          checked_path = '/var/app/data/' + data
          os.unlink(checked_path)
          return jsonify({"saved": True})
      """;

  /**
   * The guard whose rejecting branch does NOT leave the function.
   *
   * <p>Nothing is rejected: the program continues either way, so the value that reaches the sink
   * may be the one the check turned down.
   */
  private static final String PY_GUARD_THAT_REJECTS_NOTHING =
      """
      import os
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          allowed = {'config.json', 'index.html', 'readme.md'}
          if data not in allowed:
              rejected = True
          checked_path = '/var/app/data/' + data
          os.unlink(checked_path)
          return jsonify({"saved": True})
      """;

  /**
   * The guard whose continuing path means "the value is NOT one of the collection's elements".
   *
   * <p>The rejecting branch is the one that returns, and it is the branch on which the value IS one
   * of them -- so the path that reaches the sink is the one where the value may be anything.
   */
  private static final String PY_GUARD_BACKWARD =
      """
      import os
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          allowed = {'config.json', 'index.html', 'readme.md'}
          if data not in allowed:
              checked_path = '/var/app/data/' + data
              os.unlink(checked_path)
          else:
              return jsonify({'error': 'forbidden'}), 403
          return jsonify({"saved": True})
      """;

  @Test
  @DisplayName("a value on the allowlist does not reach the file path")
  void aValueOnTheAllowlistDoesNotReachTheFilePath(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_GUARDED, directory);

    assertThat(findings)
        .as("the value is one of the program's own words, so there is no path to traverse")
        .isEmpty();
  }

  @Test
  @DisplayName("a value with no allowlist still reaches the file path")
  void aValueWithNoAllowlistStillReachesTheFilePath(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_UNGUARDED, directory);

    assertThat(findings)
        .as("the source and the sink work; the guard is the only difference")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a guard that rejects nothing does not narrow the value")
  void aGuardThatRejectsNothingDoesNotNarrowTheValue(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_GUARD_THAT_REJECTS_NOTHING, directory);

    assertThat(findings)
        .as("the program continues either way, so the value may be the rejected one")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a guard on the wrong side of the branch does not narrow the value")
  void aGuardOnTheWrongSideOfTheBranchDoesNotNarrowTheValue(@TempDir Path directory)
      throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings = scanPython(PY_GUARD_BACKWARD, directory);

    assertThat(findings)
        .as("the path that reaches the sink is the one where the value may be anything")
        .isNotEmpty();
  }

  /**
   * Run a Python source through the front end, then through the engine.
   *
   * @param source the source text
   * @param directory the directory the file goes in
   * @return the findings of the path rule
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

    List<DfaChecker> checkers = List.of(new PathTraversalChecker());
    FindingReporter reporter =
        new DfaEngine(ConfigLoader.loadFromClasspath(), checkers, "global", null)
            .runWithGlobalStore(List.of(program), 1);

    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (PATH_RULE.equals(finding.ruleId())) {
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
