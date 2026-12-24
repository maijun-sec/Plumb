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
import io.github.maijunsec.plumb.dfa.checkers.taint.TrustBoundaryViolationChecker;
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
 * The schema validation: a value the program checks against a pattern the schema declares.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The idiom is the validation the corpus's safe variants use:
 *
 * <pre>
 *   try:
 *       jsonschema.validate(str(data), {'type': 'string', 'pattern': "^[a-zA-Z0-9 _.\\-]+$"})
 *   except jsonschema.ValidationError:
 *       return jsonify({'error': 'invalid input'}), 400
 *   processed = data
 *   os.unlink('/var/app/data/' + processed)
 * </pre>
 *
 * <p>The validation only gates the CONTROL FLOW: if the value does not match the pattern the
 * request is rejected, so on the path that reaches the sink the value DID match. The bound
 * therefore belongs to the value itself -- and to the value whose TEXT it is, because the
 * validation checks a rendering of it.
 *
 * <h2>Why the try region is the whole question</h2>
 *
 * <p>A validation that FAILS proves nothing about the value: the value that reaches the sink may be
 * exactly the one the validation rejected. So the bound holds only when the failure cannot reach
 * the sink:
 *
 * <ul>
 *   <li>the validation is NOT inside a try region: the exception propagates out of the function, so
 *       the sink -- later in the same function -- is not reached on that path;
 *   <li>the validation IS inside a try region: the exception leads to the catch handler, and the
 *       bound holds only when that handler LEAVES the function.
 * </ul>
 *
 * <p>The third control is the one that must not be forgotten: a handler that CONTINUES to the sink
 * means the rejected value can reach it, so no bound may be claimed.
 *
 * <h2>Why pydantic is the same shape</h2>
 *
 * <p>Pydantic says the same thing in three calls instead of one: the factory builds the model and
 * names it, the field specification declares the pattern, and the instantiation passes the value
 * under the field's name. The link is exact -- the instantiation names the model, the factory named
 * the model, and the field name ties the specification to the value -- so the engine reads it the
 * same way.
 */
@DisplayName("Taint: the schema validation guard")
class ValidationGuardSchemaTest {

  /** The rule that asks whether the client's text reached a file path. */
  private static final String PATH_RULE = "dfa-taint-path-traversal";

  /** The rule that asks whether a value crossed a boundary without being validated. */
  private static final String TRUST_RULE = "dfa-taint-trust-boundary-violation";

  /** The schema validation, and the path the value reaches. */
  private static final String PY_JSONSCHEMA =
      """
      import os
      import jsonschema
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          try:
              jsonschema.validate(str(data), {'type': 'string', 'pattern': "^[a-zA-Z0-9 _.\\\\-]+$"})
          except jsonschema.ValidationError:
              return jsonify({'error': 'invalid input'}), 400
          processed = data
          checked_path = '/var/app/data/' + processed
          os.unlink(checked_path)
          return jsonify({"saved": True})
      """;

  /** The same program without the validation. */
  private static final String PY_NO_VALIDATION =
      """
      import os
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          processed = data
          checked_path = '/var/app/data/' + processed
          os.unlink(checked_path)
          return jsonify({"saved": True})
      """;

  /**
   * The validation whose catch handler CONTINUES to the sink.
   *
   * <p>The rejected value can reach the sink, so the bound may not be claimed.
   */
  private static final String PY_JSONSCHEMA_HANDLER_CONTINUES =
      """
      import os
      import jsonschema
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          try:
              jsonschema.validate(str(data), {'type': 'string', 'pattern': "^[a-zA-Z0-9 _.\\\\-]+$"})
          except jsonschema.ValidationError:
              rejected = True
          processed = data
          checked_path = '/var/app/data/' + processed
          os.unlink(checked_path)
          return jsonify({"saved": True})
      """;

  /** The pydantic validation, and the path the value reaches. */
  private static final String PY_PYDANTIC =
      """
      import os
      from pydantic import Field, ValidationError, create_model
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          try:
              create_model('_InputModel', value=(str, Field(pattern="^[a-zA-Z0-9 _.\\\\-]+$")))(value=str(data))
          except ValidationError:
              return jsonify({'error': 'invalid input'}), 400
          processed = data
          checked_path = '/var/app/data/' + processed
          os.unlink(checked_path)
          return jsonify({"saved": True})
      """;

  /**
   * The validation that is NOT inside a try region.
   *
   * <p>There the failure leaves the function, so the sink -- later in the same function -- is not
   * reached on that path, and the bound holds.
   */
  private static final String PY_JSONSCHEMA_NO_TRY =
      """
      import os
      import jsonschema
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          jsonschema.validate(str(data), {'type': 'string', 'pattern': "^[a-zA-Z0-9 _.\\\\-]+$"})
          processed = data
          checked_path = '/var/app/data/' + processed
          os.unlink(checked_path)
          return jsonify({"saved": True})
      """;

  /** The schema validation, and the trust boundary the value crosses. */
  private static final String PY_JSONSCHEMA_TRUST =
      """
      import jsonschema
      from django.core.cache import cache
      from flask import Flask, request, jsonify

      app = Flask(__name__)


      @app.route("/x", methods=["POST"])
      def x():
          data = request.get_data(as_text=True)
          try:
              jsonschema.validate(str(data), {'type': 'string', 'pattern': "^[a-zA-Z0-9 _.\\\\-]+$"})
          except jsonschema.ValidationError:
              return jsonify({'error': 'invalid input'}), 400
          processed = data
          cache.set('active_tenant', str(processed), None)
          return jsonify({"saved": True})
      """;

  @Test
  @DisplayName("a validated value does not reach the file path")
  void aValidatedValueDoesNotReachTheFilePath(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings =
        scanPython(PY_JSONSCHEMA, directory, PATH_RULE, new PathTraversalChecker());

    assertThat(findings)
        .as("the value that reached the sink matched the pattern, so it holds no separator")
        .isEmpty();
  }

  @Test
  @DisplayName("a value with no validation still reaches the file path")
  void aValueWithNoValidationStillReachesTheFilePath(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings =
        scanPython(PY_NO_VALIDATION, directory, PATH_RULE, new PathTraversalChecker());

    assertThat(findings)
        .as("the source and the sink work; the validation is the only difference")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a validation whose handler continues to the sink does not narrow the value")
  void aValidationWhoseHandlerContinuesToTheSinkDoesNotNarrowTheValue(@TempDir Path directory)
      throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings =
        scanPython(
            PY_JSONSCHEMA_HANDLER_CONTINUES, directory, PATH_RULE, new PathTraversalChecker());

    assertThat(findings)
        .as("the rejected value can reach the sink, so nothing was proved")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a pydantic model narrows the value it validates")
  void aPydanticModelNarrowsTheValueItValidates(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings =
        scanPython(PY_PYDANTIC, directory, PATH_RULE, new PathTraversalChecker());

    assertThat(findings)
        .as("the model declares the pattern, so the value that reached the sink matched it")
        .isEmpty();
  }

  @Test
  @DisplayName("a validation outside a try region narrows the value")
  void aValidationOutsideATryRegionNarrowsTheValue(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings =
        scanPython(PY_JSONSCHEMA_NO_TRY, directory, PATH_RULE, new PathTraversalChecker());

    assertThat(findings)
        .as("the failure leaves the function, so the value that reached the sink did match")
        .isEmpty();
  }

  @Test
  @DisplayName("a validated value did not cross the trust boundary unvalidated")
  void aValidatedValueDidNotCrossTheTrustBoundaryUnvalidated(@TempDir Path directory)
      throws Exception {
    assumeTrue(pythonAvailable(), "the python front end needs the side car and its runtime");

    List<Finding> findings =
        scanPython(PY_JSONSCHEMA_TRUST, directory, TRUST_RULE, new TrustBoundaryViolationChecker());

    assertThat(findings)
        .as("the family asks whether the value was validated, and it was")
        .isEmpty();
  }

  /**
   * Run a Python source through the front end, then through the engine.
   *
   * @param source the source text
   * @param directory the directory the file goes in
   * @param ruleId the rule the findings are filtered by
   * @param checker the checker that watches the rule
   * @return the findings the engine reported for that rule
   */
  private static List<Finding> scanPython(
      String source, Path directory, String ruleId, DfaChecker checker) throws Exception {
    Path file = directory.resolve("app.py");
    Files.writeString(file, source);

    TacFrontend.ParseResult result = new PythonTacFrontend().parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }

    List<DfaChecker> checkers = List.of(checker);
    FindingReporter reporter =
        new DfaEngine(ConfigLoader.loadFromClasspath(), checkers, "global", null)
            .runWithGlobalStore(List.of(program), 1);

    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (ruleId.equals(finding.ruleId())) {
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
