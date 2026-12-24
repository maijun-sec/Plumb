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

import io.github.maijunsec.plumb.dfa.checkers.taint.TrustBoundaryViolationChecker;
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
 * The value that crosses into a TRUSTED store.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>A trust boundary is not crossed by a CALL: it is crossed by a WRITE. {@code
 * request.session["data"] = value} puts untrusted data into the session, and the session is read
 * back later as if it were trusted. The engine had no way to see that: a sink was a symbol a
 * program CALLS, and a write calls nothing.
 *
 * <p>So the write is now presented to the catalogue as a call on the container it writes into, and
 * the container is recognised by its PATH. The first control pins that a write into the session is
 * a finding; the second pins that a write into a list is not, because a list is not a trusted
 * store; the third pins the cache, which is a trusted store reached by a call.
 *
 * <h2>Why the guarded case is not a finding</h2>
 *
 * <p>This family's question is not "can the attack still be expressed with these characters?" -- a
 * trust boundary has no characters of its own. The question is whether the value was VALIDATED on
 * the way across, and an allowlist that admits only certain characters IS the validation. A value
 * that passed one did not cross unvalidated, so the finding is gone.
 *
 * <h2>Why the source is run through the front end</h2>
 *
 * <p>Same reason as the guard test beside it: the front end decides the TAC the engine sees, and
 * the shape of a write -- whether it is a keyed write, and what the container's path is -- is
 * decided there.
 *
 * <h2>Why it SKIPS</h2>
 *
 * <p>The Python front end is a side car and the side car needs a Python 3 runtime. A machine
 * without one is missing an environment, not carrying a broken product.
 */
@DisplayName("Taint: the value that crosses into a trusted store")
class PyTrustBoundarySinkTest {

  private static final String RULE = "dfa-taint-trust-boundary-violation";

  /**
   * The value is written into the session.
   *
   * <p>Nothing checks the value on the way, so it crosses the boundary unvalidated.
   */
  private static final String WRITTEN_INTO_THE_SESSION =
      """
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          processed = data
          request.session['data'] = str(processed)
          return JsonResponse({"saved": True})
      """;

  /**
   * The same value, behind an allowlist that keeps the quote out of it.
   *
   * <p>The guard IS the validation: the value cannot be anything but the characters the allowlist
   * admits, so it did not cross unvalidated.
   */
  private static final String GUARDED_BEFORE_THE_SESSION =
      """
      import re
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          if not re.fullmatch("^[a-zA-Z0-9_.#\\-]+$", str(data)):
              return JsonResponse({'error': 'forbidden'}, status=400)
          processed = data
          request.session['data'] = str(processed)
          return JsonResponse({"saved": True})
      """;

  /**
   * The same value, written into a list.
   *
   * <p>A list is not a trusted store: nothing reads it back as if it were trusted, so writing into
   * one does not cross a boundary.
   */
  private static final String WRITTEN_INTO_A_LIST =
      """
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          processed = data
          items = []
          items[0] = str(processed)
          return JsonResponse({"saved": True})
      """;

  /**
   * The value is written into the cache.
   *
   * <p>The cache is a trusted store, and here it is reached by a CALL rather than by a write.
   */
  private static final String WRITTEN_INTO_THE_CACHE =
      """
      from django.core.cache import cache
      from django.http import JsonResponse


      def handler(request):
          data = request.META.get('HTTP_AUTHORIZATION', '')
          processed = data
          cache.set('active_tenant', str(processed), None)
          return JsonResponse({"saved": True})
      """;

  @Test
  @DisplayName("a value written into the session crosses the boundary")
  void aValueWrittenIntoTheSessionCrossesTheBoundary(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, WRITTEN_INTO_THE_SESSION);

    List<Finding> findings =
        scan(WRITTEN_INTO_THE_SESSION, file, RULE, new TrustBoundaryViolationChecker());

    assertThat(findings)
        .as("the session is a trusted store and nothing checked the value on the way")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a value the program validated before the session does not cross it")
  void aValueTheProgramValidatedBeforeTheSessionDoesNotCrossIt(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, GUARDED_BEFORE_THE_SESSION);

    List<Finding> findings =
        scan(GUARDED_BEFORE_THE_SESSION, file, RULE, new TrustBoundaryViolationChecker());

    assertThat(findings).as("the allowlist is the validation the crossing was missing").isEmpty();
  }

  @Test
  @DisplayName("a value written into a list crosses no boundary")
  void aValueWrittenIntoAListCrossesNoBoundary(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, WRITTEN_INTO_A_LIST);

    List<Finding> findings =
        scan(WRITTEN_INTO_A_LIST, file, RULE, new TrustBoundaryViolationChecker());

    assertThat(findings).as("a list is not a trusted store").isEmpty();
  }

  @Test
  @DisplayName("a value written into the cache crosses the boundary")
  void aValueWrittenIntoTheCacheCrossesTheBoundary(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    Path file = directory.resolve("app.py");
    Files.writeString(file, WRITTEN_INTO_THE_CACHE);

    List<Finding> findings =
        scan(WRITTEN_INTO_THE_CACHE, file, RULE, new TrustBoundaryViolationChecker());

    assertThat(findings).as("the cache is a trusted store").isNotEmpty();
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
