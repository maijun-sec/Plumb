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
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.php.PhpTacFrontend;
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
 * The null-coalescing operator must not take the taint away.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>{@code $x ?? $y} is PHP's idiomatic way of writing "use the client's value, or a default". It
 * is everywhere in the corpus -- sixty-four files read an uploaded file's name through it, and the
 * trust-boundary, path-traversal, SQL-injection and XPath families all sit downstream of it.
 *
 * <pre>
 *   $userInput = $request-&gt;input('x') ?? '';
 *   $content = file_get_contents('/var/app/data/' . $userInput);
 * </pre>
 *
 * <h2>Why the engine got it wrong</h2>
 *
 * <p>The operator lowers to a branch: the client's value on one side, the default on the other, and
 * a join where the two meet. The default is a constant, so the assignment that writes it
 * <em>overwrites</em> the tainted value -- on that branch.
 *
 * <p>Overwriting a tainted variable with a clean value is a KILL, and the engine already has the
 * right shape for a kill: it holds for the rest of the block it sits in, and the fact comes back
 * when the block ends, because another path into the join may still carry the taint. The join rule
 * then decides the rest -- the fact is really gone only when EVERY path into the join killed it.
 *
 * <p>That rule was applied to the taints whose label says "this is an input" ({@code param:} and
 * {@code input:}) and not to the others. The taint of a call the front end could not model inside
 * -- every library call in PHP -- carries the label {@code uninterpreted:}, and it took the older
 * path: the taint was dropped outright, with nothing to bring it back. The default assignment on
 * the {@code ??} branch therefore erased the client's value for good, and the path the client chose
 * never reached the sink.
 *
 * <p>The control matters as much as the case: a value that is overwritten on EVERY path is still
 * clean at the sink, and the fix must not turn that into a finding.
 */
@DisplayName("the null-coalescing operator does not take the taint away")
class PhpCoalesceTaintTest {

  private static final String PATH_TRAVERSAL = "dfa-taint-path-traversal";

  /**
   * The client's value, read through the operator that supplies a default for it.
   *
   * <p>The case: the taint has to survive the branch and reach the sink.
   */
  private static final String PHP_WITH_COALESCE =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x') ?? '';
              $data = (string) $userInput;
              $content = file_get_contents('/var/app/data/' . $data);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The same program without the operator.
   *
   * <p>The control for the case: the value reaches the sink when it is read straight, so the sink
   * and the source are known to work and the operator is the only difference.
   */
  private static final String PHP_WITHOUT_COALESCE =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x');
              $data = (string) $userInput;
              $content = file_get_contents('/var/app/data/' . $data);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The value the operator produced, overwritten on every path.
   *
   * <p>The control for the other side of the pair: the overwrite is unconditional, so nothing the
   * client sent is in the path that is opened, and the rule must stay quiet.
   */
  private static final String PHP_OVERWRITTEN =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = $request->input('x') ?? '';
              $userInput = 'report.txt';
              $data = (string) $userInput;
              $content = file_get_contents('/var/app/data/' . $data);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  /**
   * The name of an uploaded file, read through the operator.
   *
   * <p>The shape the corpus is full of: the name is chosen by the client, and the operator supplies
   * the default that the null-safe call makes necessary.
   */
  private static final String PHP_UPLOAD_NAME =
      """
      <?php
      namespace App\\Http\\Controllers;

      use Illuminate\\Http\\Request;

      class ProbeController
      {
          public function __invoke(Request $request)
          {
              $userInput = ($request->file('upload')?->getClientOriginalName() ?? '');
              $data = (string) $userInput;
              $content = file_get_contents('/var/app/data/' . $data);
              return response()->json(['ok' => 1]);
          }
      }
      """;

  @Test
  @DisplayName("the value the operator defaulted still reaches the sink")
  void theValueTheOperatorDefaultedStillReachesTheSink(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_WITH_COALESCE);

    List<Finding> findings =
        scan(PHP_WITH_COALESCE, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the path is opened with the name the client chose")
        .isTrue();
  }

  @Test
  @DisplayName("the value reaches the sink when it is read straight")
  void theValueReachesTheSinkWhenItIsReadStraight(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_WITHOUT_COALESCE);

    List<Finding> findings =
        scan(PHP_WITHOUT_COALESCE, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the source and the sink work; the operator is the only difference")
        .isTrue();
  }

  @Test
  @DisplayName("a value overwritten on every path stays clean")
  void aValueOverwrittenOnEveryPathStaysClean(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_OVERWRITTEN);

    List<Finding> findings =
        scan(PHP_OVERWRITTEN, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the path is opened with a name the program chose itself")
        .isFalse();
  }

  @Test
  @DisplayName("the name of an uploaded file reaches the sink")
  void theNameOfAnUploadedFileReachesTheSink(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(file, PHP_UPLOAD_NAME);

    List<Finding> findings =
        scan(PHP_UPLOAD_NAME, file, PATH_TRAVERSAL, new PathTraversalChecker());

    assertThat(hasFinding(findings))
        .as("the name of the uploaded file is the client's to choose")
        .isTrue();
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
    TacFrontend frontend = new PhpTacFrontend();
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

  /** Whether the rule reported anything. */
  private static boolean hasFinding(List<Finding> findings) {
    return !findings.isEmpty();
  }

  /**
   * Whether the PHP front end can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the package the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean phpAvailable() {
    Path node = PhpSidecarClient.locateNode();
    Path script = PhpSidecarClient.locateScript(null);
    if (node == null || script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("php-parser"));
  }
}
