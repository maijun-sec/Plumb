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
package io.github.maijunsec.plumb.main;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A call on an INTERFACE reference may run the implementing class's method.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding".
 * Only a scan over a real file tells whether the front end's KEYS and the engine's KEYS are the
 * same keys, and whether the hierarchy the front end reports is the hierarchy the engine walks.
 *
 * <p><b>What the defect was.</b> The engine's hierarchy table holds ONE parent per class -- the
 * class it extends -- and an interface is not a superclass. The relation "this class implements
 * that interface" had nowhere to go, so an implementing class was not among the children of the
 * interface, and the virtual dispatch -- which asks which classes are BELOW the class the call
 * names -- found nothing. A call through an interface dispatched to nothing, and the implementing
 * class's tainted return never reached the caller's sink.
 *
 * <p>The side cars already reported the relation (PHP's {@code implements}, Python's second and
 * later bases, TypeScript's {@code implements} clause); the mapper read the superclass and ignored
 * the rest.
 *
 * <p><b>What the cases claim.</b> One program per language, each with an interface, a class that
 * implements it, and a handler whose parameter is declared with the INTERFACE. The implementing
 * class's method returns the environment, so the value it returns reaches the command -- which is
 * only true if the dispatch reached the implementing class.
 *
 * <p><b>The shape of the fixture matters.</b> The interface's own method declares the same name, so
 * the bare key (the key that names no class at all) is claimed by more than one method and the
 * engine publishes nothing under it: the answer has to come from the hierarchy, or there is no
 * answer.
 */
@DisplayName("A call on an interface reference may run the implementing class's method")
class InterfaceDispatchE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-command-injection";

  /**
   * The interface, an implementing class that returns the environment, and a handler whose
   * parameter is declared with the interface.
   *
   * <p>The receiver's runtime type is NOT known at the call site -- there is no caller at all -- so
   * the hierarchy is the only thing that can say which class's method may run the call.
   */
  private static final String PY =
      """
      import os


      class Runner:
          def run(self):
              return 'safe'


      class Base:
          pass


      class Clean(Base, Runner):
          def run(self):
              return 'safe'


      class Tainted(Base, Runner):
          def run(self):
              return os.environ.get('CMD')


      def handle(runner: Runner):
          os.system(runner.run())
      """;

  private static final String PHP =
      """
      <?php

      interface Runner
      {
          public function run();
      }

      class Base
      {
          public function run()
          {
              return "safe";
          }
      }

      class Clean extends Base implements Runner
      {
          public function run()
          {
              return "safe";
          }
      }

      class Tainted extends Base implements Runner
      {
          public function run()
          {
              return getenv("CMD");
          }
      }

      function handle(Runner $runner)
      {
          system($runner->run());
      }
      """;

  private static final String TS =
      """
      import { exec } from "child_process";

      interface Runner {
        run(): string;
      }

      class Base {
        run(): string {
          return "safe";
        }
      }

      class Clean extends Base implements Runner {
        run(): string {
          return "safe";
        }
      }

      class Tainted extends Base implements Runner {
        run(): string {
          return process.env.CMD ?? "";
        }
      }

      function handle(runner: Runner): void {
        exec(runner.run());
      }
      """;

  @Test
  @DisplayName("Python: the implementing class's method is the one that runs")
  void pythonTheImplementingClasssMethodIsTheOneThatRuns() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("iface_dispatch.py", PY);

    assertThat(ndjson)
        .as(
            "the receiver is declared as the interface, and the implementing class's method returns"
                + " the environment -- so the value it returns reaches the command, and only the"
                + " hierarchy can say that the implementing class may run the call")
        .contains(RULE);
  }

  @Test
  @DisplayName("PHP: the implementing class's method is the one that runs")
  void phpTheImplementingClasssMethodIsTheOneThatRuns() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs a Node interpreter");
    String ndjson = scan("iface_dispatch.php", PHP);

    assertThat(ndjson)
        .as(
            "the receiver is declared as the interface, and the implementing class's method returns"
                + " the environment -- so the value it returns reaches the command")
        .contains(RULE);
  }

  @Test
  @DisplayName("TypeScript: the implementing class's method is the one that runs")
  void tsTheImplementingClasssMethodIsTheOneThatRuns() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("iface_dispatch.ts", TS);

    assertThat(ndjson)
        .as(
            "the receiver is declared as the interface, and the implementing class's method returns"
                + " the environment -- so the value it returns reaches the command")
        .contains(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-interface-dispatch");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the taint one these claims are about. The families are
      // switched off by NAME rather than one flag at a time, because a flag added later defaults
      // to ON: a style rule that fires on the fixture would put a CWE of its own in the NDJSON,
      // and the claim would be reading somebody else's finding.
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      cfg.runTaint = true;
      int rc = new ScanRunner(cfg).run();
      assertThat(rc).as("the scan must succeed").isEqualTo(0);
      return Files.exists(outFile) ? Files.readString(outFile) : "";
    } finally {
      deleteRecursively(dir);
    }
  }

  /** Whether the Python front end can run here. */
  private static boolean pythonAvailable() {
    return PythonSidecarClient.locatePython() != null
        && PythonSidecarClient.locateScript(null) != null;
  }

  /** Whether the PHP front end can run here. */
  private static boolean phpAvailable() {
    return PhpSidecarClient.locateNode() != null && PhpSidecarClient.locateScript(null) != null;
  }

  /** Whether the TypeScript front end can run here. */
  private static boolean tsAvailable() {
    return TsSidecarClient.locateNode() != null && TsSidecarClient.locateScript(null) != null;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      var paths = walk.sorted(Comparator.reverseOrder()).toList();
      for (Path path : paths) {
        try {
          Files.deleteIfExists(path);
        } catch (Exception ignored) {
          // best effort: a file that cannot be deleted must not fail the test
        }
      }
    } catch (Exception ignored) {
      // best effort
    }
  }
}
