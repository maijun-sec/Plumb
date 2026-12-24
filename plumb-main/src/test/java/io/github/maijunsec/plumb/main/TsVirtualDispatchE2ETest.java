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

import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A call on a base-class reference may run the subclass's method -- in TypeScript too.
 *
 * <p><b>What the defect was.</b> The TypeScript side car declared the type channel in its
 * capabilities and then sent an empty array, because its translator never collected the class
 * declarations. So the engine's hierarchy table was empty for TypeScript, and the dispatch of the
 * previous round -- a call on a base-class reference may run the subclass's method -- had nothing
 * to dispatch on.
 *
 * <p><b>What the cases claim.</b> Three programs that differ in one thing each:
 *
 * <ul>
 *   <li>the class the receiver is declared as has a subclass that overrides the method and returns
 *       the environment -- the subclass's method is the body that runs, so its taint reaches the
 *       command;
 *   <li>the class the receiver is declared as has a subclass that does NOT override the method --
 *       the base class's method is the body that runs, and its constant is not a finding;
 *   <li>another class of the same name that does not inherit -- a call cannot reach it, so its
 *       taint is not part of the answer.
 * </ul>
 */
@DisplayName("A call on a base-class reference may run the subclass's method (TypeScript)")
class TsVirtualDispatchE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-command-injection";

  /** The subclass overrides the method and returns the environment. */
  private static final String TS_SUBCLASS =
      """
      import { exec } from "child_process";

      class Base {
        run(): string {
          return "safe";
        }
      }

      class Child extends Base {
        override run(): string {
          return process.env.CMD ?? "";
        }
      }

      function handle(base: Base): void {
        exec(base.run());
      }

      function main(): void {
        handle(new Child());
      }
      """;

  /** The control: the subclass inherits the method and does not override it. */
  private static final String TS_INHERITED =
      """
      import { exec } from "child_process";

      class Base {
        run(): string {
          return "safe";
        }
      }

      class Child extends Base {
        other(): string {
          return "safe";
        }
      }

      function handle(base: Base): void {
        exec(base.run());
      }

      function main(): void {
        handle(new Child());
      }
      """;

  /** The other control: a class of the same name that does not inherit from the base class. */
  private static final String TS_UNRELATED =
      """
      import { exec } from "child_process";

      class Base {
        run(): string {
          return "safe";
        }
      }

      class Other {
        run(): string {
          return process.env.CMD ?? "";
        }
      }

      function handle(base: Base): void {
        exec(base.run());
      }

      function main(): void {
        handle(new Base());
      }
      """;

  @Test
  @DisplayName("the subclass's method is the one that runs")
  void theSubclasssMethodIsTheOneThatRuns() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("dispatch_subclass.ts", TS_SUBCLASS);

    assertThat(ndjson)
        .as(
            "the receiver is declared as the base class, but the object is the subclass, and the"
                + " subclass's method is the body that runs -- so the value it returns reaches the"
                + " command")
        .contains(RULE);
    assertThat(ndjson).contains("CWE-78");
  }

  @Test
  @DisplayName("a subclass that inherits the method does not change the answer")
  void aSubclassThatInheritsTheMethodDoesNotChangeTheAnswer() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("dispatch_inherited.ts", TS_INHERITED);

    assertThat(ndjson)
        .as(
            "the subclass does not override the method, so the base class's method is the body that"
                + " runs, and the constant it returns is the program's own text")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("a class that does not inherit is not part of the dispatch")
  void aClassThatDoesNotInheritIsNotPartOfTheDispatch() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("dispatch_unrelated.ts", TS_UNRELATED);

    assertThat(ndjson)
        .as(
            "the Other class shares the method's name and returns the environment, but it does not"
                + " inherit from the base class, so the call on a base-class reference cannot reach"
                + " it")
        .doesNotContain(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-ts-virtual-dispatch");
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
