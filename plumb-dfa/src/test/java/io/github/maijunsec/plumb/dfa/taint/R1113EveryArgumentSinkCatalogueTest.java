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

import io.github.maijunsec.plumb.dfa.checkers.taint.LogInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.config.SinkFamily;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend;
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
 * A sink that writes EVERY value it is given names every argument.
 *
 * <p><b>The gap.</b> The catalogue could name a fixed position, the receiver, or the last argument.
 * None of them names "the third of four", and a call like {@code console.log("one", "two", tainted,
 * "four")} puts the tainted value exactly there. How many values the call carries is the caller's
 * choice, so the position cannot be written down at all.
 *
 * <p><b>Which sinks write every argument.</b> The logging and printing functions of Go, TypeScript
 * and Python do: {@code log.Printf}, {@code log.Print}, {@code fmt.Printf}, {@code console.log},
 * {@code print}. Each of them writes the format string AND every value it was given.
 *
 * <p><b>Which do not.</b> The {@code F} family of Go's {@code fmt} takes the WRITER as its first
 * argument, and the writer is not written to. So {@code fmt.Fprintf} must NOT name every argument:
 * naming it would claim the writer is part of the output, and a tainted writer is not a finding
 * about the program's output. The boundary is pinned by the second test -- a rule that only ever
 * grows is a rule that eventually claims the wrong thing.
 *
 * <p>The end-to-end half runs the real TypeScript front end, because the argument positions are
 * what the front end emits: the catalogue's index is read against the call's own argument list, and
 * only the front end knows what that list looks like.
 */
@DisplayName("Taint: a sink that writes every argument")
class R1113EveryArgumentSinkCatalogueTest {

  private static final String LOG_RULE = "dfa-taint-log-injection";

  /**
   * A TypeScript program whose tainted value sits in the middle of the values a console call is
   * given.
   *
   * <p>Two things are true at once: the value is not the first argument (so a fixed index would
   * miss it) and it is not the last one either (so the last-argument sentinel would name the safe
   * value instead).
   */
  private static final String TS_SOURCE =
      """
      export function handler(input: string): void {
        console.log("one", "two", input, "four");
      }
      """;

  // ------------------------------------------------------------------ the catalogue

  @Test
  @DisplayName("the sinks that write every argument name every argument")
  void theSinksThatWriteEveryArgumentNameEveryArgument() {
    assertNamesEveryArgument("log.sinks", "log.Printf/2", SourceLanguage.GO);
    assertNamesEveryArgument("log.sinks", "log.Print/1", SourceLanguage.GO);
    assertNamesEveryArgument("log.sinks", "log.Logger.Printf/2", SourceLanguage.GO);
    assertNamesEveryArgument("log.sinks", "Console.log/1", SourceLanguage.TYPESCRIPT);
    assertNamesEveryArgument("log.sinks", "builtins.print/1", SourceLanguage.PYTHON3);
    assertNamesEveryArgument("log-injection.sinks", "log.Print/1", SourceLanguage.GO);
    assertNamesEveryArgument("log-injection.sinks", "log.Logger.Printf/2", SourceLanguage.GO);
    assertNamesEveryArgument("privacy.sinks", "fmt.Printf/2", SourceLanguage.GO);
    assertNamesEveryArgument("privacy.sinks", "log.Print/1", SourceLanguage.GO);
    assertNamesEveryArgument("pii.exfil.sinks", "log.Printf/2", SourceLanguage.GO);
    assertNamesEveryArgument("pii.exfil.sinks", "Console.log/1", SourceLanguage.TYPESCRIPT);
    assertNamesEveryArgument("pii.exfil.sinks", "builtins.print/1", SourceLanguage.PYTHON3);
    assertNamesEveryArgument("sensitive.exfil.sinks", "log.Printf/2", SourceLanguage.GO);
    assertNamesEveryArgument("sensitive.exfil.sinks", "Console.log/1", SourceLanguage.TYPESCRIPT);
    assertNamesEveryArgument("sensitive.exfil.sinks", "builtins.print/1", SourceLanguage.PYTHON3);
  }

  @Test
  @DisplayName("a sink that takes a writer does not name every argument")
  void aSinkThatTakesAWriterDoesNotNameEveryArgument() {
    // `fmt.Fprintf(w, format, v...)` -- the first argument is the WRITER, and the
    // writer is not written to. Naming every argument would claim it is.
    assertThat(positions("xss.sinks", "fmt.Fprintf/3", SourceLanguage.GO))
        .as("the writer is not part of the output")
        .doesNotContain(SinkFamily.ALL_USER_ARGS_ARG_INDEX);
    assertThat(positions("privacy.sinks", "fmt.Fprintf/3", SourceLanguage.GO))
        .as("the writer is not part of the output")
        .doesNotContain(SinkFamily.ALL_USER_ARGS_ARG_INDEX);
  }

  private static void assertNamesEveryArgument(
      String familyName, String callee, SourceLanguage language) {
    assertThat(positions(familyName, callee, language))
        .as("%s must name every argument for %s", familyName, callee)
        .contains(SinkFamily.ALL_USER_ARGS_ARG_INDEX);
  }

  private static int[] positions(String familyName, String callee, SourceLanguage language) {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    SinkFamily family =
        config
            .sinkFamilies()
            .byName(familyName)
            .orElseThrow(
                () -> new AssertionError("sink family missing from the catalogue: " + familyName));
    return family.argIndexesFor(callee, language);
  }

  // ------------------------------------------------------------------ end to end

  @Test
  @DisplayName("a tainted value in the middle of a console call reaches the log rule")
  void aTaintedValueInTheMiddleOfAConsoleCallReachesTheLogRule(@TempDir Path directory)
      throws IOException {
    assumeTrue(
        tsAvailable(),
        "the TypeScript front end needs Node and its compiler dependency: run npm ci in"
            + " plumb-frontend/ts-sidecar");

    Path file = directory.resolve("app.ts");
    Files.writeString(file, TS_SOURCE);

    List<Finding> findings =
        scan(
            new TsTacFrontend(SourceLanguage.TYPESCRIPT),
            TS_SOURCE,
            file,
            new LogInjectionChecker());

    assertThat(findings)
        .as("the value is the third of the four the console call is given")
        .anyMatch(f -> f.ruleId().equals(LOG_RULE) && f.message().contains("Console.log"));
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param frontend the front end that lowers the source
   * @param source the source text
   * @param file the file the source came from
   * @param checker the rule under test
   * @return the taint findings
   */
  private static List<Finding> scan(
      TacFrontend frontend, String source, Path file, DfaChecker checker) {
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
      if (finding.ruleId().startsWith("dfa-taint-")) findings.add(finding);
    }
    return findings;
  }

  /** Whether the TypeScript front end can run here. */
  private static boolean tsAvailable() {
    return nodeSidecarAvailable(
        TsSidecarClient.locateNode(), TsSidecarClient.locateScript(null), "typescript");
  }

  /**
   * Whether a Node sidecar can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the package the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean nodeSidecarAvailable(
      java.nio.file.Path node, java.nio.file.Path script, String packageName) {
    if (node == null || script == null) return false;
    if (!Files.exists(node) || !Files.exists(script)) return false;
    // The script sits in the sidecar's `src` directory, and the package it
    // imports sits in the sidecar root next to it.
    java.nio.file.Path moduleRoot = script.getParent();
    if (moduleRoot == null) return false;
    java.nio.file.Path root = moduleRoot.getParent();
    if (root == null) return false;
    return Files.isDirectory(root.resolve("node_modules").resolve(packageName));
  }
}
