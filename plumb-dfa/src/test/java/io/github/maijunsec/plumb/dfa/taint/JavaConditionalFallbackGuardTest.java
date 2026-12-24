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

import io.github.maijunsec.plumb.dfa.checkers.taint.CommandInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The allow-list a CONDITIONAL FALLBACK writes.
 *
 * <h2>Why there is a second shape of guard</h2>
 *
 * <p>A guard that rejects the value and leaves the function is read by the branch: the value that
 * reaches the sink is the one the guard let through. A program may also REPLACE the value instead
 * of rejecting it:
 *
 * <pre>
 *   String processed = data.matches("^(asc|desc|name|created)$") ? data : "asc";
 * </pre>
 *
 * <p>Neither edge of that branch leaves the function -- the program takes the value on one path and
 * a literal of its own on the other -- so there is no rejecting edge to read. The value that
 * reaches the sink is the tested value on the path where the test held, and a literal of the
 * PROGRAM'S own on the path where it did not. A literal carries no tainted part at all, so the
 * bound over the tainted part is exactly the bound the test established.
 *
 * <h2>Why the shape decides it and not the polarity</h2>
 *
 * <p>The edge that keeps the tested value is the edge the test held on -- that is what the program
 * wrote, whichever way the condition was spelled. So the engine reads the two assignments and asks
 * which edge keeps the tested value, and the other edge has to write a LITERAL: if it wrote
 * something the program computed, the value there is the client's again.
 *
 * <h2>Why the controls matter</h2>
 *
 * <p>The first control is the same program with a condition that says nothing about the value: the
 * shape alone proves nothing, the PATTERN is what bounds it. The second control keeps the pattern
 * but falls back to the caller's own value, so the value that reaches the sink may be the one the
 * test rejected.
 */
@DisplayName("Taint: the allow-list a conditional fallback writes")
class JavaConditionalFallbackGuardTest {

  private static final String COMMAND_INJECTION = "dfa-taint-command-injection";

  /** The program that keeps the value only when the pattern holds. */
  private static final String JAVA_GUARDED =
      """
      package app;

      public class C {
        public void handle(String userInput) throws Exception {
          String data = userInput;
          String processed = data.matches("^(asc|desc|name|created)$") ? data : "asc";
          Runtime.getRuntime().exec("echo " + processed).waitFor();
        }
      }
      """;

  /** The same program without the pattern. */
  private static final String JAVA_UNGUARDED =
      """
      package app;

      public class C {
        public void handle(String userInput) throws Exception {
          String data = userInput;
          String processed = data.isEmpty() ? data : "asc";
          Runtime.getRuntime().exec("echo " + processed).waitFor();
        }
      }
      """;

  /**
   * The fallback keeps the caller's own value.
   *
   * <p>The control for the literal: the pattern still holds on one path, but the other path writes
   * the value the caller sent, so the bound does not survive the join.
   */
  private static final String JAVA_FALLBACK_TO_THE_CALLERS_VALUE =
      """
      package app;

      public class C {
        public void handle(String userInput) throws Exception {
          String data = userInput;
          String processed = data.matches("^(asc|desc|name|created)$") ? data : userInput;
          Runtime.getRuntime().exec("echo " + processed).waitFor();
        }
      }
      """;

  /** A value the pattern admits is one of the program's own words. */
  @Test
  @DisplayName("a conditional fallback suppresses the command finding in Java")
  void aConditionalFallbackSuppressesTheCommandFindingInJava(@TempDir Path directory)
      throws Exception {
    Path file = directory.resolve("C.java");
    Files.writeString(file, JAVA_GUARDED);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the value is one of the program's own words").isEmpty();
  }

  /** The same proof, without the pattern: the shape alone bounds nothing. */
  @Test
  @DisplayName("the command finding is found in Java when the condition says nothing")
  void theCommandFindingIsFoundInJavaWhenTheConditionSaysNothing(@TempDir Path directory)
      throws Exception {
    Path file = directory.resolve("C.java");
    Files.writeString(file, JAVA_UNGUARDED);

    List<Finding> findings = scan(file);

    assertThat(findings)
        .as("the source and the sink work; the pattern is the only difference")
        .isNotEmpty();
  }

  /**
   * A fallback to the caller's own value proves nothing.
   *
   * <p>The pattern holds on one path, but the other path writes the value the caller sent.
   */
  @Test
  @DisplayName("a fallback to the caller's own value proves nothing")
  void aFallbackToTheCallersValueProvesNothing(@TempDir Path directory) throws Exception {
    Path file = directory.resolve("C.java");
    Files.writeString(file, JAVA_FALLBACK_TO_THE_CALLERS_VALUE);

    List<Finding> findings = scan(file);

    assertThat(findings).as("the value that reaches the sink may be the caller's").isNotEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param file the file the source came from
   * @return the findings the command-injection rule reported
   */
  private static List<Finding> scan(Path file) throws Exception {
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    // A source that does not lower to functions cannot produce a finding, so a witness that
    // expects NO finding would pass for the wrong reason. The programs here must lower.
    assertThat(program.functions()).as("the source must lower to functions").isNotEmpty();

    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig config =
        new EngineConfig(
            base.sinkFamilies(),
            BuiltinFactKinds.registryWithBuiltins(),
            base.checkers(),
            base.cweMappings(),
            base.tuning(),
            base.receiverPassthroughTable(),
            base.languageSemantics(),
            base.argumentPassthrough());

    FindingReporter reporter =
        new DfaEngine(config, List.of(new CommandInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (COMMAND_INJECTION.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }
}
