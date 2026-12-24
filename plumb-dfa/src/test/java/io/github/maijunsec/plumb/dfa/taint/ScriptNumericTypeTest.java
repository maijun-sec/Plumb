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

import io.github.maijunsec.plumb.dfa.checkers.taint.IntOverflowChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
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
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.TacValueDomain;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A script language's number is a number, and the front end could not say more.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>TypeScript and JavaScript have no integer type: every number in them is an IEEE-754 double,
 * and the front end has nothing finer to say. So the TAC says {@code double} -- and the TAC also
 * says {@code double} for a Java {@code double}, where the type IS a claim the program made.
 *
 * <p>The integer-overflow family used to read the type alone and ask "is this arithmetic on an
 * integer type". A script's {@code double} says no, so the family was structurally DEAD in
 * JavaScript and TypeScript: no matter what the program wrote, a number the caller chose could
 * never reach an arithmetic operation and be reported.
 *
 * <pre>
 *   const count = parseInt(String(req.query.q), 10);
 *   const table = new ArrayBuffer(count * 64);
 * </pre>
 *
 * <p>The caller chooses the number and the program multiplies it. Nothing bounds it.
 *
 * <h2>Why the controls matter</h2>
 *
 * <p>The bounded twin is the same program with the bound the program can write: {@code Math.min}
 * and {@code Math.max}. The number is still the caller's, but the program decided how large it may
 * be, so the arithmetic has a bound and there is nothing to report.
 *
 * <p>The Java control is the same arithmetic on a Java {@code double}. There the type IS a claim,
 * and a float does not overflow the way an integer does -- so the family must NOT fire there.
 * Without that control the fix could be "a double is an integer everywhere", which would be a
 * different claim and a different rule.
 */
@DisplayName("Taint: a script language's number is a number")
class ScriptNumericTypeTest {

  /** The rule that asks whether the caller's number can overflow the arithmetic. */
  private static final String OVERFLOW_RULE = "dfa-taint-integer-overflow";

  /** The caller chooses the number and the program multiplies it. */
  private static final String TS_UNBOUNDED =
      """
      export function handler(req: any, res: any): void {
        const input = req.query.q;
        const count = parseInt(String(input), 10);
        const table = new ArrayBuffer(count * 64);
        res.json({ allocated: table.byteLength });
      }
      """;

  /** The same program, with the bound the program can write. */
  private static final String TS_BOUNDED =
      """
      export function handler(req: any, res: any): void {
        const input = req.query.q;
        const parsed = parseInt(String(input), 10);
        const count = Math.max(0, Math.min(parsed || 0, 1048576));
        const table = new ArrayBuffer(count * 64);
        res.json({ allocated: table.byteLength });
      }
      """;

  @Test
  @DisplayName("a caller's number reaches the arithmetic in TypeScript")
  void aCallersNumberReachesTheArithmeticInTypescript(@TempDir Path directory) throws Exception {
    assumeTrue(tsAvailable(), "the script front end needs Node and the typescript package");

    List<Finding> findings = scanScript(TS_UNBOUNDED, directory, "app.ts");

    assertThat(findings).as("the number is the caller's and nothing bounds it").isNotEmpty();
  }

  @Test
  @DisplayName("a number the program bounded does not")
  void aNumberTheProgramBoundedDoesNot(@TempDir Path directory) throws Exception {
    assumeTrue(tsAvailable(), "the script front end needs Node and the typescript package");

    List<Finding> findings = scanScript(TS_BOUNDED, directory, "app.ts");

    assertThat(findings).as("the program decided how large the number may be").isEmpty();
  }

  @Test
  @DisplayName("the type model is what tells the two doubles apart")
  void theTypeModelIsWhatTellsTheTwoDoublesApart() {
    // The script front end attaches a value domain to its numbers, so the type in the IR is
    // NOT the shared DOUBLE instance -- and the KIND is what the model has to ask.
    TacType scriptNumber = TacType.DOUBLE.withDomain(TacValueDomain.floating(11, 53));
    assertThat(scriptNumber).isNotSameAs(TacType.DOUBLE);

    assertThat(NumericTypeModel.isArithmeticHazardType(scriptNumber, SourceLanguage.TYPESCRIPT))
        .as("a script language has one numeric type, so its double stands for a number")
        .isTrue();
    assertThat(NumericTypeModel.isArithmeticHazardType(scriptNumber, SourceLanguage.JAVASCRIPT))
        .as("the same is true of JavaScript")
        .isTrue();
    assertThat(NumericTypeModel.isArithmeticHazardType(scriptNumber, SourceLanguage.JAVA))
        .as("a Java double is a claim the program made, and a float does not overflow")
        .isFalse();
    assertThat(NumericTypeModel.isArithmeticHazardType(scriptNumber, SourceLanguage.PYTHON3))
        .as("the claim is about the front end's type model, not about the type name")
        .isFalse();
  }

  /**
   * Run a script source through its front end, then through the engine.
   *
   * @param source the source text
   * @param directory the directory the file goes in
   * @param name the file name
   * @return the findings of the overflow rule
   */
  private static List<Finding> scanScript(String source, Path directory, String name)
      throws Exception {
    Path file = directory.resolve(name);
    Files.writeString(file, source);

    TacFrontend.ParseResult result =
        new TsTacFrontend(SourceLanguage.TYPESCRIPT).parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    return run(List.of(new IntOverflowChecker()), program);
  }

  /**
   * Run the program through the engine and keep the findings of the overflow rule.
   *
   * @param checkers the checkers to run
   * @param program the program to analyse
   * @return the findings of the overflow rule
   */
  private static List<Finding> run(List<DfaChecker> checkers, TacProgram program) {
    FindingReporter reporter =
        new DfaEngine(ConfigLoader.loadFromClasspath(), checkers, "global", null)
            .runWithGlobalStore(List.of(program), 1);

    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (OVERFLOW_RULE.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /**
   * Whether the script front end can run here.
   *
   * @return true when the front end can run
   */
  private static boolean tsAvailable() {
    Path node = TsSidecarClient.locateNode();
    Path script = TsSidecarClient.locateScript(null);
    if (node == null || script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("typescript"));
  }
}
