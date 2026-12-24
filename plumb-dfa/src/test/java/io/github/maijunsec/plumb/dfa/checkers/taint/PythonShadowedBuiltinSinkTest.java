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
package io.github.maijunsec.plumb.dfa.checkers.taint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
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
 * CWE-94: a built-in the PROGRAM owns is not the built-in the catalogue names.
 *
 * <p><b>What was wrong.</b> A Python program that declared its own {@code eval} -- or its own
 * {@code input} -- was reported as a code injection: the front end named the call after the
 * built-in it shadowed, and the sink catalogue and the source catalogue both read that name as the
 * built-in.
 *
 * <p><b>Why both catalogues matter.</b> A call is a SINK when the catalogue names it, and a value
 * is a SOURCE when the catalogue names the call that produced it. The program's own {@code eval} is
 * not the built-in's sink, and the program's own {@code input} is not the built-in's source.
 *
 * <p><b>What the cases claim.</b> The program's own {@code eval} is silent, and the built-in {@code
 * eval} is reported. The program's own {@code input} is silent, and the built-in {@code input}
 * still carries the flow.
 */
@DisplayName("A built-in the program owns is not the built-in the catalogue names")
class PythonShadowedBuiltinSinkTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-code-injection";

  /** The program declares its own eval, so the call is a call of the program's own function. */
  private static final String PYTHON_PROGRAM_OWNS_EVAL =
      """
      def eval(text):
          return text.strip()


      value = input()
      eval(value)
      """;

  /** The built-in eval, which nobody took for its own. */
  private static final String PYTHON_BUILTIN_EVAL =
      """
      value = input()
      eval(value)
      """;

  /** The program declares its own input, so the value is not the built-in's source. */
  private static final String PYTHON_PROGRAM_OWNS_INPUT =
      """
      def input():
          return "fixed"


      value = input()
      eval(value)
      """;

  /** The built-in input, which nobody took for its own. */
  private static final String PYTHON_BUILTIN_INPUT =
      """
      value = input()
      eval(value)
      """;

  @TempDir Path tmp;

  @Test
  @DisplayName("Python: the program's own eval is not the built-in's sink")
  void pythonTheProgramsOwnEvalIsNotTheBuiltinsSink() throws Exception {
    List<Finding> found = scanPython(PYTHON_PROGRAM_OWNS_EVAL, "program_owns_eval.py");

    assertThat(found)
        .as("the program declares its own eval(), so the sink catalogue does not claim it")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the built-in eval is still the built-in's sink")
  void pythonTheBuiltinEvalIsStillTheBuiltinsSink() throws Exception {
    List<Finding> found = scanPython(PYTHON_BUILTIN_EVAL, "builtin_eval.py");

    assertThat(found)
        .as("the built-in eval evaluates code, and the catalogue still claims it")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: the program's own input is not the built-in's source")
  void pythonTheProgramsOwnInputIsNotTheBuiltinsSource() throws Exception {
    List<Finding> found = scanPython(PYTHON_PROGRAM_OWNS_INPUT, "program_owns_input.py");

    assertThat(found)
        .as(
            "the program declares its own input(), so its result is not where the user's input"
                + " comes from")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the built-in input is still the built-in's source")
  void pythonTheBuiltinInputIsStillTheBuiltinsSource() throws Exception {
    List<Finding> found = scanPython(PYTHON_BUILTIN_INPUT, "builtin_input.py");

    assertThat(found)
        .as("whatever the user types is attacker-controlled, and the built-in input still says so")
        .isNotEmpty();
  }

  /**
   * Runs a Python source through the front end and then through the rule.
   *
   * @param source the source text
   * @param name the file's name
   * @return the findings the rule reported
   */
  private List<Finding> scanPython(String source, String name) throws Exception {
    assumeTrue(PythonRuntime.locate() != null, "the Python front end needs a Python 3 interpreter");
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    TacFrontend.ParseResult result = new PythonTacFrontend().parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();
    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    return run(program);
  }

  /**
   * Runs a program through the engine with the rule on and nothing else.
   *
   * @param program the program
   * @return the findings the rule reported
   */
  private static List<Finding> run(TacProgram program) {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new CodeInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (RULE.equals(finding.ruleId())) {
        out.add(finding);
      }
    }
    return out;
  }
}
