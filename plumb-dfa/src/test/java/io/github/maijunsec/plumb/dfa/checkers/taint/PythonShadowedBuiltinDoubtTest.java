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
 * CWE-476: a call of a name the PROGRAM binds is a call of the program's own value.
 *
 * <p><b>What the doubt is about.</b> The null-dereference rule doubts a value that arrives from a
 * call, because the callee is unknown and a caller cannot assume otherwise. A call of a name the
 * program binds is the strongest case of that: the value is the program's own, and the program may
 * return None from it.
 *
 * <p><b>Why the front end cannot carry the premise.</b> The front end names a call of a built-in
 * the program takes the name of after the program's own value, so the catalogue cannot name it --
 * and the catalogue is where the language's answers live. The program's own answer is in the
 * program, so the program is asked.
 *
 * <p><b>What the cases claim.</b> A local that shadows a built-in keeps the doubt. A name the
 * program does not bind is not the program's own value, and the built-in nobody took for its own
 * makes an object, which is not the absent value this rule doubts.
 */
@DisplayName("A call of a name the program binds is a call of the program's own value")
class PythonShadowedBuiltinDoubtTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /** A local of the built-in's name: the call is a call of the program's own value. */
  private static final String PYTHON_LOCAL_SHADOWS_THE_BUILTIN =
      """
      def run():
          dict = build_dict
          value = dict()
          return value[0]
      """;

  /** A name the program binds nowhere: the call is not the program's own value. */
  private static final String PYTHON_NAME_NOBODY_BINDS =
      """
      def run():
          value = missing()
          return value[0]
      """;

  /** The built-in nobody took for its own, which makes an object. */
  private static final String PYTHON_THE_BUILTIN_DICT =
      """
      def run():
          value = dict()
          return value[0]
      """;

  @TempDir Path tmp;

  @Test
  @DisplayName("Python: a local of the built-in's name keeps the doubt")
  void pythonALocalOfTheBuiltinsNameKeepsTheDoubt() throws Exception {
    List<Finding> found = scanPython(PYTHON_LOCAL_SHADOWS_THE_BUILTIN, "local_shadows.py");

    assertThat(found)
        .as(
            "the call is a call of the program's own value, and the program may return None from"
                + " it, so the result may be absent")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a name the program binds nowhere is not the program's own value")
  void pythonANameTheProgramBindsNowhereIsNotTheProgramsOwnValue() throws Exception {
    List<Finding> found = scanPython(PYTHON_NAME_NOBODY_BINDS, "nobody_binds.py");

    assertThat(found)
        .as("the program binds no value of that name, so the call is not the program's own value")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the built-in nobody took for its own makes an object")
  void pythonTheBuiltinNobodyTookForItsOwnMakesAnObject() throws Exception {
    List<Finding> found = scanPython(PYTHON_THE_BUILTIN_DICT, "builtin_dict.py");

    assertThat(found)
        .as("the built-in dict makes a dictionary, and an object that is made is not absent")
        .isEmpty();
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
        new DfaEngine(config, List.of(new NullDerefFromReturnDfaChecker()), "global", null)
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
