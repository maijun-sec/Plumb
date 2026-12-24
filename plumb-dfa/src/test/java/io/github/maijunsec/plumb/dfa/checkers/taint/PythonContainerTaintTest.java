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
 * CWE-94: a black box carries the taint that sits inside a container.
 *
 * <p><b>What was wrong.</b> A program that put the user's input into a list and joined the list
 * into a string was not reported: {@code exec(",".join([value]))} builds a string out of the user's
 * data, and the string is what reaches the sink. The taint stopped at the join.
 *
 * <p><b>Why it stopped there.</b> The taint of a container lives in its ELEMENTS: the container
 * itself is clean, and the element holds the taint. A RESOLVED call that the catalogue says passes
 * its argument on asks the container what it yields, and the taint crosses. A BLACK BOX asked a
 * different question -- is the argument ITSELF tainted -- and the answer was no. The same question
 * asked twice with two answers is how a taint stops at a call and a finding goes missing.
 *
 * <p><b>What the cases claim.</b> A black box that receives a container holding tainted data hands
 * that taint on. A container of clean data hands nothing on. The resolved call that already asked
 * the right question still does, and the taint inside a container is found without a call at all.
 */
@DisplayName("A black box carries the taint that sits inside a container")
class PythonContainerTaintTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-code-injection";

  /** The user's input goes into a list, and the list is joined into a string. */
  private static final String PYTHON_JOIN_OF_A_LIST_THAT_HOLDS_TAINT =
      """
      def run():
          value = input()
          exec(",".join([value]))
      """;

  /** A list of clean values: there is nothing to carry. */
  private static final String PYTHON_JOIN_OF_CLEAN_VALUES =
      """
      def run():
          exec(",".join(["a", "b"]))
      """;

  /** The same shape, with a call the catalogue says passes its argument on. */
  private static final String PYTHON_STR_OF_A_LIST_THAT_HOLDS_TAINT =
      """
      def run():
          value = input()
          exec(str([value]))
      """;

  /** The taint inside a container, read out of it without any call. */
  private static final String PYTHON_AN_ELEMENT_READ_OUT_OF_A_LIST =
      """
      def run():
          value = input()
          items = [value]
          exec(items[0])
      """;

  @TempDir Path tmp;

  @Test
  @DisplayName("Python: a black box carries the taint inside a container")
  void pythonABlackBoxCarriesTheTaintInsideAContainer() throws Exception {
    List<Finding> found = scanPython(PYTHON_JOIN_OF_A_LIST_THAT_HOLDS_TAINT, "join_of_taint.py");

    assertThat(found)
        .as(
            "the list holds the user's input, the join builds a string out of the list, and the"
                + " string reaches the sink")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a container of clean values carries nothing")
  void pythonAContainerOfCleanValuesCarriesNothing() throws Exception {
    List<Finding> found = scanPython(PYTHON_JOIN_OF_CLEAN_VALUES, "join_of_clean.py");

    assertThat(found).as("nothing in the list came from outside, so nothing is carried").isEmpty();
  }

  @Test
  @DisplayName("Python: a call the catalogue names carries the taint inside a container")
  void pythonACallTheCatalogueNamesCarriesTheTaintInsideAContainer() throws Exception {
    List<Finding> found = scanPython(PYTHON_STR_OF_A_LIST_THAT_HOLDS_TAINT, "str_of_taint.py");

    assertThat(found)
        .as("the catalogue says the call passes its argument on, and the argument holds the taint")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: the taint inside a container is found without a call")
  void pythonTheTaintInsideAContainerIsFoundWithoutACall() throws Exception {
    List<Finding> found = scanPython(PYTHON_AN_ELEMENT_READ_OUT_OF_A_LIST, "element_read.py");

    assertThat(found)
        .as("the element holds the taint, and the element reaches the sink")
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
