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
 * CWE-476: a call that MAKES an object cannot hand back an absent one.
 *
 * <p><b>What was wrong.</b> A dictionary the constructor made was reported as a value that might be
 * null. The rule's premise is that any value arriving from a call may be null -- the callee is
 * unknown, so a caller cannot assume otherwise -- and a call to a BUILT-IN TYPE breaks that
 * premise: {@code dict()} makes a dictionary, and a dictionary is made, so it is not absent.
 *
 * <p><b>Why the engine could not work it out.</b> A call looks the same whatever it made. The front
 * end is the one that knows, so it says so: a call to a built-in type carries the class it built,
 * and the engine reads that as "this call made an object".
 *
 * <p><b>What the cases claim.</b> The dictionary the constructor makes is silent, and so is the
 * list it makes, and so is the object used as a receiver. A call the analysis knows nothing about
 * is still doubted, because a call that built nothing keeps the doubt -- and a Java call result is
 * still doubted, because Java's methods return null often enough. A call of a name the MODULE
 * declares itself is doubted too, even when the name is spelled like a built-in type: the built-in
 * is not the one being called, and a function of the module's own makes whatever it likes.
 */
@DisplayName("A call that makes an object cannot hand back an absent one")
class ConstructedObjectIsNotNullTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /** A dictionary the constructor makes, then subscripts. */
  private static final String PYTHON_DICT_CONSTRUCTOR =
      """
      table = dict()
      table["a"] = 1
      """;

  /** A dictionary the constructor makes, then uses as a receiver. */
  private static final String PYTHON_DICT_CONSTRUCTOR_RECEIVER =
      """
      table = dict()
      value = table.get("a")
      print(value)
      """;

  /** A list the constructor makes, then subscripts. */
  private static final String PYTHON_LIST_CONSTRUCTOR =
      """
      items = list()
      items[0] = 1
      """;

  /** A call the analysis knows nothing about. */
  private static final String PYTHON_UNKNOWN_CALL =
      """
      def fetch():
          return input()

      value = fetch()
      first = value[0]
      print(first)
      """;

  /** A call of a name the MODULE declares itself, spelled like a built-in type. */
  private static final String PYTHON_MODULE_DECLARES_ITS_OWN =
      """
      def dict():
          return 1

      value = dict()
      first = value[0]
      print(first)
      """;

  /** A Java method whose result may be null. */
  private static final String JAVA_CALL_RESULT =
      """
      class Prog {
        void go() {
          String text = read();
          System.out.println(text.length());
        }
        String read() {
          return "x";
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  @DisplayName("Python: the dictionary the constructor made is not null")
  void pythonTheDictionaryTheConstructorMadeIsNotNull() throws Exception {
    List<Finding> found = scanPython(PYTHON_DICT_CONSTRUCTOR, "dict_constructor.py");

    assertThat(found)
        .as(
            "the call MADE a dictionary, and an object that is made is not the absent value the"
                + " rule doubts")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the list the constructor made is not null")
  void pythonTheListTheConstructorMadeIsNotNull() throws Exception {
    List<Finding> found = scanPython(PYTHON_LIST_CONSTRUCTOR, "list_constructor.py");

    assertThat(found).as("the call MADE a list, and a list is made and not absent").isEmpty();
  }

  @Test
  @DisplayName("Python: the object the constructor made is not null when it is a receiver")
  void pythonTheObjectTheConstructorMadeIsNotNullWhenItIsAReceiver() throws Exception {
    List<Finding> found = scanPython(PYTHON_DICT_CONSTRUCTOR_RECEIVER, "dict_receiver.py");

    assertThat(found).as("the receiver is an object the call made, so it is not absent").isEmpty();
  }

  @Test
  @DisplayName("Python: a call the analysis knows nothing about is still doubted")
  void pythonACallTheAnalysisKnowsNothingAboutIsStillDoubted() throws Exception {
    List<Finding> found = scanPython(PYTHON_UNKNOWN_CALL, "unknown_call.py");

    assertThat(found)
        .as(
            "the call built nothing the analysis can see, so the result may be absent -- and the"
                + " result is the container of a subscript")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a call of a name the module declares itself is still doubted")
  void pythonACallOfANameTheModuleDeclaresItselfIsStillDoubted() throws Exception {
    List<Finding> found = scanPython(PYTHON_MODULE_DECLARES_ITS_OWN, "module_declares.py");

    assertThat(found)
        .as(
            "the module declares a function of that name, so the call is a call of the module's"
                + " own function and not of the built-in -- and it made nothing the analysis can")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Java: a method's result is still doubted")
  void javaAMethodsResultIsStillDoubted() throws Exception {
    List<Finding> found = scanJava(JAVA_CALL_RESULT, "CallResult.java");

    assertThat(found)
        .as("a Java method returns null often enough, so its result is still doubted")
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
   * Runs a Java source through the front end and then through the rule.
   *
   * @param source the source text
   * @param name the file's name
   * @return the findings the rule reported
   */
  private List<Finding> scanJava(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    TacProgram program =
        new io.github.maijunsec.plumb.tac.translate.TacTranslator(
                new io.github.maijunsec.plumb.parser.JavaSourceParser().parse(file))
            .translate();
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
