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
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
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
 * CWE-476: a method of a Python value type returns a value.
 *
 * <p><b>What was wrong.</b> A Python program that stripped a line and then called a method on the
 * result was reported as a null dereference: {@code text.strip()} hands back a {@code str}, and the
 * rule doubted it because "a value that came from a call may be absent". No method of {@code str},
 * {@code bytes}, {@code int}, {@code bool} or {@code float} returns None -- those types are VALUES
 * and {@code None} is a value of its own type -- so the finding was a false positive.
 *
 * <p><b>Why only a method of a value type answers.</b> A method of the program's own class may
 * return anything, including None, and a free call of the program's own function may too. The owner
 * in the callee key says which method this is, and the receiver slot tells a method call from a
 * free one. A program may also take a built-in type's NAME for its own class -- {@code class str:}
 * -- and then the owner means the program's class; the program itself says so, and the doubt stays.
 *
 * <p><b>What the cases claim.</b> The result of a method of a value type is silent. The absent
 * value itself, a free call of the program, a method of the program's own class, a class named
 * after a value type, a method of a list, a declared return type and a Java string are all
 * reported.
 */
@DisplayName("A method of a Python value type returns a value")
class PythonMethodOfAValueTypeTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /** The result of a method of a str, and a method call on it. */
  private static final String PYTHON_STRIP_RESULT_THEN_USE =
      """
      text = input()
      cleaned = text.strip()
      cleaned.upper()
      """;

  /** The absent value itself. */
  private static final String PYTHON_NONE_THEN_STRIP =
      """
      text = None
      text.strip()
      """;

  /** A free call of the program's own function, which may return None. */
  private static final String PYTHON_PROGRAM_FUNCTION_MAY_RETURN_NONE =
      """
      def helper(text: str):
          return None


      text = input()
      out = helper(text)
      out.upper()
      """;

  /** A method of the program's own class, which may return None. */
  private static final String PYTHON_PROGRAM_CLASS_MAY_RETURN_NONE =
      """
      class Box:
          def strip(self):
              return None


      box = Box()
      out = box.strip()
      out.upper()
      """;

  /** A class of the program that is NAMED after a value type. */
  private static final String PYTHON_CLASS_NAMED_AFTER_A_VALUE_TYPE =
      """
      class str:
          def strip(self):
              return None


      box = str()
      out = box.strip()
      out.upper()
      """;

  /** A method of a list: a list is an object, and its methods may return None. */
  private static final String PYTHON_LIST_METHOD_RETURNS_NONE =
      """
      items = [1, 2]
      out = items.append(3)
      out.upper()
      """;

  /** A function of the program, whose declared return type is the program's own claim. */
  private static final String PYTHON_DECLARED_RETURN_THEN_STRIP =
      """
      def fetch() -> str:
          return "x"


      text = fetch()
      text.strip()
      """;

  /** A Java string from a call: a reference in every language here. */
  private static final String JAVA_STRING_FROM_A_CALL =
      """
      class T {
        String name() { return "x"; }
        void use() { String s = name(); s.length(); }
      }
      """;

  @TempDir Path tmp;

  @Test
  @DisplayName("Python: the result of a method of a str is not absent")
  void pythonTheResultOfAMethodOfAStrIsNotAbsent() throws Exception {
    List<Finding> found = scanPython(PYTHON_STRIP_RESULT_THEN_USE, "strip_result.py");

    assertThat(found)
        .as("no method of a str returns None, so the result is a value and there is nothing absent")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the absent value itself is still absent")
  void pythonTheAbsentValueItselfIsStillAbsent() throws Exception {
    List<Finding> found = scanPython(PYTHON_NONE_THEN_STRIP, "none_then_strip.py");

    assertThat(found)
        .as("None is None, and a method call on it is a dereference of nothing")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a free call of the program may return None")
  void pythonAFreeCallOfTheProgramMayReturnNone() throws Exception {
    List<Finding> found =
        scanPython(PYTHON_PROGRAM_FUNCTION_MAY_RETURN_NONE, "program_function.py");

    assertThat(found)
        .as(
            "the program's own function may return None, and a free call is told apart by its"
                + " receiver slot")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a method of the program's own class may return None")
  void pythonAMethodOfTheProgramsOwnClassMayReturnNone() throws Exception {
    List<Finding> found = scanPython(PYTHON_PROGRAM_CLASS_MAY_RETURN_NONE, "program_class.py");

    assertThat(found)
        .as("the owner names the program's own class, so the method is not a value type's")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a class named after a value type is the program's own")
  void pythonAClassNamedAfterAValueTypeIsTheProgramsOwn() throws Exception {
    List<Finding> found = scanPython(PYTHON_CLASS_NAMED_AFTER_A_VALUE_TYPE, "class_named_str.py");

    assertThat(found)
        .as("the program declares a class called str, so the name means the program's class")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a method of a list may return None")
  void pythonAMethodOfAListMayReturnNone() throws Exception {
    List<Finding> found = scanPython(PYTHON_LIST_METHOD_RETURNS_NONE, "list_append.py");

    assertThat(found)
        .as("list.append returns None, and a list is an object and not a value type")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a declared return type is the program's claim, not the language's")
  void pythonADeclaredReturnTypeIsTheProgramsClaimNotTheLanguages() throws Exception {
    List<Finding> found = scanPython(PYTHON_DECLARED_RETURN_THEN_STRIP, "declared_return.py");

    assertThat(found)
        .as(
            "Python does not enforce its annotations, so a function declared `-> str` may return"
                + " None")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Java: a string from a call is still a reference")
  void javaAStringFromACallIsStillAReference() throws Exception {
    List<Finding> found = scanJava(JAVA_STRING_FROM_A_CALL, "StringFromACall.java");

    assertThat(found)
        .as("a Java String is a reference, and a reference may be absent")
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
    ParsedSource parsed = new JavaSourceParser().parse(file);
    return run(new TacTranslator(parsed).translate());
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
