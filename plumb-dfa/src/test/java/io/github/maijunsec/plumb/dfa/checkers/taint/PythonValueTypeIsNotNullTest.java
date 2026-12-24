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
 * CWE-476: a Python value type cannot be absent.
 *
 * <p><b>What was wrong.</b> A Python program that read a line and called a method on it was
 * reported as a null dereference: {@code text = input()} hands back a {@code str}, and the rule
 * doubted it because "a value that came from a call may be absent". In Python a {@code str} is a
 * VALUE -- {@code None} is a value of its own type -- so a value of that kind cannot be absent, and
 * the finding was a false positive.
 *
 * <p><b>Why the built-ins answer and the program does not.</b> The kind of a call's result comes
 * from the front end. For a built-in it is the LANGUAGE's statement ({@code input()} returns a
 * {@code str}); for a function of the program it is an ANNOTATION, and Python does not enforce its
 * annotations. So only a built-in answers for its result, and a call of the program's own function
 * keeps the doubt.
 *
 * <p><b>What the cases claim.</b> The text, the number, the count and the list the built-in returns
 * are silent: none of them can be None. The absent value itself, the declared return type and the
 * Java string are reported: the first is None, the second is the program's own claim, and the third
 * is a reference in every language here. A program that takes the built-in's NAME for its own is
 * reported as well: the language's table of the built-in says nothing about a call of the program's
 * own function.
 */
@DisplayName("A Python value type cannot be absent")
class PythonValueTypeIsNotNullTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /** A text the built-in returns, and a method call on it. */
  private static final String PYTHON_INPUT_THEN_STRIP =
      """
      text = input()
      text.strip()
      """;

  /** A number the built-in returns, and a method call on it. */
  private static final String PYTHON_INT_THEN_BIT_LENGTH =
      """
      count = int(input())
      count.bit_length()
      """;

  /** A count the built-in returns, and a method call on it. */
  private static final String PYTHON_LEN_THEN_BIT_LENGTH =
      """
      text = input()
      size = len(text)
      size.bit_length()
      """;

  /** A list the built-in returns, and a method call on it. */
  private static final String PYTHON_SORTED_THEN_APPEND =
      """
      items = sorted([3, 1])
      items.append(2)
      """;

  /** The absent value itself. */
  private static final String PYTHON_NONE_THEN_STRIP =
      """
      text = None
      text.strip()
      """;

  /** A function of the program, whose declared return type is the program's own claim. */
  private static final String PYTHON_DECLARED_RETURN_THEN_STRIP =
      """
      def fetch() -> str:
          return "x"


      text = fetch()
      text.strip()
      """;

  /** A program that takes the built-in's name for its own. */
  private static final String PYTHON_SHADOWED_BUILTIN_THEN_STRIP =
      """
      def input():
          return None


      text = input()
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
  @DisplayName("Python: the text a built-in returns is not absent")
  void pythonTheTextABuiltinReturnsIsNotAbsent() throws Exception {
    List<Finding> found = scanPython(PYTHON_INPUT_THEN_STRIP, "input_then_strip.py");

    assertThat(found)
        .as("a str is a value, and None is a value of its own type, so a str cannot be None")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the number a built-in returns is not absent")
  void pythonTheNumberABuiltinReturnsIsNotAbsent() throws Exception {
    List<Finding> found = scanPython(PYTHON_INT_THEN_BIT_LENGTH, "int_then_bit_length.py");

    assertThat(found)
        .as("an int cannot be None, so the method call on it is not a dereference")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the count a built-in returns is not absent")
  void pythonTheCountABuiltinReturnsIsNotAbsent() throws Exception {
    List<Finding> found = scanPython(PYTHON_LEN_THEN_BIT_LENGTH, "len_then_bit_length.py");

    assertThat(found).as("len() returns an int, and an int cannot be None").isEmpty();
  }

  @Test
  @DisplayName("Python: the list a built-in returns is not absent")
  void pythonTheListABuiltinReturnsIsNotAbsent() throws Exception {
    List<Finding> found = scanPython(PYTHON_SORTED_THEN_APPEND, "sorted_then_append.py");

    assertThat(found).as("sorted() returns a list, and a list cannot be None").isEmpty();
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
  @DisplayName("Python: a declared return type is the program's claim, not the language's")
  void pythonADeclaredReturnTypeIsTheProgramsClaimNotTheLanguages() throws Exception {
    List<Finding> found = scanPython(PYTHON_DECLARED_RETURN_THEN_STRIP, "declared_return.py");

    assertThat(found)
        .as(
            "Python does not enforce its annotations, so a function declared `-> str` may return"
                + " None, and the doubt stays")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a built-in the program takes the name of is the program's own")
  void pythonABuiltinTheProgramTakesTheNameOfIsTheProgramsOwn() throws Exception {
    List<Finding> found = scanPython(PYTHON_SHADOWED_BUILTIN_THEN_STRIP, "shadowed_builtin.py");

    assertThat(found)
        .as(
            "the program declares its own input(), so the language's table of the built-in says"
                + " nothing about what this call returns")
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
