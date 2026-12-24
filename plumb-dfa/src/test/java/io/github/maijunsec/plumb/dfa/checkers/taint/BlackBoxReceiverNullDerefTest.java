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
 * CWE-476: the receiver of a black-box call is dereferenced by that call.
 *
 * <p><b>What was wrong.</b> A value that came from a call may be null, and a member call on it
 * dereferences it -- so {@code value.upper()} on a value that came from a call is a null
 * dereference. The rule reported that in Java and in TypeScript, and not in Python: the Python
 * front end lowers a call whose callee it cannot resolve as a BLACK BOX, and the rule IGNORED every
 * black box in a language the API catalogue does not cover.
 *
 * <p><b>Why the catalogue was not the right place to stop.</b> The catalogue answers one question:
 * may this call's RESULT be absent? That question needs the API, because the engine cannot know
 * what a callee it cannot see returns. The RECEIVER is a different question, and the analysis
 * answers it: the receiver is a variable the analysis already knows may be null, and a member call
 * on it dereferences it in every language here.
 *
 * <p><b>What the cases claim.</b> The member call on a value that came from a call is reported, and
 * the controls are silent: a free call whose argument may be null (an argument is not a receiver),
 * a guarded member call, a member call on a value the program wrote, and a member call on an object
 * the program made. The Java case says the same shape is reported there too, which is what it was
 * already.
 */
@DisplayName("The receiver of a black-box call is dereferenced by that call")
class BlackBoxReceiverNullDerefTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-null-deref-from-return";

  /** A member call on a value that came from a call. */
  private static final String PYTHON_MEMBER_CALL =
      """
      def fetch():
          return input()

      value = fetch()
      print(value.upper())
      """;

  /** A free call whose argument may be null: an argument is not a receiver. */
  private static final String PYTHON_FREE_CALL =
      """
      def fetch():
          return input()

      value = fetch()
      print(value)
      """;

  /** The same member call, behind a guard that says the value is there. */
  private static final String PYTHON_GUARDED_MEMBER_CALL =
      """
      def fetch():
          return input()

      value = fetch()
      if value is not None:
          print(value.upper())
      """;

  /** A member call on a value the program wrote. */
  private static final String PYTHON_WRITTEN_RECEIVER =
      """
      value = "hello"
      print(value.upper())
      """;

  /** A member call on an object the program made. */
  private static final String PYTHON_MADE_RECEIVER =
      """
      table = dict()
      value = table.get("a")
      print(value)
      """;

  /** A Java method's result, used as a receiver. */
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
  @DisplayName("Python: the receiver of a black-box member call may be null")
  void pythonTheReceiverOfABlackBoxMemberCallMayBeNull() throws Exception {
    List<Finding> found = scanPython(PYTHON_MEMBER_CALL, "member_call.py");

    assertThat(found)
        .as(
            "the value came from a call, so it may be absent, and the member call dereferences it"
                + " -- whatever the callee is")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: the argument of a free call is not a receiver")
  void pythonTheArgumentOfAFreeCallIsNotAReceiver() throws Exception {
    List<Finding> found = scanPython(PYTHON_FREE_CALL, "free_call.py");

    assertThat(found)
        .as("the receiver slot holds the owner's name for a call that has no receiver")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: a guard silences the receiver")
  void pythonAGuardSilencesTheReceiver() throws Exception {
    List<Finding> found = scanPython(PYTHON_GUARDED_MEMBER_CALL, "guarded.py");

    assertThat(found).as("the program checked the value before using it").isEmpty();
  }

  @Test
  @DisplayName("Python: a receiver the program wrote is not in doubt")
  void pythonAReceiverTheProgramWroteIsNotInDoubt() throws Exception {
    List<Finding> found = scanPython(PYTHON_WRITTEN_RECEIVER, "written.py");

    assertThat(found).as("the program wrote the value, so it is there").isEmpty();
  }

  @Test
  @DisplayName("Python: a receiver the program made is not in doubt")
  void pythonAReceiverTheProgramMadeIsNotInDoubt() throws Exception {
    List<Finding> found = scanPython(PYTHON_MADE_RECEIVER, "made.py");

    assertThat(found).as("the program made the object, so it is there").isEmpty();
  }

  @Test
  @DisplayName("Java: a method's result is still reported as a receiver")
  void javaAMethodsResultIsStillReportedAsAReceiver() throws Exception {
    List<Finding> found = scanJava(JAVA_CALL_RESULT, "CallResult.java");

    assertThat(found)
        .as("a Java method returns null often enough, so the receiver may be absent")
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
