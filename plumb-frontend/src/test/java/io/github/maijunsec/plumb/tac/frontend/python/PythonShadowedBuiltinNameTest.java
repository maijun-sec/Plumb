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
package io.github.maijunsec.plumb.tac.frontend.python;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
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
 * Python: a built-in the PROGRAM owns is not named after the built-in.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>A call is resolved by NAME, so a program that takes a built-in's name for its own means
 * something else by it. Python decides the scope of a name when the function is compiled, so a
 * local shadows the built-in for the whole body, and a name the MODULE binds is a global that every
 * function of the module sees.
 *
 * <p><b>What the defect looked like.</b> The front end named such a call after the built-in it
 * shadowed -- {@code builtins.eval/1} for a program that declares its own {@code eval}. Two
 * catalogues read that name: the SINK catalogue, which then reported the program's own function as
 * a code-injection sink, and the SOURCE catalogue, which then reported the program's own {@code
 * input()} as where the user's input comes from.
 *
 * <p><b>Why the program is asked.</b> The front end knows what the module declares and what each
 * scope binds, so it can say who owns a name. The language's table of the built-ins says nothing
 * about a name the program took for its own.
 *
 * <p><b>Why the sides are not all the same.</b> A method of a value type is named after the TYPE it
 * is a method of, and that is not a name the program took for its own -- so that one keeps its
 * name.
 */
@DisplayName("Python: a built-in the program owns is not named after the built-in")
class PythonShadowedBuiltinNameTest {

  /** The program declares a function called eval, so the name is the program's own. */
  private static final String PROGRAM_OWNS_EVAL =
      """
      def eval(text):
          return text.strip()


      value = input()
      eval(value)
      """;

  /** The built-in eval, which nobody took for its own. */
  private static final String BUILTIN_EVAL =
      """
      value = input()
      eval(value)
      """;

  /** A local of the name shadows the built-in for the whole body. */
  private static final String LOCAL_SHADOWS_EVAL =
      """
      def run(text):
          eval = text.strip
          return eval(text)


      value = input()
      run(value)
      """;

  /** The MODULE binds the name, so every function of the module sees the binding. */
  private static final String MODULE_BINDS_EVAL =
      """
      def evaluator(text):
          return text.strip()


      eval = evaluator

      value = input()
      eval(value)
      """;

  /** A method of a value type: the name it is named after is the TYPE's, not the program's. */
  private static final String METHOD_OF_A_VALUE_TYPE =
      """
      text = input()
      text.strip()
      """;

  @Test
  @DisplayName("a function of the program that takes a built-in's name is not named after it")
  void aFunctionOfTheProgramThatTakesABuiltinNameIsNotNamedAfterIt(@TempDir Path directory)
      throws IOException {
    Scan scan = scan(directory, PROGRAM_OWNS_EVAL);

    assertThat(scan.keys())
        .as(
            "the program declares its own eval(), so the call is a call of the program's own"
                + " function: naming it builtins.eval/1 is what made the sink catalogue report"
                + " it as a code-injection sink")
        .noneMatch(key -> key.startsWith("builtins.eval"));
    assertThat(scan.notices())
        .as(
            "the front end resolved the program's own function, so there is nothing to report"
                + " about the name: the notice is for a call it could not resolve")
        .noneMatch(notice -> notice.contains("the program binds this name"));
  }

  @Test
  @DisplayName("the built-in nobody took for its own is still named after it")
  void theBuiltinNobodyTookForItsOwnIsStillNamedAfterIt(@TempDir Path directory)
      throws IOException {
    Scan scan = scan(directory, BUILTIN_EVAL);

    assertThat(scan.keys())
        .as("the built-in eval is the built-in eval, and the catalogue claims it by that name")
        .contains("builtins.eval/1");
  }

  @Test
  @DisplayName("a local of the built-in's name shadows it for the whole body")
  void aLocalOfTheBuiltinsNameShadowsItForTheWholeBody(@TempDir Path directory) throws IOException {
    Scan scan = scan(directory, LOCAL_SHADOWS_EVAL);

    assertThat(scan.keys())
        .as(
            "Python decides the scope of a name when the function is compiled, so the local"
                + " shadows the built-in everywhere in the body, and the call is a call of the"
                + " local's value")
        .noneMatch(key -> key.startsWith("builtins.eval"));
  }

  @Test
  @DisplayName("the module binding the built-in's name shadows it for every function")
  void theModuleBindingTheBuiltinsNameShadowsItForEveryFunction(@TempDir Path directory)
      throws IOException {
    Scan scan = scan(directory, MODULE_BINDS_EVAL);

    assertThat(scan.keys())
        .as(
            "a name the module binds is a global, and every function of the module sees it, so"
                + " the built-in is not the one meant")
        .noneMatch(key -> key.startsWith("builtins.eval"));
  }

  @Test
  @DisplayName("a method of a value type keeps the name of the type it belongs to")
  void aMethodOfAValueTypeKeepsTheNameOfTheTypeItBelongsTo(@TempDir Path directory)
      throws IOException {
    Scan scan = scan(directory, METHOD_OF_A_VALUE_TYPE);

    assertThat(scan.keys())
        .as(
            "the name a method is named after is the TYPE's, and the program took no such name,"
                + " so the name stays")
        .contains("str.strip/0");
  }

  @Test
  @DisplayName("a call of a name the program binds is reported as one the front end cannot see")
  void aCallOfANameTheProgramBindsIsReportedAsOneTheFrontEndCannotSee(@TempDir Path directory)
      throws IOException {
    Scan scan = scan(directory, LOCAL_SHADOWS_EVAL);

    assertThat(scan.notices())
        .as(
            "the local holds a value the front end cannot see inside, so the call is a black box"
                + " and the front end says so")
        .anyMatch(notice -> notice.contains("the program binds this name"));
  }

  /** What one lowering produced: the keys of the calls and the front end's notices. */
  private record Scan(List<String> keys, List<String> notices) {}

  /**
   * Lower the source and collect what it says.
   *
   * <p><b>Why the STRUCTURED problems and not the plain ones.</b> The plain list carries what went
   * wrong with the FILE; a call the front end could not resolve is a fact about a FUNCTION, so it
   * travels in the structured list. The plain list is empty for a file whose every function merely
   * had something lowered inside it.
   *
   * @param directory the project
   * @param source the Python source
   * @return the keys of the calls it makes and the notices it produced
   * @throws IOException when the source file could not be written
   */
  private static Scan scan(Path directory, String source) throws IOException {
    assumeTrue(
        PythonTestSupport.sidecarAvailable(),
        "the Python front end needs a Python 3 interpreter on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, source);
    TacFrontend.StructuredParseResult result =
        new PythonTacFrontend().parseStructured(source, file, null);
    List<String> keys = new ArrayList<>();
    for (TacFunction function : result.functions()) {
      for (TacInstruction instruction : function.instructions()) {
        if (instruction.kind != TacInstruction.Kind.CALL
            && instruction.kind != TacInstruction.Kind.UNINTERPRETED) {
          continue;
        }
        String key = instruction.calleeSig;
        if (key != null && !key.isEmpty()) {
          keys.add(key);
        }
      }
    }
    List<String> notices = new ArrayList<>();
    for (TacProgram.FunctionProblem problem : result.problems()) {
      notices.add(problem.kind() + ": " + problem.message());
    }
    return new Scan(keys, notices);
  }
}
