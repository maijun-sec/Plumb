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
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Python: the result of a call keeps its type, so the next call has an owner.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>A call's key is named after the type that owns it: {@code str.strip/0} is a method of the
 * string type, and {@code os.path.join/2} is a function of a module. A key whose owner is the
 * placeholder {@code <unknown>} names nothing: it addresses every method of that name in every
 * class, so no catalogue may claim it and the summary cache cannot resolve it.
 *
 * <p><b>What the defect was.</b> The side car knew the KIND of a call's result but did not write
 * the NAME down, and it could not answer for a receiver that was itself a call. So {@code
 * len(text).bit_length()} was lowered as {@code <unknown>.bit_length/0}, and so was {@code
 * input().strip()}.
 *
 * <p><b>What is still a placeholder.</b> A call of the program's own function may return anything,
 * so the type of its result is unknown and the key stays a placeholder: that is the honest answer,
 * and it is what the rule on a possibly-absent receiver is built on.
 */
@DisplayName("Python: the result of a call keeps its type")
class PythonResultTypeOwnerTest {

  /** A method called on the result of a built-in function, in one expression. */
  private static final String METHOD_ON_A_CALL =
      """
      def run():
          return input().strip()
      """;

  /** A method called on a name that holds the result of a built-in function. */
  private static final String METHOD_ON_A_NAME_THAT_HOLDS_A_CALL =
      """
      def run():
          size = len(input())
          return size.bit_length()
      """;

  /** A method called on the result of the program's own function, whose result may be anything. */
  private static final String METHOD_ON_THE_PROGRAMS_OWN_CALL =
      """
      def fetch():
          return input()


      def run():
          return fetch().strip()
      """;

  /** A built-in function the program takes for its own: its result is the program's own too. */
  private static final String METHOD_ON_A_SHADOWED_BUILTIN =
      """
      def run():
          length = len
          return length(input())
      """;

  @Test
  @DisplayName("a method on the result of a built-in function is named after its type")
  void aMethodOnTheResultOfABuiltinFunctionIsNamedAfterItsType(@TempDir Path directory)
      throws IOException {
    Scan scan = scan(directory, METHOD_ON_A_CALL);

    assertThat(scan.keys())
        .as(
            "input() is a str, so the method called on it is a method of the str type, and the"
                + " key says so: a placeholder owner names every method of that name in every"
                + " class, and no catalogue may claim it")
        .contains("str.strip/0");
  }

  @Test
  @DisplayName("a name that holds the result of a built-in function keeps its type")
  void aNameThatHoldsTheResultOfABuiltinFunctionKeepsItsType(@TempDir Path directory)
      throws IOException {
    Scan scan = scan(directory, METHOD_ON_A_NAME_THAT_HOLDS_A_CALL);

    assertThat(scan.keys())
        .as("len() is an int, so the method called on it is a method of the int type")
        .contains("int.bit_length/0");
  }

  @Test
  @DisplayName("the result of the program's own call keeps no type")
  void theResultOfTheProgramsOwnCallKeepsNoType(@TempDir Path directory) throws IOException {
    Scan scan = scan(directory, METHOD_ON_THE_PROGRAMS_OWN_CALL);

    assertThat(scan.keys())
        .as(
            "the program may return anything from its own function, so the type of the result is"
                + " unknown and the owner of the method call stays a placeholder")
        .noneMatch(key -> key.startsWith("str.strip"));
    assertThat(scan.keys())
        .as("the placeholder says that the owner is not known")
        .anyMatch(key -> key.startsWith("<unknown>"));
  }

  @Test
  @DisplayName("a built-in the program takes for its own says nothing about its result")
  void aBuiltinTheProgramTakesForItsOwnSaysNothingAboutItsResult(@TempDir Path directory)
      throws IOException {
    Scan scan = scan(directory, METHOD_ON_A_SHADOWED_BUILTIN);

    assertThat(scan.keys())
        .as(
            "the name is the program's own, so the language's table says nothing about what it"
                + " returns, and the key stays a placeholder")
        .noneMatch(key -> key.startsWith("builtins.len"));
  }

  /** What one lowering produced: the keys of the calls it makes. */
  private record Scan(List<String> keys) {}

  /**
   * Lower the source and collect the keys of the calls it makes.
   *
   * @param directory the project
   * @param source the Python source
   * @return the keys of the calls
   * @throws IOException when the source file could not be written
   */
  private static Scan scan(Path directory, String source) throws IOException {
    assumeTrue(
        PythonTestSupport.sidecarAvailable(),
        "the Python front end needs a Python 3 interpreter on the PATH");
    Path file = directory.resolve("app.py");
    Files.writeString(file, source);
    TacFrontend.ParseResult result = new PythonTacFrontend().parse(source, file, null);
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
    return new Scan(keys);
  }
}
