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

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The Python front end: a construction says what it builds, so a call on one names its class.
 *
 * <h2>Why the receiver's type is the whole question</h2>
 *
 * <p>A call's key is the owner's name, the method's name and the number of arguments. The owner is
 * the receiver's type, so a receiver with no type gives a call whose key names no class at all --
 * and a key that names no class addresses every method of that name in every class. The catalogue
 * cannot claim such a key, and the summary cache cannot resolve it.
 *
 * <p>The variable case was answered: {@code child = Child()} gives {@code child} the type {@code
 * Child}, and {@code child.run()} names it. Only the CONSTRUCTION was left out, so {@code
 * Child().run()} -- the same method, called on a fresh object -- named nothing.
 *
 * <h2>What it cost</h2>
 *
 * <p>The method was analysed and its own findings were reported. What it RETURNED never reached the
 * caller, because the call that should have carried it had no owner to carry it under.
 *
 * <h2>What this test pins</h2>
 *
 * <p>The construction names the class. The other cases pin the boundary: a class the module does
 * not declare names nothing (the sidecar knows no such class), and a call on the result of a
 * FUNCTION is not a construction either.
 */
@DisplayName("Python: a construction names the class the call is on")
class PythonReceiverTypeTest {

  /** A method called on a construction. */
  private static final String ON_A_CONSTRUCTION =
      """
      class Child:
          def run(self):
              return 'value'


      def caller():
          Child().run()
      """;

  /** The same method, called through a variable that holds the construction. */
  private static final String ON_A_VARIABLE =
      """
      class Child:
          def run(self):
              return 'value'


      def caller():
          child = Child()
          child.run()
      """;

  /** A construction of a class the module does not declare. */
  private static final String ON_A_FOREIGN_CLASS =
      """
      def caller():
          Unknown().run()
      """;

  /** A call on the result of a FUNCTION: a function is not a class. */
  private static final String ON_A_FUNCTION_CALL =
      """
      def helper():
          return 'value'


      def caller():
          helper().run()
      """;

  /** The owner the front end writes when it has none. */
  private static final String NO_OWNER = "<unknown>";

  @Test
  @DisplayName("a construction names the class the call is on")
  void aConstructionNamesTheClassTheCallIsOn(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, ON_A_CONSTRUCTION);

    String call = callKeyOf(functions, "caller", "run");

    assertThat(ownerOf(call))
        .as(
            "the construction says what it builds, so the call names that class: a key with no"
                + " owner addresses every method of that name in every class, and the catalogue"
                + " cannot claim it")
        .isEqualTo("Child");
  }

  @Test
  @DisplayName("a variable keeps naming the class it holds")
  void aVariableKeepsNamingTheClassItHolds(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, ON_A_VARIABLE);

    String call = callKeyOf(functions, "caller", "run");

    assertThat(ownerOf(call))
        .as("the variable's type was already answered, and the answer must not change")
        .isEqualTo("Child");
  }

  @Test
  @DisplayName("a class the module does not declare names no owner")
  void aClassTheModuleDoesNotDeclareNamesNoOwner(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, ON_A_FOREIGN_CLASS);

    String call = callKeyOf(functions, "caller", "run");

    assertThat(ownerOf(call))
        .as(
            "the sidecar knows no such class, so it names none: an owner it cannot vouch for would"
                + " be an owner that points at the wrong method")
        .isEqualTo(NO_OWNER);
  }

  @Test
  @DisplayName("the result of a function is not a construction")
  void theResultOfAFunctionIsNotAConstruction(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, ON_A_FUNCTION_CALL);

    String call = callKeyOf(functions, "caller", "run");

    assertThat(ownerOf(call))
        .as(
            "a function of the module is not a class, so the value it returns names no owner:"
                + " the sidecar cannot know what the function returns")
        .isEqualTo(NO_OWNER);
  }

  // ------------------------------------------------------------- the harness

  private static List<TacFunction> translate(Path directory, String source) throws IOException {
    return PythonTestSupport.translateAll(directory, source);
  }

  /**
   * The key of the call that function makes to that method.
   *
   * <p>Both kinds are read: a call whose owner is known is a CALL, and one whose owner is not is an
   * UNINTERPRETED.
   */
  private static String callKeyOf(List<TacFunction> functions, String caller, String method) {
    TacFunction function = PythonTestSupport.functionNamed(functions, caller);
    assertThat(function).as("the caller is in the translation").isNotNull();
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind != TacInstruction.Kind.CALL
          && instruction.kind != TacInstruction.Kind.UNINTERPRETED) {
        continue;
      }
      String key = instruction.calleeSig;
      if (key == null || key.isEmpty()) {
        continue;
      }
      if (method.equals(methodNameOf(key))) {
        return key;
      }
    }
    throw new AssertionError("the caller makes no call to " + method);
  }

  /** The owner a key names. */
  private static String ownerOf(String key) {
    int slash = key.lastIndexOf('/');
    String qualified = slash < 0 ? key : key.substring(0, slash);
    int dot = qualified.lastIndexOf('.');
    return dot < 0 ? qualified : qualified.substring(0, dot);
  }

  /** The method a key names. */
  private static String methodNameOf(String key) {
    int slash = key.lastIndexOf('/');
    String qualified = slash < 0 ? key : key.substring(0, slash);
    int dot = qualified.lastIndexOf('.');
    return dot < 0 ? qualified : qualified.substring(dot + 1);
  }
}
