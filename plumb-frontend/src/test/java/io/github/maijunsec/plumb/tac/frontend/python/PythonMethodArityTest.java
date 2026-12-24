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

import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The Python front end: a method is declared with the arity its call uses.
 *
 * <h2>Why the arity has to agree</h2>
 *
 * <p>A callee key names a method by its owner, its name and the number of parameters it takes. The
 * engine writes a method's SUMMARY under the key the DECLARATION gives it, and a call site reads it
 * under the key the CALL gives it. A key that names one method in two spellings is a lookup that
 * finds nothing.
 *
 * <p><b>What the defect was.</b> Python writes the receiver as the method's first parameter, so the
 * declaration counted one parameter more than the call did: the declaration said {@code
 * app.Only.run/1} and the call site said {@code Only.run/0}. Every other front end's declaration
 * leaves the receiver out -- Java's {@code this} is not a parameter, and neither is TypeScript's --
 * so Python was the only one whose two ends disagreed, and a method's summary was never found.
 *
 * <p><b>What it cost.</b> A method that returned something the program did not choose returned it
 * into a caller that could not see it, and every finding downstream of that call was missing.
 *
 * <h2>What this test pins</h2>
 *
 * <p>The two ends of the key agree: the arity the declaration carries is the arity the call uses.
 * The other cases pin the boundaries -- a plain function has no receiver and keeps its count, a
 * static method is called on the class and not on an instance, and a class method's receiver is the
 * class: none of them has a receiver that is an argument, so none of them has one to take off.
 */
@DisplayName("Python: a method is declared with the arity its call uses")
class PythonMethodArityTest {

  /** A class with one method, called on an instance. */
  private static final String INSTANCE_METHOD =
      """
      class Only:
          def run(self):
              return 'value'


      def caller():
          only = Only()
          only.run()
      """;

  /** A method with a parameter of its own. */
  private static final String METHOD_WITH_PARAMETER =
      """
      class Only:
          def run(self, value):
              return value


      def caller():
          only = Only()
          only.run('value')
      """;

  /** A function of the module: no receiver, so nothing is taken off its count. */
  private static final String PLAIN_FUNCTION =
      """
      def make_value():
          return 'value'


      def caller():
          make_value()
      """;

  /** A function of the module that takes a parameter of its own. */
  private static final String PLAIN_FUNCTION_WITH_PARAMETER =
      """
      def make_value(value):
          return value


      def caller():
          make_value('value')
      """;

  /** A static method: it is called on the class, so it has no receiver either. */
  private static final String STATIC_METHOD =
      """
      class Only:
          @staticmethod
          def make(value):
              return value


      def caller():
          Only.make('value')
      """;

  /** A class method: its receiver is the class, and the class is not an argument either. */
  private static final String CLASS_METHOD =
      """
      class Only:
          @classmethod
          def make(cls, value):
              return value


      def caller():
          Only.make('value')
      """;

  @Test
  @DisplayName("a method's declaration carries the arity its call uses")
  void aMethodsDeclarationCarriesTheArityItsCallUses(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, INSTANCE_METHOD);

    String declaration = canonicalKeyOf(functions, "run");
    String call = callKeyOf(functions, "caller", "run");

    assertThat(arityOf(declaration))
        .as(
            "the receiver is not an argument: the call writes it in the receiver slot and counts"
                + " the arguments, so the declaration that lists it counts one more parameter than"
                + " the call passes -- and the summary written under one key is read under the"
                + " other")
        .isEqualTo(arityOf(call));
    assertThat(methodNameOf(declaration)).isEqualTo("run");
    assertThat(methodNameOf(call)).isEqualTo("run");
  }

  @Test
  @DisplayName("a method with a parameter of its own keeps that parameter")
  void aMethodWithAParameterOfItsOwnKeepsThatParameter(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, METHOD_WITH_PARAMETER);

    String declaration = canonicalKeyOf(functions, "run");
    String call = callKeyOf(functions, "caller", "run");

    assertThat(arityOf(declaration))
        .as("the parameter the method declares is an argument, and it is counted")
        .isEqualTo(1);
    assertThat(arityOf(declaration)).isEqualTo(arityOf(call));
  }

  @Test
  @DisplayName("a function of the module keeps its own count")
  void aFunctionOfTheModuleKeepsItsOwnCount(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, PLAIN_FUNCTION);

    String declaration = canonicalKeyOf(functions, "make_value");
    String call = callKeyOf(functions, "caller", "make_value");

    assertThat(arityOf(declaration))
        .as("a function of the module has no receiver, so nothing is taken off its count")
        .isEqualTo(0);
    assertThat(arityOf(declaration)).isEqualTo(arityOf(call));
  }

  @Test
  @DisplayName("a function of the module that takes a parameter keeps that parameter")
  void aFunctionOfTheModuleThatTakesAParameterKeepsThatParameter(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translate(directory, PLAIN_FUNCTION_WITH_PARAMETER);

    String declaration = canonicalKeyOf(functions, "make_value");
    String call = callKeyOf(functions, "caller", "make_value");

    assertThat(arityOf(declaration))
        .as(
            "a function of the module has no receiver: what it takes off is its own parameter, and"
                + " taking it off would make the declaration disagree with the call in the other"
                + " direction")
        .isEqualTo(1);
    assertThat(arityOf(declaration)).isEqualTo(arityOf(call));
  }

  @Test
  @DisplayName("a static method has no receiver")
  void aStaticMethodHasNoReceiver(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, STATIC_METHOD);

    String declaration = canonicalKeyOf(functions, "make");
    String call = callKeyOf(functions, "caller", "make");

    assertThat(arityOf(declaration))
        .as(
            "a static method is called on the CLASS, not on an instance, so it has no receiver and"
                + " its count is the count of its arguments -- the one it declares")
        .isEqualTo(1);
    assertThat(arityOf(declaration)).isEqualTo(arityOf(call));
  }

  @Test
  @DisplayName("a class method has no receiver either")
  void aClassMethodHasNoReceiverEither(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translate(directory, CLASS_METHOD);

    String declaration = canonicalKeyOf(functions, "make");
    String call = callKeyOf(functions, "caller", "make");

    assertThat(arityOf(declaration))
        .as(
            "a class method's receiver is the CLASS, and the class is written in the receiver slot"
                + " and not passed as an argument, so it is not counted: what is left is the"
                + " parameter the method declares")
        .isEqualTo(1);
    assertThat(arityOf(declaration)).isEqualTo(arityOf(call));
  }

  // ------------------------------------------------------------- the harness

  private static List<TacFunction> translate(Path directory, String source) throws IOException {
    return PythonTestSupport.translateAll(directory, source);
  }

  /** The canonical key of the function with that name. */
  private static String canonicalKeyOf(List<TacFunction> functions, String name) {
    TacFunction function = PythonTestSupport.functionNamed(functions, name);
    assertThat(function).as("the function is in the translation").isNotNull();
    String canonical = CalleeKeyNormalizer.canonicalCalleeKey(function.signature());
    assertThat(canonical).as("the function's signature is a key the engine can read").isNotNull();
    return canonical;
  }

  /** The key of the call that function makes to that method. */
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

  /** The number of parameters a key counts. */
  private static int arityOf(String key) {
    int slash = key.lastIndexOf('/');
    assertThat(slash).as("the key carries an arity: %s", key).isGreaterThanOrEqualTo(0);
    return Integer.parseInt(key.substring(slash + 1));
  }

  /** The method a key names. */
  private static String methodNameOf(String key) {
    int slash = key.lastIndexOf('/');
    String qualified = slash < 0 ? key : key.substring(0, slash);
    int dot = qualified.lastIndexOf('.');
    return dot < 0 ? qualified : qualified.substring(dot + 1);
  }
}
