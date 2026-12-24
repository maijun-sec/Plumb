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
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The Python frontend: the value a call produces is the type the callee declares.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The owner of a call is the receiver's type, and a session is very often made by a FACTORY:
 * {@code session = make_session()}. The factory says what it returns -- {@code def make_session()
 * -> Session} -- and the session variable holds exactly that.
 *
 * <p><b>What the defect looked like.</b> The variable had no type at all, so the call on it carried
 * no owner: the key was {@code <unknown>.get/2}. A call key without an owner addresses every method
 * of that name in every class, so the catalogue cannot claim it, and the program scans clean.
 *
 * <p><b>Why the declaration is enough.</b> The {@code ->} annotation is the source's own statement
 * about the result, and it is read from the module's own declarations: the function's own, or a
 * method's. A factory from another module declares nothing this sidecar can see, and the variable
 * stays untyped -- which is the honest answer.
 *
 * <p><b>Why the receiver has to be known too.</b> A factory held in an attribute -- {@code
 * self.factory.create()} -- is only reached when the attribute's type is known. An assignment that
 * BUILDS a class says what the attribute is: {@code self.factory = Factory()} names the class, so
 * no annotation is needed.
 *
 * <p><b>Why this drives the real sidecar.</b> The declaration is a fact the SOURCE carries and the
 * sidecar reads.
 */
@DisplayName("Python: a call's result is the type the callee declares")
class PythonCallResultTypeTest {

  /** A session made by a function of the module. */
  private static final String FUNCTION_FACTORY =
      """
      from sqlalchemy.orm import Session


      def make_session() -> Session:
          return Session()


      class UserService:
          def read(self):
              session = make_session()
              session.get(User, 1)
      """;

  /** A session made by a method of a class of the module, held in an attribute. */
  private static final String METHOD_FACTORY =
      """
      from sqlalchemy.orm import Session


      class Factory:
          def create(self) -> Session:
              return Session()


      class UserService:
          def __init__(self):
              self.factory = Factory()

          def read(self):
              session = self.factory.create()
              session.get(User, 1)
      """;

  /** The same shape, with a factory that declares nothing. */
  private static final String UNDECLARED =
      """
      def make_session():
          return None


      class UserService:
          def read(self):
              session = make_session()
              session.get(User, 1)
      """;

  @Test
  @DisplayName("a variable bound to a call holds the type the callee declares")
  void aVariableBoundToACallHoldsTheTypeTheCalleeDeclares(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, FUNCTION_FACTORY), "read");

    assertThat(keys)
        .as(
            "the factory declares what it returns, and the variable holds the result of the call:"
                + " without that type the call on the variable has no owner, so the catalogue"
                + " cannot claim it and the program scans clean")
        .contains("Session.get/2");
  }

  @Test
  @DisplayName("a variable bound to a method's call holds the type the method declares")
  void aVariableBoundToAMethodsCallHoldsTheTypeTheMethodDeclares(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, METHOD_FACTORY), "read");

    assertThat(keys)
        .as(
            "the method declares what it returns, and the attribute it is called on names the"
                + " class that declares it -- the construction in the constructor is what says so")
        .contains("Session.get/2");
  }

  @Test
  @DisplayName("a variable bound to a call that declares nothing has no type")
  void aVariableBoundToACallThatDeclaresNothingHasNoType(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, UNDECLARED), "read");

    assertThat(keys)
        .as(
            "nothing declares what the call returns, so the variable has no type and the call on"
                + " it has no owner: the key says the method and a placeholder, which is the"
                + " honest answer")
        .isNotEmpty()
        .noneMatch(key -> key.contains("Session."));
  }

  /**
   * Translate the source and return the functions it produced.
   *
   * @param directory the project
   * @param source the Python source
   * @return the translated functions
   * @throws IOException when the source file could not be written
   */
  private static List<TacFunction> translate(Path directory, String source) throws IOException {
    return PythonTestSupport.translateAll(directory, source);
  }

  /**
   * The keys of the calls one function makes.
   *
   * @param functions the translated functions
   * @param suffix the function's name, without the module it lives in
   * @return the keys, in the order the function makes them
   */
  private static List<String> callKeysOf(List<TacFunction> functions, String suffix) {
    TacFunction function = null;
    List<String> names = new ArrayList<>();
    for (TacFunction candidate : functions) {
      names.add(candidate.name());
      if (candidate.name().endsWith(suffix)) {
        function = candidate;
        break;
      }
    }
    assertThat(function)
        .as("the function is in the translation: %s -- the names are %s", suffix, names)
        .isNotNull();
    List<String> keys = new ArrayList<>();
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
    return keys;
  }
}
