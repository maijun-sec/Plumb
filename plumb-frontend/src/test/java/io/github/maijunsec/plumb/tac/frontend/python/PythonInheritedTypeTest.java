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
 * The Python frontend: a class has the methods its base class gives it.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>A service that reaches a framework object very often makes it in a method the base class
 * declares: {@code class UserService(BaseService)} calls {@code self.make_session()}, and {@code
 * BaseService} is what declares it. The declaration is in the same file.
 *
 * <p><b>What the defect looked like.</b> The lookup asked only the class itself. A method the class
 * does not declare was simply not there, so the receiver had no type, and the call on it carried NO
 * owner: the key was {@code <unknown>.get/2}. A key without an owner addresses every method of that
 * name in every class, so the catalogue cannot claim it, and the program scans clean.
 *
 * <p><b>Why the declaration is enough.</b> The {@code ->} annotation is the source's own statement
 * about the result. A base class in another module declares nothing this sidecar can see, and the
 * receiver stays untyped -- which is the honest answer.
 *
 * <p><b>And a class inherits its methods.</b> The lookup therefore walks the base classes: the
 * class itself first, then the class it extends. A subclass that declares the method itself wins,
 * which is the order Python resolves the name in.
 *
 * <p><b>Why this drives the real sidecar.</b> The annotation is a fact the SOURCE carries and the
 * sidecar reads.
 */
@DisplayName("Python: a class has the methods its base class gives it")
class PythonInheritedTypeTest {

  /** A service whose session comes from a base class's method. */
  private static final String BASE_METHOD =
      """
      from sqlalchemy.orm import Session


      class BaseService:
          def make_session(self) -> Session:
              return Session()


      class UserService(BaseService):
          def read(self):
              session = self.make_session()
              session.get(User, 1)
      """;

  /** The same shape, with a base class that annotates nothing. */
  private static final String BASE_UNDECLARED =
      """
      class BaseService:
          def make_session(self):
              return None


      class UserService(BaseService):
          def read(self):
              session = self.make_session()
              session.get(User, 1)
      """;

  @Test
  @DisplayName("a method a base class declares gives the call the type that method declares")
  void aMethodABaseClassDeclaresGivesTheCallTheTypeThatMethodDeclares(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, BASE_METHOD), "read");

    assertThat(keys)
        .as(
            "the base class declares the method and what it returns, and the subclass has that"
                + " method -- without the base classes in the lookup the receiver had no type, so"
                + " the call on it addressed every method of that name and the catalogue could not"
                + " claim it")
        .contains("Session.get/2");
  }

  @Test
  @DisplayName("a method a base class declares nothing about leaves the call without an owner")
  void aMethodABaseClassDeclaresNothingAboutLeavesTheCallWithoutAnOwner(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, BASE_UNDECLARED), "read");

    assertThat(keys)
        .as(
            "nothing says what the method returns, so the receiver has no type and the call on it"
                + " has no owner: the key says the method and a placeholder, which is the honest"
                + " answer")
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
