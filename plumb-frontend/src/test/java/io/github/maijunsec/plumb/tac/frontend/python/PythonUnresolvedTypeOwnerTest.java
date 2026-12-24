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
 * The Python frontend: an attribute's type is what the class body says it is.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The owner of a call is the receiver's type, and the sink catalogue is written against that
 * name. A framework's class -- a SQLAlchemy {@code Session} -- is usually not in the program at
 * all, so the owner has to come from the SOURCE. In Python the source says it in the class body:
 * {@code def __init__(self, session: Session)} says what {@code self.session} is.
 *
 * <p><b>What the defect looked like.</b> A service that keeps its session in an attribute -- {@code
 * self.session.get(User, 1)} -- produced the key {@code <unknown>.get/2}: the method's name and a
 * placeholder instead of an owner. A call key without an owner addresses every method of that name
 * in every class, so the catalogue cannot claim it, and the program scans clean.
 *
 * <p><b>Why the annotated forms already worked.</b> The sidecar already read the type of a local
 * variable and of a parameter, so {@code session.get(User, 1)} in a function whose {@code session}
 * parameter is annotated already had its owner. What was missing was the ATTRIBUTE: the receiver of
 * a method is often one of the class's own, and an attribute's type is written in the class body.
 *
 * <p><b>And a class inherits its attributes.</b> A base class is a common shape -- a service that
 * keeps its session in one -- and the subclass that reads {@code self.session} does not declare it.
 * The lookup therefore walks the base classes: the class itself first, then the class it extends. A
 * subclass that redeclares the attribute shadows the base's, which is the order Python resolves the
 * name in.
 *
 * <p><b>Why this drives the real sidecar.</b> The annotation is a fact the SOURCE carries and the
 * sidecar reads: the class body is read before the methods are lowered, because a method's receiver
 * is often one of the attributes the constructor fills in.
 */
@DisplayName("Python: an attribute's type is what the class body says it is")
class PythonUnresolvedTypeOwnerTest {

  /** A service whose session lives in an attribute, typed by the constructor's parameter. */
  private static final String ATTRIBUTE =
      """
      from sqlalchemy.orm import Session


      class UserService:
          def __init__(self, session: Session):
              self.session = session

          def read(self):
              self.session.get(User, 1)
      """;

  /** The same shape, with nothing that says what the attribute is. */
  private static final String UNANNOTATED =
      """
      class UserService:
          def __init__(self, session):
              self.session = session

          def read(self):
              self.session.get(User, 1)
      """;

  /** A service that extends a base class which declares the attribute. */
  private static final String INHERITED =
      """
      from sqlalchemy.orm import Session


      class BaseService:
          def __init__(self, session: Session):
              self.session = session


      class UserService(BaseService):
          def read(self):
              self.session.get(User, 1)
      """;

  /** The same shape, with a base class that says nothing about the attribute. */
  private static final String INHERITED_UNANNOTATED =
      """
      class BaseService:
          def __init__(self, session):
              self.session = session


      class UserService(BaseService):
          def read(self):
              self.session.get(User, 1)
      """;

  @Test
  @DisplayName("a call on an attribute names the type the class body gives it")
  void aCallOnAnAttributeNamesTheTypeTheClassBodyGivesIt(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, ATTRIBUTE), "read");

    assertThat(keys)
        .as(
            "the catalogue matches on the owner, and the source writes the owner down: a key that"
                + " carries no owner addresses every method of that name in every class, so the"
                + " catalogue cannot claim the call and the program scans clean")
        .contains("Session.get/2");
  }

  @Test
  @DisplayName("a call on an attribute nothing names has no owner")
  void aCallOnAnAttributeNothingNamesHasNoOwner(@TempDir Path directory) throws IOException {
    List<String> keys = callKeysOf(translate(directory, UNANNOTATED), "read");

    assertThat(keys)
        .as(
            "nothing in the source says what the attribute is, so there is no owner to name: the"
                + " key says the method and a placeholder, which is the honest answer")
        .isNotEmpty()
        .noneMatch(key -> key.contains("Session."));
  }

  @Test
  @DisplayName("a call on an attribute the BASE class declares names the type it gives")
  void aCallOnAnAttributeTheBaseClassDeclaresNamesTheTypeItGives(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, INHERITED), "read");

    assertThat(keys)
        .as(
            "a class INHERITS the attributes of the class it extends, and the base class is what"
                + " declares the attribute: the subclass's own body says nothing about it, so a"
                + " lookup that stopped at the subclass would find no type at all")
        .contains("Session.get/2");
  }

  @Test
  @DisplayName("a call on an attribute the base class does not type has no owner")
  void aCallOnAnAttributeTheBaseClassDoesNotTypeHasNoOwner(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, INHERITED_UNANNOTATED), "read");

    assertThat(keys)
        .as(
            "the base class is walked, but it says nothing about the attribute either: there is"
                + " still no owner to name, and saying so is the honest answer")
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
