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
package io.github.maijunsec.plumb.tac.frontend.ts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The TypeScript front end: a method assigned onto a prototype.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>{@code Runner.prototype.run = function (cmd) { ... }} is how JavaScript was written before
 * ES6, and it is still how a lot of JavaScript is written. The body is CODE: the method is a
 * function of the program, and a sink inside it is a sink.
 *
 * <p>Before this was handled, the assignment lowered its right-hand side as a VALUE, the value
 * branch said "a function used as a value has no TAC lowering", and the body was gone. Every other
 * shape of a function literal reached the TAC as a function of its own -- a variable's initialiser,
 * a callback argument, an immediately invoked function, a returned closure -- and this one had no
 * case at all. So a file written in that style had no method analysed in it, and the reading said
 * nothing about that: the file looked clean.
 *
 * <h2>What the assertions are about</h2>
 *
 * <p>SHAPES, and one naming rule: the lifted method carries the class's identity and the property's
 * name, so it is spelled the way a method declared inside the class body is spelled. The definition
 * and the call site then name the method the same way and cannot drift apart.
 *
 * <p>The last case pins the boundary that is NOT modelled: a property that is not a prototype's --
 * {@code obj.run = function () {}} -- has no class the front end can name, so its body stays
 * unread.
 */
@DisplayName("TypeScript: a method assigned onto a prototype")
class TsPrototypeMethodLiftingTest {

  /** A method written the old way, whose body reaches a sink. */
  private static final String PROTOTYPE_METHOD =
      """
      function Runner() {}

      Runner.prototype.run = function (cmd: string) {
        require("child_process").exec(cmd);
      };
      """;

  /** The same body written as a method of the class body. */
  private static final String CLASS_METHOD =
      """
      class Runner {
        run(cmd: string) {
          require("child_process").exec(cmd);
        }
      }
      """;

  /** The same body assigned to a property that is not a prototype's. */
  private static final String INSTANCE_PROPERTY =
      """
      function Runner() {}

      const runner = new Runner();
      runner.run = function (cmd: string) {
        require("child_process").exec(cmd);
      };
      """;

  @Test
  @DisplayName("the body of a prototype-assigned method is a function of its own")
  void theBodyOfAPrototypeAssignedMethodIsAFunctionOfItsOwn(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(PROTOTYPE_METHOD, directory, "app.ts");

    assertThat(functions)
        .as(
            "the body is CODE: the method is a function of the program, and a sink inside it is a"
                + " sink -- so the call to the sink has to be in the stream")
        .anySatisfy(
            function ->
                assertThat(
                        function.instructions().stream()
                            .filter(instruction -> instruction.kind == TacInstruction.Kind.CALL)
                            .map(instruction -> instruction.calleeSig)
                            .filter(signature -> signature != null)
                            .toList())
                    // An inline `require("child_process").exec(cmd)` has no owner the front end
                    // can name, so it arrives as the bare `exec/1` -- and the sink catalogue
                    // carries a bare form for exactly that case.
                    .anyMatch(signature -> signature.startsWith("exec/")));
  }

  @Test
  @DisplayName("the lifted method carries the class's name and the property's name")
  void theLiftedMethodCarriesTheClasssNameAndThePropertysName(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(PROTOTYPE_METHOD, directory, "app.ts");

    TacFunction method =
        functions.stream()
            .filter(function -> function.signature().contains("Runner.run"))
            .findFirst()
            .orElseThrow(
                () ->
                    new AssertionError(
                        "no function is named after the class and the property: the signature is"
                            + " "
                            + functions.stream().map(TacFunction::signature).toList()));

    assertThat(method.enclosingClass())
        .as("the owner is the class the prototype names, so the method belongs to it")
        .contains("Runner");
  }

  @Test
  @DisplayName("the same body written as a class method is named the same way")
  void theSameBodyWrittenAsAClassMethodIsNamedTheSameWay(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(CLASS_METHOD, directory, "app.ts");

    assertThat(functions.stream().map(TacFunction::signature).toList())
        .as(
            "one shape, one name: a method assigned onto a prototype and a method declared inside"
                + " the class body are the same method, so the two spellings have to agree")
        .anyMatch(signature -> signature.contains("Runner.run"));
  }

  @Test
  @DisplayName("a property that is not a prototype's keeps its body unread")
  void aPropertyThatIsNotAPrototypesKeepsItsBodyUnread(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translateAll(INSTANCE_PROPERTY, directory, "app.ts");

    assertThat(
            functions.stream()
                .flatMap(function -> function.instructions().stream())
                .filter(instruction -> instruction.kind == TacInstruction.Kind.CALL)
                .map(instruction -> instruction.calleeSig)
                .filter(signature -> signature != null)
                .toList())
        .as(
            "an instance property has no class the front end can name, so it is not a method"
                + " declaration and its body stays unread -- the boundary is deliberate and it is"
                + " the only shape that is not lifted")
        .noneMatch(signature -> signature.startsWith("exec/"));
  }

  // ---- the harness ---------------------------------------------------------------------------

  /** Every function the front end produced, translated through the real sidecar. */
  private static List<TacFunction> translateAll(String source, Path directory, String fileName)
      throws IOException {
    Path file = directory.resolve(fileName);
    Files.writeString(file, source);

    try (TsTacFrontend frontend = new TsTacFrontend(SourceLanguage.TYPESCRIPT)) {
      assumeTrue(
          sidecarAvailable(),
          "the TypeScript front end needs Node and the sidecar's own compiler dependency: run npm"
              + " ci in plumb-frontend/ts-sidecar");

      TacFrontend.ParseResult result = frontend.parse(source, file, null);
      return result.functions();
    }
  }

  /**
   * Whether the sidecar can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the compiler the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean sidecarAvailable() {
    if (TsSidecarClient.locateNode() == null) {
      return false;
    }
    Path script = TsSidecarClient.locateScript(null);
    if (script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("typescript"));
  }
}
