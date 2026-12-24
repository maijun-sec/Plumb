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
package io.github.maijunsec.plumb.tac.frontend.arkts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacDrop;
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
 * The ArkTS frontend: a callback passed as a value.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>{@code items.forEach((item) => { sink(item); })} passes a function literal as an argument. The
 * literal's body is CODE, and before this was handled it was not in the TAC at all: not as
 * instructions, and not as a drop either. The function around it reported full precision, the scan
 * reported success, and the code was simply gone -- so a sink inside a callback was never even
 * looked for.
 *
 * <p>So the body is lifted into a function of its own, and the captured values travel in a CLOSURE
 * OBJECT that is passed as the argument: a callback is called by the callee, not by a call the TAC
 * can see, so there is no call site at which the captured values could be handed over as arguments.
 * The body reads them out of the object instead, which is what lets the taint of a captured value
 * reach a sink inside the callback.
 *
 * <p>The assertions are about SHAPES: there is a function that holds the body, the body reads the
 * captured value out of the closure object, and the loss is recorded.
 */
@DisplayName("ArkTS: a callback passed as a value")
class ArktsCallbackArgumentTest {

  /** A callback whose body reaches a sink, and which captures a value from the scope. */
  private static final String CALLBACK =
      """
      export function runCallback(request: any): any {
        const tainted = request["cmd"];
        const items = [tainted];
        items.forEach((item) => {
          eval(tainted);
        });
        return request;
      }
      """;

  @Test
  @DisplayName("the body of a callback is a function of its own")
  void theBodyOfACallbackIsAFunctionOfItsOwn(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translateAll(CALLBACK, directory, "app.ets");

    TacFunction body =
        functions.stream()
            .filter(function -> !"runCallback".equals(function.name()))
            .findFirst()
            .orElseThrow(
                () ->
                    new AssertionError(
                        "the callback's body is not a function of its own: it is not in the TAC at"
                            + " all, so the code inside it is gone"));

    assertThat(body.instructions().stream().map(instruction -> instruction.calleeSig))
        .as("the body keeps its own code: the eval inside it has to be in the stream")
        .anyMatch(signature -> signature != null && signature.startsWith("eval.eval/"));
  }

  @Test
  @DisplayName("the body reads the captured value out of the closure object")
  void theBodyReadsTheCapturedValueOutOfTheClosureObject(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(CALLBACK, directory, "app.ets");

    TacFunction body =
        functions.stream()
            .filter(function -> !"runCallback".equals(function.name()))
            .findFirst()
            .orElseThrow(
                () ->
                    new AssertionError(
                        "the callback's body is not a function of its own, so there is nothing to"
                            + " read the captured value out of"));

    boolean readsTheObject =
        body.instructions().stream()
            .filter(instruction -> instruction.kind == TacInstruction.Kind.ARRAYLOAD)
            .anyMatch(
                instruction ->
                    instruction.lhs1 != null
                        && instruction.lhs1.toString().contains("closure$object"));

    assertThat(readsTheObject)
        .as(
            "the captured value travels in the closure object, so the body has to read it out of"
                + " that object -- otherwise the taint of the captured value never reaches the"
                + " body")
        .isTrue();
  }

  @Test
  @DisplayName("the closure object is passed as the argument")
  void theClosureObjectIsPassedAsTheArgument(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translateAll(CALLBACK, directory, "app.ets");
    TacFunction outer =
        functions.stream()
            .filter(function -> "runCallback".equals(function.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the function runCallback is not in the stream"));

    boolean passesTheObject =
        outer.instructions().stream()
            .filter(instruction -> instruction.kind == TacInstruction.Kind.CALL)
            .anyMatch(
                instruction ->
                    instruction.args != null
                        && instruction.args.stream()
                            .anyMatch(argument -> argument.toString().contains("closure$object")));

    assertThat(passesTheObject)
        .as("the closure object is the argument, so the callback's captures reach the body")
        .isTrue();
  }

  @Test
  @DisplayName("the loss the lifting cannot model is recorded")
  void theLossTheLiftingCannotModelIsRecorded(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translateAll(CALLBACK, directory, "app.ets");
    TacFunction outer =
        functions.stream()
            .filter(function -> "runCallback".equals(function.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the function runCallback is not in the stream"));

    assertThat(outer.drops())
        .as(
            "the callback's body runs in a function of its own, so what it does to the scope"
                + " around it does not reach that scope")
        .extracting(TacDrop::construct)
        .contains("callback-body");
    assertThat(outer.irPrecision())
        .as("a recorded loss must not be reported as full precision")
        .isNotEqualTo(IrPrecision.SOURCE_FULL);
  }

  // ---- the harness ---------------------------------------------------------------------------

  /** Every function the front end produced, translated through the real sidecar. */
  private static List<TacFunction> translateAll(String source, Path directory, String fileName)
      throws IOException {
    Path file = directory.resolve(fileName);
    Files.writeString(file, source);

    try (ArktsTacFrontend frontend = new ArktsTacFrontend(SourceLanguage.ARKTS)) {
      assumeTrue(
          sidecarAvailable(),
          "the ArkTS front end needs Node and the sidecar's own compiler dependency: run npm"
              + " ci in plumb-frontend/arkts-sidecar");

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
    if (ArktsSidecarClient.locateNode() == null) {
      return false;
    }
    Path script = ArktsSidecarClient.locateScript(null);
    if (script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null
        && Files.isDirectory(root.resolve("node_modules").resolve("ohos-typescript"));
  }
}
