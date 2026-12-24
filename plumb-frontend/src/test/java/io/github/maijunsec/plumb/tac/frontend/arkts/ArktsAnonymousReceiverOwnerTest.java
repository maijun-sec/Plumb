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

import io.github.maijunsec.plumb.tac.frontend.CompileContext;
import io.github.maijunsec.plumb.tac.frontend.DefaultCompileContext;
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
 * The ArkTS frontend: the owner of a call whose receiver has no name.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>The ArkTS front end reads its source through the same compiler the TypeScript one does, so it
 * meets the same placeholders: an anonymous type is {@code __type} and the type of an object
 * literal is {@code __object}. Those are not identities -- two anonymous types in one file share
 * the name, and nothing in the program can be pointed at by it.
 *
 * <p>A call key is {@code owner.method/arity}, and the owner is what the sink catalogue matches on.
 * A catalogue claims {@code send} on a call whose receiver has no name -- the shape a receiver gets
 * when the compiler could not type it -- and would NOT claim it on {@code __type.send}. So an owner
 * that names nothing hides the sink from every rule that names a method, and the program scans
 * clean.
 */
@DisplayName("ArkTS: a receiver the compiler cannot name has no owner")
class ArktsAnonymousReceiverOwnerTest {

  /** A receiver whose type is an anonymous type literal: the compiler names it `__type`. */
  private static final String ANONYMOUS_TYPE =
      """
      export function go(res: { send(body: string): void }): void {
        res.send("x");
      }
      """;

  /** A receiver whose type is INFERRED from an object literal: the compiler names it `__object`. */
  private static final String INFERRED_OBJECT =
      """
      export function go(): void {
        const handler = { run(input: string): void {} };
        handler.run("x");
      }
      """;

  /** A receiver of a class the program declares: the compiler CAN name that class. */
  private static final String NAMED_CLASS =
      """
      export class Other {
        helper(): string {
          return "x";
        }
      }

      export function go(other: Other): void {
        other.helper();
      }
      """;

  @Test
  @DisplayName("a receiver typed by an anonymous type carries no owner")
  void aReceiverTypedByAnAnonymousTypeCarriesNoOwner(@TempDir Path directory) throws IOException {
    TacFunction go = translate(ANONYMOUS_TYPE, directory);

    assertThat(callKeyOf(go))
        .as(
            "the compiler's own name for an anonymous type is a placeholder, and a placeholder is"
                + " not an identity: the catalogue would not claim `__type.send`, so the sink would"
                + " sit there with every rule unable to see it")
        .isEqualTo("send/1");
  }

  @Test
  @DisplayName("a receiver whose type is inferred carries no owner")
  void aReceiverWhoseTypeIsInferredCarriesNoOwner(@TempDir Path directory) throws IOException {
    TacFunction go = translate(INFERRED_OBJECT, directory);

    assertThat(callKeyOf(go))
        .as(
            "the type of an object literal is the compiler's own placeholder too, and it names"
                + " nothing: two object literals in one file would share it")
        .isEqualTo("run/1");
  }

  @Test
  @DisplayName("a receiver of a named class still carries its owner")
  void aReceiverOfANamedClassStillCarriesItsOwner(@TempDir Path directory) throws IOException {
    TacFunction go = translate(NAMED_CLASS, directory);

    assertThat(callKeyOf(go))
        .as(
            "a class the program DECLARES has a name, and the name is what tells two methods of the"
                + " same name apart -- dropping it would make the key name every `helper` in the"
                + " program")
        .isEqualTo("app.Other.helper/0");
  }

  /** The call key of the first CALL in the function. */
  private static String callKeyOf(TacFunction function) {
    return function.instructions().stream()
        .filter(i -> i.kind == TacInstruction.Kind.CALL)
        .map(i -> i.calleeSig)
        .filter(key -> key != null && !key.isEmpty())
        .findFirst()
        .orElseThrow(() -> new AssertionError("the call is not in the stream"));
  }

  /** The function with the given name, translated through the real sidecar. */
  private static TacFunction translate(String source, Path directory) throws IOException {
    Path file = directory.resolve("app.ets");
    Files.writeString(file, source);
    Files.writeString(directory.resolve("build-profile.json5"), "{}\n");

    CompileContext context =
        new DefaultCompileContext(
            List.of(
                new CompileContext.Module(
                    "arkts", directory, List.of(), List.of(), List.of(), null)));

    try (ArktsTacFrontend frontend = new ArktsTacFrontend(SourceLanguage.ARKTS)) {
      assumeTrue(
          sidecarAvailable(),
          "the ArkTS front end needs Node and the sidecar's own compiler dependency: run npm ci in"
              + " plumb-frontend/arkts-sidecar");

      return frontend.parse(source, file, context).functions().stream()
          .filter(f -> "go".equals(f.name()))
          .findFirst()
          .orElseThrow(() -> new AssertionError("the function go is not in the stream"));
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
