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
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The ArkTS frontend: a type the compiler cannot resolve is named by the annotation.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The owner of a call is the receiver's type, and the sink catalogue is written against that
 * name. When the receiver's class is a FRAMEWORK's class -- from a package the project does not
 * install, or does not resolve -- the compiler's type of the receiver is {@code any}, and {@code
 * any} has no name to give. The call then carries NO owner, and a call key without an owner
 * addresses every method of that name in every class: the catalogue cannot claim it, and the
 * program scans clean.
 *
 * <p><b>What the defect looked like.</b> An ORM service -- {@code this.em.find("User", id)} with
 * {@code private em!: EntityManager} -- produced the key {@code find/2}: the method's name and
 * nothing else. The ORM rules, which match on the owner, never saw the call.
 *
 * <p><b>Why this file exists next to the sibling one.</b> The ArkTS sidecar is a DIFFERENT program
 * on a DIFFERENT compiler build, and one catalogue entry has to serve both languages -- so the two
 * sidecars have to agree on the shape, and a change that is verified on one sidecar and assumed on
 * the other is a change that is verified once.
 *
 * <p><b>Why the fallback is not the answer for everything.</b> A field whose type says nothing --
 * {@code private em: any} -- still has no owner: {@code any} names no class. The key stays {@code
 * find/2}, and that is the honest answer.
 *
 * <p><b>Why this drives the real sidecar.</b> The annotation is a fact the COMPILER knows and the
 * sidecar asks it for: the declaration's own node carries it. A test that only checked a mapping
 * would pass if the sidecar stopped asking -- and that is exactly the failure this is about.
 */
@DisplayName("ArkTS: a type the compiler cannot resolve is named by the annotation")
class ArktsUnresolvedTypeOwnerTest {

  /** A framework's class: the package it comes from is NOT installed, so it cannot be resolved. */
  private static final String ANNOTATED =
      """
      import { EntityManager } from "typeorm";

      export class UserService {
        private em!: EntityManager;

        find(id: number): void {
          this.em.find("User", id);
        }
      }
      """;

  /** The same shape with a type that names no class at all. */
  private static final String UNANNOTATED =
      """
      export class UserService {
        private em: any;

        find(id: number): void {
          this.em.find("User", id);
        }
      }
      """;

  @Test
  @DisplayName("a call to a type the compiler cannot resolve names the type the annotation writes")
  void aCallToATypeTheCompilerCannotResolveNamesTheTypeTheAnnotationWrites(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(directory, ANNOTATED, "service.ets"), "find");

    assertThat(keys)
        .as(
            "the catalogue matches on the owner, and the source writes the owner down: a key that"
                + " carries no owner addresses every method of that name in every class, so the"
                + " catalogue cannot claim the call and the program scans clean")
        .contains("EntityManager.find/2");
  }

  @Test
  @DisplayName("a call to a receiver nothing names has no owner")
  void aCallToAReceiverNothingNamesHasNoOwner(@TempDir Path directory) throws IOException {
    List<String> keys = callKeysOf(translate(directory, UNANNOTATED, "service.ets"), "find");

    assertThat(keys)
        .as(
            "`any` names no class, so there is no owner to name: the key says the method and"
                + " nothing else, which is the honest answer")
        .contains("find/2")
        .noneMatch(key -> key.startsWith("EntityManager."));
  }

  /**
   * The project's file, translated through the real sidecar.
   *
   * @param directory the project
   * @param source the file's text
   * @param name the file's name
   * @return the translated functions
   * @throws IOException when a file could not be written
   */
  private static List<TacFunction> translate(Path directory, String source, String name)
      throws IOException {
    Path caller = directory.resolve(name);
    Files.writeString(directory.resolve("build-profile.json5"), "{}\n");
    Files.writeString(caller, source);

    // The source root is what makes the module path a PROJECT-wide identity. Without one every
    // file is its own project, and the module of a file is its own name -- which would leave two
    // same-named files in two directories indistinguishable. The scan always gives one
    // (FrontendRegistry builds the context), and so does this test.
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

      return new ArrayList<>(frontend.parse(source, caller, context).functions());
    }
  }

  /**
   * The keys of the calls and the constructions of one function.
   *
   * @param functions the translated functions
   * @param name the function's name
   * @return the keys, in the order the function makes them
   */
  private static List<String> callKeysOf(List<TacFunction> functions, String name) {
    TacFunction function =
        functions.stream()
            .filter(candidate -> name.equals(candidate.name()))
            .findFirst()
            .orElseThrow(
                () -> new AssertionError("the function is not in the translation: " + name));
    List<String> keys = new ArrayList<>();
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind != TacInstruction.Kind.CALL
          && instruction.kind != TacInstruction.Kind.NEW) {
        continue;
      }
      String key = instruction.calleeSig;
      if (key != null && !key.isEmpty()) {
        keys.add(key);
      }
    }
    return keys;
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
