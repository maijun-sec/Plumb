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
 * The TypeScript front end: a local variable that HOLDS a module.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>A program that names a module through a local -- {@code const alias = fs;} and then {@code
 * alias.readFileSync(path)} -- lost the module's name at the call. The receiver is a VARIABLE, and
 * a variable has no class, so every step of the owner's chain that asks for a class came back empty
 * and the call carried NO owner. A call with no owner names every method of that name in every
 * module, so no catalogue rule could claim it: a program that reads a file under a directory the
 * caller chose looked like a program that reads no file at all.
 *
 * <p>The value never reached the TAC either -- a copy of a module object is not a value the TAC can
 * hold -- so the declaration produced no instruction and the binding existed only in the source.
 *
 * <h2>What the assertions are about</h2>
 *
 * <p>ONE NAME for one shape. A call on the module and a call on a local that holds the module are
 * the same call, so they carry the same key; a local that holds no module carries no owner at all.
 */
@DisplayName("TypeScript: a local that holds a module")
class TsModuleAliasOwnerTest {

  /** The module named directly. */
  private static final String MODULE_DIRECT =
      """
      import * as fs from "fs";

      export function run(path: string): void {
        fs.readFileSync(path);
      }
      """;

  /** The same module, named through a local at the top level of the file. */
  private static final String MODULE_ALIASED =
      """
      import * as fs from "fs";

      const alias = fs;

      export function run(path: string): void {
        alias.readFileSync(path);
      }
      """;

  /** The same module, required the CommonJS way and named through a local. */
  private static final String MODULE_REQUIRED_AND_ALIASED =
      """
      const fs = require("fs");

      const alias = fs;

      export function run(path: string): void {
        alias.readFileSync(path);
      }
      """;

  /** The same module, named through a local declared inside the function that uses it. */
  private static final String MODULE_ALIASED_INSIDE =
      """
      import * as fs from "fs";

      export function run(path: string): void {
        const alias = fs;
        alias.readFileSync(path);
      }
      """;

  /** The same module, named through a local that holds it through a union. */
  private static final String MODULE_ALIASED_THROUGH_UNION =
      """
      import * as fs from "fs";

      export function run(path: string, opts: any): void {
        const alias = opts.fs || fs;
        alias.readFileSync(path);
      }
      """;

  /** A local that holds no module at all. */
  private static final String NO_MODULE =
      """
      export function run(path: string): void {
        const alias = { readFileSync: (p: string) => p };
        alias.readFileSync(path);
      }
      """;

  /** The key the catalogue knows the file read by. */
  private static final String FILE_READ = "fs.readFileSync/1";

  @Test
  @DisplayName("a local that holds the module names the call after the module")
  void aLocalThatHoldsTheModuleNamesTheCallAfterTheModule(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(MODULE_ALIASED, directory, "app.ts");

    assertThat(callSignatures(functions))
        .as(
            "the receiver is a variable, and a variable has no class -- so without the module's"
                + " name the call carried no owner at all and no catalogue rule could claim it")
        .contains(FILE_READ);
  }

  @Test
  @DisplayName("a local that holds a REQUIRED module names the call after the module")
  void aLocalThatHoldsARequiredModuleNamesTheCallAfterTheModule(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(MODULE_REQUIRED_AND_ALIASED, directory, "app.ts");

    assertThat(callSignatures(functions))
        .as("the CommonJS form is how most Node programs are written")
        .contains(FILE_READ);
  }

  @Test
  @DisplayName("a local declared inside the function names the call after the module")
  void aLocalDeclaredInsideTheFunctionNamesTheCallAfterTheModule(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(MODULE_ALIASED_INSIDE, directory, "app.ts");

    assertThat(callSignatures(functions)).contains(FILE_READ);
  }

  @Test
  @DisplayName("a local that holds the module through a union names the call after the module")
  void aLocalThatHoldsTheModuleThroughAUnionNamesTheCallAfterTheModule(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(MODULE_ALIASED_THROUGH_UNION, directory, "app.ts");

    assertThat(callSignatures(functions))
        .as(
            "the real-world shape: `const xfs = opts.fs || fs` holds the module when the other"
                + " side is absent, and the module is the name the catalogue knows")
        .contains(FILE_READ);
  }

  @Test
  @DisplayName("the module named directly and through a local are spelled the same way")
  void theModuleNamedDirectlyAndThroughALocalAreSpelledTheSameWay(@TempDir Path directory)
      throws IOException {
    List<TacFunction> direct = translateAll(MODULE_DIRECT, directory, "direct.ts");
    List<TacFunction> aliased = translateAll(MODULE_ALIASED, directory, "aliased.ts");

    assertThat(callSignatures(direct))
        .as("the direct spelling is the one the catalogue was written against")
        .contains(FILE_READ);
    assertThat(callSignatures(aliased))
        .as("one shape, one name: the two spellings are the same call, so they carry the same key")
        .contains(FILE_READ);
  }

  @Test
  @DisplayName("a local that holds no module keeps the call without an owner")
  void aLocalThatHoldsNoModuleKeepsTheCallWithoutAnOwner(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(NO_MODULE, directory, "app.ts");

    assertThat(callSignatures(functions))
        .as(
            "the boundary: a local that holds no module names no module, and a call with no owner"
                + " names every method of that name in every module -- so it must NOT borrow the"
                + " module's name")
        .doesNotContain(FILE_READ);
  }

  // ---- the harness ---------------------------------------------------------------------------

  /** Every CALL signature the front end produced. */
  private static List<String> callSignatures(List<TacFunction> functions) {
    return functions.stream()
        .flatMap(function -> function.instructions().stream())
        .filter(instruction -> instruction.kind == TacInstruction.Kind.CALL)
        .map(instruction -> instruction.calleeSig)
        .filter(signature -> signature != null)
        .toList();
  }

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
