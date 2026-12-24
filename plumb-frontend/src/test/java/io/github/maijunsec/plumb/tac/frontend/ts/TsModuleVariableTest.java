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
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The TypeScript frontend: a module-level variable.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>A module-level variable is shared by every function of the module: one function writes it and
 * another reads it. A variable bound in the function that touches it belongs to that function, so
 * the two ends of the name were two different variables and the flow the source describes was not a
 * flow the engine could see.
 *
 * <p>So the module owns the variable: the write is a field store into the module and the read is a
 * field load from it. The owner has to be the SAME variable in both -- the same name and the same
 * type -- because the engine keys the slot on the owner's identity, and a write and a read that do
 * not name one slot are two variables again.
 *
 * <p>The other half of the shape is what the module's own declaration does: it writes the variable
 * into the module's scope, so the slot exists.
 */
@DisplayName("TypeScript: a module-level variable is a field of the module's scope")
class TsModuleVariableTest {

  /** A module-level variable, written by one function and read by another. */
  private static final String SHARED =
      """
      const shared = "x";

      export function write(): void {
        shared = "y";
      }

      export function read(): string {
        return shared;
      }
      """;

  @Test
  @DisplayName("the write is a field store into the module's scope")
  void theWriteIsAFieldStoreIntoTheModulesScope(@TempDir Path directory) throws IOException {
    TacFunction write = translate(SHARED, directory, "app.ts", "write");

    TacInstruction store = instructionOfKind(write, TacInstruction.Kind.FIELDSTORE);

    assertThat(store.fieldName)
        .as("the field the module's scope holds is the variable's own name")
        .isEqualTo("shared");
    assertThat(ownerNameOf(store))
        .as("the store's receiver is the module, so the slot belongs to the module")
        .isEqualTo("Scope_ts_app");
  }

  @Test
  @DisplayName("the read is a field load from the module's scope")
  void theReadIsAFieldLoadFromTheModulesScope(@TempDir Path directory) throws IOException {
    TacFunction read = translate(SHARED, directory, "app.ts", "read");

    TacInstruction load = instructionOfKind(read, TacInstruction.Kind.FIELDLOAD);

    assertThat(load.fieldName)
        .as("the field the module's scope holds is the variable's own name")
        .isEqualTo("shared");
    assertThat(ownerNameOf(load))
        .as("the load's receiver is the module, so the slot is the one the write filled")
        .isEqualTo("Scope_ts_app");
  }

  @Test
  @DisplayName("the write and the read name one slot")
  void theWriteAndTheReadNameOneSlot(@TempDir Path directory) throws IOException {
    TacFunction write = translate(SHARED, directory, "app.ts", "write");
    TacFunction read = translate(SHARED, directory, "app.ts", "read");

    TacInstruction store = instructionOfKind(write, TacInstruction.Kind.FIELDSTORE);
    TacInstruction load = instructionOfKind(read, TacInstruction.Kind.FIELDLOAD);

    assertThat(ownerNameOf(load))
        .as(
            "a write and a read that do not name one slot are two variables, and the value the"
                + " writer stored would never reach the reader")
        .isEqualTo(ownerNameOf(store));
    assertThat(ownerTypeOf(store))
        .as("the owner is identified by its TYPE, so the type has to be the module's own name")
        .isEqualTo(ownerTypeOf(load));
  }

  /**
   * The name of the receiver of a field instruction.
   *
   * @param instruction the instruction
   * @return the receiver's name
   */
  private static String ownerNameOf(TacInstruction instruction) {
    assertThat(instruction.lhs1)
        .as("the field instruction has no receiver")
        .isInstanceOf(TacOperand.TacVar.class);
    return ((TacOperand.TacVar) instruction.lhs1).name();
  }

  /**
   * The type of the receiver of a field instruction.
   *
   * @param instruction the instruction
   * @return the receiver's class name
   */
  private static String ownerTypeOf(TacInstruction instruction) {
    assertThat(instruction.lhs1)
        .as("the field instruction has no receiver")
        .isInstanceOf(TacOperand.TacVar.class);
    TacOperand.TacVar owner = (TacOperand.TacVar) instruction.lhs1;
    String className = owner.type().classNameOrNull();
    assertThat(className)
        .as("the owner's type is not a class type, so it names nothing")
        .isNotNull();
    return className;
  }

  /**
   * The first instruction of a kind in a function.
   *
   * @param function the function
   * @param kind the kind
   * @return the instruction
   */
  private static TacInstruction instructionOfKind(TacFunction function, TacInstruction.Kind kind) {
    List<TacInstruction> found =
        function.instructions().stream().filter(i -> i.kind == kind).toList();
    assertThat(found).as("the function has no %s instruction", kind).hasSize(1);
    return found.get(0);
  }

  /**
   * The named function, translated through the real sidecar.
   *
   * @param source the source text
   * @param directory the directory to write the file into
   * @param fileName the file's name
   * @param functionName the function to return
   * @return the function
   * @throws IOException when the file could not be written
   */
  private static TacFunction translate(
      String source, Path directory, String fileName, String functionName) throws IOException {
    Path file = directory.resolve(fileName);
    Files.writeString(file, source);

    try (TsTacFrontend frontend = new TsTacFrontend(SourceLanguage.TYPESCRIPT)) {
      assumeTrue(
          sidecarAvailable(),
          "the TypeScript front end needs Node and the sidecar's own compiler dependency: run npm"
              + " ci in plumb-frontend/ts-sidecar");

      TacFrontend.ParseResult result = frontend.parse(source, file, null);
      return result.functions().stream()
          .filter(f -> functionName.equals(f.name()))
          .findFirst()
          .orElseThrow(
              () -> new AssertionError("the function " + functionName + " is not in the stream"));
    }
  }

  /**
   * Whether the sidecar can run here.
   *
   * @return true when the sidecar can be started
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
    return root != null && Files.exists(root.resolve("node_modules").resolve("typescript"));
  }
}
