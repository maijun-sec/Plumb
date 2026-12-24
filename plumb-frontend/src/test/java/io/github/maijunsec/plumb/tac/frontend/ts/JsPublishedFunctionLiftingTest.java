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
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The JavaScript front end: a function the module PUBLISHES.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>{@code exports.run = function () {...}} is how a CommonJS module publishes a function, and the
 * body is CODE: the function is a function of the program, and a sink inside it is a sink.
 *
 * <p>Before this was handled, the assignment lowered its right-hand side as a VALUE, the value
 * branch said "a function used as a value has no TAC lowering", and the body was gone. A file
 * written in that style was a file whose published functions were never analysed, and the reading
 * said nothing about it: the file looked clean.
 *
 * <h2>What the assertions are about</h2>
 *
 * <p>SHAPES, and one naming rule: the export bag IS the module, so a function written into the bag
 * carries the module's name and the exported name -- the same spelling a module-level declaration
 * gets, so the two spellings of one function cannot drift apart.
 *
 * <p>The module's own VALUE is named by the function itself: {@code module.exports = function
 * createDecoder() {...}} publishes the module, and the name the source gives that function is the
 * name the function expression carries.
 *
 * <p>The last case pins the boundary that is NOT modelled: a property of an object the front end
 * cannot name -- a local -- has no owner, so its body stays unread.
 */
@DisplayName("JavaScript: a function the module publishes")
class JsPublishedFunctionLiftingTest {

  /** A function the module publishes through the export bag. */
  private static final String PUBLISHED =
      """
      const fs = require("fs");

      exports.readIt = function readIt(path) {
        fs.readFileSync(path);
      };
      """;

  /** The same function written as a declaration of the module's. */
  private static final String DECLARED =
      """
      const fs = require("fs");

      function readIt(path) {
        fs.readFileSync(path);
      }

      exports.readIt = readIt;
      """;

  /** The module's own value: a function the module publishes under its own name. */
  private static final String THE_MODULES_VALUE =
      """
      const fs = require("fs");

      module.exports = function createDecoder(path) {
        fs.readFileSync(path);
      };
      """;

  /** A property of an object the front end cannot name. */
  private static final String INSTANCE_PROPERTY =
      """
      const fs = require("fs");

      const holder = {};

      holder.readIt = function readIt(path) {
        fs.readFileSync(path);
      };
      """;

  /** The key the catalogue knows the file read by. */
  private static final String FILE_READ = "fs.readFileSync/1";

  @Test
  @DisplayName("the body of a published function is a function of its own")
  void theBodyOfAPublishedFunctionIsAFunctionOfItsOwn(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translateAll(PUBLISHED, directory, "app.js");

    assertThat(callSignatures(functions))
        .as(
            "the body is CODE: the function is a function of the program, and a sink inside it is"
                + " a sink -- so the call to the sink has to be in the stream")
        .contains(FILE_READ);
  }

  @Test
  @DisplayName("the published function carries the module's name and the exported name")
  void thePublishedFunctionCarriesTheModulesNameAndTheExportedName(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(PUBLISHED, directory, "app.js");

    assertThat(functions.stream().map(TacFunction::signature).toList())
        .as(
            "the export bag IS the module, so a function written into the bag is named the way the"
                + " module names its own functions")
        .anyMatch(signature -> signature.contains("app.readIt"));
  }

  @Test
  @DisplayName("the same function written as a declaration is named the same way")
  void theSameFunctionWrittenAsADeclarationIsNamedTheSameWay(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(DECLARED, directory, "app.js");

    assertThat(functions.stream().map(TacFunction::signature).toList())
        .as(
            "one shape, one name: a function the module publishes and a function the module"
                + " declares are the same function, so the two spellings have to agree")
        .anyMatch(signature -> signature.contains("app.readIt"));
  }

  @Test
  @DisplayName("the module's own value is named by the function itself")
  void theModulesOwnValueIsNamedByTheFunctionItself(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translateAll(THE_MODULES_VALUE, directory, "app.js");

    assertThat(functions.stream().map(TacFunction::signature).toList())
        .as(
            "the module publishes its value, and the only name the source gives that function is"
                + " the name the function expression carries")
        .anyMatch(signature -> signature.contains("app.createDecoder"));
  }

  @Test
  @DisplayName("a property of an object the front end cannot name keeps its body unread")
  void aPropertyOfAnObjectTheFrontEndCannotNameKeepsItsBodyUnread(@TempDir Path directory)
      throws IOException {
    List<TacFunction> functions = translateAll(INSTANCE_PROPERTY, directory, "app.js");

    assertThat(callSignatures(functions))
        .as(
            "a local has no owner the front end can name, so it is not a method declaration and its"
                + " body stays unread -- the boundary is deliberate")
        .doesNotContain(FILE_READ);
  }

  // ---- the harness ---------------------------------------------------------------------------

  /** Every function the front end produced, translated through the real sidecar. */
  private static List<TacFunction> translateAll(String source, Path directory, String fileName)
      throws IOException {
    Path file = directory.resolve(fileName);
    Files.writeString(file, source);

    try (TsTacFrontend frontend = new TsTacFrontend(SourceLanguage.JAVASCRIPT)) {
      assumeTrue(
          sidecarAvailable(),
          "the JavaScript front end needs Node and the sidecar's own compiler dependency: run npm"
              + " ci in plumb-frontend/ts-sidecar");

      TacFrontend.ParseResult result = frontend.parse(source, file, null);
      return result.functions();
    }
  }

  /** The keys of every call in the program. */
  private static List<String> callSignatures(List<TacFunction> functions) {
    return functions.stream()
        .flatMap(function -> function.instructions().stream())
        .filter(
            instruction ->
                instruction.kind == io.github.maijunsec.plumb.tac.ir.TacInstruction.Kind.CALL)
        .map(instruction -> instruction.calleeSig)
        .filter(signature -> signature != null)
        .toList();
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
