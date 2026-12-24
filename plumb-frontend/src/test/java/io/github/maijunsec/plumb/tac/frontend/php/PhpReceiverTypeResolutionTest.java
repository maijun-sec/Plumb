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
package io.github.maijunsec.plumb.tac.frontend.php;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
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
 * The PHP frontend: a call names the class of the receiver it is made on.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The owner of a call is the receiver's type, and the sink catalogue is written against that
 * name. A receiver the frontend cannot type therefore loses the call: the key says the class the
 * code is written in, which names a method of the application's own class and which no catalogue
 * entry can ever claim.
 *
 * <p><b>What the defect looked like.</b> A service whose receiver is a property the class body
 * fills in -- {@code $this->bag->get('id')} -- produced the key {@code
 * App\Service\UserService::get/1}: the owner was the class the code is written in, not the class
 * the receiver is. And the function was reported as LOWERED, so every finding in it was held back
 * as untrustworthy.
 *
 * <h2>Why a receiver has a type at all</h2>
 *
 * <p>PHP has no static types, so the type of a receiver is a fact the SOURCE states, and there are
 * several ways the source states it:
 *
 * <ul>
 *   <li>a CONSTRUCTION -- {@code $bag = new ParameterBag($rows);} says what {@code $bag} is, and
 *       the assignment to a PROPERTY says what the property is, whichever method makes the
 *       assignment;
 *   <li>a DECLARED RETURN TYPE -- {@code $factory->make()} hands back what {@code make()} declares
 *       it returns, so the call that follows it is made on that class;
 *   <li>a COPY -- {@code clone $this} is an object of the class it was copied from;
 *   <li>a CAUGHT EXCEPTION -- {@code catch (\RuntimeException $e)} says that {@code $e} is a {@code
 *       \RuntimeException}.
 * </ul>
 *
 * <p>The other front ends get the same facts from their language: TypeScript and ArkTS ask their
 * compiler's own type checker, and Java asks the classpath. PHP has neither, so the declarations in
 * the source are the only place the facts are.
 *
 * <h2>Why it drives the real sidecar</h2>
 *
 * <p>Every one of those facts is read by the sidecar, from the source it parses. So the test drives
 * the real sidecar: a stand-in would only prove that the Java side reads the wire, and the wire is
 * where the owner is decided.
 */
@DisplayName("PHP: a call names the class of the receiver it is made on")
class PhpReceiverTypeResolutionTest {

  /**
   * A service whose receivers are typed by four different shapes of the source's own declarations.
   *
   * <p>The property {@code bag} is filled by {@code initialize} and not by the constructor, because
   * that is the shape a framework class has: the container is built after the object exists.
   */
  private static final String RECEIVERS =
      """
      <?php
      namespace App\\Service;

      use App\\Bag\\ParameterBag;
      use Doctrine\\ORM\\EntityManager;

      class Factory
      {
          public function make(): EntityManager
          {
              return new EntityManager();
          }
      }

      class UserService
      {
          public function initialize(array $rows): void
          {
              $this->bag = new ParameterBag($rows);
          }

          public function read(): void
          {
              $this->bag->get('id');
              $factory = new Factory();
              $em = $factory->make();
              $em->find('User', 1);
              $copy = clone $this;
              $copy->bag->get('id');
              try {
                  $x = 1;
              } catch (\\RuntimeException $e) {
                  $e->getMessage();
              }
          }
      }
      """;

  @Test
  @DisplayName("a receiver the source types names its own class, not the class the code is in")
  void aReceiverTheSourceTypesNamesItsOwnClass(@TempDir Path directory) throws IOException {
    List<String> keys = callKeysOf(translate(RECEIVERS, directory), "read");

    assertThat(keys)
        .as(
            "the property the class body fills with a construction, the call chain whose receiver"
                + " is the result of a call, the copy of the object, and the caught exception are"
                + " four receivers, and each of them has a class the source names")
        .contains(
            // The property the class body fills: `$this->bag = new ParameterBag($rows);`.
            "App\\Bag\\ParameterBag::get/1",
            // The call chain: `$factory->make()` declares that it returns an entity manager.
            "App\\Service\\Factory::make/0",
            // The result of that call, held in a variable and called on.
            "Doctrine\\ORM\\EntityManager::find/2",
            // The caught exception: `catch (\\RuntimeException $e)` says what `$e` is.
            "\\RuntimeException::getMessage/0");

    assertThat(keys)
        .as(
            "the owner the key carried instead was the class the code is written in, which names a"
                + " method of the application's own class -- an owner that is wrong rather than"
                + " missing")
        .noneMatch(key -> key.startsWith("App\\Service\\UserService::"));
  }

  @Test
  @DisplayName("a receiver the source types costs the function nothing")
  void aReceiverTheSourceTypesCostsTheFunctionNothing(@TempDir Path directory) throws IOException {
    TacFrontend.StructuredParseResult result = translate(RECEIVERS, directory);

    TacFunction read = find(result.functions(), "read");
    assertThat(read).as("the method is in the translation").isNotNull();
    assertThat(read.irPrecision())
        .as(
            "the receiver's type is known, so nothing was lost and the function is not held back as"
                + " untrustworthy")
        .isEqualTo(IrPrecision.SOURCE_FULL);

    assertThat(result.problems())
        .as("the degradation the frontend reported for this shape is gone")
        .noneMatch(
            problem ->
                problem.message() != null
                    && problem.message().contains("the receiver's type could not be resolved"));
  }

  // ---- the harness ---------------------------------------------------------------------------

  /**
   * Parse one file through the real sidecar.
   *
   * @param source the PHP source
   * @param directory where the file is written
   * @return the parsed functions and the problems
   * @throws IOException when the file could not be written
   */
  private static TacFrontend.StructuredParseResult translate(String source, Path directory)
      throws IOException {
    Files.writeString(directory.resolve("composer.json"), "{\"name\": \"app/app\"}\n");
    Path file = directory.resolve("app.php");
    Files.writeString(file, source);

    try (PhpTacFrontend frontend = new PhpTacFrontend()) {
      assumeTrue(
          sidecarAvailable(),
          "the PHP front end needs Node and the sidecar's own parser dependency: run npm ci in"
              + " plumb-frontend/php-sidecar");

      return frontend.parseStructured(source, file, null);
    }
  }

  /**
   * The keys of the calls one function makes.
   *
   * @param result the parsed functions
   * @param name the function's name
   * @return the keys, in the order the function makes them
   */
  private static List<String> callKeysOf(TacFrontend.StructuredParseResult result, String name) {
    TacFunction function = find(result.functions(), name);
    assertThat(function).as("the function is in the translation").isNotNull();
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

  /**
   * The function with the given name, or null.
   *
   * @param functions the translated functions
   * @param name the function's name
   * @return the function, or null
   */
  private static TacFunction find(List<TacFunction> functions, String name) {
    for (TacFunction function : functions) {
      if (name.equals(function.name())) {
        return function;
      }
    }
    return null;
  }

  /**
   * Whether the sidecar can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the parser the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean sidecarAvailable() {
    if (PhpSidecarClient.locateNode() == null) {
      return false;
    }
    Path script = PhpSidecarClient.locateScript(null);
    if (script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("php-parser"));
  }
}
