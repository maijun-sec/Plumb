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
 * The PHP frontend: the value a call produces is the type the callee declares.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The owner of a call is the receiver's type, and an entity manager is very often made by a
 * FACTORY: {@code $em = EntityManager::create($conn);}. The factory says what it returns -- {@code
 * public static function create(): EntityManager} -- and the variable holds exactly that.
 *
 * <p><b>What the defect looked like.</b> The variable had no type at all, so the call on it carried
 * a WRONG owner: the key was {@code App\Service\Service::find/2}, the class the code is written in.
 * That is worse than a missing owner -- the key names a method of the application's own class.
 *
 * <p><b>Why the declaration is enough.</b> The return type is the source's own statement about the
 * result, and it is read from the file's own declarations. A factory from another file declares
 * nothing this sidecar can see, and the variable stays untyped -- which is the honest answer.
 *
 * <p><b>Why the receiver has to be known too.</b> A factory held in a property -- {@code
 * $this->factory->create()} -- is only reached when the property's type is known, and the property
 * table is what says it.
 *
 * <p><b>Why this drives the real sidecar.</b> The declaration is a fact the SOURCE carries and the
 * sidecar reads.
 */
@DisplayName("PHP: a call's result is the type the callee declares")
class PhpCallResultTypeTest {

  /** An entity manager made by a static method. */
  private static final String STATIC_FACTORY =
      """
      <?php
      namespace App\\Service;

      use Doctrine\\ORM\\EntityManager;

      class SessionFactory
      {
          public static function create(): EntityManager
          {
              return null;
          }
      }

      class UserService
      {
          public function read(): void
          {
              $em = SessionFactory::create();
              $em->find('User', 1);
          }
      }
      """;

  /** An entity manager made by an instance method, held in a typed property. */
  private static final String INSTANCE_FACTORY =
      """
      <?php
      namespace App\\Service;

      use Doctrine\\ORM\\EntityManager;

      class Factory
      {
          public function create(): EntityManager
          {
              return null;
          }
      }

      class UserService
      {
          private Factory $factory;

          public function __construct(Factory $factory)
          {
              $this->factory = $factory;
          }

          public function read(): void
          {
              $em = $this->factory->create();
              $em->find('User', 1);
          }
      }
      """;

  /** The same shape, with a factory that declares nothing. */
  private static final String UNDECLARED =
      """
      <?php
      namespace App\\Service;

      class SessionFactory
      {
          public static function create()
          {
              return null;
          }
      }

      class UserService
      {
          public function read(): void
          {
              $em = SessionFactory::create();
              $em->find('User', 1);
          }
      }
      """;

  @Test
  @DisplayName("a variable bound to a static call holds the type the callee declares")
  void aVariableBoundToAStaticCallHoldsTheTypeTheCalleeDeclares(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(STATIC_FACTORY, directory), "read");

    assertThat(keys)
        .as(
            "the factory declares what it returns, and the variable holds the result of the call:"
                + " without that type the call on the variable carried the class the code is"
                + " written in -- an owner that is wrong rather than missing")
        .contains("Doctrine\\ORM\\EntityManager::find/2")
        .noneMatch(key -> key.contains("UserService"));
  }

  @Test
  @DisplayName("a variable bound to an instance call holds the type the callee declares")
  void aVariableBoundToAnInstanceCallHoldsTheTypeTheCalleeDeclares(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(INSTANCE_FACTORY, directory), "read");

    assertThat(keys)
        .as(
            "the method declares what it returns, and the property it is called on names the class"
                + " that declares it -- the property table is what says so")
        .contains("Doctrine\\ORM\\EntityManager::find/2")
        .noneMatch(key -> key.contains("UserService"));
  }

  @Test
  @DisplayName("a variable bound to a call that declares nothing has no type")
  void aVariableBoundToACallThatDeclaresNothingHasNoType(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(UNDECLARED, directory), "read");

    assertThat(keys)
        .as(
            "nothing declares what the call returns, so the variable has no type and the call on"
                + " it keeps the class the code is written in -- which is what the sidecar reports"
                + " when it cannot resolve the receiver")
        .contains("App\\Service\\UserService::find/2")
        .noneMatch(key -> key.contains("EntityManager"));
  }

  // ---- the harness ---------------------------------------------------------------------------

  /**
   * Parse one file through the real sidecar.
   *
   * @param source the PHP source
   * @param directory where the file is written
   * @return the parsed functions
   * @throws IOException when the file could not be written
   */
  private static TacFrontend.ParseResult translate(String source, Path directory)
      throws IOException {
    Files.writeString(directory.resolve("composer.json"), "{\"name\": \"app/app\"}\n");
    Path file = directory.resolve("app.php");
    Files.writeString(file, source);

    try (PhpTacFrontend frontend = new PhpTacFrontend()) {
      assumeTrue(
          sidecarAvailable(),
          "the PHP front end needs Node and the sidecar's own parser dependency: run npm ci in"
              + " plumb-frontend/php-sidecar");

      return frontend.parse(source, file, null);
    }
  }

  /**
   * The keys of the calls one function makes.
   *
   * @param result the parsed functions
   * @param name the function's name
   * @return the keys, in the order the function makes them
   */
  private static List<String> callKeysOf(TacFrontend.ParseResult result, String name) {
    TacFunction function = null;
    List<String> names = new ArrayList<>();
    for (TacFunction candidate : result.functions()) {
      names.add(candidate.name());
      if (name.equals(candidate.name())) {
        function = candidate;
        break;
      }
    }
    assertThat(function)
        .as("the function is in the translation: %s -- the names are %s", name, names)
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
