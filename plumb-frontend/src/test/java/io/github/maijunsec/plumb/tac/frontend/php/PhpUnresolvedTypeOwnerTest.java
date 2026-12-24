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
 * The PHP frontend: a property's type is what the class body says it is.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The owner of a call is the receiver's type, and the sink catalogue is written against that
 * name. A framework's class -- a Doctrine {@code EntityManager} -- is usually not in the program at
 * all, so the owner has to come from the SOURCE. In PHP the source says it in the class body:
 * {@code private EntityManager $em;} says what {@code $this->em} is.
 *
 * <p><b>What the defect looked like.</b> A service that keeps its entity manager in a property --
 * {@code $this->em->find('User', 1)} -- produced the key {@code App\UserService::find/2}: the owner
 * was the class the code is written in, not the class the receiver is. That is not a missing owner
 * but a WRONG one, and it is worse in a way: the catalogue claims nothing, and the key names a
 * method of the application's own class.
 *
 * <p><b>Why the annotated forms already worked.</b> The sidecar already read the type of a local
 * variable and of a parameter, so {@code $em->find(...)} in a function whose {@code $em} parameter
 * is annotated already had its owner. What was missing was the PROPERTY: the receiver of a method
 * is often one of the class's own.
 *
 * <p><b>And a class inherits its properties.</b> A base class is a common shape -- an abstract
 * service that keeps the entity manager in one -- and the subclass that reads {@code $this->em}
 * does not declare it. The lookup therefore walks the base classes: the class itself first, then
 * the class it extends. A subclass that redeclares the property shadows the parent's, which is the
 * order PHP resolves the name in.
 *
 * <p><b>Why this drives the real sidecar.</b> The annotation is a fact the SOURCE carries and the
 * sidecar reads: the class body is read before the class's members are lowered, because a method's
 * receiver is often one of the properties the constructor fills in.
 */
@DisplayName("PHP: a property's type is what the class body says it is")
class PhpUnresolvedTypeOwnerTest {

  /** A service whose entity manager lives in a typed property. */
  private static final String TYPED_PROPERTY =
      """
      <?php
      namespace App\\Service;

      use Doctrine\\ORM\\EntityManager;

      class UserService
      {
          private EntityManager $em;

          public function __construct(EntityManager $em)
          {
              $this->em = $em;
          }

          public function read(): void
          {
              $this->em->find('User', 1);
          }
      }
      """;

  /** The same shape, with a property nothing types. */
  private static final String UNTYPED_PROPERTY =
      """
      <?php
      namespace App\\Service;

      class UserService
      {
          private $em;

          public function __construct($em)
          {
              $this->em = $em;
          }

          public function read(): void
          {
              $this->em->find('User', 1);
          }
      }
      """;

  /** A service that extends a base class which declares the property. */
  private static final String INHERITED_PROPERTY =
      """
      <?php
      namespace App\\Service;

      use Doctrine\\ORM\\EntityManager;

      abstract class BaseService
      {
          protected EntityManager $em;
      }

      class UserService extends BaseService
      {
          public function read(): void
          {
              $this->em->find('User', 1);
          }
      }
      """;

  /** The same shape, with a base class that types nothing. */
  private static final String INHERITED_UNTYPED_PROPERTY =
      """
      <?php
      namespace App\\Service;

      abstract class BaseService
      {
          protected $em;
      }

      class UserService extends BaseService
      {
          public function read(): void
          {
              $this->em->find('User', 1);
          }
      }
      """;

  @Test
  @DisplayName("a call on a typed property names the type the class body gives it")
  void aCallOnATypedPropertyNamesTheTypeTheClassBodyGivesIt(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(TYPED_PROPERTY, directory), "read");

    assertThat(keys)
        .as(
            "the catalogue matches on the owner, and the source writes the owner down: the owner"
                + " the key carried instead was the class the code is written in, which names a"
                + " method of the application's own class")
        .contains("Doctrine\\ORM\\EntityManager::find/2");
  }

  @Test
  @DisplayName("a call on a property nothing names keeps the class the code is written in")
  void aCallOnAPropertyNothingNamesKeepsTheClassTheCodeIsWrittenIn(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(UNTYPED_PROPERTY, directory), "read");

    assertThat(keys)
        .as(
            "nothing in the source says what the property is, so the owner stays the class the code"
                + " is written in -- which is what the sidecar reports when it cannot resolve the"
                + " receiver")
        .contains("App\\Service\\UserService::find/2")
        .noneMatch(key -> key.contains("EntityManager"));
  }

  @Test
  @DisplayName("a call on a property the BASE class declares names the type it gives")
  void aCallOnAPropertyTheBaseClassDeclaresNamesTheTypeItGives(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(INHERITED_PROPERTY, directory), "read");

    assertThat(keys)
        .as(
            "a class INHERITS the properties of the class it extends, and the base class is what"
                + " declares the property: the subclass's own body says nothing about it, so a"
                + " lookup that stopped at the subclass would fall back to the class the code is"
                + " written in -- an owner that is wrong rather than missing")
        .contains("Doctrine\\ORM\\EntityManager::find/2")
        .noneMatch(key -> key.contains("UserService"));
  }

  @Test
  @DisplayName("a call on a property the base class does not type keeps the class it is written in")
  void aCallOnAPropertyTheBaseClassDoesNotTypeKeepsTheClassItIsWrittenIn(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(INHERITED_UNTYPED_PROPERTY, directory), "read");

    assertThat(keys)
        .as(
            "the base class is walked, but it types nothing either: there is still no owner to"
                + " name, and the sidecar says the class the code is written in -- which is what"
                + " it reports when it cannot resolve the receiver")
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
