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
 * The PHP frontend: a class has the members its traits and its base class give it.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>A service that reaches a framework object usually keeps it in a member, and that member is
 * very often not declared in the service at all: it is declared in a TRAIT the service uses, or in
 * the base class the service extends. The declaration is still there, in the same file.
 *
 * <p><b>What the defect looked like.</b> The lookup asked only the class itself. A member the class
 * does not declare was simply not there, so the receiver had no type, and the call on it carried a
 * WRONG owner: the key was {@code App\Service\UserService::find/2}, the class the code is written
 * in. That is worse than a missing owner -- the key names a method of the application's own class,
 * and the catalogue claims nothing.
 *
 * <p><b>Why the members are in the same file.</b> A trait and a base class in another file declare
 * nothing this sidecar can see, and the member stays untyped -- which is the honest answer. The
 * lookup therefore walks what the file itself declares.
 *
 * <p><b>And a class inherits its members.</b> The walk is a queue: the class first, then the traits
 * it uses, then the class it extends. A member the class declares itself wins over a trait's, and a
 * trait's wins over the base class's -- the order PHP resolves the name in.
 *
 * <p><b>Why this drives the real sidecar.</b> The declaration is a fact the SOURCE carries and the
 * sidecar reads.
 */
@DisplayName("PHP: a class has the members its traits and its base class give it")
class PhpInheritedTypeTest {

  /** A service whose entity manager comes from a trait's method. */
  private static final String TRAIT_METHOD =
      """
      <?php
      namespace App\\Service;

      use Doctrine\\ORM\\EntityManager;

      trait EntityManagerHolder
      {
          private EntityManager $em;

          public function em(): EntityManager
          {
              return $this->em;
          }
      }

      class UserService
      {
          use EntityManagerHolder;

          public function read(): void
          {
              $em = $this->em();
              $em->find('User', 1);
          }
      }
      """;

  /** A service whose entity manager lives in a trait's property. */
  private static final String TRAIT_PROPERTY =
      """
      <?php
      namespace App\\Service;

      use Doctrine\\ORM\\EntityManager;

      trait EntityManagerHolder
      {
          private EntityManager $em;
      }

      class UserService
      {
          use EntityManagerHolder;

          public function read(): void
          {
              $this->em->find('User', 1);
          }
      }
      """;

  /** A service that extends a base class which declares the method. */
  private static final String PARENT_METHOD =
      """
      <?php
      namespace App\\Service;

      use Doctrine\\ORM\\EntityManager;

      abstract class BaseService
      {
          public function em(): EntityManager
          {
              return null;
          }
      }

      class UserService extends BaseService
      {
          public function read(): void
          {
              $em = $this->em();
              $em->find('User', 1);
          }
      }
      """;

  /** The same shape, with a trait that declares nothing about the member. */
  private static final String TRAIT_UNDECLARED =
      """
      <?php
      namespace App\\Service;

      trait EntityManagerHolder
      {
          private $em;

          public function em()
          {
              return $this->em;
          }
      }

      class UserService
      {
          use EntityManagerHolder;

          public function read(): void
          {
              $em = $this->em();
              $em->find('User', 1);
          }
      }
      """;

  @Test
  @DisplayName("a method a trait declares gives the call the type that method declares")
  void aMethodATraitDeclaresGivesTheCallTheTypeThatMethodDeclares(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(TRAIT_METHOD, directory), "read");

    assertThat(keys)
        .as(
            "the trait declares the method and what it returns, and the class that uses the trait"
                + " has that method -- without the trait in the lookup the receiver had no type and"
                + " the call on it carried the class the code is written in")
        .contains("Doctrine\\ORM\\EntityManager::find/2")
        .doesNotContain("App\\Service\\UserService::find/2");
  }

  @Test
  @DisplayName("a property a trait declares gives the call the type that property declares")
  void aPropertyATraitDeclaresGivesTheCallTheTypeThatPropertyDeclares(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(TRAIT_PROPERTY, directory), "read");

    assertThat(keys)
        .as(
            "the trait declares the property and its type, and the class that uses the trait has"
                + " that property -- the property table is what says so")
        .contains("Doctrine\\ORM\\EntityManager::find/2")
        .doesNotContain("App\\Service\\UserService::find/2");
  }

  @Test
  @DisplayName("a method a base class declares gives the call the type that method declares")
  void aMethodABaseClassDeclaresGivesTheCallTheTypeThatMethodDeclares(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(PARENT_METHOD, directory), "read");

    assertThat(keys)
        .as(
            "the base class declares the method and what it returns, and the subclass has that"
                + " method -- the lookup walks the base classes")
        .contains("Doctrine\\ORM\\EntityManager::find/2")
        .doesNotContain("App\\Service\\UserService::find/2");
  }

  @Test
  @DisplayName("a member a trait declares nothing about leaves the call without an owner")
  void aMemberATraitDeclaresNothingAboutLeavesTheCallWithoutAnOwner(@TempDir Path directory)
      throws IOException {
    List<String> keys = callKeysOf(translate(TRAIT_UNDECLARED, directory), "read");

    assertThat(keys)
        .as(
            "nothing in the trait says what the member is, so the receiver has no type and the call"
                + " on it keeps the class the code is written in -- which is what the sidecar"
                + " reports when it cannot resolve the receiver")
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
