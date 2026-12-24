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
package io.github.maijunsec.plumb.dfa.checkers.controlflow;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.php.PhpTacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The ORM rules read a PHP call.
 *
 * <p><b>Why this needed its own test.</b> PHP writes a method call as {@code owner::member}, and
 * the side car emits the callee key that way: {@code UserRepository::findById/1}. The ORM rules
 * read the callee's owner and method name, and they were handed a reader that knew the dot and the
 * hash only -- so a PHP call was never readable, and the rules could not speak about PHP at all.
 *
 * <p><b>Why the negative case is here.</b> In PHP an object is a NAMESPACE: {@code $u->name} is a
 * CONTAINER ACCESS whose key is the property name, not a field load. A rule that counted field
 * loads only would call a USED entity an unused one on every PHP program -- and "the result is
 * never used" is the whole claim the rule makes. So the case where the result IS read has to stay
 * quiet.
 *
 * <p><b>Why the front end is the real one.</b> The defect was that the engine never sees the shape
 * the checker reads, so a hand-written TAC would prove nothing about it. The source goes through
 * the PHP side car, exactly as a scan does.
 */
@DisplayName("The ORM rules read a PHP call")
class OrmDfaCheckerPhpTest {

  /** A find whose result is thrown away. */
  private static final String PHP_DROPPED_RESULT =
      """
      <?php
      class UserRepository {
          public function findById($id) {
              return new User();
          }
      }
      class User {
          public $name;
      }
      class OrderService {
          public function dropTheResult() {
              $repo = new UserRepository();
              $repo->findById(1);
          }
      }
      """;

  /** The same call, with the result's property read. */
  private static final String PHP_USED_RESULT =
      """
      <?php
      class UserRepository {
          public function findById($id) {
              return new User();
          }
      }
      class User {
          public $name;
      }
      class OrderService {
          public function useTheResult() {
              $repo = new UserRepository();
              $u = $repo->findById(1);
              echo $u->name;
          }
      }
      """;

  /** An entity that is written to and never persisted, while the program persists entities. */
  private static final String PHP_TRANSIENT_ENTITY =
      """
      <?php
      class User {
          public $name;
      }
      class UserRepository {
          public function save(User $u) {}
      }
      class OrderService {
          public function transientEntityIsDropped() {
              $u = new User();
              $u->name = "new";
          }
          public function theProgramPersistsUsersSomewhere(User $u) {
              $repo = new UserRepository();
              $repo->save($u);
          }
      }
      """;

  @Test
  @DisplayName("a find result that is never used is an unnecessary get")
  void aFindResultThatIsNeverUsedIsAnUnnecessaryGet(@TempDir Path directory) throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    List<Finding> findings = scan(PHP_DROPPED_RESULT, directory, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as("the find result is never used, so the database hit is wasted")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a find result whose property is read is not an unnecessary get")
  void aFindResultWhosePropertyIsReadIsNotAnUnnecessaryGet(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    List<Finding> findings = scan(PHP_USED_RESULT, directory, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings).as("the entity's contents are read, so the hit was not wasted").isEmpty();
  }

  @Test
  @DisplayName("a transient entity that is mutated and never persisted is a lost update")
  void aTransientEntityThatIsMutatedAndNeverPersistedIsALostUpdate(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    List<Finding> findings = scan(PHP_TRANSIENT_ENTITY, directory, new OrmLostUpdateDfaChecker());

    assertThat(findings)
        .as("the program persists User elsewhere, so this one being dropped is a defect")
        .isNotEmpty();
  }

  private static List<Finding> scan(String source, Path directory, DfaChecker checker)
      throws IOException {
    Path file = directory.resolve("app.php");
    Files.writeString(file, source);

    TacFrontend.ParseResult result = new PhpTacFrontend().parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }

    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (finding.ruleId() != null && finding.ruleId().contains(checker.name())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /**
   * Whether the PHP front end can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the package the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean phpAvailable() {
    Path node = PhpSidecarClient.locateNode();
    Path script = PhpSidecarClient.locateScript(null);
    if (node == null || script == null) {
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
