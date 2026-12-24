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
import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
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
 * The ORM rules speak about the ORMs of the language they are looking at.
 *
 * <p><b>Why this needed its own test.</b> The rules read a METHOD name, and the name an ORM uses is
 * the name of that language's ORM: SQLAlchemy's session says {@code get}, Doctrine's repository
 * says {@code findOneBy}, TypeORM's repository says {@code findOne}. The rules used to know only
 * Spring Data's names, so on every other language they said nothing at all -- while the code they
 * were written for was right there.
 *
 * <p><b>Why the front end is the real one.</b> The defect was that the engine never sees the shape
 * the checker reads, so a hand-written TAC would prove nothing about it. The source goes through
 * the real front end, exactly as a scan does.
 *
 * <p><b>Why the negative halves are here.</b> A method name on its own is not an ORM. The rules ask
 * the shared evidence whether the callee's owner is an ORM accessor, and the negative cases are
 * what pin that: without them, the rules would fire on every collection in the program.
 */
@DisplayName("The ORM rules speak about each language's ORM")
class OrmDfaCheckerCrossLanguageTest {

  /** A SQLAlchemy session whose find result is thrown away. */
  private static final String PYTHON_DROPPED_RESULT =
      """
      class User:
          def __init__(self):
              self.name = ""

      class Session:
          def get(self, model, ident):
              return User()

      class OrderService:
          def drop_the_result(self, session: Session) -> None:
              session.get(User, 1)
      """;

  /** The same call, with the result's attribute read. */
  private static final String PYTHON_USED_RESULT =
      """
      class User:
          def __init__(self):
              self.name = ""

      class Session:
          def get(self, model, ident):
              return User()

      class OrderService:
          def use_the_result(self, session: Session) -> None:
              user = session.get(User, 1)
              print(user.name)
      """;

  /** A TypeORM repository whose find result is thrown away. */
  private static final String TS_DROPPED_RESULT =
      """
      class User {
        name: string = "";
      }

      class UserRepository {
        findOne(options: object): User | null {
          return null;
        }
      }

      class OrderService {
        dropTheResult(repo: UserRepository): void {
          repo.findOne({ id: 1 });
        }
      }
      """;

  @Test
  @DisplayName("a SQLAlchemy session's get whose result is never used is an unnecessary get")
  void aSqlalchemySessionsGetWhoseResultIsNeverUsedIsAnUnnecessaryGet(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter on the PATH");

    List<Finding> findings =
        scanPython(PYTHON_DROPPED_RESULT, directory, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as("the session's get result is never used, so the database hit is wasted")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a SQLAlchemy session's get whose result is read is not an unnecessary get")
  void aSqlalchemySessionsGetWhoseResultIsReadIsNotAnUnnecessaryGet(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter on the PATH");

    List<Finding> findings =
        scanPython(PYTHON_USED_RESULT, directory, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings).as("the entity's contents are read, so the hit was not wasted").isEmpty();
  }

  @Test
  @DisplayName("a TypeORM repository's findOne whose result is never used is an unnecessary get")
  void aTypeormRepositorysFindOneWhoseResultIsNeverUsedIsAnUnnecessaryGet(@TempDir Path directory)
      throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    List<Finding> findings =
        scanTs(TS_DROPPED_RESULT, directory, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as("the findOne result is never used, so the database hit is wasted")
        .isNotEmpty();
  }

  /**
   * A framework accessor whose type the program does not declare.
   *
   * <p>The Doctrine entity manager lives in a library, so the front end cannot resolve the call and
   * lowers it as a BLACK BOX -- an uninterpreted call rather than a resolved one. That is the shape
   * of every real framework accessor, and it is the shape a rule that only reads resolved calls
   * never sees.
   */
  private static final String PHP_FRAMEWORK_ACCESSOR =
      """
      <?php
      namespace App;

      class OrderService {
          public function dropTheResult(\\Doctrine\\ORM\\EntityManager $em): void {
              $em->find('App\\Entity\\User', 1);
          }
      }
      """;

  @Test
  @DisplayName("a framework accessor the program cannot resolve is still an unnecessary get")
  void aFrameworkAccessorTheProgramCannotResolveIsStillAnUnnecessaryGet(@TempDir Path directory)
      throws IOException {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    List<Finding> findings =
        scanPhp(PHP_FRAMEWORK_ACCESSOR, directory, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as("the framework's find result is never used, so the database hit is wasted")
        .isNotEmpty();
  }

  /**
   * A session whose type the program spells in full.
   *
   * <p>The annotation is a STRING here, so the front end keeps the qualified name and the owner is
   * {@code sqlalchemy.orm.Session} rather than a bare {@code Session}. That is the shape in which
   * the evidence can recognise the ORM's session by its qualified name.
   */
  private static final String PYTHON_QUALIFIED_SESSION =
      """
      class User:
          def __init__(self):
              self.name = ""

      class OrderService:
          def drop_the_result(self, session: "sqlalchemy.orm.Session") -> None:
              session.get(User, 1)
      """;

  @Test
  @DisplayName("a session named in full is recognised as the ORM's session")
  void aSessionNamedInFullIsRecognisedAsTheOrmsSession(@TempDir Path directory) throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter on the PATH");

    List<Finding> findings =
        scanPython(PYTHON_QUALIFIED_SESSION, directory, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as("the session's get result is never used, so the database hit is wasted")
        .isNotEmpty();
  }

  private static List<Finding> scanPhp(String source, Path directory, DfaChecker checker)
      throws IOException {
    Files.writeString(directory.resolve("composer.json"), "{}\n");
    Path file = directory.resolve("app.php");
    Files.writeString(file, source);

    TacFrontend.ParseResult result = new PhpTacFrontend().parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    return run(result.functions(), file, checker);
  }

  private static List<Finding> scanPython(String source, Path directory, DfaChecker checker)
      throws IOException {
    Files.writeString(directory.resolve("pyproject.toml"), "[project]\nname = \"app\"\n");
    Path file = directory.resolve("app.py");
    Files.writeString(file, source);

    TacFrontend.ParseResult result = new PythonTacFrontend().parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    return run(result.functions(), file, checker);
  }

  private static List<Finding> scanTs(String source, Path directory, DfaChecker checker)
      throws IOException {
    Files.writeString(directory.resolve("package.json"), "{}\n");
    Path file = directory.resolve("app.ts");
    Files.writeString(file, source);

    TacFrontend.ParseResult result =
        new TsTacFrontend(SourceLanguage.TYPESCRIPT).parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    return run(result.functions(), file, checker);
  }

  private static List<Finding> run(List<TacFunction> functions, Path file, DfaChecker checker) {
    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : functions) {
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
   * Whether the Python front end can run here.
   *
   * @return whether the sidecar's interpreter and script are both present
   */
  private static boolean pythonAvailable() {
    return PythonSidecarClient.locatePython() != null
        && PythonSidecarClient.locateScript(null) != null;
  }

  /**
   * Whether the PHP front end can run here.
   *
   * @return whether the sidecar's Node, script and parser are all present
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

  /**
   * Whether the TypeScript front end can run here.
   *
   * @return whether the sidecar's Node, script and compiler are all present
   */
  private static boolean tsAvailable() {
    Path node = TsSidecarClient.locateNode();
    Path script = TsSidecarClient.locateScript(null);
    if (node == null || script == null) {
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
