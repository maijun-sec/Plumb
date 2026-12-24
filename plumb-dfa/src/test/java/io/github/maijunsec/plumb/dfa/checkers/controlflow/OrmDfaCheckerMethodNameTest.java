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

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The ORM and servlet checkers read the method name of a callee, and only speak about ORMs.
 *
 * <p><b>Why the shape was wrong.</b> These four checkers read the callee signature in a shape NO
 * front end emits: {@code pkg.Class#run(int):void}. The Java front end writes {@code
 * pkg.Class.run/1}, the bytecode front end writes the same, and the script side cars write {@code
 * owner.method/arity}. The one callee signature in the whole repository that carries a hash is a
 * hard-coded literal in the bytecode lane ({@code java.lang.reflect.Array#length/0}), and it
 * carries a slash, not a parameter list. So the checkers could never fire: a shape that nothing
 * produces is a shape that matches nothing.
 *
 * <p><b>Why the cases below have a negative half.</b> A method name on its own is not an ORM. A
 * {@code Map.get} whose result is unused is not an unnecessary database hit, and an object the
 * program never persists is not a lost update. The checkers therefore ask the shared evidence
 * whether the callee's owner is an ORM accessor, and whether the type is a type the program keeps
 * as a record. The negative cases are what pin that: without them, the rules would fire on every
 * collection in the program.
 *
 * <p><b>Why the source is run through the front end.</b> A test that writes the TAC by hand proves
 * the checker against the TAC the test wrote down. The front end is what decides the TAC the engine
 * sees, and the defect was exactly that the engine never sees the shape the checker read.
 */
@DisplayName("The ORM and servlet checkers read the method name of a callee")
class OrmDfaCheckerMethodNameTest {

  @Test
  @DisplayName("a find result that is never used is an unnecessary get")
  void aFindResultThatIsNeverUsedIsAnUnnecessaryGet() throws Exception {
    String frag =
        "class UserRepository {\n"
            + "  User findById(long id) { return new User(); }\n"
            + "}\n"
            + "class User { String name; }\n"
            + "class Service {\n"
            + "  void run() {\n"
            + "    UserRepository repo = new UserRepository();\n"
            + "    repo.findById(1L);\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as("the find result is never used, so the database hit is wasted")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a repository that extends JpaRepository is an ORM accessor too")
  void aRepositoryThatExtendsJpaRepositoryIsAnOrmAccessorToo() throws Exception {
    String frag =
        "class JpaRepository { }\n"
            + "class UserRepository extends JpaRepository {\n"
            + "  User findById(long id) { return new User(); }\n"
            + "}\n"
            + "class User { String name; }\n"
            + "class Service {\n"
            + "  void run() {\n"
            + "    UserRepository repo = new UserRepository();\n"
            + "    repo.findById(1L);\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as("the hierarchy says this is a repository, so the unused find is a wasted hit")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a null check on a load result is dead code")
  void aNullCheckOnALoadResultIsDeadCode() throws Exception {
    String frag =
        "class UserRepository {\n"
            + "  User load(long id) { return new User(); }\n"
            + "}\n"
            + "class User { String name; }\n"
            + "class Service {\n"
            + "  void run() {\n"
            + "    UserRepository repo = new UserRepository();\n"
            + "    User u = repo.load(1L);\n"
            + "    if (u == null) { return; }\n"
            + "    System.out.println(u.name);\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmLoadNullCheckDfaChecker());

    assertThat(findings).as("the null check on a load result can never be true").isNotEmpty();
  }

  @Test
  @DisplayName("a transient entity that is mutated and never persisted is a lost update")
  void aTransientEntityThatIsMutatedAndNeverPersistedIsALostUpdate() throws Exception {
    String frag =
        "class User { String name; }\n"
            + "class UserRepository { void save(User u) {} }\n"
            + "class Service {\n"
            + "  void run() {\n"
            + "    User u = new User();\n"
            + "    u.name = \"new\";\n"
            + "  }\n"
            + "  void persist(User u) {\n"
            + "    UserRepository repo = new UserRepository();\n"
            + "    repo.save(u);\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmLostUpdateDfaChecker());

    assertThat(findings)
        .as("the program persists User elsewhere, so this one being dropped is a defect")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a class with a mapping annotation on a field is an entity")
  void aClassWithAMappingAnnotationOnAFieldIsAnEntity() throws Exception {
    String frag =
        "class User {\n"
            + "  @javax.persistence.Id\n"
            + "  String id;\n"
            + "  String name;\n"
            + "}\n"
            + "class Service {\n"
            + "  void run() {\n"
            + "    User u = new User();\n"
            + "    u.name = \"new\";\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmLostUpdateDfaChecker());

    assertThat(findings).as("the mapping annotation says this class is a record").isNotEmpty();
  }

  @Test
  @DisplayName("the same attribute read in one method and written in another is a race")
  void theSameAttributeReadInOneMethodAndWrittenInAnotherIsARace() throws Exception {
    String frag =
        "class T {\n"
            + "  void doGet(Session session) { session.getAttribute(\"cart\"); }\n"
            + "  void doPost(Session session) { session.setAttribute(\"cart\", \"v\"); }\n"
            + "  static class Session {\n"
            + "    Object getAttribute(String key) { return null; }\n"
            + "    void setAttribute(String key, Object value) {}\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new ServletAtomicityDfaChecker());

    assertThat(findings)
        .as("the attribute is read in one method and written in another")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a find result that is read through a variable is not an unnecessary get")
  void aFindResultThatIsReadThroughAVariableIsNotAnUnnecessaryGet() throws Exception {
    String frag =
        "class UserRepository {\n"
            + "  User findById(long id) { return new User(); }\n"
            + "}\n"
            + "class User { String name; }\n"
            + "class Service {\n"
            + "  void run() {\n"
            + "    UserRepository repo = new UserRepository();\n"
            + "    User u = repo.findById(1L);\n"
            + "    System.out.println(u.name);\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as(
            "the entity's field is read, so the hit was not wasted -- the read is off the VARIABLE,"
                + " and the result lands on a temporary the call wrote")
        .isEmpty();
  }

  @Test
  @DisplayName("an unused get on a collection is not an unnecessary get")
  void anUnusedGetOnACollectionIsNotAnUnnecessaryGet() throws Exception {
    String frag =
        "class Service {\n"
            + "  void run(java.util.Map<String, String> map) {\n"
            + "    map.get(\"k\");\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmUnnecessaryGetDfaChecker());

    assertThat(findings)
        .as("a Map is not an ORM, and an unused Map.get wastes no database hit")
        .isEmpty();
  }

  @Test
  @DisplayName("a load on a class that is not a repository is not a dead null check")
  void aLoadOnAClassThatIsNotARepositoryIsNotADeadNullCheck() throws Exception {
    String frag =
        "class Loader { String load(String key) { return key; } }\n"
            + "class Service {\n"
            + "  void run() {\n"
            + "    Loader loader = new Loader();\n"
            + "    String v = loader.load(\"k\");\n"
            + "    if (v == null) { return; }\n"
            + "    System.out.println(v);\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmLoadNullCheckDfaChecker());

    assertThat(findings)
        .as("a Loader may well return null, so the check is not dead code")
        .isEmpty();
  }

  @Test
  @DisplayName("an object the program never persists is not a lost update")
  void anObjectTheProgramNeverPersistsIsNotALostUpdate() throws Exception {
    String frag =
        "class Row { String fromUser; }\n"
            + "class Service {\n"
            + "  void run() {\n"
            + "    Row row = new Row();\n"
            + "    row.fromUser = \"x\";\n"
            + "  }\n"
            + "}\n";

    List<Finding> findings = run(frag, new OrmLostUpdateDfaChecker());

    assertThat(findings).as("the program keeps no records, so nothing was lost").isEmpty();
  }

  private static List<Finding> run(String fragment, DfaChecker checker) throws Exception {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            base.factKinds(),
            base.checkers(),
            base.cweMappings(),
            base.tuning());
    DfaEngine engine = new DfaEngine(cfg, List.of(checker), "cha", null);
    ParsedSource parsed =
        new JavaSourceParser().parseFromString(java.nio.file.Path.of("Test.java"), fragment);
    TacProgram prog = new TacTranslator(parsed).translate();
    FindingReporter reporter = engine.run(prog);
    return reporter.all().stream()
        .filter(f -> f.checkerName() != null && f.checkerName().contains(checker.name()))
        .toList();
  }
}
