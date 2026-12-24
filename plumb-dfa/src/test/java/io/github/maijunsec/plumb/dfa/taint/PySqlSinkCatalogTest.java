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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.SqlInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.config.SinkFamily;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The Python SQL-injection rule: the request containers it reads and the statement shapes it names.
 *
 * <h2>Why the catalogue was empty of both</h2>
 *
 * <p>Measured against the Python suites: the family reported nothing at all, and the reason was on
 * both sides of the flow.
 *
 * <p><b>The sources.</b> A framework's request arrives as a PARAMETER, and the containers it holds
 * are read out of it by a keyed access: {@code request.POST} is a container access whose key is
 * {@code "POST"} and whose base is the variable {@code request}. The catalogue named Flask's own
 * containers ({@code request.args}, {@code request.form}, ...) but not Django's ({@code
 * request.GET}, {@code request.POST}, {@code request.body}, {@code request.META}, {@code
 * request.files}) nor FastAPI's ({@code request.query_params}), so a Django view read its query
 * string out of a container the engine had never heard of.
 *
 * <p><b>The sinks.</b> The catalogue named the DB-API method through the placeholder the front end
 * uses when it cannot resolve a type ({@code <unknown>.execute}). But the side car DOES resolve an
 * owner when the program IMPORTED the name: {@code from app_runtime import db} then {@code
 * db.execute(...)} arrives as {@code app_runtime.db.execute/1}, and the placeholder rule never saw
 * it. The Django ORM and SQLAlchemy's raw-SQL constructor were not named at all.
 *
 * <p>The signatures below are the ones the Python side car produced, read back out of the side
 * car's own output. A pattern that does not match them verbatim never fires.
 *
 * <h2>Why the negative control matters</h2>
 *
 * <p>The rule that names {@code execute} names a METHOD name, so a loose form of it would claim
 * every {@code execute} in every Python file. The controls below pin the tightness: {@code
 * json.loads} is not a statement, a name that merely starts with {@code execute} is not one either,
 * and a Python rule does not fire in another language.
 */
@DisplayName("Taint: the Python SQL-injection rule")
class PySqlSinkCatalogTest {

  private static final String SQL_RULE = "dfa-taint-sql-injection";

  /** The SQL family, as the catalogue holds it. */
  private static SinkFamily sqlFamily() {
    return ConfigLoader.loadFromClasspath().sinkFamilies().byName("sql.sinks").orElseThrow();
  }

  /** Whether the catalogue declares the entry {@code request[key]} a source. */
  private static boolean saysRequestEntryIsASource(SourceLanguage language, String key) {
    return ConfigLoader.loadFromClasspath()
        .sinkFamilies()
        .sourceVariables()
        .isEntry(language, "request", key);
  }

  private static TacOperand.TacVar temp(String name) {
    return new TacOperand.TacVar(name, TacType.UNKNOWN, true);
  }

  private static TacInstruction call(
      String callee, TacOperand dest, List<TacOperand> args, int line) {
    return TacInstruction.builder(TacInstruction.Kind.CALL)
        .calleeSig(callee)
        .dest(dest)
        .args(args)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction blackBox(
      String callee, TacOperand dest, List<TacOperand> args, int line) {
    return TacInstruction.builder(TacInstruction.Kind.UNINTERPRETED)
        .calleeSig(callee)
        .dest(dest)
        .args(args)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction load(TacOperand dest, TacOperand base, String key, int line) {
    return TacInstruction.builder(TacInstruction.Kind.ARRAYLOAD)
        .dest(dest)
        .lhs1(base)
        .lhs2(TacOperand.Const.ofString(key))
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction move(TacOperand dest, TacOperand src, int line) {
    return TacInstruction.builder(TacInstruction.Kind.MOVE)
        .dest(dest)
        .lhs1(src)
        .line(line)
        .column(1)
        .build();
  }

  /**
   * The handler, as the Python side car lowers it.
   *
   * <p>The shape is the one a Django view has: the request arrives as a parameter, the form body is
   * read out of it, the value is read out of that, and the statement is built around it.
   *
   * @param language the language the function is written in
   * @return the function under analysis
   */
  private static TacFunction handler(SourceLanguage language) {
    TacOperand.TacVar request = new TacOperand.TacVar("request", TacType.UNKNOWN, false);
    TacOperand.TacVar body = temp("t_t1");
    TacOperand.TacVar field = temp("t_t2");
    TacOperand.TacVar statement = temp("t_t3");

    List<TacInstruction> instructions = new ArrayList<>();
    // body = request["POST"]
    instructions.add(load(body, request, "POST", 7));
    // field = body.get("field", "")
    // The front end could not prove the receiver's type, so the owner is the
    // stand-in for an unknown one and the call is a black box.
    instructions.add(
        blackBox(
            "<unknown>.get/2",
            field,
            List.of(body, TacOperand.Const.ofString("field"), TacOperand.Const.ofString("")),
            8));
    // data = field
    instructions.add(move(statement, field, 9));
    // db.execute("SELECT ... " + data)
    // The receiver slot holds the MODULE the import resolved to.
    instructions.add(
        call(
            "app_runtime.db.execute/1",
            temp("t_t4"),
            List.of(TacOperand.Const.ofString("app_runtime.db"), statement),
            10));
    return new TacFunction(
        "handler",
        "app.handler(any):any",
        TacType.UNKNOWN,
        List.of(request),
        List.of(body, field, statement),
        instructions,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        language,
        IrPrecision.SOURCE_FULL);
  }

  private List<Finding> scan(SourceLanguage language) {
    TacProgram program = new TacProgram(Path.of("app.py"), "app");
    program.addFunction(handler(language));
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new SqlInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId().startsWith("dfa-taint-")) out.add(f);
    }
    return out;
  }

  // ------------------------------------------------------------- the sources

  @Test
  @DisplayName("the framework's own request containers are sources")
  void theFrameworksOwnRequestContainersAreSources() {
    // The containers a Django view and a FastAPI view read their input out of.
    for (String key : new String[] {"GET", "POST", "body", "META", "files", "query_params"}) {
      assertThat(saysRequestEntryIsASource(SourceLanguage.PYTHON3, key))
          .as("taint.sources.web declares request." + key + " for python3")
          .isTrue();
    }
  }

  @Test
  @DisplayName("a request container is a source in Python and nowhere else")
  void aRequestContainerIsASourceInPythonAndNowhereElse() {
    assertThat(saysRequestEntryIsASource(SourceLanguage.JAVA, "POST"))
        .as("the python3 bucket does not leak into another language")
        .isFalse();
  }

  // -------------------------------------------------------------- the sinks

  @Test
  @DisplayName("the catalogue names the shapes the Python side car produces")
  void theCatalogueNamesTheShapesThePythonSidecarProduces() {
    SinkFamily sql = sqlFamily();

    assertThat(sql.matches("app_runtime.db.execute/1", SourceLanguage.PYTHON3))
        .as("a cursor reached through an import is a statement")
        .isTrue();
    assertThat(sql.matches("<unknown>.execute/1", SourceLanguage.PYTHON3))
        .as("a cursor whose type the front end could not resolve is a statement")
        .isTrue();
    assertThat(sql.matches("django.contrib.auth.models.User.objects.raw/1", SourceLanguage.PYTHON3))
        .as("the Django ORM's raw statement is a statement")
        .isTrue();
    assertThat(
            sql.matches("django.contrib.auth.models.User.objects.extra/0", SourceLanguage.PYTHON3))
        .as("the Django ORM's extra fragment is a statement")
        .isTrue();
    assertThat(sql.matches("sqlalchemy.text/1", SourceLanguage.PYTHON3))
        .as("SQLAlchemy's raw-SQL constructor is a statement")
        .isTrue();
    assertThat(sql.matches("<unknown>.exec_driver_sql/1", SourceLanguage.PYTHON3))
        .as("SQLAlchemy's own raw execution is a statement")
        .isTrue();
  }

  @Test
  @DisplayName("the catalogue does not claim a method name on its own")
  void theCatalogueDoesNotClaimAMethodNameOnItsOwn() {
    SinkFamily sql = sqlFamily();

    assertThat(sql.matches("json.loads/1", SourceLanguage.PYTHON3))
        .as("json.loads parses JSON and does not run a statement")
        .isFalse();
    assertThat(sql.matches("app.execute_all/1", SourceLanguage.PYTHON3))
        .as("a name that starts with execute is not a statement")
        .isFalse();
    assertThat(sql.matches("os.system/1", SourceLanguage.PYTHON3))
        .as("a command is not a statement")
        .isFalse();
  }

  @Test
  @DisplayName("the rule is scoped to Python")
  void theRuleIsScopedToPython() {
    SinkFamily sql = sqlFamily();

    assertThat(sql.matches("app_runtime.db.execute/1", SourceLanguage.PYTHON3))
        .as("the rule serves Python")
        .isTrue();
    assertThat(sql.matches("app_runtime.db.execute/1", SourceLanguage.JAVA))
        .as("a Java program has no app_runtime module")
        .isFalse();
  }

  // ------------------------------------------------------------- end to end

  @Test
  @DisplayName("a value read out of the request reaches the statement")
  void aValueReadOutOfTheRequestReachesTheStatement() {
    List<Finding> findings = scan(SourceLanguage.PYTHON3);

    assertThat(
            findings.stream()
                .anyMatch(
                    f ->
                        f.ruleId().equals(SQL_RULE)
                            && f.message().contains("app_runtime.db.execute/1")))
        .as("the statement must be recognised, and the value must still be tainted there")
        .isTrue();
  }

  @Test
  @DisplayName("the same program in Java reports nothing, because Java has no such catalogue entry")
  void theSameProgramInJavaReportsNothing() {
    List<Finding> findings = scan(SourceLanguage.JAVA);

    assertThat(
            findings.stream()
                .anyMatch(
                    f ->
                        f.ruleId().equals(SQL_RULE)
                            && f.message().contains("app_runtime.db.execute/1")))
        .as("the rule is scoped to Python")
        .isFalse();
  }
}
