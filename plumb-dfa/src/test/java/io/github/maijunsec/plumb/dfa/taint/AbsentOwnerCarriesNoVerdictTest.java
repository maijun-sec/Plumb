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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.checkers.taint.ArrayIndexChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.SqlInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A call site that names a class the program does not have reaches no function here, so it decides
 * nothing.
 *
 * <h2>Why this matters</h2>
 *
 * <p>A call names its callee as {@code "owner.method/arity"}, and a resolver that cannot find the
 * named owner falls back to the bare {@code "method/arity"} index. That index is shared by every
 * class that declares a method of that name, so the fallback answers with a method of ANOTHER class
 * -- or, when several classes share the name, refuses to answer and marks every one of them dirty.
 * Either way a call that cannot reach a function decided that function's parameter contract.
 *
 * <p>The direction that costs a real finding is the clean one. A literal argument at a call to an
 * absent class was recorded as the proof that a same-named method of a present class receives only
 * clean values, so that method's parameter stopped being a source and the finding at its sink
 * disappeared -- in a file that has nothing to do with the call site, and with no diagnostic.
 *
 * <h2>What tells an absent class from an unknown receiver</h2>
 *
 * <p>The owner in a callee signature is not always a class: a front end that could not work out the
 * receiver's type spells the owner as the receiver's own name ({@code sb.append/1}) or as the
 * literal {@code scope}. Those spellings must keep the conservative resolution, because "I do not
 * know which class this is" is not "this class is not here". The receiver operand is what separates
 * the two: a call on a TYPE carries either a constant naming the class or an operand whose static
 * type IS that class.
 *
 * <h2>An owner is not always an enclosing class</h2>
 *
 * <p>A module-level function in a scripting language has no enclosing class at all: the front end
 * spells its owner into the SIGNATURE ({@code module.pick():any}) and leaves {@code enclosingClass}
 * empty. Reading only {@code enclosingClass} to decide which owners the program has therefore
 * declares the module absent while its own functions are right there -- and silencing the call
 * drops the edge, so the taint stops at the call and the finding at the far end disappears. The
 * known-owner set reads the signature's owner, the declaring scope and the module as well.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a call to an absent class passing a literal does NOT prove a present class's parameter
 *       clean, so that parameter stays a source and its sink is reported;
 *   <li>a call to the REAL owner passing a literal still proves the parameter clean;
 *   <li>a call to an absent class passing a tainted value does not dirty a parameter that its real
 *       caller proves clean;
 *   <li>a receiver the front end could not type keeps the conservative resolution;
 *   <li>a class the program HAS keeps the conservative resolution when the method is declared
 *       elsewhere -- the limit of this change, stated rather than hidden;
 *   <li>a module-level function whose owner is spelled in its signature is NOT an absent owner.
 * </ul>
 */
class AbsentOwnerCarriesNoVerdictTest {

  private static final String SINK_CLASS =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class Alpha {
        public void run(Statement st, String q) throws SQLException {
          st.executeQuery(q);
        }
      }
      """;

  private static final String ABSENT_OWNER_CLEAN_CALLER =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class Beta {
        public void go(Statement st) throws SQLException {
          new Gamma().run(st, "constant");
        }
      }
      """;

  private static final String ABSENT_OWNER_TAINTED_CALLER =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class DirtyBeta {
        public void go(Statement st, String userInput) throws SQLException {
          new Gamma().run(st, userInput);
        }
      }
      """;

  private static final String REAL_OWNER_CALLER =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class RealCaller {
        public void go(Statement st) throws SQLException {
          new Alpha().run(st, "constant");
        }
      }
      """;

  private static final String UNTYPED_RECEIVER_CALLER =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class UntypedCaller {
        public void go(Statement st) throws SQLException {
          holder().run(st, "constant");
        }
        private Object holder() {
          return null;
        }
      }
      """;

  private static final String OTHER_METHOD_CLASS =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class Other {
        public void other(Statement st, String q) throws SQLException {
          st.executeQuery(q);
        }
      }
      """;

  private static final String PRESENT_CLASS_WRONG_METHOD_CALLER =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class WrongMethodCaller {
        public void go(Statement st) throws SQLException {
          new Alpha().other(st, "constant");
        }
      }
      """;

  @TempDir Path tmp;

  /**
   * A module-level function whose result is used as a position. The front end spells the owner into
   * the SIGNATURE ({@code module_owner.pick():any}) and leaves {@code enclosingClass} empty, so the
   * call names an owner that no {@code enclosingClass} in the program carries.
   */
  private static final String PYTHON_MODULE_LEVEL_CALL =
      """
      def pick():
          return input()

      values = [1, 2, 3]
      values[pick()] = 7
      """;

  @Test
  void aCallToAnAbsentClassDoesNotProveAPresentClasssParameterClean() throws Exception {
    String dir = "a" + uid();
    List<Finding> findings =
        scan(
            List.of(
                translate(dir + "/Alpha.java", SINK_CLASS),
                translate(dir + "/Beta.java", ABSENT_OWNER_CLEAN_CALLER)));

    assertThat(inFile(findings, "Alpha.java"))
        .as(
            "Beta calls Gamma.run, and Gamma is not in this program, so that call reaches nothing"
                + " here -- the literal must not become the proof that Alpha.run receives only"
                + " clean values")
        .hasSize(1);
  }

  @Test
  void aCallToTheRealOwnerStillProvesTheParameterClean() throws Exception {
    String dir = "b" + uid();
    List<Finding> findings =
        scan(
            List.of(
                translate(dir + "/Alpha.java", SINK_CLASS),
                translate(dir + "/RealCaller.java", REAL_OWNER_CALLER)));

    assertThat(inFile(findings, "Alpha.java"))
        .as("the caller names the class that declares the method, so the literal is a real proof")
        .isEmpty();
  }

  @Test
  void aCallToAnAbsentClassDoesNotDirtyAParameterItsRealCallerProvesClean() throws Exception {
    String dir = "c" + uid();
    List<Finding> findings =
        scan(
            List.of(
                translate(dir + "/Alpha.java", SINK_CLASS),
                translate(dir + "/RealCaller.java", REAL_OWNER_CALLER),
                translate(dir + "/DirtyBeta.java", ABSENT_OWNER_TAINTED_CALLER)));

    assertThat(inFile(findings, "Alpha.java"))
        .as(
            "the tainted argument goes to Gamma, which is not in this program; Alpha.run is called"
                + " only by RealCaller, and that call passes a literal")
        .isEmpty();
  }

  @Test
  void aReceiverTheFrontEndCouldNotTypeKeepsTheConservativeResolution() throws Exception {
    String dir = "d" + uid();
    List<Finding> findings =
        scan(
            List.of(
                translate(dir + "/Alpha.java", SINK_CLASS),
                translate(dir + "/UntypedCaller.java", UNTYPED_RECEIVER_CALLER)));

    assertThat(inFile(findings, "Alpha.java"))
        .as(
            "the owner is the literal 'scope' because the receiver's type is unknown, which is not"
                + " the same statement as 'this class is not in the program' -- the resolution is"
                + " unchanged here")
        .isEmpty();
  }

  @Test
  void aClassTheProgramHasKeepsTheConservativeResolutionWhenTheMethodIsElsewhere()
      throws Exception {
    String dir = "e" + uid();
    List<Finding> findings =
        scan(
            List.of(
                translate(dir + "/Alpha.java", SINK_CLASS),
                translate(dir + "/Other.java", OTHER_METHOD_CLASS),
                translate(dir + "/WrongMethodCaller.java", PRESENT_CLASS_WRONG_METHOD_CALLER)));

    assertThat(inFile(findings, "Other.java"))
        .as(
            "Alpha IS in the program and does not declare 'other', so the call may reach an"
                + " inherited or otherwise unmodelled declaration; only a class the program does"
                + " not have at all is silenced")
        .isEmpty();
  }

  @Test
  void aModuleLevelFunctionIsNotAnAbsentOwner() throws Exception {
    assumeTrue(PythonRuntime.locate() != null, "the Python front end needs a Python 3 interpreter");
    Path file = tmp.resolve("module_owner.py");
    Files.writeString(file, PYTHON_MODULE_LEVEL_CALL);
    TacFrontend.ParseResult result =
        new PythonTacFrontend().parse(PYTHON_MODULE_LEVEL_CALL, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();
    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }

    FindingReporter reporter =
        new DfaEngine(
                ConfigLoader.loadFromClasspath(), List.of(new ArrayIndexChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> found = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if ("dfa-taint-unchecked-array-index".equals(f.ruleId())) found.add(f);
    }

    assertThat(found)
        .as(
            "a module-level function has NO enclosing class: the front end spells its owner into"
                + " the signature instead, so 'no class of that name declares a function' is not"
                + " 'this call reaches nothing'. Silencing it drops the edge, the taint stops at"
                + " the call, and the finding at the subscript disappears")
        .isNotEmpty();
  }

  /** The findings a scan reported for one file of the program. */
  private static List<Finding> inFile(List<Finding> findings, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      if ((f.filePath() == null ? "" : f.filePath()).contains(fileName)) out.add(f);
    }
    return out;
  }

  private List<Finding> scan(List<TacProgram> programs) {
    // Mirror ScanRunner.runUnifiedCheckers' EngineConfig exactly. Using
    // ConfigLoader.loadFromClasspath() directly is NOT equivalent: the runner rebuilds the
    // config with the built-in fact kinds and the receiver-passthrough patterns, and the
    // taint checkers behave differently without them. A test that used a different config
    // would be asserting against a configuration no user ever runs.
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds.registryWithBuiltins(),
            base.checkers(),
            base.cweMappings(),
            new io.github.maijunsec.plumb.dfa.config.TuningConfig(
                2,
                1000,
                1000,
                100,
                4,
                false,
                false,
                false,
                "full",
                "cwe_family",
                "sarif",
                false,
                0),
            base.receiverPassthroughPatterns());
    FindingReporter reporter =
        new DfaEngine(cfg, List.of(new SqlInjectionChecker()), "global", null)
            .runWithGlobalStore(programs, 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if ("dfa-taint-sql-injection".equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  private TacProgram translate(String relPath, String source) throws Exception {
    Path file = tmp.resolve(relPath);
    Files.createDirectories(file.getParent());
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    return new TacTranslator(ps).translate();
  }

  /** Per-call suffix so each test gets its own package, keeping @TempDir dirs independent. */
  private static String uid() {
    return java.util.UUID.randomUUID().toString().substring(0, 8);
  }
}
