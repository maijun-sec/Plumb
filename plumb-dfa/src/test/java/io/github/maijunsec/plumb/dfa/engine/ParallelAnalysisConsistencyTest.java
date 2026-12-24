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
package io.github.maijunsec.plumb.dfa.engine;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.controlflow.UncaughtExceptionPropagator;
import io.github.maijunsec.plumb.dfa.checkers.taint.CommandInjectionChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.NullDerefFromReturnDfaChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The parallel analysis must produce the SAME findings as the sequential one.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>The parallel worklist is the optional path now: {@code performance.parallel} decides whether
 * the analysis runs on a pool of workers, and the shipped configuration says no. The reason is
 * written down here, because the reason is not a preference.
 *
 * <p>The per-function state -- the fact bag and the side-effect consumer -- was ONE instance shared
 * by every worker. Each worker cleared it and wrote to it while the others were doing the same, so
 * one worker's {@code clear()} erased another worker's facts mid-analysis. The result was findings
 * that depend on the thread interleaving: a different set on every run, and a different set from
 * the sequential run.
 *
 * <p>That was fixed -- the state became per-thread -- and the remaining shared structures were
 * fixed too. But a multi-threaded analysis still has shared state that a schedule can decide: a
 * guard recorded for one function can be seen by another, and the ORDER in which the workers see
 * each other's cross-function facts is the schedule's, not the program's. Measured against a
 * TypeScript corpus, the parallel analysis lost findings that the sequential one found, and it lost
 * them only on some runs. A finding that is MISSING on one run and PRESENT on the next is the worst
 * shape a lost finding can have, so the multi-threaded analysis is off by default and the flag has
 * to be asked for.
 *
 * <p>So the state became per-thread, and this test is the proof that it works. It runs the SAME
 * program twice -- once with one worker, once with several -- and asserts the findings are
 * identical. The multi-threaded path is reached explicitly, because a test that fell back to the
 * sequential path would pass for the wrong reason.
 *
 * <h2>What it would catch</h2>
 *
 * <ul>
 *   <li>A shared fact bag: the two runs would differ, and the test fails.
 *   <li>A checker that mutates shared state (the finding reporter, the summary cache): the same.
 *   <li>An ordering dependency: the same.
 * </ul>
 *
 * <p>The fixture is deliberately a MULTI-FUNCTION program with cross-function calls, because a
 * single function has nothing to race over.
 */
class ParallelAnalysisConsistencyTest {

  @TempDir Path tmp;

  /**
   * A program with several functions that call each other, so the analysis has cross-function
   * summaries to compute and the workers have shared state to race over.
   *
   * <p>Two of the sinks are reached THROUGH a helper, so the summary cache is exercised: the taint
   * has to survive a return value and a call boundary for the finding to appear at all.
   */
  private static final String PROGRAM =
      """
      import java.io.File;
      import java.io.FileOutputStream;
      import java.io.OutputStream;

      class Parallel {
        void entry(String userInput) throws Exception {
          String enriched = enrich(userInput);
          execDirect(enriched);
          execThroughTwoHops(enriched);
          writeFile(enriched);
        }

        private String enrich(String s) {
          return "prefix:" + s;
        }

        private void execDirect(String cmd) throws Exception {
          Runtime.getRuntime().exec(cmd);
        }

        private void execThroughTwoHops(String cmd) throws Exception {
          execDirect(tag(cmd));
        }

        private String tag(String s) {
          return "[" + s + "]";
        }

        private void writeFile(String data) throws Exception {
          OutputStream os = new FileOutputStream(new File("out.txt"));
          os.write(data.getBytes());
          os.close();
        }
      }
      """;

  /**
   * The configuration that asks for the MULTI-THREADED analysis.
   *
   * <p>The shipped configuration turns it OFF, because a result that depends on the schedule is not
   * a result a scanner can promise. So a test that wants to exercise the parallel worklist has to
   * ask for it explicitly -- otherwise it would silently exercise the sequential path and pass for
   * the wrong reason.
   */
  private static EngineConfig parallelConfig() {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    return base.withTuning(base.tuning().withParallel(true));
  }

  private List<String> run(int threads) throws Exception {
    // The SAME file name every time: the finding carries the file it was found in, so a
    // per-thread file name would make the comparison fail for a reason that has nothing to do
    // with the parallelism.
    Path file = tmp.resolve("Parallel.java");
    Files.writeString(file, PROGRAM);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig config = parallelConfig();
    List<DfaChecker> checkers = List.of(new CommandInjectionChecker());
    // The factory gives each worker its OWN checkers. A checker carries per-function state, so a
    // shared instance would have one worker's initFunction clear another worker's facts.
    java.util.function.Supplier<List<DfaChecker>> factory =
        () -> List.of(new CommandInjectionChecker());
    FindingReporter reporter =
        new DfaEngine(config, checkers, "global", null, threads, factory)
            .runWithGlobalStore(List.of(program), threads);
    List<String> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      out.add(f.ruleId() + "@" + f.file() + ":" + f.line() + ":" + f.message());
    }
    out.sort(String::compareTo);
    return out;
  }

  @Test
  @DisplayName("the parallel analysis finds exactly what the sequential one finds")
  void parallelAndSequentialAgree() throws Exception {
    List<String> sequential = run(0);
    List<String> parallel = run(4);
    assertThat(sequential)
        .as(
            "the fixture must actually produce findings, or the comparison below is vacuous: two"
                + " empty lists are equal")
        .isNotEmpty();
    assertThat(parallel)
        .as(
            "the parallel worklist must produce the same findings as the sequential one; a"
                + " difference means the per-function state is shared between workers")
        .isEqualTo(sequential);
  }

  @Test
  @DisplayName("the parallel analysis is repeatable")
  void parallelIsRepeatable() throws Exception {
    List<String> first = run(4);
    List<String> second = run(4);
    assertThat(first).as("the fixture must produce findings").isNotEmpty();
    assertThat(second).as("two parallel runs over the same program must agree").isEqualTo(first);
  }

  /**
   * A caller that calls a throwing callee, with no try-catch.
   *
   * <p>The cross-function CWE-248 finding needs TWO facts: the callee throws, and the caller has no
   * catch. The callee's fact lives in a DIFFERENT function than the caller's, so this is the case
   * that the whole-program fact store exists for.
   */
  private static final String THROWING_PROGRAM =
      """
      class Throwing {
        void boom() {
          throw new RuntimeException("boom");
        }
        void caller() {
          boom();
        }
      }
      """;

  private List<String> runThrower(int threads) throws Exception {
    Path file = tmp.resolve("Throwing.java");
    Files.writeString(file, THROWING_PROGRAM);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig config = parallelConfig();
    List<DfaChecker> checkers = List.of(new UncaughtExceptionPropagator());
    java.util.function.Supplier<List<DfaChecker>> factory =
        () -> List.of(new UncaughtExceptionPropagator());
    FindingReporter reporter =
        new DfaEngine(config, checkers, "global", null, threads, factory)
            .runWithGlobalStore(List.of(program), threads);
    List<String> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (!"dfa-controlflow-uncaught-throw".equals(f.ruleId())) continue;
      out.add(f.ruleId() + "@" + f.file() + ":" + f.line());
    }
    out.sort(String::compareTo);
    return out;
  }

  @Test
  @DisplayName("the cross-function finding survives the parallel worklist")
  void crossFunctionFindingSurvivesParallelism() throws Exception {
    List<String> sequential = runThrower(0);
    assertThat(sequential)
        .as(
            "the fixture must produce the cross-function finding sequentially, or the comparison"
                + " below is vacuous")
        .isNotEmpty();
    for (int threads : new int[] {1, 2, 4}) {
      assertThat(runThrower(threads))
          .as(
              "the cross-function finding must be the same at every worker count: it needs a fact"
                  + " about the CALLEE (that it throws) and a fact about the CALLER (that it has no"
                  + " catch), and the two live in different functions -- so the facts must be"
                  + " visible to every worker, not held by one checker's instance")
          .isEqualTo(sequential);
    }
  }

  /**
   * A program whose taint crosses a RETURN VALUE between two functions.
   *
   * <p>The fixture above hands the taint over as an ARGUMENT. This one returns it, so the caller
   * can only see the taint by reading the callee's SUMMARY. That makes the ORDER of the two
   * functions part of the answer: a caller that reads the summary before the callee has written it
   * sees nothing, and the finding disappears -- silently, and only when the scheduler happens to
   * run the two functions in the wrong order.
   */
  private static final String RETURN_FLOW_PROGRAM =
      """
      class ReturnFlow {
        void entry() {
          Runtime.getRuntime().exec(readEnv());
        }

        private String readEnv() {
          return System.getenv("PATH");
        }
      }
      """;

  /** Run the return-value fixture with the given worker count. */
  private List<String> runReturnFlow(int threads) throws Exception {
    Path file = tmp.resolve("ReturnFlow.java");
    Files.writeString(file, RETURN_FLOW_PROGRAM);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig config = parallelConfig();
    List<DfaChecker> checkers = List.of(new CommandInjectionChecker());
    java.util.function.Supplier<List<DfaChecker>> factory =
        () -> List.of(new CommandInjectionChecker());
    FindingReporter reporter =
        new DfaEngine(config, checkers, "global", null, threads, factory)
            .runWithGlobalStore(List.of(program), threads);
    List<String> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      out.add(f.ruleId() + "@" + f.file() + ":" + f.line() + ":" + f.message());
    }
    out.sort(String::compareTo);
    return out;
  }

  @Test
  @DisplayName("a taint that crosses a return value survives the parallel worklist")
  void returnValueTaintSurvivesParallelism() throws Exception {
    List<String> sequential = runReturnFlow(0);
    assertThat(sequential)
        .as(
            "the fixture must produce findings sequentially, or the comparison below is vacuous:"
                + " two empty lists are equal")
        .isNotEmpty();
    for (int threads : new int[] {1, 2, 4, 8}) {
      for (int attempt = 0; attempt < 5; attempt++) {
        assertThat(runReturnFlow(threads))
            .as(
                "the taint crosses a RETURN VALUE, so the caller has to read the callee's summary"
                    + " -- and it can only do that after the callee has written it. A worker count"
                    + " that lets the caller run first loses the finding, and loses it only"
                    + " sometimes, which is the worst shape a lost finding can have")
            .isEqualTo(sequential);
      }
    }
  }

  /**
   * A program where a NULL GUARD on one name has to decide whether it covers another.
   *
   * <p>The fixture is the shape the corpus lost findings had: a name that is a copy of a call
   * result, and a method call on it. The rule reports the copy -- the call result may be absent and
   * nothing proves it is not -- and the guard on the ORIGINAL name is what has to be weighed
   * against it.
   *
   * <p>That weighing asks the copy-equivalence structure which names are the same reference, and
   * the structure is shared by every worker. When two workers rewrote it at the same time, two
   * names that were never related could end up in one class, the guard would then "cover" a name it
   * does not cover, and the finding would disappear. The mechanism is pinned by {@code
   * CopyEquivalenceReadOnlyTest}; this test pins the property the mechanism serves.
   */
  private static final String ALIAS_GUARD_PROGRAM =
      """
      class Maker {
        Object make() {
          return new Object();
        }
      }

      class Guarded {
        void entry(Object guarded) {
          if (guarded == null) {
            return;
          }
          Object copy = guarded;
          Object made = new Maker().make();
          copy.toString();
          made.toString();
        }
      }
      """;

  /** Run the alias-guard fixture with the given worker count. */
  private List<String> runAliasGuard(int threads) throws Exception {
    Path file = tmp.resolve("Guarded.java");
    Files.writeString(file, ALIAS_GUARD_PROGRAM);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig config = parallelConfig();
    List<DfaChecker> checkers = List.of(new NullDerefFromReturnDfaChecker());
    java.util.function.Supplier<List<DfaChecker>> factory =
        () -> List.of(new NullDerefFromReturnDfaChecker());
    FindingReporter reporter =
        new DfaEngine(config, checkers, "global", null, threads, factory)
            .runWithGlobalStore(List.of(program), threads);
    List<String> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      out.add(f.ruleId() + "@" + f.file() + ":" + f.line() + ":" + f.message());
    }
    out.sort(String::compareTo);
    return out;
  }

  @Test
  @DisplayName("a guard covers the same names at every worker count")
  void aliasGuardAgreesAtEveryWorkerCount() throws Exception {
    List<String> sequential = runAliasGuard(0);
    assertThat(sequential)
        .as(
            "the fixture must produce a finding sequentially, or the comparison below is vacuous:"
                + " two empty lists are equal")
        .isNotEmpty();
    for (int threads : new int[] {1, 2, 4, 8}) {
      for (int attempt = 0; attempt < 3; attempt++) {
        assertThat(runAliasGuard(threads))
            .as(
                "the guard covers a name because the copy-equivalence structure says the two names"
                    + " are the same reference. If two workers rewrote that structure at the same"
                    + " time, two unrelated names could end up in one class, and the guard would"
                    + " silence a finding it does not cover")
            .isEqualTo(sequential);
      }
    }
  }

  @Test
  @DisplayName("the shipped configuration keeps the analysis on one thread")
  void theShippedConfigurationKeepsTheAnalysisOnOneThread() {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    assertThat(base.tuning().parallel())
        .as(
            "the shipped configuration must not ask for a result that depends on the schedule: the"
                + " multi-threaded analysis was measured to drop findings, and it dropped them"
                + " only on some runs")
        .isFalse();
    DfaEngine engine =
        new DfaEngine(base, List.of(new CommandInjectionChecker()), "global", null, 8, null);
    assertThat(engine.effectiveAnalysisWorkers(8))
        .as(
            "the worker count the caller asks for does not decide how the analysis runs: the"
                + " configuration does. A caller that asks for eight workers and gets one is not a"
                + " failure -- the configuration asked for a result that does not depend on the"
                + " schedule")
        .isEqualTo(0);
  }

  @Test
  @DisplayName("the configuration can switch the multi-threaded analysis on")
  void theConfigurationCanSwitchTheMultiThreadedAnalysisOn() {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig parallel = base.withTuning(base.tuning().withParallel(true));
    DfaEngine engine =
        new DfaEngine(parallel, List.of(new CommandInjectionChecker()), "global", null, 8, null);
    assertThat(engine.effectiveAnalysisWorkers(8))
        .as("the flag has to be able to switch the multi-threaded analysis on")
        .isEqualTo(8);
    assertThat(engine.effectiveAnalysisWorkers(0))
        .as("asking for no workers at all stays sequential whatever the flag says")
        .isEqualTo(0);
  }
}
