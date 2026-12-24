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

import io.github.maijunsec.plumb.dfa.checkers.taint.SqlInjectionChecker;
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
 * The engine settings that used to be read by nobody.
 *
 * <p>Each knob was declared in {@code tuning.yaml} and in every checker's entry in {@code
 * checkers.yaml}, and none of them was consulted by any analysis code. A user who set them and
 * measured the result would have measured the default, and concluded the setting worked.
 *
 * <p>The tests here pin what each knob now does:
 *
 * <ul>
 *   <li>{@code context_depth: 0} switches the cross-function summary folding off, so a flow that
 *       crosses a call boundary is no longer reported. That is the setting a reader of a report can
 *       check the findings against: every finding is inside one function.
 *   <li>{@code summary_cache_size} bounds the summary cache, and a refused summary is reported as
 *       an incomplete analysis rather than silently dropped.
 *   <li>{@code performance.parallel} decides whether the ANALYSIS phase may run on a pool of
 *       workers. It is off by default, because a multi-threaded analysis makes the result depend on
 *       the schedule, and the difference was always findings that were MISSING.
 * </ul>
 */
class EngineSettingHonestyTest {

  @TempDir Path tmp;

  /**
   * A flow that crosses a call boundary.
   *
   * <p>The taint is introduced INSIDE {@code Source}, by a call {@code Caller} cannot see into. The
   * sink is in {@code Caller}, and the value that reaches it is a LOCAL, not a parameter.
   *
   * <p>Both halves of that matter:
   *
   * <ul>
   *   <li>The source is inside the callee, so the caller's own propagation cannot invent it.
   *   <li>The sink argument is the caller's local, so the finding depends on the callee's summary
   *       reaching the caller. A callee whose sink argument is its OWN parameter would report the
   *       finding either way, because every function parameter is a source in its own right -- that
   *       fixture would measure nothing.
   * </ul>
   */
  private static final String CROSS_FUNCTION =
      """
      import java.sql.Statement;
      class Source {
        String fetch() {
          return System.getenv("PLUMB_TEST_VALUE");
        }
      }
      class Caller {
        void start(Statement st) throws Exception {
          String value = new Source().fetch();
          st.executeQuery(value);
        }
      }
      """;

  private List<Finding> scan(String source, int contextDepth, int summaryCacheSize)
      throws Exception {
    Path file = tmp.resolve("T" + contextDepth + "_" + summaryCacheSize + ".java");
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig config =
        base.withTuning(base.tuning().withPathSensitivity("full").withContextDepth(contextDepth));
    FindingReporter reporter =
        new DfaEngine(config, List.of(new SqlInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }

  @Test
  @DisplayName("context_depth 0 keeps the analysis inside one function")
  void contextDepthZeroStaysInsideOneFunction() throws Exception {
    List<Finding> findings = scan(CROSS_FUNCTION, 0, 1000);

    assertThat(findings)
        .as(
            "with no cross-function folding the value never reaches the callee's sink, so there"
                + " is no finding to report")
        .isEmpty();
  }

  @Test
  @DisplayName("context_depth 1 follows the call boundary")
  void contextDepthOneFollowsTheCallBoundary() throws Exception {
    List<Finding> findings = scan(CROSS_FUNCTION, 1, 1000);

    assertThat(findings).as("the callee's sink is reached across the call boundary").isNotEmpty();
  }

  @Test
  @DisplayName("the summary cache refuses a summary when it is full, and says so")
  void theSummaryCacheRefusesAndSaysSo() {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    io.github.maijunsec.plumb.dfa.config.TuningConfig tuning =
        base.tuning().withSummaryCacheSize(1);
    io.github.maijunsec.plumb.dfa.summary.FunctionSummaryCache cache =
        new io.github.maijunsec.plumb.dfa.summary.FunctionSummaryCache(tuning);

    cache.put("a", io.github.maijunsec.plumb.dfa.summary.FunctionSummary.empty());
    cache.put("b", io.github.maijunsec.plumb.dfa.summary.FunctionSummary.empty());

    assertThat(cache.overflowCount())
        .as("the second summary did not fit, and the refusal is counted")
        .isEqualTo(1);
    assertThat(cache.size()).as("only one entry was kept").isEqualTo(1);
  }

  @Test
  @DisplayName("replacing an existing summary is not a refusal")
  void replacingAnExistingSummaryIsNotARefusal() {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    io.github.maijunsec.plumb.dfa.config.TuningConfig tuning =
        base.tuning().withSummaryCacheSize(1);
    io.github.maijunsec.plumb.dfa.summary.FunctionSummaryCache cache =
        new io.github.maijunsec.plumb.dfa.summary.FunctionSummaryCache(tuning);

    cache.put("a", io.github.maijunsec.plumb.dfa.summary.FunctionSummary.empty());
    cache.put("a", io.github.maijunsec.plumb.dfa.summary.FunctionSummary.empty());

    assertThat(cache.overflowCount())
        .as("replacing an entry does not grow the cache, so nothing was refused")
        .isEqualTo(0);
  }

  @Test
  @DisplayName("a cache with no capacity limit never refuses")
  void anUnboundedCacheNeverRefuses() {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    io.github.maijunsec.plumb.dfa.summary.FunctionSummaryCache cache =
        new io.github.maijunsec.plumb.dfa.summary.FunctionSummaryCache(base.tuning());

    for (int i = 0; i < 500; i++) {
      cache.put("s" + i, io.github.maijunsec.plumb.dfa.summary.FunctionSummary.empty());
    }

    assertThat(cache.overflowCount()).isEqualTo(0);
    assertThat(cache.size()).isEqualTo(500);
  }

  @Test
  @DisplayName("performance.parallel decides whether the analysis may use several threads")
  void theParallelFlagDecidesTheWorkerCount() {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    assertThat(base.tuning().parallel())
        .as(
            "the shipped configuration must not ask for a result that depends on the schedule. The"
                + " multi-threaded analysis was measured to drop findings against a TypeScript"
                + " corpus, and it dropped them only on some runs -- so the flag stays off")
        .isFalse();

    DfaEngine shipped =
        new DfaEngine(base, List.of(new SqlInjectionChecker()), "global", null, 8, null);
    assertThat(shipped.effectiveAnalysisWorkers(8))
        .as(
            "the worker count the caller asks for does not decide how the analysis runs: the"
                + " configuration does")
        .isEqualTo(0);

    EngineConfig parallel = base.withTuning(base.tuning().withParallel(true));
    DfaEngine asked =
        new DfaEngine(parallel, List.of(new SqlInjectionChecker()), "global", null, 8, null);
    assertThat(asked.effectiveAnalysisWorkers(8))
        .as("the flag has to be able to switch the multi-threaded analysis on")
        .isEqualTo(8);
  }

  @Test
  @DisplayName("the worker count does not change the answer when the analysis is on one thread")
  void theWorkerCountDoesNotChangeTheAnswer() throws Exception {
    Path file = tmp.resolve("OneThread.java");
    Files.writeString(file, CROSS_FUNCTION);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    List<String> answers = new ArrayList<>();
    for (int threads : new int[] {0, 1, 8}) {
      FindingReporter reporter =
          new DfaEngine(base, List.of(new SqlInjectionChecker()), "global", null, threads, null)
              .runWithGlobalStore(List.of(program), threads);
      List<String> out = new ArrayList<>();
      for (Finding f : reporter.all()) {
        out.add(f.ruleId() + "@" + f.file() + ":" + f.line() + ":" + f.message());
      }
      out.sort(String::compareTo);
      answers.add(String.join("\n", out));
    }
    assertThat(answers.get(0)).as("the fixture must produce a finding").isNotEmpty();
    assertThat(answers)
        .as(
            "the analysis runs on one thread whatever the caller asks for, so the answer cannot"
                + " depend on the worker count")
        .containsOnly(answers.get(0));
  }
}
