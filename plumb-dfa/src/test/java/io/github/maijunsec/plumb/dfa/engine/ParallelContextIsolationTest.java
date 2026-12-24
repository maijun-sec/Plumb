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

import io.github.maijunsec.plumb.dfa.checkers.taint.CommandInjectionChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.UncontrolledMemAllocChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacCfgBuilder;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The analysis context is ONE object shared by every worker of a parallel run.
 *
 * <h2>What this pins</h2>
 *
 * <p>The parallel worklist builds one {@link AnalysisContext} and hands the SAME one to every
 * worker. The per-function state inside it therefore has to be PER THREAD, exactly like the fact
 * bag and the side-effect consumer already are -- otherwise one worker publishes its function's
 * control-flow graph and another worker reads it.
 *
 * <p>Two things in the context were not per thread:
 *
 * <ul>
 *   <li>the <b>control-flow graph of the function being analysed</b> -- the graph the join rule
 *       reads to decide which variables are absent on every path into a block;
 *   <li>the <b>per-function clock</b> -- the origin the analysis budget measures a function's time
 *       against.
 * </ul>
 *
 * <p>The graph is the one that mattered. With the graph missing, the join rule could not tell which
 * variables were dead at a join, so it killed nothing there: a taint that every path had already
 * overwritten came back at the join, and the analysis reported a finding the sequential analysis
 * does not report. The same run, with the same code, answered two different questions.
 *
 * <h2>Why there are two kinds of test here</h2>
 *
 * <p>The first three tests are the CONTRACT: they state what a worker may see. They are
 * deterministic -- a thread either sees what it published or it does not, and no amount of
 * scheduling changes the answer.
 *
 * <p>The last three are the BEHAVIOUR: the parallel analysis must reach the same conclusion as the
 * sequential one about the join rule, about the alias record, and about the guards. They are the
 * ones a user would notice, because they are the ones that change what the tool reports.
 *
 * <h2>Why the fixtures carry filler functions</h2>
 *
 * <p>A program with ONE function gives the parallel worklist ONE job: one worker takes it and the
 * others wait. Nothing overlaps, so nothing can race. The first draft of this test had exactly
 * that, and it passed on the broken engine -- which is why the filler is here.
 */
class ParallelContextIsolationTest {

  /** The command family: a tainted STRING that reaches a command. */
  private static final String COMMAND_FAMILY = "command";

  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /**
   * The allocation family: a tainted NUMBER that reaches an allocation.
   *
   * <p>The family matters for the guard cases: the guard is a comparison of NUMBERS, and the
   * engine's domain gate removes a tainted number that reaches a sink expecting a string before the
   * guard is read. A family that consumes numbers keeps the guard in play.
   */
  private static final String ALLOCATION_FAMILY = "allocation";

  private static final String ALLOCATION_RULE = "dfa-taint-uncontrolled-mem-alloc";

  @TempDir Path tmp;

  /* ------------------------------------------------------------------ *
   * The contract: what a worker may see.                                 *
   * ------------------------------------------------------------------ */

  /**
   * The graph a worker publishes must not be visible to another worker.
   *
   * <p>This is the test that pins the bug. The context is shared, so a field that holds the
   * function being analysed is visible to every worker -- and a checker that asks "which blocks
   * feed this one?" would then be answered with another function's blocks.
   */
  @Test
  @DisplayName("the graph one worker publishes is not visible to another worker")
  void theGraphOneWorkerPublishesIsNotVisibleToAnotherWorker() throws Exception {
    AnalysisContext ctx = context();
    TacCfg cfg = cfgOf(SMALL_PROGRAM);

    CountDownLatch published = new CountDownLatch(1);
    AtomicReference<TacCfg> seenByTheOtherWorker = new AtomicReference<>();
    Thread worker =
        new Thread(
            () -> {
              ctx.setCurrentFunctionCfg(cfg);
              published.countDown();
              awaitQuietly(300);
            });
    worker.start();
    assertThat(published.await(5, TimeUnit.SECONDS))
        .as("the worker must publish the graph")
        .isTrue();
    seenByTheOtherWorker.set(ctx.currentFunctionCfg());
    worker.join();

    assertThat(seenByTheOtherWorker.get())
        .as(
            "the parallel worklist shares ONE context between its workers, so the graph of the"
                + " function ONE worker is analysing must not be visible to another: a checker"
                + " reading it would answer a question about another function's graph, and the"
                + " join rule would decide on the wrong predecessors")
        .isNull();
  }

  /**
   * The graph must still be visible to the worker that published it.
   *
   * <p>The control for the test above: the fix isolates the graph, it does not remove it. A checker
   * that asks for the graph of the function it is analysing must get it.
   */
  @Test
  @DisplayName("the graph is visible to the worker that published it")
  void theGraphIsVisibleToTheWorkerThatPublishedIt() throws Exception {
    AnalysisContext ctx = context();
    TacCfg cfg = cfgOf(SMALL_PROGRAM);

    AtomicReference<TacCfg> seenByTheOwner = new AtomicReference<>();
    Thread worker =
        new Thread(
            () -> {
              ctx.setCurrentFunctionCfg(cfg);
              seenByTheOwner.set(ctx.currentFunctionCfg());
            });
    worker.start();
    worker.join();

    assertThat(seenByTheOwner.get())
        .as("the worker that published the graph must still read it back")
        .isSameAs(cfg);
  }

  /**
   * The per-function clock belongs to the worker that started it.
   *
   * <p>The budget's per-function timeout is measured against this clock. With one clock for the
   * whole run, a worker that starts a long function resets the origin for the workers that are
   * halfway through their own -- so a function that has been running for its whole life looks like
   * it started a moment ago.
   */
  @Test
  @DisplayName("the per-function clock belongs to the worker that started it")
  void thePerFunctionClockBelongsToTheWorkerThatStartedIt() throws Exception {
    AnalysisContext ctx = context();

    CountDownLatch firstStarted = new CountDownLatch(1);
    CountDownLatch secondStarted = new CountDownLatch(1);
    AtomicLong firstOrigin = new AtomicLong();
    AtomicLong secondOrigin = new AtomicLong();
    AtomicLong firstReadBack = new AtomicLong();

    Thread first =
        new Thread(
            () -> {
              ctx.startFunctionTimer();
              firstOrigin.set(ctx.currentFunctionStartNanos());
              firstStarted.countDown();
              await(secondStarted);
              firstReadBack.set(ctx.currentFunctionStartNanos());
            });
    Thread second =
        new Thread(
            () -> {
              await(firstStarted);
              ctx.startFunctionTimer();
              secondOrigin.set(ctx.currentFunctionStartNanos());
              secondStarted.countDown();
            });
    first.start();
    second.start();
    first.join();
    second.join();

    assertThat(firstOrigin.get()).as("the clock must be set").isPositive();
    assertThat(secondOrigin.get()).as("the clock must be set").isPositive();
    assertThat(firstReadBack.get())
        .as(
            "one worker's function must not reset the budget's origin for another worker's"
                + " function: the per-function timeout is measured against the clock of the"
                + " function being analysed")
        .isEqualTo(firstOrigin.get());
  }

  /* ------------------------------------------------------------------ *
   * The behaviour: parallel must agree with sequential.                   *
   * ------------------------------------------------------------------ */

  /**
   * The taint is overwritten on ONE arm of the join.
   *
   * <p>The value may still be the client's one when the join is reached -- the other arm kept it --
   * so the join must NOT kill it, and the finding must stand.
   */
  private static final String JOIN_ONE_ARM_KILLS =
      """
          void entry(String userInput, boolean flag) throws Exception {
            String value = userInput;
            if (flag) {
              value = "constant-a";
            }
            Runtime.getRuntime().exec(value);
          }
      """;

  /**
   * The taint is overwritten on BOTH arms of the join.
   *
   * <p>Every path into the join carries a value that is not the client's one, so the value is
   * absent on every path, and the join rule may kill the fact for good. The finding must NOT stand
   * -- and this is the case that the missing graph made indistinguishable from the one above.
   */
  private static final String JOIN_BOTH_ARMS_KILL =
      """
          void entry(String userInput, boolean flag) throws Exception {
            String value = userInput;
            if (flag) {
              value = "constant-a";
            } else {
              value = "constant-b";
            }
            Runtime.getRuntime().exec(value);
          }
      """;

  /**
   * The join rule must reach the same conclusion in parallel.
   *
   * <p>This is the test that the fix is about. The join rule needs the function's graph to know
   * which blocks feed the join; without it the rule kills nothing, the killed fact comes back, and
   * the parallel run reports a finding that the sequential run does not.
   */
  @Test
  @DisplayName("the join rule reaches the same conclusion in parallel")
  void theJoinRuleReachesTheSameConclusionInParallel() throws Exception {
    List<String> oneArm = run(JOIN_ONE_ARM_KILLS, 0);
    assertThat(oneArm)
        .as(
            "the fixture must produce a finding: the value may still be the client's one at the"
                + " join, so the taint survives and the rule reports it")
        .isNotEmpty();

    List<String> bothArmsSequential = run(JOIN_BOTH_ARMS_KILL, 0);
    assertThat(bothArmsSequential)
        .as("every path into the join carries a value that is not the client's one")
        .isEmpty();

    for (int threads : new int[] {2, 4, 8}) {
      assertThat(run(JOIN_BOTH_ARMS_KILL, threads))
          .as(
              "the parallel analysis must reach the same conclusion at the join as the sequential"
                  + " one: the join rule decides from the function's graph, and the graph of one"
                  + " worker must not be the graph another worker reads")
          .isEqualTo(bothArmsSequential);
    }
  }

  /**
   * A guard written on a COPY of the value, with the sink receiving the original.
   *
   * <p>The two names are one value, and the guard is written on one of them. The guard has to reach
   * the sink through the alias record -- without it, the contradictory guard below never reaches
   * the solver, and the sink looks reachable when it is not.
   *
   * <p>The sink is an allocation whose SIZE is the tainted value, so the tainted number reaches a
   * sink that consumes a number. A tainted number concatenated into a command would not: the
   * number's text carries no payload, and the engine's domain gate removes that finding before the
   * path condition is read -- the guard would never be consulted, and this case would pass without
   * saying anything about the alias record.
   */
  private static final String GUARD_ON_AN_ALIAS =
      """
          void run(int n) throws Exception {
            int copy = n;
            if (copy > 5 && copy < 3) {
              new StringBuilder(n);
            }
          }
      """;

  /**
   * The same program with a guard that CAN hold.
   *
   * <p>The control: the sink is reachable, so the finding must stand. Without this the test above
   * would pass on an empty list.
   */
  private static final String GUARD_THAT_CAN_HOLD =
      """
          void run(int n) throws Exception {
            int copy = n;
            if (copy > 5 && copy < 100) {
              new StringBuilder(n);
            }
          }
      """;

  /**
   * The alias record must be the same in parallel.
   *
   * <p>The alias record is what lets a guard written on one name reach a sink that receives
   * another. If the record were lost or mixed up between workers, the contradictory guard would not
   * reach the solver, and the finding would appear in one run and not in the next.
   */
  @Test
  @DisplayName("the alias record reaches the same conclusion in parallel")
  void theAliasRecordReachesTheSameConclusionInParallel() throws Exception {
    List<String> satisfiable = run(GUARD_THAT_CAN_HOLD, 0, ALLOCATION_FAMILY);
    assertThat(satisfiable)
        .as("the control must produce a finding: the guard can hold, so the sink is reachable")
        .isNotEmpty();

    List<String> contradictorySequential = run(GUARD_ON_AN_ALIAS, 0, ALLOCATION_FAMILY);
    assertThat(contradictorySequential)
        .as(
            "the guard is written on the COPY and the sink receives the original, so the guard"
                + " only reaches the solver through the alias record; with it, the sink is"
                + " unreachable")
        .isEmpty();

    for (int threads : new int[] {2, 4}) {
      assertThat(run(GUARD_ON_AN_ALIAS, threads, ALLOCATION_FAMILY))
          .as("the alias record must be the same in parallel as it is sequentially")
          .isEqualTo(contradictorySequential);
    }
  }

  /**
   * The guards in force at a sink must be the same in parallel.
   *
   * <p>The guards are collected per function and read at the sink's POSITION. A position belongs to
   * one worker, and so do the guards -- and the test says so.
   */
  @Test
  @DisplayName("the guards in force at a sink are the same in parallel")
  void theGuardsInForceAtASinkAreTheSameInParallel() throws Exception {
    List<String> satisfiable = run(GUARD_THAT_CAN_HOLD, 0, ALLOCATION_FAMILY);
    assertThat(satisfiable).as("the control must produce a finding").isNotEmpty();

    List<String> sequential = run(GUARD_ON_AN_ALIAS, 0, ALLOCATION_FAMILY);
    for (int threads : new int[] {2, 4, 8}) {
      assertThat(run(GUARD_ON_AN_ALIAS, threads, ALLOCATION_FAMILY))
          .as("the guards in force at a sink must not depend on which worker analysed the function")
          .isEqualTo(sequential);
    }
  }

  /* ------------------------------------------------------------------ *
   * The plumbing.                                                         *
   * ------------------------------------------------------------------ */

  /**
   * The filler functions that make the workers overlap.
   *
   * <p>They do nothing interesting; they exist so that several workers are busy at the same time
   * while the interesting function is analysed.
   */
  private static final String FILLER =
      """
          void filler0(int n) {
            int a = n + 1; int b = a + 2; int c = b + 3; int d = c + 4;
            System.out.println(a + b + c + d + n);
          }
          void filler1(int n) {
            int a = n * 2; int b = a * 3; int c = b * 4; int d = c * 5;
            System.out.println(a + b + c + d + n);
          }
          void filler2(int n) {
            int a = n - 1; int b = a - 2; int c = b - 3; int d = c - 4;
            System.out.println(a + b + c + d + n);
          }
          void filler3(int n) {
            int a = n + 7; int b = a + 8; int c = b + 9; int d = c + 10;
            System.out.println(a + b + c + d + n);
          }
          void filler4(int n) {
            int a = n / 2; int b = a / 3; int c = b / 4; int d = c / 5;
            System.out.println(a + b + c + d + n);
          }
          void filler5(int n) {
            int a = n ^ 1; int b = a ^ 2; int c = b ^ 3; int d = c ^ 4;
            System.out.println(a + b + c + d + n);
          }
          void filler6(int n) {
            int a = n & 1; int b = a & 2; int c = b & 3; int d = c & 4;
            System.out.println(a + b + c + d + n);
          }
          void filler7(int n) {
            int a = n | 1; int b = a | 2; int c = b | 3; int d = c | 4;
            System.out.println(a + b + c + d + n);
          }
          void filler8(int n) {
            int a = n << 1; int b = a << 2; int c = b << 3; int d = c << 4;
            System.out.println(a + b + c + d + n);
          }
          void filler9(int n) {
            int a = n >> 1; int b = a >> 2; int c = b >> 3; int d = c >> 4;
            System.out.println(a + b + c + d + n);
          }
          void filler10(int n) {
            int a = n + 11; int b = a + 12; int c = b + 13; int d = c + 14;
            System.out.println(a + b + c + d + n);
          }
          void filler11(int n) {
            int a = n * 11; int b = a * 12; int c = b * 13; int d = c * 14;
            System.out.println(a + b + c + d + n);
          }
      """;

  /** A program with one function, used to build a graph for the contract tests. */
  private static final String SMALL_PROGRAM =
      """
      class Small {
        void run(int n) {
          System.out.println(n);
        }
      }
      """;

  /** An analysis context for the contract tests; no analysis is run through it. */
  private AnalysisContext context() throws Exception {
    TacProgram program = program(SMALL_PROGRAM, "Small.java");
    return new AnalysisContext(
        program, null, ConfigLoader.loadFromClasspath(), new FindingReporter());
  }

  /** The graph of the program's first function. */
  private TacCfg cfgOf(String source) throws Exception {
    TacProgram program = program(source, "Small.java");
    return TacCfgBuilder.build(program.functions().get(0));
  }

  /** Translates a source into a program. */
  private TacProgram program(String source, String fileName) throws Exception {
    Path file = tmp.resolve(fileName);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    return new TacTranslator(ps).translate();
  }

  /**
   * Runs a class body with the given number of workers and returns the findings of one family.
   *
   * <p>The body is wrapped in a class together with the filler functions, so that the workers have
   * something to overlap over.
   *
   * <p>Each family runs on its own: a worker gets ONE checker, so a finding of another family can
   * neither appear in the list nor change what the family under test sees.
   *
   * @param body the class body
   * @param threads the worker count; zero means the sequential path
   * @param family the sink family to report: the command one, or the allocation one
   * @return the findings, each as one comparable line
   */
  private List<String> run(String body, int threads, String family) throws Exception {
    // The SAME file name every time: a finding carries the file it was found in, so a name that
    // carried the worker count would make the comparison fail for a reason that has nothing to
    // do with the parallelism.
    Path file = tmp.resolve("Prog.java");
    Files.writeString(file, "class Prog {\n" + body + "\n" + FILLER + "\n}\n");
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig config = base.withTuning(base.tuning().withPathSensitivity("full"));
    String ruleId = ALLOCATION_FAMILY.equals(family) ? ALLOCATION_RULE : COMMAND_RULE;
    List<DfaChecker> checkers =
        ALLOCATION_FAMILY.equals(family)
            ? List.of(new UncontrolledMemAllocChecker())
            : List.of(new CommandInjectionChecker());
    java.util.function.Supplier<List<DfaChecker>> factory =
        ALLOCATION_FAMILY.equals(family)
            ? () -> List.of(new UncontrolledMemAllocChecker())
            : () -> List.of(new CommandInjectionChecker());
    FindingReporter reporter =
        new DfaEngine(config, checkers, "global", null, threads, factory)
            .runWithGlobalStore(List.of(program), threads);
    List<String> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (!ruleId.equals(f.ruleId())) continue;
      out.add(f.ruleId() + "@" + f.file() + ":" + f.line() + ":" + f.message());
    }
    out.sort(String::compareTo);
    return out;
  }

  /** Runs a class body and reports the command-injection findings. */
  private List<String> run(String body, int threads) throws Exception {
    return run(body, threads, COMMAND_FAMILY);
  }

  /** Waits for a latch, ignoring the interruption. */
  private static void await(CountDownLatch latch) {
    try {
      latch.await(5, TimeUnit.SECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  /** Sleeps, ignoring the interruption. */
  private static void awaitQuietly(long millis) {
    try {
      Thread.sleep(millis);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }
}
