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

import io.github.maijunsec.plumb.dfa.cg.CallGraph;
import io.github.maijunsec.plumb.dfa.cg.CallGraphStrategy;
import io.github.maijunsec.plumb.dfa.cg.CallGraphStrategyFactory;
import io.github.maijunsec.plumb.dfa.cg.CallSite;
import io.github.maijunsec.plumb.dfa.cg.FunctionNode;
import io.github.maijunsec.plumb.dfa.cg.FunctionSignature;
import io.github.maijunsec.plumb.dfa.config.CheckerConfig;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.resolve.SourcePathResolver;
import io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver;
import io.github.maijunsec.plumb.dfa.summary.CalleeSummaryKeys;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.dfa.summary.SummaryApplier;
import io.github.maijunsec.plumb.dfa.taint.FrameworkEntryPoints;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacCfgBuilder;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Phaser;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Top-level DFA orchestrator.
 *
 * <h2>Single-threaded pipeline</h2>
 *
 * <ol>
 *   <li>Build the {@link CallGraph} via the configured {@link CallGraphStrategy}.
 *   <li>Construct an {@link AnalysisContext}.
 *   <li>For each function in {@link CallGraph#reversePostOrder()}: {@code initFunction :
 *       checkInstruction* : finishFunction : summarizeFunction}, then put the summary in the cache.
 *   <li>{@code finish()} for every checker.
 * </ol>
 *
 * <h2>Function summaries</h2>
 *
 * <p>After every function's analysis phase, the engine collects the per-checker {@link
 * FunctionSummary}, merges them with {@link FunctionSummary#merge(FunctionSummary)}, and stores the
 * merged result in the shared {@link AnalysisContext#summaryCache()}. A caller-side checker that
 * hits a CALL can then look up the callee and consult its summary without re-analysing the body.
 *
 * <h2>Parallel pipeline + BB-RPO</h2>
 *
 * <p>The engine has two execution modes:
 *
 * <ul>
 *   <li>{@link #runParallel(TacProgram, int)} : worklist-based parallel pipeline: leaves of the
 *       call graph start in the initial {@code readyQ}; each function completes and decrements its
 *       callers' dependency counter; when a caller's count hits zero it's enqueued. A bounded
 *       {@link ExecutorService} runs the batch.
 *   <li>{@link #bbRpoOrder(TacFunction)} : BB-RPO, and <b>forward</b> inside each block. Blocks are
 *       emitted in reverse post-order; the instructions inside a block keep their original forward
 *       order. Single-block functions (the common case for small getters / setters) therefore get
 *       exactly the linear instruction order, so this is backward-compatible for the simple case.
 * </ul>
 *
 * <h3>Why BB-RPO and not just RPO</h3>
 *
 * <p>At a CFG join point, a forward-flow analysis (the taint / nullability / range lattices all run
 * forward) needs all predecessors' values to be merged before it processes the join block. RPO
 * guarantees this: every block is visited after all its predecessors. Linear instruction order
 * doesn't have this guarantee : without BB-RPO the engine would have to rely on each checker
 * maintaining its own forward-flow worklist, duplicating the scheduling work.
 *
 * <h3>Why the intra-block direction stays forward</h3>
 *
 * <p>The instruction order within a block is deliberately NOT reversed. Every checker in this
 * engine propagates a forward lattice -- taint labels, nullable facts, interval bounds -- so
 * reversing a block would visit uses before defs and silently break the propagation those checkers
 * depend on. The engine's summary step reads the facts the forward walk already produced rather
 * than doing its own backward use-def walk.
 *
 * <h3>Backward compatibility</h3>
 *
 * <ul>
 *   <li>The 4-arg constructor sets {@code parallelism = 0} : the engine runs sequentially.
 *       Sequential behaviour is preserved bit-for-bit for single-block functions.
 *   <li>Sequential mode uses the same {@code bbRpoOrder} helper, so the instruction iteration order
 *       is "BB-RPO, forward inside each block" for both sequential and parallel. Tests that relied
 *       on the linear order of a single-block function (the common case) see the same order; tests
 *       that relied on the linear order of a multi-block function (rare) may observe a different
 *       order : the expected change.
 *   <li>The engine's public API ({@code run}, {@code name}, constructor signatures) is unchanged
 *       for existing callers.
 * </ul>
 */
public final class DfaEngine {

  private static final Logger LOG = LoggerFactory.getLogger(DfaEngine.class);

  private final EngineConfig config;
  private final List<DfaChecker> checkers;
  private final String callGraphStrategyName;
  private final Path callGraphCachePath;

  /** 0 = sequential; >0 = parallel with this many worker threads. */
  private final int parallelism;

  /**
   * The factory that produces a FRESH set of checkers for one worker thread.
   *
   * <p><b>Why the parallel path cannot share the checkers.</b> A checker is not stateless between
   * functions: {@link DfaChecker#initFunction(AnalysisContext,
   * io.github.maijunsec.plumb.tac.ir.TacFunction)} clears the per-function accumulators (the
   * tainted variables, the taint paths, the field tracker, the trace builder) and the instruction
   * walk fills them back in. Two workers sharing one checker instance would have one worker's
   * {@code clear()} erase the other worker's facts in the middle of its walk, so the findings would
   * depend on the thread interleaving -- and the run would lose findings, not gain them.
   *
   * <p>So each worker gets its OWN checker instances, built by this factory. The instances are
   * equivalent (same rules, same config); they are simply not shared.
   *
   * <p>{@code null} means "no factory": the parallel path then runs with the shared list, which is
   * only safe when the caller knows the checkers are thread-safe. {@link #DfaEngine(EngineConfig,
   * List, String, Path, int, java.util.function.Supplier)} is the constructor that takes one.
   */
  private final java.util.function.Supplier<List<DfaChecker>> checkerFactory;

  /**
   * Per-function source path map, keyed by enclosing class. Set by the caller (e.g. ScanRunner)
   * before {@link #run} to enable filePath-filling for merged programs where the synthetic {@code
   * MergedProgram.asProgram()} has no single source path. When null, the engine falls back to
   * {@code program.sourcePath()} (which works for single-file scans).
   */
  private java.util.Map<String, java.nio.file.Path> functionSourcePaths;

  /**
   * The {@link io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver} installed on every {@link
   * AnalysisContext} the engine builds during {@link #run}. Set by the caller (e.g. ScanRunner via
   * {@link ProjectCompilationContext#staticFields()}) before {@link #run}; {@code null} means the
   * engine skips the const-static-field resolution branch and FIELDLOAD falls back to the
   * orphan-SOURCE shape (same behaviour as pre-). The field is read by every {@code new
   * AnalysisContext(...)} site at {@link #run}-time and installed via {@link
   * AnalysisContext#setStaticFieldResolver}.
   */
  private io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver staticFieldResolver;

  /**
   * The budget for the current run, created fresh per {@code run} invocation.
   *
   * <p>It is created here rather than held for the engine's lifetime because a budget is a property
   * of <em>a run</em>: the counters say how much work <em>this</em> analysis did, and the
   * exhaustion record says where <em>this</em> analysis stopped. Reusing a budget across runs would
   * make the second run's counters meaningless.
   *
   * <p>Volatile so the parallel workers see the published instance.
   */
  private volatile AnalysisBudget budget;

  /**
   * The time-bounded solver bridge for the current run, if one was created.
   *
   * <p>Kept so the run can report how many solver queries hit the timeout.
   */
  private volatile io.github.maijunsec.plumb.dfa.solver.TimeBoundedSolverBridge boundedSolver;

  /**
   * The module boundary of this run, when the analysis is limited to one module.
   *
   * <p>{@code null} means "the whole project is in scope". See {@link ModuleScope} for why a
   * single-module analysis still reads the other modules.
   */
  private volatile ModuleScope moduleScope;

  /**
   * Limit the analysis to one module.
   *
   * <p>The other modules are still read: their functions are summarised so the call graph keeps
   * crossing the boundary, and the taint keeps flowing into the module. What changes is that a
   * finding is only reported when its SINK is inside the module.
   *
   * @param module the module id; {@code null} or blank means "the whole project"
   * @return this engine
   */
  public DfaEngine withModuleScope(String module) {
    this.moduleScope = ModuleScope.of(module);
    return this;
  }

  /** The module scope of this run. Never null. */
  public ModuleScope moduleScope() {
    ModuleScope s = this.moduleScope;
    return s == null ? ModuleScope.all() : s;
  }

  /**
   * The per-run cache of control-flow graphs and analysis orders.
   *
   * <p>The analysis order is a whole-function walk, and it used to be recomputed for every checker.
   * With the registered checker count in the dozens, a function was walked that many times to
   * produce that many identical lists.
   */
  private volatile FunctionOrderCache orderCache;

  /**
   * The order cache for the current run.
   *
   * <p>Created per run, because a cache that outlived the run would keep the analysed functions'
   * control-flow graphs alive.
   */
  public FunctionOrderCache orderCache() {
    return orderCache;
  }

  /**
   * The budget for the current run, or {@code null} before the run starts.
   *
   * <p>Exposed so a caller can read the exhaustion report after a run.
   */
  public AnalysisBudget budget() {
    return budget;
  }

  /**
   * The exhaustion record for the current run.
   *
   * <p>Returns {@code null} before a run has started. A non-null report with {@link
   * AnalysisBudget.BudgetReport#complete()} false means the analysis was incomplete -- and it says
   * which dimension ran out and on what.
   */
  public AnalysisBudget.BudgetReport budgetReport() {
    AnalysisBudget b = budget;
    return b == null ? null : b.report();
  }

  /**
   * Install the {@link io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver} used by the
   * engine. Volatile so parallel workers see the published value. Idempotent.
   */
  public void setStaticFieldResolver(io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver r) {
    this.staticFieldResolver = r;
  }

  /**
   * The installed {@link io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver}, or {@code
   * null}.
   *
   * <p><b>Why a test needs to see this.</b> Whether the engine reads source is not observable in
   * its results: a resolver that is installed and one that is not both produce a working analysis,
   * and the difference only shows up as slightly different FIELDLOAD shapes. That makes the
   * boundary untestable, and an untestable boundary is a boundary that erodes. This accessor makes
   * it visible: {@code null} means "this analysis reads no source", non-{@code null} means it does.
   *
   * @return the installed resolver, or {@code null} if none is installed
   */
  public io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver staticFieldResolverForTest() {
    return staticFieldResolver;
  }

  public DfaEngine(
      EngineConfig config,
      List<DfaChecker> checkers,
      String callGraphStrategyName,
      Path callGraphCachePath) {
    this(config, checkers, callGraphStrategyName, callGraphCachePath, 0);
  }

  /**
   * Full constructor.
   *
   * <ul>
   *   <li>{@code 0} : sequential. Same as the 4-arg constructor.
   *   <li>{@code >0} : parallel. The engine spins up an {@link ExecutorService} with this many
   *       worker threads and runs a worklist over the call graph: as soon as a function's callees
   *       are all summarised, it joins the ready queue.
   * </ul>
   *
   * <p>Negative values are clamped to 0 (sequential).
   *
   * <p><b>A parallel run needs its own checkers.</b> A checker carries per-function state, and
   * {@link DfaChecker#initFunction(AnalysisContext, io.github.maijunsec.plumb.tac.ir.TacFunction)}
   * clears it at every function boundary. Two workers sharing one checker instance would have one
   * worker's clear erase the other's facts mid-walk, so the findings would depend on the thread
   * interleaving -- and the run would LOSE findings. This constructor therefore REFUSES a parallel
   * run: use {@link #DfaEngine(EngineConfig, List, String, Path, int, java.util.function.Supplier)}
   * and pass a factory that builds a fresh set per worker.
   */
  public DfaEngine(
      EngineConfig config,
      List<DfaChecker> checkers,
      String callGraphStrategyName,
      Path callGraphCachePath,
      int parallelism) {
    this(config, checkers, callGraphStrategyName, callGraphCachePath, parallelism, null, false);
  }

  /**
   * Full constructor with a per-worker checker factory.
   *
   * <p>The factory is what makes the parallel path CORRECT rather than merely fast: a checker
   * carries per-function state, so two workers cannot share one instance. The factory produces a
   * fresh, equivalent set for each worker thread.
   *
   * <p>When the factory is {@code null} the engine keeps the single shared list. That is correct
   * for the sequential path, and for a parallel run whose checkers are known to be thread-safe.
   *
   * @param checkerFactory produces a fresh checker list for one worker; {@code null} to share
   */
  public DfaEngine(
      EngineConfig config,
      List<DfaChecker> checkers,
      String callGraphStrategyName,
      Path callGraphCachePath,
      int parallelism,
      java.util.function.Supplier<List<DfaChecker>> checkerFactory) {
    this(
        config,
        checkers,
        callGraphStrategyName,
        callGraphCachePath,
        parallelism,
        checkerFactory,
        true);
  }

  /**
   * The single constructor every public constructor funnels into.
   *
   * @param factoryProvided whether the caller used the factory-taking constructor. It decides
   *     whether a parallel run without a factory is a hard error.
   */
  private DfaEngine(
      EngineConfig config,
      List<DfaChecker> checkers,
      String callGraphStrategyName,
      Path callGraphCachePath,
      int parallelism,
      java.util.function.Supplier<List<DfaChecker>> checkerFactory,
      boolean factoryProvided) {
    this.config = Objects.requireNonNull(config, "config");
    this.checkers = List.copyOf(Objects.requireNonNull(checkers, "checkers"));
    this.callGraphStrategyName = callGraphStrategyName == null ? "global" : callGraphStrategyName;
    this.callGraphCachePath = callGraphCachePath;
    this.parallelism = Math.max(0, parallelism);
    if (this.parallelism > 0 && checkerFactory == null && !factoryProvided) {
      throw new IllegalArgumentException(
          "a parallel analysis needs a checker factory: a checker carries per-function state, and"
              + " two workers sharing one instance would erase each other's facts mid-walk, so"
              + " the findings would depend on the thread interleaving. Use the constructor that"
              + " takes a Supplier<List<DfaChecker>> and return a fresh set per worker, or run"
              + " sequentially.");
    }
    this.checkerFactory = checkerFactory;
  }

  /**
   * The checkers one worker thread should use.
   *
   * <p>With a factory, every worker gets its own instances, because the checkers carry per-function
   * state and cannot be shared. Without one, the shared list is used as-is.
   */
  private List<DfaChecker> checkersForWorker() {
    if (checkerFactory == null) return checkers;
    List<DfaChecker> fresh = checkerFactory.get();
    return fresh == null ? checkers : fresh;
  }

  /** The configured parallelism (0 = sequential). */
  public int parallelism() {
    return parallelism;
  }

  /**
   * The registered checkers (read-only). Used by the runner to look up the {@link DfaChecker} for a
   * given finding (matched on rule name) and call its {@link DfaChecker#getAiPrompt(Finding)} so
   * the LLM dedup pass can ask the rule for its own prompt.
   */
  public List<DfaChecker> checkers() {
    return checkers;
  }

  /**
   * Register per-enclosing-class source file paths. Used by the merged scan path: the synthetic
   * {@code MergedProgram.asProgram()} has no single source path, so the ScanRunner walks the
   * underlying sources and passes the per-file path map here. The engine applies the map during
   * {@code registerSourcePaths} (called from {@code run}).
   *
   * <p><b>This does NOT read any source.</b> The map is metadata: it says which file a function
   * came from, so a finding can name it. Reading the file back would break the source-less contract
   * this class exists to support; see {@link #withStaticFieldResolverRoot(Path)} for the one path
   * that deliberately does look at source, and why it is opt-in.
   */
  public DfaEngine withFunctionSourcePaths(java.util.Map<String, java.nio.file.Path> paths) {
    this.functionSourcePaths = paths;
    return this;
  }

  /**
   * Opt in to cross-file {@code public static final} resolution against a source tree.
   *
   * <p><b>Why this is explicit rather than a side effect of {@link #withFunctionSourcePaths}.</b>
   * The resolver reads {@code .java} files from disk. A consumer that loads IR from a file on a
   * machine with no source must not have the analyser quietly walk whatever tree the IR's nominal
   * path happens to sit in. Two things went wrong when this was implicit:
   *
   * <ul>
   *   <li><b>It broke the contract.</b> The source-less consumer was reading source files off the
   *       filesystem, which is precisely what "the analysis depends only on the IR" forbids. A
   *       consumer on a different machine, or with the source deleted, silently lost the
   *       resolution.
   *   <li><b>It was unbounded.</b> The root was picked by walking up from the sample file, so a
   *       file in a temporary directory resolved to the whole temporary tree. Tens of thousands of
   *       files were read and regex-scanned, once per analysis.
   * </ul>
   *
   * <p>The resolution itself is still useful -- it is what lets a {@code Level.WARNING} or {@code
   * IO.STATIC_FIVE} FIELDLOAD attach a real parent instead of the orphan-SOURCE shape. So it stays,
   * but the caller now says where the source is, and the walk is capped by {@link
   * io.github.maijunsec.plumb.dfa.resolve.SourcePathResolver#MAX_INDEXED_FILES}.
   *
   * @param root the directory to index; {@code null} disables cross-file resolution
   * @return this engine
   */
  public DfaEngine withStaticFieldResolverRoot(java.nio.file.Path root) {
    if (root == null) {
      this.staticFieldResolver = null;
      return this;
    }
    try {
      SourcePathResolver spr = new SourcePathResolver(root);
      spr.index();
      StaticFieldResolver sfr = new StaticFieldResolver(spr);
      sfr.index();
      this.staticFieldResolver = sfr;
    } catch (Exception ignore) {
      // Leave staticFieldResolver null; FIELDLOADs fall through to the
      // orphan-SOURCE shape (pre- behaviour). The exception is
      // swallowed because resolver failure is non-fatal: every
      // FIELDLOAD just gets a parent-less SOURCE node and the
      // analysis continues.
    }
    return this;
  }

  /**
   * The number of workers the ANALYSIS phase may use.
   *
   * <p><b>What this decides.</b> Whether the part that WALKS the functions and asks the checkers
   * about them runs on a pool of workers or on one thread. It does not decide the parse and
   * translate phase -- that one is bounded by the CLI's {@code --max-parallelism}, and the two are
   * independent.
   *
   * <p><b>Why the decision is the configuration's and not the caller's.</b> The multi-threaded
   * analysis was declared in {@code tuning.yaml} as work in progress, with the flag off, and the
   * code read the declaration and ignored it: the analysis ran on a pool of workers anyway. That
   * made the scan's output depend on the SCHEDULE. The same build, over the same sources, reported
   * a different set of findings on different runs, and the difference was always findings that were
   * MISSING -- never findings that were wrong. That is the worst shape a lost finding can have: a
   * scanner that quietly stops reporting a vulnerability, and reports it again on the next run.
   *
   * <p>So the declaration is honoured now. With the flag off -- the default -- the analysis runs on
   * one thread, in the merged order, and a scan reports the same findings every time. Turning the
   * flag on buys the throughput of a multi-threaded analysis; the two places where the schedule
   * could reach the ANSWER are fixed (the parallel walk publishes a summary under a key only when
   * one method claims it, and the re-analysis queue is drained in a canonical order), so the result
   * is the same one the sequential walk produces.
   *
   * @param requested the worker count the caller asked for
   * @return the worker count the analysis may actually use; zero means one thread
   */
  int effectiveAnalysisWorkers(int requested) {
    if (requested <= 0) {
      return 0;
    }
    io.github.maijunsec.plumb.dfa.config.TuningConfig tuning =
        config == null ? null : config.tuning();
    if (tuning == null || !tuning.parallel()) {
      LOG.info(
          "the multi-threaded analysis is off (performance.parallel=false), so the analysis runs on"
              + " one thread and the scan reports the same findings every time");
      return 0;
    }
    return requested;
  }

  /**
   * Run the analysis. Delegates to {@link #runParallel(TacProgram, int)} when {@code parallelism}
   * is positive, otherwise to {@code runSequential}.
   *
   * <p>The multi-threaded analysis is only reached when the configuration asks for it -- see {@link
   * #effectiveAnalysisWorkers(int)}.
   */
  public FindingReporter run(TacProgram program) {
    if (parallelism > 0) {
      return runParallel(program, parallelism);
    }
    return runSequential(program);
  }

  /**
   * Cross-TU analysis entry point. Builds a {@link io.github.maijunsec.plumb.dfa.cg.GlobalTACStore}
   * from the given per-TU programs, uses the {@link
   * io.github.maijunsec.plumb.dfa.cg.GlobalCallGraphBuilder} to construct a cross-TU call graph
   * (signature-lookup, not type- hierarchy), and runs the same lifecycle as {@link
   * #runSequential(TacProgram)} on the merged view.
   *
   * <p>This is the <b>default</b> path for production scans: the CLI's {@code --cg-strategy}
   * defaults to {@code "global"} so every {@code sast-scan} invocation goes through this method
   * (and only falls back to {@code --cg-strategy cha}/{@code rta}/ {@code vta}/{@code 1cfa}/{@code
   * stub} if the user explicitly asks for a TU-local strategy). The merged program view keeps the
   * {@link io.github.maijunsec.plumb.tac.ir.MergedProgram} bookkeeping so findings still get a
   * {@code sourcePath} and per-enclosing- class file path mapping.
   *
   * <p>Sequential when {@code threads == 0}; parallel otherwise (mirrors {@link
   * #runParallel(TacProgram, int)}'s worklist scheduler).
   *
   * @param programs the per-TU {@link TacProgram}s collected by {@code ScanRunner.scanMerged}; must
   *     be non-empty. The store is built and frozen internally; the caller may continue to use the
   *     list afterwards.
   * @param threads {@code 0} for sequential, {@code >0} for parallel.
   */
  public FindingReporter runWithGlobalStore(java.util.List<TacProgram> programs, int threads) {
    Objects.requireNonNull(programs, "programs");
    if (programs.isEmpty()) {
      throw new IllegalArgumentException("runWithGlobalStore requires at least one program");
    }
    long t0 = System.currentTimeMillis();
    int droppedTraceEdgesBefore = droppedTraceEdgesSoFar();
    // 1. Freeze a GlobalTACStore from the per-TU programs.
    io.github.maijunsec.plumb.dfa.cg.GlobalTACStore store =
        io.github.maijunsec.plumb.dfa.cg.GlobalTACStore.of(programs);
    // 2. Build a merged view so the engine can iterate every
    //    function in a single TacProgram.
    io.github.maijunsec.plumb.tac.ir.MergedProgram merged =
        new io.github.maijunsec.plumb.tac.ir.MergedProgram(programs);
    TacProgram programView = merged.asProgram();
    // 3. Build the cross-TU call graph via the global strategy.
    //    GlobalCallGraphBuilder reads every function from the
    //    store; we feed it the merged view only for the
    //    (rare) log/audit path.
    io.github.maijunsec.plumb.dfa.cg.CallGraph cg =
        new io.github.maijunsec.plumb.dfa.cg.GlobalCallGraphBuilder(store).build();
    // 4. Run the standard lifecycle. We delegate to
    //    runParallel / runSequential's internal helpers via a
    //    synthetic "name=global" call into CallGraphStrategyFactory
    //    is not possible (global is cross-TU), so we hand-roll
    //    the worklist here. The duplication is intentional and
    //    documented; refactor when a 3rd entry point appears.
    FindingReporter reporter = new FindingReporter();
    this.budget = new AnalysisBudget(config.tuning());
    this.orderCache = new FunctionOrderCache();
    AnalysisContext ctx =
        new AnalysisContext(programView, cg, config, reporter, null, null, this.budget);
    ctx.setStaticFieldResolver(staticFieldResolver);
    reporter.setContext(ctx);
    reporter.setModuleScope(moduleScope());
    // Build a per-enclosing-class source-path map from the merged
    // programs so findings can locate the original .java file. The
    // synthetic MergedProgram.asProgram() has a null sourcePath, so
    // the engine's own fallback would leave the path as "unknown"
    // without this map.
    //
    // THE INDEX IS BUILT FROM THE FUNCTIONS THAT SURVIVED THE MERGE.
    // The engine analyses the merged view, so a finding can only come
    // from a function that survived it, and the file it names has to be
    // the file that function came from -- the finding's line and its
    // text come from that function's instructions.
    //
    // THE INDEX DROPS A KEY THAT NAMES MORE THAN ONE FILE. The key is an
    // enclosing scope or a signature, and neither always names one file:
    // a Go package-level function carries its PACKAGE as the scope and
    // every file of the package shares it, and two Java classes in two
    // files may each declare a method with the same signature. A key
    // that names several files names none, and the reporter falls back
    // to the other key.
    //
    // Registering the functions the merge DROPPED as well would make a
    // surviving function's key look like it names several files, and the
    // surviving function's finding would lose its file and be reported
    // as file="unknown".
    SourcePathIndex sourcePaths =
        SourcePathIndex.ofSurvivingFunctions(merged.survivingFunctionPaths());
    // The caller's map is AUTHORITATIVE and is applied LAST, overriding the
    // engine's own registration. The IR workflow rewrites the paths on the
    // way in, so that a finding names the consumer's tree and not the
    // producer's; the rewrite has to survive. The engine's own registration
    // of the same key carries the producer's path, so the two DIFFER, and a
    // plain registration would read that difference as one key naming two
    // files and drop the key -- losing both the rewrite and the finding's
    // file.
    if (functionSourcePaths != null) {
      for (Map.Entry<String, Path> e : functionSourcePaths.entrySet()) {
        sourcePaths.override(e.getKey(), e.getValue());
      }
    }
    registerSourcePaths(ctx, programView, sourcePaths.paths());
    // initEngine
    for (DfaChecker c : checkers) {
      try {
        c.initEngine(ctx);
      } catch (RuntimeException ex) {
        LOG.warn("Checker {} initEngine failed: {}", c.name(), ex.toString());
      }
    }
    // Wire the solver bridge (from any TaintedCheckerBase) into the
    // cross-checker guard store so the guard tracking sees Z3 results.
    ctx.guardStore().setBridge(boundedSolverBridge(ctx));
    // Pre-pass: warm up the MethodSummary cache so every checker's
    // first checkInstruction sees a pre-populated summary for any
    // function it may call.
    warmUpMethodSummaries(ctx, programView);
    computeParamOrigins(ctx, programView, cg);
    computeCallBoundaryConstants(ctx, programView);
    solvePointsTo(ctx, programView);
    // worklist
    int fnCount = 0;
    int summaryCount = 0;
    Set<SourceOrigin> analysedOrigins = config.tuning().analysedOrigins();
    // The configuration decides whether the analysis may run on several threads at all -- see
    // effectiveAnalysisWorkers(int). The sequential walk below is the merged order, so it is the
    // same walk every time, and a scan reports the same findings every time.
    int analysisThreads = effectiveAnalysisWorkers(threads);
    // The batch size of the forward walk. Zero means "the whole program in one batch", which is
    // the historical behaviour.
    int batchSize = config.tuning().analysisBatchSize();
    if (analysisThreads > 0) {
      // parallel
      fnCount = runWorklistGlobal(ctx, programView, cg, analysisThreads, store, analysedOrigins);
      summaryCount = ctx.summaryCache().size();
      if (batchSize > 0) {
        // The parallel walk has its own scheduler -- a dependency-ordered worklist -- and the
        // batch size does not apply to it. Say so rather than let the knob look like it did
        // something.
        LOG.info(
            "performance.batch_size={} is ignored by the parallel walk: that walk schedules the"
                + " functions by their dependencies, not in batches",
            batchSize);
      }
    } else {
      // sequential
      if (batchSize > 0) {
        // A knob that changes the schedule says so in the log. The batch is a schedule and not
        // a partition: the whole-program state is shared by every batch.
        LOG.info("the forward walk runs in batches of {} functions", batchSize);
      }
      //
      // The batch is a SCHEDULE, not a partition. The functions are the same functions, in the
      // same canonical order, whatever the batch size is; what the batch decides is where the
      // fixpoint boundary falls. At the end of a batch the queue of functions that have to be
      // re-analysed is drained -- the same drain the whole walk ends with, moved earlier.
      //
      // The whole-program state is the program's, not the batch's: the call graph, the points-to
      // solution, the copy equivalence, the summary store and the cross-function taint state all
      // survive from one batch to the next. That is what makes a batch a scheduling decision
      // rather than an analysis boundary.
      int sinceBoundary = 0;
      for (TacFunction fn : orderedFunctions(programView, cg)) {
        fnCount++;
        if (!analysedOrigins.contains(fn.origin())) continue;
        ctx.beginFunction();
        // A function that ran out of memory is not summarised: the summary would
        // carry the observations of a walk that did not finish, and a caller that
        // read it would take the callee for clean.
        if (analyseOneFunction(ctx, fn)) {
          FunctionSummary merged2 = summariseOneFunction(ctx, fn);
          if (!merged2.isTrivial() || merged2.hasBody()) {
            publishSummary(ctx, fn, fn.signature(), merged2);
            summaryCount++;
          }
          // qualified-alias put. Juliet's cross-TU
          // scan goes through {@code runWithGlobalStore}
          // (this code path). Without this helper call the
          // bare {@code method/arity} alias collides across
          // the 60+ Variant 42/45 files that share
          // {@code badSource/0} and last-write-wins returns
          // the wrong Variant's summary.
          r716putQualifiedAliasSummary(ctx, fn, merged2);
        }
        sinceBoundary++;
        if (batchSize > 0 && sinceBoundary >= batchSize) {
          sinceBoundary = 0;
          // The fixpoint boundary. See drainRerunFns for what the queue holds.
          io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase.drainRerunFns(
              this::rerunOneFn, ctx);
        }
      }
    }
    // drain any functions that need re-analysis because
    // a FIELDSTORE populated crossFnClassFieldTaint for a
    // field they had already read (their first walk ran when
    // the map was empty). The checkers track the queue; we
    // re-run them here so the FIELDLOAD picks up the now-
    // populated taint.
    io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase.drainRerunFns(this::rerunOneFn, ctx);
    // finish
    for (DfaChecker c : checkers) {
      try {
        c.finish(ctx);
      } catch (RuntimeException ex) {
        LOG.warn("Checker {} finish failed: {}", c.name(), ex.toString());
      }
    }
    long ms = System.currentTimeMillis() - t0;
    LOG.info(
        "DfaEngine run (global, {}): {} functions " + "analysed, {} summarised, {} findings, {} ms",
        analysisThreads > 0 ? (analysisThreads + " workers") : "sequential",
        fnCount,
        summaryCount,
        reporter.size(),
        ms);
    logBudgetReport(ctx);
    logDroppedTraceEdges(droppedTraceEdgesBefore);
    return reporter;
  }

  /**
   * The number of trace edges every builder in this process has dropped so far.
   *
   * <p>The counter is process-wide because the facts that carry a node id across a function
   * boundary are program-wide too, and they are read by workers on other threads.
   */
  private static int droppedTraceEdgesSoFar() {
    return io.github.maijunsec.plumb.reporter.trace.TraceBuilder.droppedForeignParentsTotal();
  }

  /**
   * Report the trace edges this run had to drop.
   *
   * <p>A node id names a node in the builder that issued it. A fact that crosses a function
   * boundary can carry such an id, and the reader -- a different function, possibly a different
   * thread -- cannot use it as a parent, because the node it names is not part of the trace being
   * built. The edge is dropped and the node stands alone, which is the shape the "-1 means no
   * parent" sentinel produces.
   *
   * <p>Dropping an edge is a loss of precision, not a crash: the scan produces the findings it
   * would have produced otherwise, and the trace is less detailed than it could be. That is exactly
   * why the number has to be reported -- a trace that cannot show the flow from the other function
   * is a trace a reader may over-trust.
   */
  private void logDroppedTraceEdges(int droppedBefore) {
    int dropped = droppedTraceEdgesSoFar() - droppedBefore;
    if (dropped > 0) {
      LOG.warn(
          "Dropped {} trace edges that named a node in another trace: the facts that carried them"
              + " crossed a function boundary, and a node id means nothing outside the trace that"
              + " issued it",
          Integer.valueOf(dropped));
    }
  }

  /**
   * The order cache for the current run.
   *
   * <p>Falls back to creating one when the engine was used without one -- a context built by hand,
   * or a run that has not started yet. The fallback keeps the code path working rather than
   * failing, and it is correct (just slower) because the cache is a pure optimisation.
   */
  private FunctionOrderCache orderCacheFor(AnalysisContext ctx) {
    FunctionOrderCache c = this.orderCache;
    if (c == null) {
      c = new FunctionOrderCache();
      this.orderCache = c;
    }
    return c;
  }

  /**
   * Logs the budget's exhaustion record at the end of a run.
   *
   * <p>The record is logged at WARN when the analysis was incomplete, so it is visible in the build
   * output without being a finding. An incomplete analysis and a complete one produce the same
   * findings so far as the user can tell, so this line is the only signal that something was
   * skipped.
   */
  private void logBudgetReport(AnalysisContext ctx) {
    AnalysisBudget b = budget;
    if (b == null) return;
    // Fold the solver's own timeout counter into the budget record. The solver bridge is
    // bounded by z3_timeout_ms, so a query that timed out is a budget exhaustion that
    // happened inside the bridge rather than in the engine -- but it is the same kind of
    // event and must be visible in the same report.
    io.github.maijunsec.plumb.dfa.solver.TimeBoundedSolverBridge solver = this.boundedSolver;
    if (solver != null && solver.timeouts() > 0) {
      b.record(
          AnalysisBudget.Dimension.SOLVER_TIME,
          solver.timeoutMs(),
          solver.timeouts() + " solver quer" + (solver.timeouts() == 1 ? "y" : "ies"));
    }
    // The same for the summary cache: a refused summary means a function's cross-function
    // facts did not reach its callers, so the analysis was incomplete. The cache's own
    // capacity is the limit that was reached.
    if (ctx != null && ctx.summaryCache() != null) {
      long overflow = ctx.summaryCache().overflowCount();
      if (overflow > 0) {
        b.record(
            AnalysisBudget.Dimension.SUMMARY_CACHE_SIZE,
            ctx.summaryCache().capacity(),
            overflow + " summar" + (overflow == 1 ? "y" : "ies") + " refused (cache full)");
      }
      // The cache's hit/miss ratio is NOT a budget exhaustion -- it is the cost of the
      // cross-function analysis, and it is the number that says whether the cache is
      // earning its keep. A cache that never hits means every callee is being
      // re-analysed, which is slow; a cache that always hits means the program has
      // few distinct callees. Neither is an error, so this is LOGGED rather than
      // RECORDED as a budget event.
      //
      // The counters have existed since the cache was written, and the cache's own
      // javadoc claimed "the post-run log reads these via hits() / misses()". No
      // call site existed. A counter nobody reads is a claim nobody can check, so
      // the log now carries the number.
      logSummaryCacheStats(ctx.summaryCache());
    }
    AnalysisBudget.BudgetReport r = b.report();
    if (r.complete()) {
      LOG.info("Analysis budget: complete within all limits");
    } else {
      LOG.warn("Analysis budget: {}", r.summary());
    }
  }

  /**
   * Log the summary cache's hit/miss ratio for this run.
   *
   * <p>The ratio is the cheapest measure of whether the cross-function analysis is paying for
   * itself, and it is the number an operator asks for first when a scan is slower than expected.
   *
   * @param cache the cache this run used
   */
  private static void logSummaryCacheStats(
      io.github.maijunsec.plumb.dfa.summary.FunctionSummaryCache cache) {
    if (cache == null) return;
    long hits = cache.hits();
    long misses = cache.misses();
    long total = hits + misses;
    if (total == 0) {
      // Nothing was looked up, so a ratio would be "0/0" -- a division by zero in
      // the log line. Say what is true instead: the cache was not used.
      LOG.info("Summary cache: not used (0 lookups)");
      return;
    }
    int percent = (int) Math.round(100.0 * hits / total);
    LOG.info(
        "Summary cache: {} hits, {} misses ({}% hit rate), {} entries, capacity {}",
        hits, misses, percent, cache.size(), cache.capacity() > 0 ? cache.capacity() : "unbounded");
  }

  /**
   * The solver bridge for this run, wrapped so each query is time-bounded.
   *
   * <p>Finds the first checker that offers a solver bridge and wraps it in a {@link
   * TimeBoundedSolverBridge} carrying the configured {@code z3_timeout_ms}. The wrapper is created
   * once per run and reused, so its timeout counter is per-run and can be reported.
   *
   * @return the bounded bridge, or {@code null} if no checker offers a solver
   */
  private io.github.maijunsec.plumb.dfa.solver.SolverZ3Bridge boundedSolverBridge(
      AnalysisContext ctx) {
    for (DfaChecker c : this.checkers) {
      if (!(c instanceof io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase tcb)) continue;
      if (tcb.solverBridge() == null) continue;
      long timeoutMs = this.config.tuning().z3TimeoutMs();
      if (timeoutMs <= 0) {
        return tcb.solverBridge();
      }
      io.github.maijunsec.plumb.dfa.solver.TimeBoundedSolverBridge bounded =
          new io.github.maijunsec.plumb.dfa.solver.TimeBoundedSolverBridge(
              tcb.solverBridge(), timeoutMs);
      this.boundedSolver = bounded;
      return bounded;
    }
    return null;
  }

  /** The time-bounded solver bridge for the current run, or {@code null} if none was created. */
  public io.github.maijunsec.plumb.dfa.solver.TimeBoundedSolverBridge boundedSolverBridgeForTest() {
    return this.boundedSolver;
  }

  /**
   * Parallel-worklist variant of {@link #runWithGlobalStore}. Same dep-count algorithm as {@link
   * #runWorklist(AnalysisContext, TacProgram, CallGraph, int)} but reads the dependency map from
   * the supplied {@link io.github.maijunsec.plumb.dfa.cg.GlobalTACStore} so the cross-TU callee
   * view is used directly. The per-TU program view is only used for the merged function iteration
   * order.
   */
  private int runWorklistGlobal(
      AnalysisContext ctx,
      TacProgram programView,
      CallGraph cg,
      int threads,
      io.github.maijunsec.plumb.dfa.cg.GlobalTACStore store,
      Set<SourceOrigin> analysedOrigins) {
    // The unit of work is the MERGED KEY, not the bare signature.
    //
    // The merged view is keyed by "<enclosingClass> :: <signature>" (see
    // MergedProgram.mergedKey), and two functions can share a signature: two subclasses of an
    // abstract base both implementing action(String). Keying the worklist by the bare signature
    // collapsed those two into one work item -- one of them was never analysed -- and looking a
    // function up by the bare signature did not find it at all, because the merged stub is keyed
    // by the merged key. That is why the parallel path used to report "6 of 6 functions
    // processed" and "0 functions analysed": every lookup returned null.
    java.util.Map<String, TacFunction> byMergedKey = new java.util.LinkedHashMap<>();
    for (TacFunction fn : programView.functions()) {
      byMergedKey.put(io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(fn), fn);
    }
    // Build the dep map from the cross-TU call graph. The
    // standard CallGraph already has forward+reverse maps;
    // we just need to count "in-TU callees" per function.
    java.util.concurrent.ConcurrentMap<String, AtomicInteger> deps =
        new java.util.concurrent.ConcurrentHashMap<>();
    // The callees each caller waits for, by the callee's SIGNATURE. The signature is the key the
    // callee's summary is written under, so "the callee whose summary this caller will read" and
    // "the callee this caller waits for" are the same thing -- and a caller waits for ONE callee
    // however many call sites reach it.
    java.util.Map<String, java.util.Set<String>> calleesOf = new java.util.HashMap<>();
    for (var entry : byMergedKey.entrySet()) {
      TacFunction fn = entry.getValue();
      if (!analysedOrigins.contains(fn.origin())) continue;
      // The call graph names its nodes by the MERGED key ("enclosingClass :: signature"), so the
      // caller has to be asked for under THAT key. Asked under the bare signature the lookup
      // finds nothing: every function looks like a leaf, the caller runs BESIDE the callee whose
      // summary it has to read, and the cross-function fold turns into a race between two
      // workers -- the same input then gets two different answers.
      String callerKey = io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(fn);
      io.github.maijunsec.plumb.dfa.cg.FunctionNode node =
          new io.github.maijunsec.plumb.dfa.cg.FunctionNode(callerKey);
      java.util.Set<String> calleeSigs = new java.util.LinkedHashSet<>();
      for (var cs : cg.callsFrom(node)) {
        String calleeSig = cs.callee().signature();
        if (calleeSig.equals(callerKey)) continue;
        // Count the callee only if it's in any TU we know
        // about (via the global store). Library calls
        // don't count -- and neither does a callee that is not
        // ANALYSED, because a function that is never analysed
        // never writes a summary for the caller to read.
        TacFunction callee = store.functionByMergedKey(calleeSig).orElse(null);
        if (callee == null || !analysedOrigins.contains(callee.origin())) continue;
        calleeSigs.add(callee.signature());
      }
      calleesOf.put(entry.getKey(), calleeSigs);
      deps.put(entry.getKey(), new AtomicInteger(calleeSigs.size()));
    }
    // Reverse caller map. Keyed by the CALLEE SIGNATURE, because that is what the call graph
    // resolves to; the values are the callers' merged keys.
    java.util.Map<String, java.util.Set<String>> callersOf = new java.util.HashMap<>();
    // How many merged keys share each signature. A caller must wait for ALL of them: the
    // summary of a signature is what the caller reads, and the last writer wins, so letting a
    // caller proceed while a sibling variant is still unanalysed would make the result depend on
    // the scheduling.
    java.util.Map<String, AtomicInteger> variantsOfSignature = new java.util.HashMap<>();
    for (var entry : byMergedKey.entrySet()) {
      TacFunction fn = entry.getValue();
      if (!analysedOrigins.contains(fn.origin())) continue;
      variantsOfSignature
          .computeIfAbsent(fn.signature(), k -> new AtomicInteger())
          .incrementAndGet();
      for (String calleeSig : calleesOf.getOrDefault(entry.getKey(), java.util.Set.of())) {
        callersOf
            .computeIfAbsent(calleeSig, k -> new java.util.LinkedHashSet<>())
            .add(entry.getKey());
      }
    }
    // Initial ready queue: leaves (deps == 0). The queue is filled in the MERGED order, so two
    // runs of the same program hand the workers the same functions in the same order -- a
    // reproducible run starts from a reproducible frontier.
    java.util.concurrent.ConcurrentLinkedQueue<String> readyQ =
        new java.util.concurrent.ConcurrentLinkedQueue<>();
    for (var e : byMergedKey.entrySet()) {
      AtomicInteger d = deps.get(e.getKey());
      if (d != null && d.get() == 0) readyQ.add(e.getKey());
    }
    // Spin up worker pool : same pattern as the standard
    // runWorklist.
    AtomicInteger processed = new AtomicInteger(0);
    // The merged keys that were actually analysed. The dependency map can leave a function
    // unanalysed -- when the call graph has a CYCLE, no member's dependency count ever
    // reaches zero -- and the functions that are still missing here are exactly those.
    java.util.Set<String> processedKeys = java.util.concurrent.ConcurrentHashMap.newKeySet();
    // How many functions were actually ANALYSED, as opposed to how many work
    // items the scheduler took off the queue. The difference matters: a
    // function whose origin is not in scope is skipped, and a work item whose
    // function is missing is skipped. The log line that reports the analysed
    // count has to report this number and not something else -- a reader who
    // sees "0 functions analysed" has to believe that no function was looked
    // at, and that is the opposite of what happened.
    AtomicInteger analysed = new AtomicInteger(0);
    int total = deps.size();
    java.util.concurrent.ExecutorService exec =
        java.util.concurrent.Executors.newFixedThreadPool(
            threads, namedThreadFactory("plumb-dfa-global"));
    java.util.concurrent.Phaser phaser = new java.util.concurrent.Phaser(1);
    // Per-worker checkers. A checker holds per-function state, so a shared instance would
    // have one worker's initFunction clear another worker's facts mid-walk -- the run would
    // LOSE findings, not gain them. Each worker THREAD therefore builds its own set, once,
    // and reuses it for every function that thread analyses.
    ThreadLocal<List<DfaChecker>> workerCheckers =
        ThreadLocal.withInitial(
            () -> {
              List<DfaChecker> cs = checkersForWorker();
              for (DfaChecker c : cs) {
                try {
                  c.initEngine(ctx);
                } catch (RuntimeException ex) {
                  LOG.warn("Checker {} initEngine failed: {}", c.name(), ex.toString());
                }
              }
              return cs;
            });
    try {
      while (true) {
        String polled;
        while ((polled = readyQ.poll()) != null) {
          final String sig = polled;
          phaser.register();
          exec.submit(
              () -> {
                try {
                  TacFunction fn = byMergedKey.get(sig);
                  if (fn != null && analysedOrigins.contains(fn.origin())) {
                    analysed.incrementAndGet();
                    List<DfaChecker> mine = workerCheckers.get();
                    ctx.beginFunction();
                    // A function that ran out of memory is not summarised: the
                    // summary would carry the observations of a walk that did not
                    // finish, and a caller that read it would take the callee for
                    // clean.
                    if (analyseOneFunction(ctx, fn, mine)) {
                      FunctionSummary m = summariseOneFunction(ctx, fn, mine);
                      if (!m.isTrivial() || m.hasBody()) {
                        // The summary is stored under the SIGNATURE, because that is what a call
                        // site resolves to -- but only when this function is the program's ONLY
                        // claimant of that signature.
                        //
                        // A MERGE used to be written here, and it looked harmless: it unions the
                        // facts of the two variants, so neither is lost. But the union is a
                        // summary about BOTH methods, and a call site that reads it learns one
                        // method's facts from another method -- the exact wrong answer the
                        // ownership gate exists to prevent. In the parallel walk it was worse
                        // than wrong: the variants were unioned in whatever order the workers
                        // finished, so the facts under the key -- and therefore the findings --
                        // moved with the schedule.
                        //
                        // The sequential walk publishes nothing under a shared signature, and
                        // the parallel walk now does the same. A key that two methods claim is
                        // not published at all; the call site finds nothing under it and falls
                        // through to the more specific spellings. Silence rather than a wrong
                        // answer -- and the same answer whichever walk produced it.
                        publishSummary(ctx, fn, fn.signature(), m);
                      }
                      // qualified-alias put
                      // for the parallel global worklist.
                      // ConcurrentHashMap.put is
                      // last-writer-wins per key, but
                      // different functions in different
                      // files have different enclosing
                      // classes and thus different
                      // qualified keys : no race.
                      r716putQualifiedAliasSummary(ctx, fn, m);
                    }
                    // The callers wait for EVERY variant that shares this signature.
                    //
                    // The summary is written ABOVE, before this notification, so a caller that
                    // is released here reads a summary that is already there. That is the whole
                    // point of the dependency map: the caller must not read the callee's
                    // summary before the callee has written it.
                    AtomicInteger variantsLeft = variantsOfSignature.get(fn.signature());
                    boolean lastVariant =
                        variantsLeft == null || variantsLeft.decrementAndGet() == 0;
                    if (lastVariant) {
                      java.util.Set<String> cs = callersOf.get(fn.signature());
                      if (cs != null) {
                        for (String callerSig : cs) {
                          AtomicInteger c = deps.get(callerSig);
                          if (c != null && c.decrementAndGet() == 0) {
                            readyQ.add(callerSig);
                          }
                        }
                      }
                    }
                  }
                } catch (OutOfMemoryError oom) {
                  // A worker thread must not die on an out-of-memory: the worklist
                  // waits for every registered party, so a dead worker stalls the
                  // scan. The function is abandoned and the scan continues.
                  LOG.warn(
                      "out of memory while analysing {}; the function was abandoned", (Object) sig);
                  System.gc();
                } catch (RuntimeException ex) {
                  LOG.warn("Global analysis of {} failed: {}", sig, ex.toString());
                } finally {
                  processedKeys.add(sig);
                  processed.incrementAndGet();
                  phaser.arriveAndDeregister();
                }
              });
        }
        if (phaser.getRegisteredParties() == 1) break;
        phaser.arriveAndAwaitAdvance();
      }
    } finally {
      exec.shutdown();
      try {
        if (!exec.awaitTermination(60, java.util.concurrent.TimeUnit.SECONDS)) {
          exec.shutdownNow();
        }
      } catch (InterruptedException ie) {
        exec.shutdownNow();
        Thread.currentThread().interrupt();
      }
    }
    LOG.info("DfaEngine global worklist: {} of {} functions processed", processed.get(), total);
    // A cycle in the call graph leaves its members waiting for each other: no member's dependency
    // count ever reaches zero, so none of them is ever queued and none of them is analysed. What
    // is still unprocessed when the queue drains is exactly that, and it is run here -- in the
    // merged order, so the answer stays reproducible.
    //
    // A cycle therefore costs the ORDER and not the findings. A member may still read a callee
    // summary that was written after it ran, which is the conservative shape a cycle can honestly
    // have: the engine reports what it knows and does not pretend the recursion was resolved.
    java.util.ArrayDeque<String> remaining = new java.util.ArrayDeque<>();
    for (var entry : byMergedKey.entrySet()) {
      TacFunction fn = entry.getValue();
      if (!analysedOrigins.contains(fn.origin())) continue;
      if (!processedKeys.contains(entry.getKey())) remaining.add(entry.getKey());
    }
    if (!remaining.isEmpty()) {
      LOG.info(
          "DfaEngine global worklist: {} functions left by a call-graph cycle, running them in"
              + " merged order",
          remaining.size());
    }
    while (!remaining.isEmpty()) {
      String key = remaining.poll();
      TacFunction fn = byMergedKey.get(key);
      if (fn == null || !analysedOrigins.contains(fn.origin())) continue;
      if (!processedKeys.add(key)) continue;
      List<DfaChecker> mine = workerCheckers.get();
      ctx.beginFunction();
      // A function that ran out of memory is not summarised: the summary would
      // carry the observations of a walk that did not finish, and a caller that
      // read it would take the callee for clean.
      if (analyseOneFunction(ctx, fn, mine)) {
        FunctionSummary m = summariseOneFunction(ctx, fn, mine);
        if (!m.isTrivial() || m.hasBody()) {
          // The same ownership gate as the worker path and as the sequential walk: a signature
          // that more than one method claims is not published. The cycle members are run in the
          // merged order, so the ANSWER is the same whichever order they finish in -- but only
          // if the write side is the same too.
          publishSummary(ctx, fn, fn.signature(), m);
        }
        r716putQualifiedAliasSummary(ctx, fn, m);
      }
      analysed.incrementAndGet();
      processed.incrementAndGet();
      // The callers of this signature are released, so the functions that were waiting on it are
      // run too -- a cycle is broken here, one member at a time.
      AtomicInteger variantsLeft = variantsOfSignature.get(fn.signature());
      boolean lastVariant = variantsLeft == null || variantsLeft.decrementAndGet() == 0;
      if (lastVariant) {
        java.util.Set<String> cs = callersOf.get(fn.signature());
        if (cs != null) {
          for (String callerSig : cs) {
            AtomicInteger c = deps.get(callerSig);
            if (c != null && c.decrementAndGet() == 0) {
              remaining.add(callerSig);
            }
          }
        }
      }
      String released;
      while ((released = readyQ.poll()) != null) {
        remaining.add(released);
      }
    }
    return analysed.get();
  }

  /**
   * Pre-pass to warm the {@link io.github.maijunsec.plumb.dfa.summary.MethodSummaryCache} for every
   * function in the program.
   *
   * <p>Without this pre-pass, each function's {@link
   * io.github.maijunsec.plumb.dfa.summary.MethodSummary} is built <i>after</i> its analysis +
   * summary step. The fold consumers consult the cache via {@link
   * io.github.maijunsec.plumb.dfa.summary.SummaryApplier} during {@code checkInstruction}, so if
   * the RPO visits a caller before its callee (which happens whenever the CallGraph's node
   * iteration order is not strict callee-before-caller : e.g. merged test corpora where entry
   * points and their library helpers share the same RPO frontier), the cache is cold for the first
   * iteration and the fold consumers see {@code UNKNOWN} instead of {@code const:true}.
   *
   * <p>MethodSummary building is a single linear pass over the function's IR : it doesn't depend on
   * any analysis state, so we can do it as a pre-pass before any analysis. The pre-pass guarantees
   * the cache is fully warm when the first analysis iteration begins. The parallel worklist
   * scheduler also benefits because the parallel workers see a fully-warm cache from the start.
   */
  public int warmUpMethodSummaries(AnalysisContext ctx, TacProgram program) {
    Objects.requireNonNull(ctx, "ctx");
    Objects.requireNonNull(program, "program");
    Set<SourceOrigin> analysedOrigins = config.tuning().analysedOrigins();
    int built = 0;
    for (TacFunction fn : program.functions()) {
      if (!analysedOrigins.contains(fn.origin())) continue;
      try {
        io.github.maijunsec.plumb.dfa.cg.FunctionSignature sig = parseFnSignature(fn);
        ctx.methodSummaryCache().put(sig, fn);
        built++;
      } catch (RuntimeException ex) {
        LOG.warn("MethodSummary pre-warm failed for {}: {}", fn.signature(), ex.toString());
      }
    }
    LOG.info(
        "MethodSummary pre-pass: warmed cache for " + "{} of {} functions",
        built,
        program.functions().size());
    return built;
  }

  /**
   * compute, for every function and parameter index, the taint ORIGIN its callers pass in, and
   * publish it on {@link AnalysisContext#setParamOrigins(java.util.Map)}.
   *
   * <p>Why this has to be a pre-pass: functions are analysed in reverse post-order, so a callee is
   * analysed before ANY of its callers. When a sink inside the callee emits a finding, the caller's
   * {@link FunctionSummary} does not exist yet — so the callee can only report its own
   * entry-boundary {@code param:<name>} label. That label is indistinguishable in the output from
   * "taint never crossed the call boundary", which is what made cross-file taint look absent.
   *
   * <p>The map is built by propagating an origin label forward over the call graph until it reaches
   * a fixpoint (the chain depth is bounded by the number of functions, so this terminates):
   *
   * <ol>
   *   <li>Entry points and any parameter not written by a caller start as their own {@code
   *       param:<name>} label — that is genuine provenance for a real trust boundary.
   *   <li>When a caller's param {@code i} has a recovered origin, the callee's matching param is
   *       assigned that same origin.
   *   <li>A parameter reached by two callers with DIFFERENT origins is ambiguous; we clear it so
   *       the finding falls back to the honest {@code param:<name>} label instead of guessing.
   * </ol>
   *
   * <p>Real input sources ({@code request.getParameter}, {@code argv}, ...) win outright: the
   * pre-pass seeds them from {@link io.github.maijunsec.plumb.dfa.taint.InputSourcePatterns} so the
   * reported origin is the actual untrusted entry point rather than an intermediate parameter name.
   */
  /**
   * solve the program's alias map once, before any checker runs.
   *
   * <p>Points-to is a whole-program property: a fact learned in one function routinely changes the
   * answer in another, so a per-function solve would be both wrong and more expensive. Solving once
   * up front means every checker reads the same fixed point, which is the point of putting it on
   * the {@link AnalysisContext} rather than inside one rule.
   *
   * <p>Failures are contained. The solver is a static analysis like any other, and a source tree it
   * cannot handle (an unsupported construct, a namespace it cannot reconcile) must degrade to "no
   * alias information" rather than take the scan down with it -- every consumer treats an absent
   * answer as "unknown", never as "aliases".
   */
  private void solvePointsTo(AnalysisContext ctx, TacProgram program) {
    try {
      // the policy is a configuration knob, not a hard-coded choice. The default is
      // CALL_SITE (1-CFA) because context insensitivity merges two invocations of the same
      // method into one formal and one return set, and every consumer of this map inherits
      // that merge -- see PointsToSolver's class comment.
      io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy policy =
          config.tuning().effectivePointsToPolicy();
      io.github.maijunsec.plumb.dfa.points.PointsToSolver solver =
          new io.github.maijunsec.plumb.dfa.points.PointsToSolver(policy);
      solver.solve(program.functions());
      ctx.setPointsToSolver(solver);
      // copy equivalence is solved in the same pass so a checker can transfer a fact from
      // one name to another even when the receiver has no points-to set (a parameter, typically).
      ctx.setCopyEquivalence(
          io.github.maijunsec.plumb.dfa.points.CopyEquivalence.of(program.functions()));
      LOG.debug("points-to analysis solved under policy {}", policy);
    } catch (RuntimeException | StackOverflowError e) {
      // Deliberately broad: the alias map is an optimisation for precision, never a correctness
      // prerequisite, so any failure here is downgraded to "no alias information available".
      ctx.setPointsToSolver(null);
      ctx.setCopyEquivalence(null);
      LOG.debug("points-to analysis unavailable, continuing without alias information", e);
    }
  }

  private void computeParamOrigins(AnalysisContext ctx, TacProgram program, CallGraph cg) {
    // key = "signature#paramIndex" -> origin label for that parameter.
    // returnKey(fn) holds the origin of the function's return value.
    HashMap<String, String> origin = new HashMap<>();
    HashSet<String> ambiguous = new HashSet<>();
    // parameters every observed call site supplies with a value the analysis can
    // positively prove clean. See setParamCleanliness for the contract.
    //
    // THE VERDICTS ARE RECOMPUTED EVERY ROUND, never accumulated across rounds.
    //
    // <p>How clean a call site's argument is depends on how much of the program
    // the analysis has proved clean SO FAR. An argument that is "not yet provably
    // clean" in one round can be "provably clean" in the next, because the proof
    // it needs is a parameter that another round proved clean.
    //
    // <p>Accumulating the verdicts would freeze the early, weaker ones, and the
    // transitive proof could then never START: the second hop's argument is the
    // first hop's parameter, so the second hop is only clean once the first hop
    // is -- and the first hop's verdict is exactly what the accumulation froze.
    // The result was a proof that stayed at its least fixed point forever.

    // The function list, taken ONCE.
    //
    // `program.functions()` copies the whole function map into a fresh list on
    // every call, and this method's round bound is derived from the function
    // count. On a program with tens of thousands of functions that is tens of
    // thousands of rounds each copying tens of thousands of entries. The scan
    // did not get slow; it stopped finishing.
    //
    // The view is stable for the whole method: the program is not mutated
    // while the origins are computed.
    java.util.Collection<io.github.maijunsec.plumb.tac.ir.TacFunction> fns = program.functionView();

    // --- pass 1: intra-procedural label flow, per function -------------------
    // localLabel[fn][varName] is the origin that var currently carries inside fn.
    //
    // THE KEY IS THE MERGED KEY (enclosing class + signature), NOT THE
    // SIGNATURE ALONE.
    //
    // A corpus of many files that each declare the same method name makes
    // the SIGNATURE ambiguous: thousands of functions share one signature,
    // and keyed by the signature alone they all shared ONE label map, so
    // each function overwrote the others' labels.
    //
    // That is not only wrong, it never terminates: the fixpoint's "did
    // anything change?" flag was set on every round forever, so the loop
    // ran every round it was allowed -- each one redoing the same work. The
    // scan did not get slow; it stopped finishing.
    HashMap<String, HashMap<String, String>> localLabel = new HashMap<>();

    // The variables whose value the analysis can PROVE clean.
    //
    // <p>This is the positive proof the caller-cleanliness contract needs, and it is the
    // DUAL of the label flow above: a label says where a tainted value came from, and the
    // absence of a label says nothing (a variable the model did not follow carries no
    // label either, and that is "unanalysed", not "safe"). A "clean" fact says the opposite
    // -- the value is safe -- and it can only be derived from a positive proof.
    //
    // <p>The rules are the duals of the label rules:
    //
    // <ul>
    //   <li>a MOVE from a LITERAL is clean;
    //   <li>a MOVE from a CLEAN variable is clean;
    //   <li>a MOVE from a parameter the call-site evidence proves clean is clean;
    //   <li>anything else KILLS the fact -- a call's result, a concatenation, a field read.
    // </ul>
    //
    // <p>The third rule is what makes the proof TRANSITIVE, and transitivity is what the
    // multi-hop chains need: a value that reaches a sink through two helper methods is
    // clean at the second hop only if the first hop's parameter was clean, and the first
    // hop's parameter is clean only if ITS caller passed a clean value.
    //
    // <p>Keyed by the merged key, like the label map. Recomputed every round: the rule is
    // round-independent (a variable is clean when EVERY definition of it is clean), so
    // recomputing cannot drift.
    HashMap<String, HashSet<String>> localClean = new HashMap<>();

    // The CONTENT facts as of each CALL SITE, in call order, keyed by the caller's merged key.
    //
    // <p>They are per call site because a container stops being provably clean the moment it
    // ESCAPES to a call: the callee may store into what it is given, and that store is invisible
    // to the caller. So the fact a call site needs is the one BEFORE that call, not the one at
    // the end of the function.
    HashMap<String, List<HashMap<String, Boolean>>> localCallContent = new HashMap<>();

    // The parameters whose every observed call site passes a value the analysis can prove
    // clean. Published from the previous round, because the evidence for a call site is
    // only complete after the round that produced it -- and a chain of helpers needs
    // several rounds to settle.
    //
    // <p>Keyed by the MERGED key of the parameter, NOT by the bare signature. See
    // cleanKey for why the bare signature makes the transitive proof impossible.
    HashSet<String> alwaysCleanParams = new HashSet<>();
    // The CONTENT-CLEAN parameters: parameters whose CONTENTS the analysis can prove hold
    // nothing the attacker controls.
    //
    // <p>This is a SECOND kind of proof, not a variant of the first. The proof above says "the
    // VALUE the caller passes is clean"; for a container the caller passes a REFERENCE, and what
    // the callee reads out of it is whatever was STORED into it. A clean reference says nothing
    // about the contents, so a contract that only looks at the reference leaves every repaired
    // program that fills a container with a constant reported.
    //
    // <p>The two proofs are kept apart because they are not interchangeable: a parameter proven
    // content-clean is a container whose contents are clean, and that does NOT make the
    // container's reference a clean VALUE.
    HashSet<String> alwaysContentCleanParams = new HashSet<>();

    // The labels of the SHARED CELLS -- a storage location that more than one
    // function reads and writes. Keyed by "<receiver>.<field>", the same shape the
    // main analysis uses for its cross-function field tracker.
    //
    // <p><b>Why the origin pre-pass needs them.</b> The pre-pass computes, for
    // every parameter, the origin its CALLERS pass in. It does that with a purely
    // local label flow over each function's instructions, seeded from that
    // function's own parameters.
    //
    // <p>A value that reaches a sink through a shared cell does not fit that shape:
    // the closure's own parameter list is EMPTY (the captured variable is not a
    // parameter -- it is a free identifier in the closure's body), so the pre-pass
    // had no label for it, and the sink's parameter kept the entry-boundary
    // {@code param:<name>} label. The taint had crossed the boundary; the report
    // could not say so.
    //
    // <p>So the cell's label is a whole-program fact, computed in the same
    // fixpoint: a write to the cell publishes a label, and a read of the cell picks
    // it up.
    HashMap<String, String> cellLabel = new HashMap<>();

    for (TacFunction fn : fns) {
      HashMap<String, String> lab = new HashMap<>();
      // Entry boundary: every parameter is a trust boundary in its own right.
      //
      // A parameter bound by a FRAMEWORK entry point (@RequestParam, @PathVariable,
      // ...) is labelled with the framework qualifier as well, so the origin that
      // reaches a caller names the trust boundary the value came from.
      for (int i = 0; i < fn.params().size(); i++) {
        String name = fn.params().get(i).name();
        String label = FrameworkEntryPoints.sourceLabelFor(fn, name);
        if (label == null) {
          label = "param:" + name;
        }
        lab.put(name, label);
        origin.put(key(fn, i), label);
      }
      localLabel.put(mergedKeyOf(fn), lab);
    }

    // Iterate: local flow within a function, plus transfer across call edges, to a
    // fixpoint. Bounded so it provably terminates.
    // Index program functions by bare "method/arity" so a CALL's calleeSig can be
    // resolved without depending on the call graph's namespace.
    //
    // The index is ALSO keyed by the enclosing class, so the disambiguation
    // scan is O(1) instead of O(candidates).
    //
    // WHY THAT MATTERS. A corpus of many files that each declare a method
    // with the same name and arity puts THOUSANDS of functions in one bare
    // `name/arity` bucket. Each call site then scanned that whole bucket,
    // and the scan never reached the analysis.
    //
    // The semantics are unchanged. The old code picked the single candidate
    // whose enclosing class equals the call's qualifier, and returned null
    // when two candidates matched (ambiguous). The class-keyed index answers
    // the same question by looking up only that class's candidates.
    java.util.Map<String, List<TacFunction>> byBare = new java.util.HashMap<>();
    java.util.Map<String, List<TacFunction>> byBareAndClass = new java.util.HashMap<>();
    // The same index under the declaring class's SIMPLE name.
    //
    // The two ends of a lookup spell the same class differently: a declaration names its
    // class with the package it lives in ("demo.ShapeScoped"), while a call site in the
    // source lane can only name it the way the source wrote it ("ShapeScoped"). The index
    // has to answer to both spellings, or the lookup misses and the parameter origin is
    // never transferred.
    java.util.Map<String, List<TacFunction>> byBareAndSimpleClass = new java.util.HashMap<>();
    for (TacFunction fn : fns) {
      String bare = nameArity(fn.signature());
      byBare.computeIfAbsent(bare, k -> new ArrayList<>()).add(fn);
      String enc = fn.enclosingClass();
      if (enc != null && !enc.isEmpty()) {
        byBareAndClass.computeIfAbsent(bare + " :: " + enc, k -> new ArrayList<>()).add(fn);
        String simple = simpleClassName(enc);
        if (simple != null) {
          byBareAndSimpleClass
              .computeIfAbsent(bare + " :: " + simple, k -> new ArrayList<>())
              .add(fn);
        }
      }
    }

    int maxRounds = Math.max(4, fns.size() + 2);
    HashMap<String, String> retLabel = new HashMap<>();

    // Every class this program declares a function in. A call site that names a TYPE this set does
    // not hold reaches no function here, so it must not contribute a verdict to any parameter --
    // least of all to a same-named method of another class. See
    // CallGraphBuilder.namesAbsentOwnerType.
    Set<String> knownClassNames =
        io.github.maijunsec.plumb.dfa.cg.CallGraphBuilder.knownClassNames(fns);

    // R44 diagnostic: WHY is a parameter not provably clean?
    //
    // A parameter counts as clean only when EVERY call site that reaches it proves the argument
    // clean, and one call site that cannot pick its callee marks EVERY candidate of that bare name
    // dirty. Which call site did that -- and why -- is invisible from the result: the published map
    // only says "not clean", and the symptom is a false positive at the callee's sink, in a file
    // that has nothing to do with the call site that caused it.
    //
    // This records the verdict of every call site that reached a parameter whose key contains the
    // filter, from the LAST round (the rounds are recomputed from scratch, so the last round's
    // verdicts are the ones that decide the published map).
    String paramDiagFilter = System.getProperty("plumb.diag.paramClean");
    java.util.Map<String, java.util.List<String>> paramDiag =
        paramDiagFilter == null ? null : new java.util.LinkedHashMap<>();
    // The call sites that carry NO verdict at all, because they name a class the program does not
    // have. They are recorded apart from the per-parameter verdicts: there is no parameter to key
    // them under. The COUNT is the real one; the LIST is capped so a diagnostic scan of a large
    // corpus stays readable.
    java.util.List<String> paramDiagNoVerdict =
        paramDiagFilter == null ? null : new java.util.ArrayList<>();
    int paramDiagNoVerdictCount = 0;

    for (int round = 0; round < maxRounds; round++) {
      boolean changed = false;
      // The diagnostic keeps the LAST round's verdicts: the rounds are recomputed from scratch, so
      // the last round is the one that decides the published map.
      if (paramDiag != null) paramDiag.clear();
      if (paramDiagNoVerdict != null) paramDiagNoVerdict.clear();
      paramDiagNoVerdictCount = 0;

      // THIS ROUND'S verdicts on the call sites, rebuilt from scratch. See the
      // note above on why they are not accumulated across rounds.
      HashSet<String> roundClean = new HashSet<>();
      HashSet<String> roundDirty = new HashSet<>();
      // The CONTENT channel of the same contract: the parameters whose every call site passes a
      // CONTAINER whose contents the analysis can prove clean.
      //
      // <p>A call site contributes to exactly one of the two channels. A content proof is NOT a
      // value proof -- a container's reference being clean says nothing about what is stored in
      // it -- so a content site also lands in roundDirty, which is how the value channel
      // refuses to claim it.
      HashSet<String> roundContentClean = new HashSet<>();
      // The parameters with at least one call site that is NOT a content proof. A parameter is
      // content-clean only when EVERY call site is one.
      HashSet<String> roundNotContentClean = new HashSet<>();

      // (a) intra-procedural propagation over each function's instructions
      for (TacFunction fn : fns) {
        HashMap<String, String> lab = localLabel.get(mergedKeyOf(fn));
        if (lab == null) continue;
        // The CLEAN facts of this function: a variable is clean when EVERY one of
        // its definitions is provably clean.
        //
        // <p>This is the DUAL of the label map above. A label says where a tainted
        // value came from, and the ABSENCE of a label says nothing -- a variable the
        // model did not follow carries no label either, and that is "unanalysed",
        // not "safe". A clean fact says the opposite: the value is safe, and it
        // can only come from a positive proof.
        HashMap<String, Boolean> cleanVars = new HashMap<>();
        // A parameter the call-site evidence proves clean enters the function
        // clean; every other parameter enters NOT clean. A parameter that is not
        // clean is not "unknown" -- it is a trust boundary, and the entry-boundary
        // seed says so.
        for (int i = 0; i < fn.params().size(); i++) {
          cleanVars.put(fn.params().get(i).name(), alwaysCleanParams.contains(cleanKey(fn, i)));
        }
        // The CONTENT facts of this function: what each container holds. A container is
        // content-clean when every value stored into it is provably clean.
        //
        // <p>A parameter enters this map the same way it enters cleanVars, through the contract:
        // a parameter the call sites prove content-clean enters with clean CONTENTS, and that is
        // what makes the proof transitive across a chain of helpers that hand the container on.
        HashMap<String, Boolean> containerVars = new HashMap<>();
        for (int i = 0; i < fn.params().size(); i++) {
          containerVars.put(
              fn.params().get(i).name(), alwaysContentCleanParams.contains(contentKey(fn, i)));
        }
        // The content facts AS OF each call site, in call order.
        List<HashMap<String, Boolean>> callContent = new ArrayList<>();
        for (TacInstruction ins : fn.instructions()) {
          String destName = destVarName(ins);
          if (destName == null) continue;

          // The CLEAN fact this definition carries, or null when the instruction
          // does not define a new value.
          Boolean fact = cleanFactOf(ins, cleanVars);
          if (fact != null) {
            // "EVERY definition is provably clean", not "the last one is".
            cleanVars.put(destName, cleanVars.getOrDefault(destName, Boolean.TRUE) && fact);
          }

          // The CONTENT facts: what the containers of this function hold. A call records the
          // facts of its arguments BEFORE the call's own effects, because a callee may write
          // into what it is given and that write is invisible here.
          HashMap<String, Boolean> argContent = null;
          if (ins.kind == TacInstruction.Kind.CALL) {
            argContent = new HashMap<>();
          }
          applyContainerEffects(ins, cleanVars, containerVars, argContent);
          if (argContent != null) {
            callContent.add(argContent);
          }

          switch (ins.kind) {
            case CALL -> {
              // A call's dest inherits from a tainted ARGUMENT (receiver
              // passthrough) or from a taint source callee.
              String from = labelOfAnyArg(ins, lab);
              if (from == null
                  && io.github.maijunsec.plumb.dfa.taint.InputSourcePatterns.defaults()
                      .matches(ins.calleeSig, ctx.config().sinkFamilies(), fn.sourceLanguage())) {
                from = "input:" + ins.calleeSig;
              }
              if (from != null && !from.equals(lab.get(destName))) {
                lab.put(destName, from);
                changed = true;
              }
              break;
            }
            case RETURN -> {
              String from = labelOfAnyArg(ins, lab);
              if (from != null && !from.equals(retLabel.get(fn.signature()))) {
                retLabel.put(fn.signature(), from);
                changed = true;
              }
              break;
            }
            case FIELDSTORE -> {
              // A write to a SHARED CELL publishes the written value's label to
              // the cell, so a function that reads the cell sees it. The cell is
              // keyed by "<receiver>.<field>", the same shape the main analysis
              // uses for its cross-function field tracker.
              String cellKey = sharedCellKey(ins, fn);
              if (cellKey != null) {
                // The STORED value of a FIELDSTORE is its DEST, not one of the
                // operand slots: the TAC says "lhs1.fieldName = dest". So the
                // value's label is read from dest, and labelOfAnyArg -- which
                // looks at args/lhs1/lhs2 -- would find nothing.
                String from = labelOf(ins.dest, lab);
                if (from == null) {
                  from = labelOfAnyArg(ins, lab);
                }
                if (from != null && !from.equals(cellLabel.get(cellKey))) {
                  cellLabel.put(cellKey, from);
                  changed = true;
                }
              }
              break;
            }
            case FIELDLOAD -> {
              // A read of a SHARED CELL takes the cell's label. Without this the
              // closure's read of the captured variable had no label, and the
              // value it passed to the sink had no origin either.
              String cellKey = sharedCellKey(ins, fn);
              if (cellKey != null) {
                String from = cellLabel.get(cellKey);
                if (from != null && !from.equals(lab.get(destName))) {
                  lab.put(destName, from);
                  changed = true;
                }
              }
              break;
            }
            default -> {
              // Any instruction whose dest derives from an operand inherits
              // that operand's label. Covers MOVE, BINOP, FIELDLOAD/STORE,
              // ARRAYLOAD/STORE, NEW, casts, and the StringBuilder family.
              String from = labelOfAnyArg(ins, lab);
              if (from != null && !from.equals(lab.get(destName))) {
                lab.put(destName, from);
                changed = true;
              }
            }
          }
        }
        HashSet<String> cleanNames = new HashSet<>();
        for (Map.Entry<String, Boolean> e : cleanVars.entrySet()) {
          if (Boolean.TRUE.equals(e.getValue())) cleanNames.add(e.getKey());
        }
        localClean.put(mergedKeyOf(fn), cleanNames);
        localCallContent.put(mergedKeyOf(fn), callContent);
      }

      // (b) cross-function transfer.
      //
      // edges come from the TAC CALL instructions, NOT from the call graph.
      // The global call graph namespaces a node as "Class :: signature" while the
      // merged TacProgram uses the bare signature, so matching them by equality
      // silently yields zero edges -- which is exactly the bug this replaced.
      for (TacFunction caller : fns) {
        HashMap<String, String> lab = localLabel.get(mergedKeyOf(caller));
        if (lab == null) continue;
        // The ordinal of the call within the caller, so the content facts recorded for that
        // call site can be found again. It counts EVERY call, including the ones this loop
        // skips, because the recording counted them too.
        int callOrdinal = 0;
        for (TacInstruction call : caller.instructions()) {
          if (call.kind != TacInstruction.Kind.CALL) continue;
          int thisCall = callOrdinal++;
          // A call that names a TYPE this program does not have reaches no function here, so it
          // carries no verdict about any parameter.
          //
          // Answering it with a same-named method of another class is what used to happen: the
          // resolver picked the bare name's only candidate, or marked every candidate dirty, and
          // either way a call that cannot reach a function decided that function's contract. A
          // literal argument there marked a parameter clean that no caller ever passed cleanly,
          // and the finding at that function's sink disappeared -- in a file that has nothing to do
          // with the call site.
          if (io.github.maijunsec.plumb.dfa.cg.CallGraphBuilder.namesAbsentOwnerType(
              call.calleeSig, call.args, knownClassNames)) {
            paramDiagNoVerdictCount++;
            if (paramDiagNoVerdict != null && paramDiagNoVerdict.size() < 50) {
              paramDiagNoVerdict.add(
                  mergedKeyOf(caller)
                      + ":"
                      + call.line
                      + " calleeSig="
                      + call.calleeSig
                      + " reaches no function here (the named owner is a type this program does"
                      + " not have)");
            }
            continue;
          }
          TacFunction callee =
              resolveCallee(
                  program,
                  byBare,
                  byBareAndClass,
                  byBareAndSimpleClass,
                  call.calleeSig,
                  caller.enclosingClass());
          if (callee == null) {
            // The call names a method the program HAS, but the call site could not
            // pick WHICH one -- an overload set, or the same method name in many
            // classes of a merged corpus. Any of those candidates may receive this
            // argument, so none of them may claim "every call site passes a clean
            // value".
            //
            // Without this, an unresolvable call site is INVISIBLE to the contract:
            // the parameter keeps the verdict of its other call sites, and a call
            // that may hand it a tainted value is not counted at all.
            List<TacFunction> candidates = byBare.get(nameArityOfCall(call.calleeSig));
            if (candidates != null) {
              for (TacFunction candidate : candidates) {
                for (int j = 0; j < candidate.params().size(); j++) {
                  roundDirty.add(cleanKey(candidate, j));
                  diagParamVerdict(
                      paramDiag,
                      paramDiagFilter,
                      cleanKey(candidate, j),
                      "DIRTY (the call site could not pick its callee, so every candidate of the"
                          + " bare name is dirty) from "
                          + mergedKeyOf(caller)
                          + ":"
                          + call.line
                          + " calleeSig="
                          + call.calleeSig);
                }
              }
            }
            continue;
          }
          List<io.github.maijunsec.plumb.tac.ir.TacOperand> args = call.args;
          // Where the caller's FIRST USER ARGUMENT sits in the operand list.
          //
          // A call that has a receiver -- an instance call, or a call that names the class it
          // calls -- carries that receiver in args[0], so the first user argument is at args[1].
          // A call that names NO class carries no such slot: its first user argument is at
          // args[0]. The old code assumed the receiver slot was always there, so for an
          // unqualified call it read the operand AFTER the argument the caller passed -- the
          // next argument, or past the end of the list -- and the callee's parameter inherited
          // the wrong origin, or none at all.
          //
          // The operand COUNT decides, because the IR records the callee's declared parameter
          // count: one more operand than parameters means the receiver slot is there. Operands
          // that do not add up -- a missing argument, a varargs call -- are not mapped at all,
          // because guessing which operand is the receiver would attribute the caller's taint
          // to the wrong parameter.
          int firstArg;
          if (args.size() == callee.params().size() + 1) {
            firstArg = 1; // a receiver slot is present
          } else if (hasEmptyReceiverSlot(args)) {
            // The call carries an EMPTY receiver slot -- a null constant -- and passes FEWER
            // arguments than the callee declares. The slot is there, so the leading arguments
            // bind the leading parameters, and the parameters the call does not bind are left
            // unbound: a call that does not bind a parameter says NOTHING about it, and says
            // nothing is not "clean".
            //
            // This is what makes a closure's own parameters sources. The call that stands for
            // the closure's CREATION binds the values the closure captured and nothing else --
            // the closure's own parameters are bound where the closure is CALLED. So a closure
            // nobody calls keeps its parameters unbound, and a parameter nobody binds is a
            // source: the trust boundary really is there.
            //
            // The bound parameters are the ones the caller passed, so a closure that IS called
            // with a value the analysis can prove clean still proves its parameter clean, and
            // the call that creates it does not take that verdict away.
            firstArg = 1;
          } else if (args.size() == callee.params().size() && qualifierOf(call.calleeSig) == null) {
            firstArg = 0; // no receiver slot: the call names no class at all
          } else {
            firstArg = -1; // the operands do not add up: do not guess
            // The arguments cannot be mapped, so this call site carries NO verdict --
            // and a call site with no verdict must not leave the callee's parameters
            // free to claim "every call site passes a clean value".
            for (int j = 0; j < callee.params().size(); j++) {
              roundDirty.add(cleanKey(callee, j));
              diagParamVerdict(
                  paramDiag,
                  paramDiagFilter,
                  cleanKey(callee, j),
                  "DIRTY (the operands do not add up to the callee's parameters, so the call site"
                      + " carries no verdict) from "
                      + mergedKeyOf(caller)
                      + ":"
                      + call.line
                      + " calleeSig="
                      + call.calleeSig
                      + " args="
                      + args.size()
                      + " params="
                      + callee.params().size());
            }
          }
          for (int j = 0; firstArg >= 0 && j < callee.params().size(); j++) {
            int argIdx = j + firstArg;
            if (argIdx >= args.size()) break;
            String k = key(callee, j);
            // TWO keys, because the two contracts are two DIFFERENT statements about the
            // same parameter. One variable cannot carry both: the distinction is lost in
            // the middle of the round, and the published map then holds keys that nobody
            // looks up.
            String valueKey = cleanKey(callee, j);
            String contentKey = contentKey(callee, j);
            // was this argument a literal? Only a literal is positive proof
            // of cleanliness -- see the CLEAN_ARGUMENTS contract.
            //
            // This must be evaluated BEFORE the TacVar guard below: a literal is not a
            // TacVar, so placing it after means every literal argument has already been
            // skipped by `continue` and no parameter is ever recorded clean. That
            // ordering mistake is invisible in the output -- the map is simply empty
            // and the gate silently does nothing.
            if (!(args.get(argIdx) instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar)) {
              // A literal is a proof that the VALUE is clean.
              roundClean.add(valueKey);
              roundNotContentClean.add(contentKey);
              diagParamVerdict(
                  paramDiag,
                  paramDiagFilter,
                  valueKey,
                  "CLEAN (literal argument) from " + mergedKeyOf(caller) + ":" + call.line);
              continue;
            }
            io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar av =
                (io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar) args.get(argIdx);
            // A variable whose every definition in the caller is PROVABLY CLEAN holds a
            // value the analysis can prove clean, so the callee receives a clean
            // argument here.
            //
            // This is the positive proof the contract needs. "The argument carries no
            // taint label" would NOT be one: a variable the model did not follow
            // carries no label either, and that is "unanalysed", not "safe". A
            // variable whose every definition is provably clean is safe, and saying so
            // is a statement about the program rather than about the model's coverage.
            //
            // The verdict does NOT skip the origin propagation below: the origin of a
            // clean value is still worth recording, and the pre-existing behaviour for
            // a non-literal argument is to propagate it.
            HashSet<String> callerClean = localClean.get(mergedKeyOf(caller));
            if (callerClean != null && callerClean.contains(av.name())) {
              // The VALUE is clean.
              roundClean.add(valueKey);
              roundNotContentClean.add(contentKey);
              diagParamVerdict(
                  paramDiag,
                  paramDiagFilter,
                  valueKey,
                  "CLEAN (the caller's variable "
                      + av.name()
                      + " is provably clean) from "
                      + mergedKeyOf(caller)
                      + ":"
                      + call.line);
            } else if (isContentCleanAtCall(
                localCallContent.get(mergedKeyOf(caller)), thisCall, av.name())) {
              // The value is not clean, but the CONTAINER the caller passes holds nothing the
              // attacker controls. That is a different proof, and it lands in roundDirty so the
              // value channel does not claim it.
              roundContentClean.add(contentKey);
              roundDirty.add(valueKey);
              diagParamVerdict(
                  paramDiag,
                  paramDiagFilter,
                  valueKey,
                  "DIRTY for the value channel (the argument is a container whose CONTENT is"
                      + " clean, which is not a value proof) from "
                      + mergedKeyOf(caller)
                      + ":"
                      + call.line);
            } else {
              roundDirty.add(valueKey);
              roundNotContentClean.add(contentKey);
              diagParamVerdict(
                  paramDiag,
                  paramDiagFilter,
                  valueKey,
                  "DIRTY (the caller's variable "
                      + av.name()
                      + " is not provably clean) from "
                      + mergedKeyOf(caller)
                      + ":"
                      + call.line);
            }
            String src = lab.get(av.name());
            if (src == null) continue;
            if (ambiguous.contains(k)) continue;
            String prev = origin.get(k);
            // the entry-boundary seed (`param:<own name>`) is a PLACEHOLDER,
            // not a real finding about provenance -- a callee always has one, which is
            // exactly why it used to shadow every propagated origin and leave the
            // reported source stuck at the callee's own parameter. So a propagated
            // origin always overwrites a placeholder, and only two genuinely
            // different propagated origins count as ambiguity.
            boolean prevIsSeed = prev != null && prev.equals(placeholderFor(callee, j));
            if (prev == null || prevIsSeed) {
              if (!src.equals(prev)) {
                origin.put(k, src);
                changed = true;
              }
            } else if (!prev.equals(src)) {
              ambiguous.add(k);
              origin.remove(k);
              changed = true;
            }
          }
        }
      }

      // (c) publish the clean fixed point.
      //
      // This round's verdicts are a FUNCTION of the previous round's clean
      // parameters, so the sequence is monotone: a parameter that is proved clean
      // adds clean facts, and a clean fact can only turn a "not provably clean"
      // verdict into a "provably clean" one. The least fixed point is therefore
      // reached by iterating, and it is the sound one -- every clean fact is
      // derived from a literal somewhere below it.
      HashSet<String> nextAlwaysClean = new HashSet<>(roundClean);
      nextAlwaysClean.removeAll(roundDirty);
      if (!nextAlwaysClean.equals(alwaysCleanParams)) {
        alwaysCleanParams = nextAlwaysClean;
        changed = true;
      }
      // The content channel's fixed point, computed the same way and for the same reason: the
      // content facts of this round are a function of the previous round's content-clean
      // parameters, so a chain of helpers needs several rounds to settle.
      HashSet<String> nextAlwaysContentClean = new HashSet<>(roundContentClean);
      nextAlwaysContentClean.removeAll(roundNotContentClean);
      if (!nextAlwaysContentClean.equals(alwaysContentCleanParams)) {
        alwaysContentCleanParams = nextAlwaysContentClean;
        changed = true;
      }

      if (!changed) break;
    }

    for (String k : ambiguous) {
      origin.remove(k);
    }
    ctx.setParamOrigins(Map.copyOf(origin));
    // Only parameters with at least one call site and no call site that is not
    // provably clean count as clean. A parameter nobody calls keeps "unknown",
    // which preserves the historical behaviour where a method analysed as an entry
    // point still treats its parameters as trust boundaries.
    java.util.Map<String, Boolean> clean = new java.util.LinkedHashMap<>();
    for (String k : alwaysCleanParams) {
      clean.put(k, Boolean.TRUE);
    }
    ctx.setParamCleanliness(java.util.Collections.unmodifiableMap(clean));
    java.util.Map<String, Boolean> contentClean = new java.util.LinkedHashMap<>();
    for (String k : alwaysContentCleanParams) {
      contentClean.put(k, Boolean.TRUE);
    }
    ctx.setParamContentCleanliness(java.util.Collections.unmodifiableMap(contentClean));
    if (paramDiag != null) {
      for (java.util.Map.Entry<String, java.util.List<String>> e : paramDiag.entrySet()) {
        LOG.info(
            "param-clean audit {} -> always clean: {} | verdicts of the last round: {}",
            e.getKey(),
            alwaysCleanParams.contains(e.getKey()),
            e.getValue());
      }
    }
    if (paramDiagNoVerdict != null && paramDiagNoVerdictCount > 0) {
      LOG.info(
          "param-clean audit: in the last round {} call site(s) carried no verdict because they"
              + " name a type this program does not have (the first {} are listed): {}",
          paramDiagNoVerdictCount,
          paramDiagNoVerdict.size(),
          paramDiagNoVerdict);
    }
    /* diag removed */
  }

  /**
   * Pre-pass: compute the constants the program hands to itself across its own call boundaries.
   *
   * <p>Functions are analysed in reverse post-order, so a callee is analysed before any of its
   * callers and never learns what the callers pass it. A callee that receives a constant therefore
   * looks like an entry boundary to the boundary rules, and every arithmetic operation on that
   * parameter is reported as a hazard it cannot have.
   *
   * <p>This pass closes the gap the other way round: it runs over the WHOLE program before any
   * function is analysed, and publishes what every call site agrees on. See {@link
   * CallBoundaryConstants} for the rules -- in particular the one that keeps a parameter unknown
   * unless every resolvable call site passes the same constant.
   */
  private void computeCallBoundaryConstants(AnalysisContext ctx, TacProgram program) {
    try {
      CallBoundaryConstants.Facts facts =
          CallBoundaryConstants.compute(program, program.functionView());
      ctx.setCallBoundaryConstants(facts);
    } catch (RuntimeException | StackOverflowError e) {
      // A pre-pass that cannot answer leaves every call boundary unknown, which is the
      // conservative direction: the analysis reports what it cannot prove is safe.
      ctx.setCallBoundaryConstants(CallBoundaryConstants.Facts.empty());
      LOG.debug("call-boundary constants unavailable, continuing without them", e);
    }
  }

  /** name of the variable an instruction writes, or {@code null}. */
  private static String destVarName(TacInstruction ins) {
    if (ins == null) return null;
    return (ins.dest instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar d)
        ? d.name()
        : null;
  }

  /**
   * The key of a PARAMETER in the cleanliness map.
   *
   * <p><b>Why this is the MERGED key and not the bare signature.</b>
   *
   * <p>The bare signature is ambiguous in a merged program: a corpus that declares the same method
   * name in thousands of files gives thousands of functions ONE signature, and every one of them
   * would share a single cleanliness entry.
   *
   * <p>Sharing is not a precision problem here, it is a CORRECTNESS problem. The cleanliness of a
   * parameter depends on the cleanliness of its callers' arguments, and a caller of {@code
   * B.goodG2BSink} is itself a {@code goodG2BSink} in another class. Pooling the two makes the
   * proof CIRCULAR: the second hop is clean only if the first hop is, and the first hop's verdict
   * is exactly what the pooling merged. The iteration then stays at its least fixed point forever,
   * and the proof never starts -- which is precisely the case this mechanism exists for.
   *
   * <p>The origin map may pool by the bare signature, because it DETECTS the collision and drops
   * the entry when two different origins disagree. Cleanliness has no such disagreement to detect:
   * a collision there is a circular dependency, not a conflict.
   *
   * @param fn the function
   * @param paramIndex the parameter's index
   * @return the key
   */
  private static String cleanKey(TacFunction fn, int paramIndex) {
    return mergedKeyOf(fn) + "#" + paramIndex;
  }

  /**
   * Record one call site's verdict on one parameter, for the param-cleanliness diagnostic.
   *
   * <p>Only parameters whose key contains the filter are recorded, and only when the diagnostic is
   * switched on ({@code -Dplumb.diag.paramClean=<substring of the merged key>}), so a normal scan
   * pays nothing and a diagnostic scan does not drown the log.
   */
  private static void diagParamVerdict(
      java.util.Map<String, java.util.List<String>> diag,
      String filter,
      String paramKey,
      String verdict) {
    if (diag == null || filter == null || paramKey == null) return;
    if (!paramKey.contains(filter)) return;
    diag.computeIfAbsent(paramKey, k -> new java.util.ArrayList<>()).add(verdict);
  }

  /**
   * The key of a PARAMETER in the CONTENT-cleanliness map.
   *
   * <p>The same merged key as {@link #cleanKey}, with a different separator: the two maps hold
   * DIFFERENT proofs about the same parameter, so they must not share a key. A parameter that is
   * content-clean is not value-clean, and a key that could name both would say which one it meant
   * only by accident.
   *
   * @param fn the function
   * @param paramIndex the parameter's index
   * @return the key
   */
  private static String contentKey(TacFunction fn, int paramIndex) {
    return mergedKeyOf(fn) + "@" + paramIndex;
  }

  /**
   * The methods that STORE a value into their receiver.
   *
   * <p>The receiver is the first operand of the call, and the stored value is the LAST one: {@code
   * map.put(k, v)}, {@code list.add(i, v)}, {@code list.set(i, v)} all write the value they are
   * given into the collection they are called on.
   */
  private static final Set<String> CONTAINER_METHODS_WITH_A_STORE =
      Set.of(
          "put",
          "set",
          "insert",
          "replace",
          "offer",
          "push",
          "append",
          "add",
          "addfirst",
          "addlast",
          "offerfirst",
          "offerlast",
          "addall",
          "putall");

  /**
   * The methods that do NOT store anything into their receiver.
   *
   * <p>A reader changes nothing, and a remover only takes things OUT -- neither puts attacker
   * controlled data into the container. Every method that is not on this list and not a writer is
   * UNKNOWN, and an unknown method may store anything, so the container stops being provably clean.
   * That is the conservative direction: a method this list forgot costs precision, while a method
   * it wrongly lists costs soundness.
   */
  private static final Set<String> CONTAINER_METHODS_WITHOUT_A_STORE =
      Set.of(
          "get",
          "getfirst",
          "getlast",
          "size",
          "isempty",
          "contains",
          "containskey",
          "containsvalue",
          "keyset",
          "values",
          "entryset",
          "iterator",
          "peek",
          "element",
          "poll",
          "pop",
          "pollfirst",
          "polllast",
          "remove",
          "clear",
          "removeall",
          "retainall",
          "removeif",
          "indexof",
          "lastindexof",
          "stream",
          "foreach",
          "tostring",
          "hashcode",
          "equals",
          "sublist",
          "descendingiterator",
          "listiterator",
          "spliterator",
          "toarray");

  /**
   * Apply the CONTENT effects of one instruction to the container facts of the function.
   *
   * <p>The rules are the duals of the clean rules, one level deeper:
   *
   * <ul>
   *   <li>a fresh object or array holds nothing yet -- its fields and its elements are still at
   *       their defaults -- so its contents are clean. A constructor that TAKES arguments may put
   *       one of them into the object, so that case is a proof only when every argument is itself
   *       provably clean (see {@link #constructorContentIsClean});
   *   <li>an assignment hands the variable whatever the source held;
   *   <li>an array store or a field store puts ONE value into the container, so the container's
   *       contents are clean only when that value is;
   *   <li>a writer method puts one value into its receiver, the same way;
   *   <li>an unknown method on a receiver may store anything into it, so the container's contents
   *       stop being provably clean;
   *   <li>a container that is handed to a call ESCAPES: the callee may store into it, and that
   *       store is invisible to the caller. This is the rule that is easy to leave out, and leaving
   *       it out is not "less precise" -- it is wrong.
   * </ul>
   *
   * @param ins the instruction
   * @param cleanVars the clean facts known so far in the function
   * @param containerVars the container facts known so far in the function
   * @param argFactsOut when the instruction is a call, the facts of its argument variables BEFORE
   *     this call's own effects
   */
  private static void applyContainerEffects(
      TacInstruction ins,
      HashMap<String, Boolean> cleanVars,
      HashMap<String, Boolean> containerVars,
      HashMap<String, Boolean> argFactsOut) {
    if (ins == null) return;
    switch (ins.kind) {
      case NEW, NEWARRAY -> {
        String dest = destVarName(ins);
        if (dest != null) {
          containerVars.put(dest, constructorContentIsClean(ins, cleanVars, containerVars));
        }
      }
      case MOVE -> {
        String dest = destVarName(ins);
        if (dest != null) {
          String src = varNameOf(ins.lhs1);
          if (src == null) {
            // The source is a LITERAL, so the destination is not a container and has no
            // contents to speak of. The entry is dropped rather than written as FALSE: a
            // missing entry already reads as "not provably clean" everywhere else (every
            // reader goes through getOrDefault(.., FALSE)), and a FALSE entry here would
            // claim that a scalar holds unprovable CONTENTS, which is a different
            // statement -- {@link #constructorContentIsClean} asks exactly that question of
            // a constructor argument.
            containerVars.remove(dest);
          } else {
            containerVars.put(dest, containerVars.getOrDefault(src, Boolean.FALSE));
          }
        }
      }
      case ARRAYSTORE -> {
        // arr[index] = value: the VALUE is the dest, the container is lhs1.
        String container = varNameOf(ins.lhs1);
        if (container != null) {
          containerVars.put(
              container,
              andClean(containerVars.get(container), isCleanOperand(ins.dest, cleanVars)));
        }
      }
      case FIELDSTORE -> {
        // obj.field = value: the VALUE is the dest, the container is lhs1.
        String receiver = varNameOf(ins.lhs1);
        if (receiver != null) {
          containerVars.put(
              receiver, andClean(containerVars.get(receiver), isCleanOperand(ins.dest, cleanVars)));
        }
      }
      case CALL -> {
        List<io.github.maijunsec.plumb.tac.ir.TacOperand> args = ins.args;
        if (args == null || args.isEmpty()) return;
        // The receiver, when the call has one, is the FIRST operand and it is a VARIABLE: a
        // class qualifier is a CONST.
        boolean hasReceiver =
            args.get(0) instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar;
        String receiver = hasReceiver ? varNameOf(args.get(0)) : null;
        if (argFactsOut != null) {
          for (io.github.maijunsec.plumb.tac.ir.TacOperand a : args) {
            String v = varNameOf(a);
            if (v != null) argFactsOut.put(v, containerVars.getOrDefault(v, Boolean.FALSE));
          }
        }
        String method = simpleMethodName(ins.calleeSig);
        if (receiver != null && CONTAINER_METHODS_WITH_A_STORE.contains(method)) {
          // The stored value is the LAST operand: map.put(k, v) stores v, list.add(i, v) stores v.
          io.github.maijunsec.plumb.tac.ir.TacOperand written = args.get(args.size() - 1);
          boolean writtenClean = isCleanOperand(written, cleanVars);
          if (!writtenClean
              && written instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar w) {
            // A BULK writer copies a COLLECTION's contents: the copy is clean when the
            // source's contents are.
            writtenClean = Boolean.TRUE.equals(containerVars.get(w.name()));
          }
          containerVars.put(receiver, andClean(containerVars.get(receiver), writtenClean));
        } else if (receiver != null && !CONTAINER_METHODS_WITHOUT_A_STORE.contains(method)) {
          // An unknown method on the receiver may store anything into it.
          containerVars.put(receiver, Boolean.FALSE);
        }
        // The container ESCAPES when it is handed to a call: the callee may store into it.
        for (int i = hasReceiver ? 1 : 0; i < args.size(); i++) {
          String v = varNameOf(args.get(i));
          if (v != null) containerVars.put(v, Boolean.FALSE);
        }
      }
      default -> {
        // nothing defines a container's contents here.
      }
    }
  }

  /**
   * Whether a freshly built object or array can be proven to hold nothing the attacker controls.
   *
   * <p>An object built with NO arguments holds only defaults, so its contents are clean. A
   * constructor that takes arguments may store one of them, and this used to answer "not provable"
   * for every such object -- which is coarser than the question the rest of these rules ask. {@code
   * new Vector<Integer>(5)} and {@code new ArrayList<>(16)} take a CAPACITY, and a capacity is
   * never stored into the container; Juliet's variant 72 constructs every one of its Vectors with a
   * capacity, so the good path of every one of those testcases started out unprovable and a
   * container that held only a constant was reported as attacker-controlled.
   *
   * <p>The precise question is the one every other rule here asks: could anything the attacker
   * controls have been put into it? A constructor can only put its ARGUMENTS in, so the object is
   * provably clean when every argument is provably clean. An argument that is itself a container is
   * asked the CONTENT question -- {@code new ArrayList<>(other)} copies {@code other}'s ELEMENTS,
   * and a clean reference to a dirty collection is not a clean copy.
   *
   * <p><b>What this does not prove.</b> A local that is a container on one definition and a literal
   * on a later one loses its content fact when the literal assignment is applied (see the MOVE case
   * of {@link #applyContainerEffects}), so a constructor that takes it afterwards sees a scalar.
   * That also needs the variable to be value-clean at EVERY definition, which a container's own
   * {@code NEW} never is -- so the shape is a container read out of an always-clean parameter and
   * then nulled before it is copied.
   *
   * @param ins the NEW / NEWARRAY instruction
   * @param cleanVars the clean facts known so far in the function
   * @param containerVars the container facts known so far in the function
   * @return whether the new object's contents are provably clean
   */
  private static boolean constructorContentIsClean(
      TacInstruction ins,
      HashMap<String, Boolean> cleanVars,
      HashMap<String, Boolean> containerVars) {
    if (ins == null || ins.args == null || ins.args.isEmpty()) return true;
    for (io.github.maijunsec.plumb.tac.ir.TacOperand a : ins.args) {
      if (!isCleanOperand(a, cleanVars)) return false;
      String name = varNameOf(a);
      if (name != null
          && containerVars.containsKey(name)
          && !Boolean.TRUE.equals(containerVars.get(name))) {
        // The argument is a container whose CONTENTS are not provably clean: a copy constructor
        // copies the contents, so the copy is not clean either.
        return false;
      }
    }
    return true;
  }

  /**
   * AND two content facts, where an unknown fact counts as not clean.
   *
   * @param existing what the container held before
   * @param added whether the value just stored into it is clean
   * @return the fact after the store
   */
  private static Boolean andClean(Boolean existing, boolean added) {
    return Boolean.TRUE.equals(existing) && added;
  }

  /**
   * Whether the variable was provably clean in the CONTENT sense at the given call site.
   *
   * @param facts the content facts recorded for the caller, in call order
   * @param callOrdinal the call's ordinal within the caller
   * @param varName the variable's name
   * @return whether the container's contents were provably clean at that call
   */
  private static boolean isContentCleanAtCall(
      List<HashMap<String, Boolean>> facts, int callOrdinal, String varName) {
    if (facts == null || callOrdinal < 0 || callOrdinal >= facts.size()) return false;
    HashMap<String, Boolean> atCall = facts.get(callOrdinal);
    return atCall != null && Boolean.TRUE.equals(atCall.get(varName));
  }

  /**
   * The name of the variable an operand names, or {@code null}.
   *
   * @param op the operand
   * @return the name, or {@code null}
   */
  private static String varNameOf(io.github.maijunsec.plumb.tac.ir.TacOperand op) {
    if (op instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar v) return v.name();
    return null;
  }

  /**
   * The simple name of the method a call names, lower-cased.
   *
   * @param calleeSig the call's signature
   * @return the simple name, or the empty string
   */
  private static String simpleMethodName(String calleeSig) {
    if (calleeSig == null) return "";
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null) return "";
    return parts.method().toLowerCase(java.util.Locale.ROOT);
  }

  /**
   * The CLEAN fact an instruction's destination carries, or {@code null} when the instruction does
   * not define a new value.
   *
   * <p>The rules are the duals of the label rules:
   *
   * <ul>
   *   <li>a MOVE from a LITERAL is clean;
   *   <li>a MOVE from a CLEAN variable is clean;
   *   <li>a MOVE from a parameter the call-site evidence proves clean is clean;
   *   <li>a BINOP is clean when BOTH of its operands are clean;
   *   <li>a STORE defines nothing -- the value it stores was defined earlier;
   *   <li>anything else KILLS the fact: a call's result, a field read, a fresh object.
   * </ul>
   *
   * <p>The third rule is what makes the proof TRANSITIVE, and transitivity is what the multi-hop
   * chains need: a value that reaches a sink through two helper methods is clean at the second hop
   * only if the first hop's parameter was clean, and the first hop's parameter is clean only if ITS
   * caller passed a clean value.
   *
   * @param ins the instruction
   * @param cleanVars the clean facts known so far in the function
   * @return the fact, or {@code null}
   */
  private static Boolean cleanFactOf(TacInstruction ins, HashMap<String, Boolean> cleanVars) {
    if (ins == null) return null;
    switch (ins.kind) {
      case MOVE -> {
        return isCleanOperand(ins.lhs1, cleanVars);
      }
      case BINOP -> {
        // BOTH operands have to be clean: a concatenation of a clean and a tainted
        // value is tainted.
        return isCleanOperand(ins.lhs1, cleanVars) && isCleanOperand(ins.lhs2, cleanVars);
      }
      case UNARYOP -> {
        return isCleanOperand(ins.lhs1, cleanVars);
      }
      case FIELDSTORE, ARRAYSTORE -> {
        // A STORE does not define a new value: the value it stores was defined
        // earlier, and that definition decided whether it is clean.
        return null;
      }
      default -> {
        // A call's result, a field read, a fresh object: nothing here is a
        // positive proof of cleanliness.
        return Boolean.FALSE;
      }
    }
  }

  /**
   * Whether an operand carries a value the analysis can prove clean.
   *
   * <p>A literal is the one form of proof that needs no data flow. A variable is clean when the
   * function's clean facts say so.
   *
   * @param op the operand
   * @param cleanVars the clean facts known so far in the function
   * @return whether the operand is provably clean
   */
  private static boolean isCleanOperand(
      io.github.maijunsec.plumb.tac.ir.TacOperand op, HashMap<String, Boolean> cleanVars) {
    if (op instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.Const) {
      return true;
    }
    if (op instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar v) {
      return Boolean.TRUE.equals(cleanVars.get(v.name()));
    }
    return false;
  }

  /**
   * The key of the SHARED CELL a field access names, or {@code null} when the access is not a
   * shared cell.
   *
   * <p><b>What makes a field access a shared cell.</b> The receiver is a named local of the
   * function that is <i>never written</i> in it. A receiver the function writes is an object the
   * function owns, and its fields are that object's own business: two calls on two different
   * instances of the same class would otherwise be treated as one cell, and a value would leak
   * between them.
   *
   * <p>A receiver the function only READS is a cell some OTHER function also writes -- the cell
   * exists outside this function, so a write there and a read here are the same storage.
   *
   * <p>This is the shape a closure's captured variable has. The frontend lowers a capture into a
   * field of a synthetic holder whose name is the same in the caller and in the closure: the holder
   * is declared as a local and never assigned, and the captured variable is its field. So the
   * capture is a shared cell by this test -- and so is any other language's equivalent, which is
   * why the test is stated in terms of the receiver's origin rather than in terms of any one
   * language's convention.
   *
   * @param ins the field access
   * @param fn the function the access is in
   * @return the cell key, or {@code null}
   */
  private static String sharedCellKey(TacInstruction ins, TacFunction fn) {
    if (ins == null || ins.fieldName == null || ins.fieldName.isEmpty()) {
      return null;
    }
    if (!(ins.lhs1 instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar recv)) {
      return null;
    }
    String name = recv.name();
    if (name == null || name.isEmpty() || "this".equals(name)) {
      return null;
    }
    // A temp is created by the function that uses it, so it is never a cell
    // another function writes.
    if (recv.isTemp()) {
      return null;
    }
    // A receiver the function WRITES is its own object, not a shared cell.
    if (writesLocal(fn, name)) {
      return null;
    }
    return name + "." + ins.fieldName;
  }

  /**
   * Whether a function writes to a named variable.
   *
   * <p>A write is an instruction whose DEST is the variable: a MOVE into it, a FIELDSTORE onto it,
   * or a call whose result lands in it.
   *
   * @param fn the function
   * @param name the variable's name
   * @return whether the function writes it
   */
  private static boolean writesLocal(TacFunction fn, String name) {
    if (fn == null || name == null) {
      return false;
    }
    for (TacInstruction ins : fn.instructions()) {
      if (ins.dest instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar d
          && name.equals(d.name())) {
        return true;
      }
    }
    return false;
  }

  /**
   * The label an operand carries in a function's label map, or {@code null}.
   *
   * @param op the operand
   * @param lab the function's label map
   * @return the label, or {@code null}
   */
  private static String labelOf(
      io.github.maijunsec.plumb.tac.ir.TacOperand op, HashMap<String, String> lab) {
    if (op == null || lab == null) {
      return null;
    }
    if (op instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar v) {
      return lab.get(v.name());
    }
    return null;
  }

  /**
   * The first non-null label among the instruction's OPERANDS, or {@code null} when none of them
   * carries taint. Used for both dest-inherits-operand and RETURN.
   *
   * <p><b>Why the operand slots, and not only {@code args}.</b> The TAC keeps a call's arguments in
   * {@link TacInstruction#args}, but every OTHER opcode names its operands in the fixed slots
   * {@link TacInstruction#lhs1} and {@link TacInstruction#lhs2}. A {@code MOVE} -- which is how an
   * assignment is expressed -- has its source in {@code lhs1} and an EMPTY argument list. A {@code
   * BINOP}, a {@code FIELDLOAD} and an {@code ARRAYLOAD} are the same.
   *
   * <p>So scanning only {@code args} sees the operands of a CALL and of nothing else. The
   * consequence is silent and severe: a local assignment never inherits a label, so a value that
   * arrives at a sink through a local variable is invisible to the origin pre-pass, and the finding
   * falls back to the honest-but-useless {@code param:<name>} label of the parameter it was passed
   * as. The taint had crossed the call boundary; the report just could not say so.
   *
   * <p>The order matters and follows the TAC's own reading order: the arguments first (a call's
   * arguments are its inputs), then the left-hand operand, then the right-hand one.
   */
  private static String labelOfAnyArg(TacInstruction ins, HashMap<String, String> lab) {
    if (ins == null || lab == null) return null;
    for (io.github.maijunsec.plumb.tac.ir.TacOperand op : ins.args) {
      if (op instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar v) {
        String l = lab.get(v.name());
        if (l != null) return l;
      }
    }
    if (ins.lhs1 instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar v1) {
      String l = lab.get(v1.name());
      if (l != null) return l;
    }
    if (ins.lhs2 instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar v2) {
      String l = lab.get(v2.name());
      if (l != null) return l;
    }
    return null;
  }

  /**
   * resolve a CALL's {@code calleeSig} (e.g. {@code "SourceLayer.readRequestParam/1"}) to the
   * function in the program whose declared signature is {@code "readRequestParam(String):String"}.
   * The two use different naming schemes, so we reduce both to {@code name/arity} and then
   * disambiguate.
   *
   * <p>When the {@code name/arity} key has more than one candidate (overloads, or the same method
   * name in different classes of a merged program) we prefer a candidate in the class named by the
   * call's qualifier, then a unique candidate. If neither is decisive we return {@code null}:
   * attributing a finding to an arbitrary overload would be worse than keeping the honest {@code
   * param:} label.
   *
   * <p>The class is looked for under every spelling the two ends can produce: the class as the call
   * site wrote it, the class by its simple name (the source lane cannot spell a package it never
   * sees), and the module-class spelling a Scala call site uses. A call that names no class at all
   * is a call to a method of the CALLER's own class, and the caller knows that class.
   */
  private static TacFunction resolveCallee(
      TacProgram program,
      java.util.Map<String, List<TacFunction>> byBare,
      java.util.Map<String, List<TacFunction>> byBareAndClass,
      java.util.Map<String, List<TacFunction>> byBareAndSimpleClass,
      String calleeSig,
      String callerEnclosingClass) {
    if (calleeSig == null || byBare == null) return null;
    TacFunction exact = program.function(calleeSig);
    if (exact != null) return exact;
    String bare = nameArityOfCall(calleeSig);
    List<TacFunction> cands = byBare.get(bare);
    if (cands == null || cands.isEmpty()) return null;
    if (cands.size() == 1) return cands.get(0);
    String qualifier = qualifierOf(calleeSig);
    if (qualifier != null && !qualifier.isEmpty()) {
      // The candidates of THIS class, looked up directly. The old code
      // scanned every candidate in the bare bucket for one whose enclosing
      // class matched -- and the bucket holds thousands of same-named
      // methods in a corpus like Juliet's.
      //
      // The owner is matched by SIMPLE NAME as well as by the spelling the
      // call site used. The two spellings differ across languages: a Java
      // declaration's enclosing class is the short name ("JavaSink"), while a
      // Kotlin call site names it fully qualified ("demo.JavaSink") -- the
      // same class, two spellings. Without the simple-name fallback the lookup
      // missed, the parameter origin was never transferred, and the caller's
      // taint stopped at the language boundary.
      List<TacFunction> inClass =
          byBareAndClass == null ? null : byBareAndClass.get(bare + " :: " + qualifier);
      if (inClass != null && !inClass.isEmpty()) {
        if (inClass.size() > 1) return null; // ambiguous within the same class
        return inClass.get(0);
      }
      // The class by its SIMPLE name.
      //
      // The two ends of a lookup spell one class two ways: a declaration names its class with
      // the package it lives in ("demo.ShapeScoped"), while a call site in the source lane can
      // only name it the way the source wrote it ("ShapeScoped"). The index holds both
      // spellings, so the lookup asks for both -- and it asks for the simple one even when the
      // qualifier carries no package at all, which is the shape the source lane produces.
      //
      // Without this the lookup fell through to the bare key, which every same-named method in
      // the program shares: the call resolved to another class's method, or to none at all, and
      // the parameter origin was never transferred.
      String simpleOwner = simpleClassName(qualifier);
      List<TacFunction> bySimple =
          byBareAndSimpleClass == null
              ? null
              : byBareAndSimpleClass.get(bare + " :: " + simpleOwner);
      if (bySimple != null && !bySimple.isEmpty()) {
        if (bySimple.size() > 1) return null; // ambiguous: two classes of that name
        return bySimple.get(0);
      }
      List<TacFunction> bySimpleAsWritten =
          byBareAndClass == null ? null : byBareAndClass.get(bare + " :: " + simpleOwner);
      if (bySimpleAsWritten != null && !bySimpleAsWritten.isEmpty()) {
        if (bySimpleAsWritten.size() > 1) return null; // ambiguous
        return bySimpleAsWritten.get(0);
      }
      int lastDot = qualifier.lastIndexOf('.');
      if (lastDot >= 0) {
        // The MODULE-CLASS spelling. A Scala call to a Java STATIC method names the
        // callee through the Java class's synthetic module class, whose name is the
        // class's name with a '$' appended: "demo.JavaSink$.run/1" for a method
        // declared in "JavaSink".
        //
        // Without this the lookup misses, the call resolves to no candidate, the
        // parameter origin is never transferred, and the caller's taint stops at the
        // language boundary -- while the scan still reports success.
        String withoutModuleSuffix = stripModuleClassSuffix(simpleOwner);
        if (!withoutModuleSuffix.equals(simpleOwner)) {
          List<TacFunction> byModule =
              byBareAndSimpleClass == null
                  ? null
                  : byBareAndSimpleClass.get(bare + " :: " + withoutModuleSuffix);
          if (byModule != null && !byModule.isEmpty()) {
            if (byModule.size() > 1) return null; // ambiguous
            return byModule.get(0);
          }
          List<TacFunction> byModuleAsWritten =
              byBareAndClass == null
                  ? null
                  : byBareAndClass.get(bare + " :: " + withoutModuleSuffix);
          if (byModuleAsWritten != null && !byModuleAsWritten.isEmpty()) {
            if (byModuleAsWritten.size() > 1) return null; // ambiguous
            return byModuleAsWritten.get(0);
          }
        }
        // The same, with the owner's QUALIFIED spelling. The index is keyed by the
        // declaring class AS THE IR SPELLS IT, and the IR spells it with the package
        // ("demo.JavaSink"), so the simple spelling above cannot match it.
        //
        // Without this the call resolves to no candidate, the parameter origin is never
        // transferred, and the caller's taint stops at the language boundary -- while the
        // scan still reports success.
        String qualifiedWithoutModule = stripModuleClassSuffix(qualifier);
        if (!qualifiedWithoutModule.equals(qualifier)) {
          List<TacFunction> byQualifiedModule =
              byBareAndClass == null
                  ? null
                  : byBareAndClass.get(bare + " :: " + qualifiedWithoutModule);
          if (byQualifiedModule != null && !byQualifiedModule.isEmpty()) {
            if (byQualifiedModule.size() > 1) return null; // ambiguous
            return byQualifiedModule.get(0);
          }
        }
      }
      return null;
    }
    // The call names NO class. An unqualified call is a call to a method of the CALLER's own
    // class -- that is what an unqualified call means -- and the caller knows that class.
    //
    // The lookup used to give up here, so in a corpus that declares the same method name in
    // many classes every unqualified call resolved to nothing: the parameter origin was never
    // transferred, and the reported source stayed the callee's own parameter.
    if (callerEnclosingClass != null && !callerEnclosingClass.isEmpty()) {
      List<TacFunction> inCaller =
          byBareAndClass == null ? null : byBareAndClass.get(bare + " :: " + callerEnclosingClass);
      if (inCaller != null && !inCaller.isEmpty()) {
        if (inCaller.size() > 1) return null; // ambiguous within the same class
        return inCaller.get(0);
      }
      String simpleCaller = simpleClassName(callerEnclosingClass);
      List<TacFunction> bySimpleCaller =
          byBareAndSimpleClass == null
              ? null
              : byBareAndSimpleClass.get(bare + " :: " + simpleCaller);
      if (bySimpleCaller != null && !bySimpleCaller.isEmpty()) {
        if (bySimpleCaller.size() > 1) return null; // ambiguous
        return bySimpleCaller.get(0);
      }
    }
    return null;
  }

  /**
   * A name with the Scala module-class suffix removed.
   *
   * <p>A Java class's static members live in a synthetic MODULE CLASS whose name is the class's
   * name with a {@code $} appended, and that is the name a Scala call site uses. The suffix is
   * removed only when MATCHING: {@code Service$} and {@code Service} are two different classes, and
   * merging them would merge two real, distinct methods.
   *
   * @param name the name
   * @return the name without a trailing {@code $}
   */
  private static String stripModuleClassSuffix(String name) {
    if (name == null || name.length() < 2) return name;
    if (!name.endsWith("$")) return name;
    return name.substring(0, name.length() - 1);
  }

  /**
   * A class name with its package removed.
   *
   * <p>The last DOT, not the last {@code $}: a nested class is {@code Outer$Inner}, and the
   * engine's own keys spell it that way.
   *
   * @param name the class name, qualified or not
   * @return the simple name, or null when there is no name to reduce
   */
  static String simpleClassName(String name) {
    if (name == null || name.isEmpty()) return null;
    int dot = name.lastIndexOf('.');
    String simple = dot < 0 ? name : name.substring(dot + 1);
    return simple.isEmpty() ? null : simple;
  }

  /**
   * A key that identifies a function UNIQUELY within a merged program.
   *
   * <p>The merged program itself uses {@code enclosingClass + " :: " + signature} for exactly this
   * reason (see {@code MergedProgram.mergedKey}): a corpus like Juliet's declares the same method
   * name in thousands of files, and the signature alone does not distinguish them.
   *
   * <p>Anything that maps per-function state has to use this key. Keying it by the signature alone
   * makes every same-named method share one entry, which is both wrong and non-terminating.
   */
  private static String mergedKeyOf(TacFunction fn) {
    if (fn == null) return "";
    // The merged key is the merged view's OWN key, so it is taken from there rather
    // than spelled out a third time in this file.
    return io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(fn);
  }

  /**
   * Test seam for {@link #mergedKeyOf(TacFunction)}.
   *
   * <p>The uniqueness of this key is what makes the parameter-origin fixpoint converge, so the test
   * has to be able to compute it the same way the engine does. A test that reimplemented the key
   * would measure a different set of keys than the engine uses.
   */
  static String mergedKeyForTest(TacFunction fn) {
    return mergedKeyOf(fn);
  }

  /** {@code "SourceLayer.readRequestParam/1"} -> {@code "readRequestParam/1"}. */
  static String nameArityOfCall(String calleeSig) {
    if (calleeSig == null) return "";
    String s = calleeSig;
    int sep = s.indexOf(" :: ");
    if (sep >= 0) s = s.substring(sep + 4);
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(s);
    if (parts == null || !parts.hasArity()) return s;
    // The owner is stripped only when the qualified name names one; a name that starts
    // with a dot is kept as the signature spells it.
    if (parts.owner().isEmpty()) return parts.qualified() + "/" + parts.arity();
    return parts.methodAndArity();
  }

  /**
   * The OWNER of a callee signature: {@code "SourceLayer.readRequestParam/1"} -> {@code
   * "SourceLayer"}.
   *
   * <p><b>This returns the owner, not the method name.</b> The two differ by one segment: for
   * {@code "demo.JavaSink.run/1"} the owner is {@code "demo.JavaSink"} and the method name is
   * {@code "run"}. Returning the method name made every owner-keyed lookup miss -- the key built
   * was {@code "run/1 :: run"} instead of {@code "run/1 :: demo.JavaSink"} -- so a cross-language
   * call never resolved to its callee, and the caller's taint stopped at the language boundary.
   */
  static String qualifierOf(String calleeSig) {
    if (calleeSig == null) return null;
    String s = calleeSig;
    int sep = s.indexOf(" :: ");
    if (sep >= 0) s = s.substring(sep + 4);
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(s);
    if (parts == null) return null;
    // Everything BEFORE the last dot is the owner; the last segment is the method.
    return parts.owner().isEmpty() ? null : parts.owner();
  }

  /**
   * Whether a call's first operand is an EMPTY receiver slot.
   *
   * <p><b>What an empty receiver slot is.</b> The IR's convention is that {@code args[0]} is always
   * the receiver slot: an instance call puts the receiver there, and a call that has no receiver
   * puts nothing there. "Nothing" is a null constant -- the IR's marker for a slot that holds no
   * value.
   *
   * <p><b>Why the engine has to look.</b> The number of operands alone cannot say whether the slot
   * is there: a call that passes one argument fewer than the callee declares looks the same whether
   * the slot is there or not. A null constant in the first operand says it IS there, so the
   * arguments that follow it bind the leading parameters -- and the parameters the call does not
   * bind are left unbound.
   *
   * @param args the call's operands
   * @return whether the first operand is an empty receiver slot
   */
  private static boolean hasEmptyReceiverSlot(
      List<io.github.maijunsec.plumb.tac.ir.TacOperand> args) {
    if (args == null || args.isEmpty()) {
      return false;
    }
    if (!(args.get(0) instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.Const constant)) {
      return false;
    }
    return constant.kind() == io.github.maijunsec.plumb.tac.ir.TacOperand.Const.Kind.NULL;
  }

  /**
   * {@code "readRequestParam(String):String"} -> {@code "readRequestParam/1"}. Arity is the number
   * of top-level commas in the parameter list, so a generic parameter containing a comma ({@code
   * Map<String,Integer>}) is counted as one parameter, not two.
   */
  static String nameArity(String fnSignature) {
    if (fnSignature == null) return "";
    String s = fnSignature;
    int sep = s.indexOf(" :: ");
    if (sep >= 0) s = s.substring(sep + 4);
    int paren = s.indexOf('(');
    if (paren < 0) return s;
    int close = matchingParen(s, paren);
    if (close < 0) return s;
    String name = s.substring(0, paren);
    int dot = name.lastIndexOf('.');
    if (dot > 0) name = name.substring(dot + 1);
    String params = s.substring(paren + 1, close);
    int arity = 0;
    int depth = 0;
    boolean any = false;
    for (int i = 0; i < params.length(); i++) {
      char c = params.charAt(i);
      if (c == '<' || c == '(') depth++;
      else if (c == '>' || c == ')') depth--;
      else if (c == ',' && depth == 0) arity++;
      if (!Character.isWhitespace(c)) any = true;
    }
    int n = any ? arity + 1 : 0;
    return name + "/" + n;
  }

  /** index of the ')' matching the '(' at {@code open}, or -1. */
  private static int matchingParen(String s, int open) {
    int depth = 0;
    for (int i = open; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '(') depth++;
      else if (c == ')') {
        depth--;
        if (depth == 0) return i;
      }
    }
    return -1;
  }

  private static String key(TacFunction fn, int paramIndex) {
    return fn.signature() + "#" + paramIndex;
  }

  /**
   * the entry-boundary placeholder for a parameter — the label every function starts with before
   * any caller has contributed a real origin. Used to tell "nothing propagated yet" apart from "a
   * real origin was already established", so a propagated origin can overwrite the placeholder
   * without being mistaken for a conflicting second source.
   */
  private static String placeholderFor(TacFunction fn, int paramIndex) {
    if (fn == null || paramIndex < 0 || paramIndex >= fn.params().size()) return null;
    return "param:" + fn.params().get(paramIndex).name();
  }

  public FindingReporter runParallel(TacProgram program, int threads) {
    Objects.requireNonNull(program, "program");
    // The configuration decides whether the analysis may run on several threads at all -- see
    // effectiveAnalysisWorkers(int). A caller that asks for four workers and gets one is not a
    // failure: the configuration asked for a result that does not depend on the schedule.
    int workers = effectiveAnalysisWorkers(threads);
    if (workers <= 0) {
      return this.runSequential(program);
    }
    long t0 = System.currentTimeMillis();
    int droppedTraceEdgesBefore = droppedTraceEdgesSoFar();
    FindingReporter reporter = new FindingReporter();
    CallGraphStrategy strategy =
        CallGraphStrategyFactory.create(
            (String) this.callGraphStrategyName,
            (TacProgram) program,
            (Path) this.callGraphCachePath);
    LOG.info(
        "Building call graph via {} (parallel mode, {} workers)...",
        (Object) strategy.name(),
        (Object) workers);
    CallGraph cg = strategy.build();
    this.budget = new AnalysisBudget(this.config.tuning());
    this.orderCache = new FunctionOrderCache();
    AnalysisContext ctx =
        new AnalysisContext(program, cg, this.config, reporter, null, null, this.budget);
    ctx.setStaticFieldResolver(this.staticFieldResolver);
    reporter.setContext(ctx);
    reporter.setModuleScope(moduleScope());
    DfaEngine.registerSourcePaths(ctx, program, this.functionSourcePaths);
    int analysed = this.runWorklist(ctx, program, cg, workers);
    long ms = System.currentTimeMillis() - t0;
    LOG.info(
        "DfaEngine run (parallel x{}): {} functions analysed, {} summarised, {} findings, {} ms",
        new Object[] {workers, analysed, ctx.summaryCache().size(), reporter.size(), ms});
    logBudgetReport(ctx);
    logDroppedTraceEdges(droppedTraceEdgesBefore);
    return reporter;
  }

  public FindingReporter runSequential(TacProgram program) {
    long t0 = System.currentTimeMillis();
    int droppedTraceEdgesBefore = droppedTraceEdgesSoFar();
    FindingReporter reporter = new FindingReporter();
    CallGraphStrategy strategy =
        CallGraphStrategyFactory.create(
            (String) this.callGraphStrategyName,
            (TacProgram) program,
            (Path) this.callGraphCachePath);
    LOG.info("Building call graph via {}...", (Object) strategy.name());
    CallGraph cg = strategy.build();
    this.budget = new AnalysisBudget(this.config.tuning());
    this.orderCache = new FunctionOrderCache();
    AnalysisContext ctx =
        new AnalysisContext(program, cg, this.config, reporter, null, null, this.budget);
    ctx.setStaticFieldResolver(this.staticFieldResolver);
    reporter.setContext(ctx);
    reporter.setModuleScope(moduleScope());
    DfaEngine.registerSourcePaths(ctx, program, this.functionSourcePaths);
    for (DfaChecker c : this.checkers) {
      try {
        c.initEngine(ctx);
      } catch (RuntimeException ex) {
        LOG.warn("Checker {} initEngine failed: {}", (Object) c.name(), (Object) ex.toString());
      }
    }
    ctx.guardStore().setBridge(boundedSolverBridge(ctx));
    this.warmUpMethodSummaries(ctx, program);
    this.computeParamOrigins(ctx, program, cg);
    this.computeCallBoundaryConstants(ctx, program);
    this.solvePointsTo(ctx, program);
    int fnCount = 0;
    int summaryCount = 0;
    Set analysedOrigins = this.config.tuning().analysedOrigins();
    for (TacFunction fn : DfaEngine.orderedFunctions(program, cg)) {
      ++fnCount;
      if (!analysedOrigins.contains(fn.origin())) continue;
      ctx.beginFunction();
      // A function that ran out of memory is not summarised: the summary would
      // carry the observations of a walk that did not finish, and a caller that
      // read it would take the callee for clean.
      if (this.analyseOneFunction(ctx, fn)) {
        FunctionSummary merged = this.summariseOneFunction(ctx, fn);
        if (!merged.isTrivial() || merged.hasBody()) {
          publishSummary(ctx, fn, fn.signature(), merged);
          ++summaryCount;
        }
        this.r716putQualifiedAliasSummary(ctx, fn, merged);
      }
    }
    for (DfaChecker c : this.checkers) {
      try {
        c.finish(ctx);
      } catch (RuntimeException ex) {
        LOG.warn("Checker {} finish failed: {}", (Object) c.name(), (Object) ex.toString());
      }
    }
    long ms = System.currentTimeMillis() - t0;
    LOG.info(
        "DfaEngine run: {} functions analysed (of {}), {} summarised, {} findings, {} ms",
        new Object[] {fnCount, program.functions().size(), summaryCount, reporter.size(), ms});
    logBudgetReport(ctx);
    logDroppedTraceEdges(droppedTraceEdgesBefore);
    return reporter;
  }

  /*
   * WARNING - Removed try catching itself - possible behaviour change.
   */
  private int runWorklist(AnalysisContext ctx, TacProgram program, CallGraph cg, int threads) {
    FunctionNode node;
    for (DfaChecker c : this.checkers) {
      try {
        c.initEngine(ctx);
      } catch (RuntimeException ex) {
        LOG.warn("Checker {} initEngine failed: {}", (Object) c.name(), (Object) ex.toString());
      }
    }
    for (DfaChecker c : this.checkers) {
      if (!(c instanceof TaintedCheckerBase)) continue;
      TaintedCheckerBase tcb = (TaintedCheckerBase) c;
      if (tcb.solverBridge() == null) continue;
      ctx.guardStore().setBridge(boundedSolverBridge(ctx));
      break;
    }
    this.warmUpMethodSummaries(ctx, program);
    this.computeParamOrigins(ctx, program, cg);
    this.computeCallBoundaryConstants(ctx, program);
    this.solvePointsTo(ctx, program);
    Set analysedOrigins = this.config.tuning().analysedOrigins();
    ConcurrentHashMap<String, AtomicInteger> deps = new ConcurrentHashMap<String, AtomicInteger>();
    for (TacFunction fn : program.functions()) {
      if (!analysedOrigins.contains(fn.origin())) continue;
      int calleeCount = 0;
      node = new FunctionNode(fn.signature());
      for (CallSite cs : cg.callsFrom(node)) {
        if (cs.callee().signature().equals(fn.signature())) continue;
        if (program.function(cs.callee().signature()) == null) continue;
        ++calleeCount;
      }
      deps.put(fn.signature(), new AtomicInteger(calleeCount));
    }
    HashMap<String, List> callersOf = new HashMap<String, List>();
    for (TacFunction fn : program.functions()) {
      node = new FunctionNode(fn.signature());
      for (CallSite cs : cg.callsFrom(node)) {
        String calleeSig = cs.callee().signature();
        if (calleeSig.equals(fn.signature()) || program.function(calleeSig) == null) continue;
        callersOf.computeIfAbsent(calleeSig, k -> new ArrayList()).add(fn.signature());
      }
    }
    ConcurrentLinkedQueue<String> readyQ = new ConcurrentLinkedQueue<String>();
    for (Map.Entry e : deps.entrySet()) {
      if (((AtomicInteger) e.getValue()).get() != 0) continue;
      readyQ.add((String) e.getKey());
    }
    AtomicInteger processed = new AtomicInteger(0);
    // See the same counter in runWorklistGlobal: the number of functions
    // actually analysed, not the number of work items the scheduler took.
    AtomicInteger analysed = new AtomicInteger(0);
    int total = deps.size();
    ExecutorService exec =
        Executors.newFixedThreadPool(threads, DfaEngine.namedThreadFactory("plumb-dfa-worker"));
    Phaser phaser = new Phaser(1);
    // Per-worker checkers: a checker carries per-function state, so each worker thread
    // needs its own instances. See DfaEngine#checkersForWorker.
    ThreadLocal<List<DfaChecker>> workerCheckers =
        ThreadLocal.withInitial(
            () -> {
              List<DfaChecker> cs = checkersForWorker();
              for (DfaChecker c : cs) {
                try {
                  c.initEngine(ctx);
                } catch (RuntimeException ex) {
                  LOG.warn("Checker {} initEngine failed: {}", c.name(), ex.toString());
                }
              }
              return cs;
            });
    try {
      while (true) {
        String polled;
        if ((polled = (String) readyQ.poll()) != null) {
          String sig = polled;
          phaser.register();
          exec.submit(
              () -> {
                try {
                  List cs;
                  TacFunction fn = program.function(sig);
                  if (fn != null && analysedOrigins.contains(fn.origin())) {
                    analysed.incrementAndGet();
                    List<DfaChecker> mine = workerCheckers.get();
                    ctx.beginFunction();
                    // A function that ran out of memory is not summarised: the
                    // summary would carry the observations of a walk that did not
                    // finish, and a caller that read it would take the callee for
                    // clean.
                    if (this.analyseOneFunction(ctx, fn, mine)) {
                      FunctionSummary merged = this.summariseOneFunction(ctx, fn, mine);
                      if (!merged.isTrivial() || merged.hasBody()) {
                        publishSummary(ctx, fn, sig, merged);
                      }
                      this.r716putQualifiedAliasSummary(ctx, fn, merged);
                    }
                  }
                  List<String> callerSigs = callersOf.get(sig);
                  if (callerSigs != null) {
                    for (String callerSig : callerSigs) {
                      AtomicInteger c = (AtomicInteger) deps.get(callerSig);
                      if (c == null || c.decrementAndGet() != 0) continue;
                      readyQ.add(callerSig);
                    }
                  }
                } catch (OutOfMemoryError oom) {
                  // A worker thread must not die on an out-of-memory: the worklist
                  // waits for every registered party, so a dead worker stalls the
                  // scan. The function is abandoned and the scan continues.
                  LOG.warn(
                      "out of memory while analysing {}; the function was abandoned", (Object) sig);
                  System.gc();
                } catch (RuntimeException ex) {
                  LOG.warn(
                      "Parallel analysis of {} failed: {}", (Object) sig, (Object) ex.toString());
                } finally {
                  processed.incrementAndGet();
                  phaser.arriveAndDeregister();
                }
              });
          continue;
        }
        if (phaser.getRegisteredParties() == 1) {
          break;
        }
        phaser.arriveAndAwaitAdvance();
      }
    } finally {
      exec.shutdown();
      try {
        if (!exec.awaitTermination(60L, TimeUnit.SECONDS)) {
          exec.shutdownNow();
        }
      } catch (InterruptedException ie) {
        exec.shutdownNow();
        Thread.currentThread().interrupt();
      }
    }
    for (DfaChecker c : this.checkers) {
      try {
        c.finish(ctx);
      } catch (RuntimeException ex) {
        LOG.warn("Checker {} finish failed: {}", (Object) c.name(), (Object) ex.toString());
      }
    }
    LOG.info(
        "DfaEngine parallel worklist: {} of {} functions processed",
        (Object) processed.get(),
        (Object) total);
    return analysed.get();
  }

  private void rerunOneFn(TacFunction fn2, AnalysisContext ctx) {
    ctx.beginFunction();
    // A function that ran out of memory is not summarised: the summary would
    // carry the observations of a walk that did not finish, and a caller that
    // read it would take the callee for clean.
    if (this.analyseOneFunction(ctx, fn2)) {
      FunctionSummary merged = this.summariseOneFunction(ctx, fn2);
      if (!merged.isTrivial() || merged.hasBody()) {
        publishSummary(ctx, fn2, fn2.signature(), merged);
      }
      this.r716putQualifiedAliasSummary(ctx, fn2, merged);
    }
  }

  /*
   * WARNING - Removed try catching itself - possible behaviour change.
   */
  private boolean analyseOneFunction(AnalysisContext ctx, TacFunction fn) {
    return analyseOneFunction(ctx, fn, this.checkers);
  }

  /**
   * Analyse one function with an explicit checker list.
   *
   * <p>The list is a parameter because the parallel worklist gives every worker its OWN checkers: a
   * checker holds per-function state, and sharing one instance between workers would have one
   * worker's {@code initFunction} clear another worker's facts mid-walk.
   */
  /**
   * Whether any checker in this run will consult the solver for a path condition.
   *
   * <p>The engine's own {@code path_sensitivity} setting decides it. {@code "none"} switches the
   * verification off, and the engine then skips collecting the guards it would feed -- the
   * collection is real work per instruction, and a run that will not use the facts should not pay
   * for them.
   */
  private boolean pathVerificationEnabled(AnalysisContext ctx) {
    try {
      if (this.config == null || this.config.tuning() == null) return false;
      String mode =
          io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase.normalisePathSensitivity(
              this.config.tuning().pathSensitivity());
      return !"none".equals(mode);
    } catch (RuntimeException e) {
      // A configuration problem must not take the analysis down. The conservative answer is
      // to collect the guards: collecting them costs time, and not collecting them would
      // silently disable a filter.
      return true;
    }
  }

  /**
   * Walk the function in <b>linear instruction order</b>, collecting the guard facts that hold at
   * each instruction.
   *
   * <p><b>Why the linear order and not the CFG traversal order.</b> The guard tracker's push/pop
   * discipline is written against the translator's <b>linear layout</b>: {@code translateIf} emits
   * "BRANCH -&gt; then block -&gt; JUMP -&gt; else block", the guard is pushed at the BRANCH and
   * popped at the JUMP that ends the then block. The CFG's RPO order puts the <b>else block before
   * the then block</b> (a post-order visits the false successor first, and reversing it keeps the
   * false branch up front), which scrambles that linear discipline:
   *
   * <ul>
   *   <li>the else block carries the "true edge" guard that belongs to the then block alone;
   *   <li>when the then block ends in {@code return}, its trailing JUMP is <b>unreachable</b> in
   *       the CFG (the block's terminator is the RETURN, which has no successor), so RPO can only
   *       put it last in the whole function =&gt; the pop happens late =&gt; the guard leaks onto
   *       every instruction after it.
   * </ul>
   *
   * <p>The leak runs in the <b>unsafe</b> direction: it hides real findings. After a branch block
   * that ends in a return, the code inherits a guard it must not inherit:
   *
   * <pre>
   *   if (n &gt; 5 &amp;&amp; n &lt; 3) { return; }
   *   sink(n);                      // silenced by mistake
   * </pre>
   *
   * <p>It is also why B0.2b ("the callee publishes the conditions under which the return value
   * really leaves") computed the wrong thing: the second {@code return} releases unconditionally
   * yet carries the previous branch's contradictory guard, so the caller believed the taint could
   * not get out and silenced it.
   *
   * <p>The linear order is also the semantics {@code PathScopedGuardTest} pins: "a guard is popped
   * when its own block ends, and the code after the block is not affected by it". The engine
   * previously fed the CFG order, which let one instrument tell two different stories.
   *
   * <p>Note that {@code recordPosition} is still called per instruction, so the table of "what
   * holds at instruction N" is still queried <b>by instruction index</b>, independently of the
   * traversal order -- the side that looks it up (the checker) walks the CFG order, and the two do
   * not conflict.
   */
  private io.github.maijunsec.plumb.dfa.taint.GuardTracker collectFunctionGuards(TacFunction fn) {
    io.github.maijunsec.plumb.dfa.taint.GuardTracker tracker =
        new io.github.maijunsec.plumb.dfa.taint.GuardTracker();
    try {
      int count = fn.instructionCount();
      for (int idx = 0; idx < count; idx++) {
        TacInstruction ins = fn.instructionAt(idx);
        if (ins == null) continue;
        // Record the guards IN FORCE at this instruction BEFORE tracking it. The snapshot
        // describes the state the instruction is reached in, so a sink at this position can
        // ask "what was true here?" rather than "what was true somewhere in this function".
        tracker.recordPosition(idx);
        tracker.track(ins);
      }
    } catch (RuntimeException e) {
      // A tracker failure costs the path condition, not the analysis: the checkers still run
      // and simply find no guards to consult.
      LOG.warn("Guard collection failed on {}: {}", fn.signature(), e.toString());
    }
    return tracker;
  }

  /**
   * Analyse one function with the given checkers.
   *
   * <p>The checkers share the analysis order, the block map, the control-flow graph and the guard
   * facts -- each of those is a property of the FUNCTION, so it is computed once and handed to
   * every checker.
   *
   * <p><b>What an out-of-memory does to the FUNCTION.</b> It gives the whole function up, not just
   * the checker that hit the limit. The next checker walks the same instructions and allocates the
   * same way, so it runs out of memory the same way -- and the heap is already nearly full when it
   * starts, so the retry is what actually kills the scan. See {@link #abandonAfterOutOfMemory}.
   *
   * @param ctx the analysis context
   * @param fn the function under analysis
   * @param checkers the checkers to run
   * @return true when the function was analysed, false when it was abandoned
   */
  private boolean analyseOneFunction(
      AnalysisContext ctx, TacFunction fn, List<DfaChecker> checkers) {
    ctx.setCurrentFunction(fn);
    // Start the per-function clock. The budget's time checks compare against this, so a
    // per-function timeout means "this function took too long" rather than "the whole run
    // took too long".
    ctx.startFunctionTimer();
    try {
      // The analysis order is computed once per function and shared by every checker.
      // analysisOrder() walks the CFG, detects back edges, computes natural loops and
      // reorders successors -- it is not cheap, and it used to be recomputed for every
      // checker on every function. With 78 registered checkers that was 78 identical
      // CFG walks per function. It is cached per function below and reused.
      List<Integer> order = orderCacheFor(ctx).analysisOrder(fn);
      // The block each instruction belongs to. The engine walks the function block by block, so it
      // knows where the boundaries are -- and a checker that wanted them would have to build the
      // same graph again. The map comes from the cached CFG, so it is one projection of one graph.
      int[] blockOfIndex = orderCacheFor(ctx).blockOfIndex(fn);
      // The control-flow graph itself. The engine already has it (the block map above is a
      // projection of it), and a checker that reasons about joins needs the edges -- so the
      // graph is published rather than rebuilt per checker.
      ctx.setCurrentFunctionCfg(orderCacheFor(ctx).cfg(fn));
      // The guard facts are a property of the FUNCTION, so they are collected once here and
      // shared by every checker, rather than each checker deriving its own. Two checkers
      // deriving their own is how they end up disagreeing about whether a value was guarded.
      //
      // The walk is skipped when no checker will consult the solver: the tracker does real work
      // per instruction, and a run with path verification off should not pay for it.
      ctx.setFunctionGuards(pathVerificationEnabled(ctx) ? collectFunctionGuards(fn) : null);
      for (DfaChecker c : checkers) {
        if (!DfaEngine.isEnabled(c.config(ctx))) continue;
        // Language gate. A checker that declares it does not handle this function's language is
        // skipped entirely -- this is a skip, not a finding.
        if (!supportsChecker(c, fn)) continue;
        try {
          c.initFunction(ctx, fn);
          // The block the walk is currently in. The engine visits the function block by block,
          // so the block changes between instructions and never inside one -- and a checker that
          // tracks a path-sensitive fact needs to be told where the path-sensitive region ends.
          int currentBlock = -1;
          for (int idx : order) {
            // Budget check. Once the per-function time budget is spent, stop walking this
            // function's instructions. The exhaustion is recorded by the budget, so the
            // user can see that the function was only partly analysed.
            if (!ctx.withinTimeBudget()) {
              LOG.warn(
                  "Per-function time budget spent; stopped analysing {} at instruction {}",
                  new Object[] {fn.signature(), Integer.valueOf(idx)});
              break;
            }
            TacInstruction ins = fn.instructionAt(idx);
            // The instruction's position is what makes a PATH-scoped path condition
            // possible: the guards in force at a sink are the ones established by the
            // branches that lead to it. The checkers read this to ask "what was true
            // here?" rather than "what was true somewhere in this function".
            ctx.setCurrentInstructionIndex(idx);
            // The block boundary. The instruction index alone cannot say where one block ends
            // and the next begins: two consecutive blocks can hold consecutive indices, so the
            // jump in the index says nothing. The block id does.
            int blockId = idx < blockOfIndex.length ? blockOfIndex[idx] : -1;
            if (blockId >= 0 && blockId != currentBlock) {
              currentBlock = blockId;
              c.enterBlock(ctx, fn, blockId);
            }
            if (ins.kind == TacInstruction.Kind.CALL) {
              try {
                recordModuleCrossing(ctx, fn, ins);
                SummaryApplier.apply(ins, ctx, ins.args);
                ctx.sideEffectConsumer().recordCall(ins, ctx);
              } catch (RuntimeException re) {
                LOG.warn(
                    "SummaryApplier failed on {}: {}",
                    (Object) ins.calleeSig,
                    (Object) re.toString());
              }
            }
            c.checkInstruction(ins, fn, ctx);
          }
          c.finishFunction(ctx, fn);
        } catch (OutOfMemoryError oom) {
          // The FUNCTION is given up, not just this checker: the next one walks the
          // same instructions and allocates the same way.
          abandonAfterOutOfMemory(ctx, fn, "analysing");
          return false;
        } catch (RuntimeException ex) {
          LOG.warn(
              "Checker {} failed on {}: {}",
              new Object[] {c.name(), fn.signature(), ex.toString()});
        }
      }
    } catch (OutOfMemoryError oom) {
      // The same limit, reached before the checkers started -- in the analysis order,
      // the block map, the control-flow graph or the guard collection. Those are
      // computed once per function and shared, so an out-of-memory there is the
      // function's own, not one checker's.
      abandonAfterOutOfMemory(ctx, fn, "analysing");
      return false;
    } finally {
      ctx.setCurrentFunction(null);
      ctx.setCurrentFunctionCfg(null);
    }
    return true;
  }

  /**
   * Give up on a function that ran out of memory, and reclaim what it left behind.
   *
   * <p>Two things have to happen here, and both of them matter.
   *
   * <p>The FUNCTION is given up, not just the checker that hit the limit. The next checker walks
   * the same instructions and allocates the same way, so it runs out of memory the same way -- and
   * the heap is already nearly full when it starts, so the retry is what actually kills the scan. A
   * scan that dies produces no report at all, which is worse than a report that says "this function
   * was not analysed".
   *
   * <p>The garbage the failed analysis left behind is reclaimed. Without that, the heap stays
   * nearly full and the NEXT function fails the same way: the symptom moves one function along and
   * the scan dies there instead.
   *
   * <p>The findings the checkers made before the limit was reached are NOT withdrawn: they are
   * real, and the report says which function was not analysed.
   *
   * @param ctx the analysis context
   * @param fn the function that ran out of memory
   * @param phase what was being done: {@code analysing} or {@code summarising}
   */
  private void abandonAfterOutOfMemory(AnalysisContext ctx, TacFunction fn, String phase) {
    // The stack trace is NOT logged: printing it allocates, and the allocation is
    // what failed. The message is enough to say which function ran out.
    LOG.warn(
        "out of memory while {} {}; the function was abandoned",
        new Object[] {phase, fn.signature()});
    if (budget != null) {
      budget.record(
          AnalysisBudget.Dimension.WORKLIST_SIZE,
          Integer.MAX_VALUE,
          fn.signature() + " (out of memory)");
    }
    // The failed analysis's state is garbage now. Reclaiming it is what lets the scan
    // continue instead of dying on the next function.
    System.gc();
  }

  /**
   * Record a call that leaves the selected module.
   *
   * <p>The point of a single-module analysis is that the call graph stays WHOLE across the module
   * boundary, so the taint still reaches the sinks inside the module. The cost of that is that some
   * of the flow comes from outside, and a reader of the report has to be able to see that.
   *
   * <p>So the crossing is recorded, not prevented. It is the diagnostic that says "this module was
   * reached from outside", which is exactly the case the user called a normal leak.
   */
  private void recordModuleCrossing(AnalysisContext ctx, TacFunction fn, TacInstruction ins) {
    ModuleScope scope = moduleScope();
    if (!scope.isLimited()) return;
    String callerModule = fn.module();
    if (callerModule == null || !scope.contains(callerModule)) return;
    scope.observeModule(callerModule);
    String calleeSig = ins.calleeSig;
    if (calleeSig == null || calleeSig.isEmpty()) return;
    // The callee's module is resolved from the call graph's view: the function it points at,
    // when there is one. A callee that resolves to nothing is recorded as unresolved, which
    // is a different kind of gap.
    TacFunction callee = ctx.program() == null ? null : ctx.program().function(calleeSig);
    String calleeModule = callee == null ? null : callee.module();
    if (calleeModule == null) {
      scope.recordCrossing(fn.signature(), calleeSig, false);
    } else if (!scope.contains(calleeModule)) {
      scope.observeModule(calleeModule);
      scope.recordCrossing(fn.signature(), calleeSig, true);
    }
  }

  /**
   * Whether a checker applies to a function.
   *
   * <p>Consults {@link DfaChecker#supports(TacFunction)}. A checker that throws while answering is
   * treated as "not supported" -- a broken gate must not take down the whole analysis, and the safe
   * answer is to skip that one checker for that one function.
   */
  private static boolean supportsChecker(DfaChecker c, TacFunction fn) {
    try {
      return c.supports(fn);
    } catch (RuntimeException ex) {
      LOG.warn(
          "Checker {} failed its supports() check for {}: {}",
          new Object[] {c.name(), fn.signature(), ex.toString()});
      return false;
    }
  }

  private static void registerSourcePaths(
      AnalysisContext ctx, TacProgram program, Map<String, Path> functionSourcePaths) {
    Path singlePath;
    if (functionSourcePaths != null && !functionSourcePaths.isEmpty()) {
      for (Map.Entry<String, Path> e : functionSourcePaths.entrySet()) {
        ctx.registerSourcePath(e.getKey(), e.getValue());
      }
    }
    if ((singlePath = program.sourcePath()) != null) {
      for (TacFunction fn : program.functions()) {
        String enc = fn.enclosingClass();
        if (enc != null && !enc.isEmpty()) {
          ctx.registerSourcePath(enc, singlePath);
        }
        // A TOP-LEVEL function has no enclosing class -- a Kotlin or Scala
        // file-level function, or a Java file's package-private helper
        // declared outside any class. Registering only by enclosing class
        // leaves those functions with no path, and a finding in one is
        // reported as file="unknown". The signature is the identity that is
        // ALWAYS present, so it is registered as well.
        String sig = fn.signature();
        if (sig != null && !sig.isEmpty()) {
          ctx.registerSourcePath(sig, singlePath);
        }
        // The SCOPE that declares a top-level function: the file that holds
        // it. A signature two files share names no file, so the scope is what
        // resolves the file of a top-level function.
        String scope = fn.declaringScope();
        if (scope != null && !scope.isEmpty()) {
          ctx.registerSourcePath(scope, singlePath);
        }
      }
      return;
    }
    if (functionSourcePaths == null || functionSourcePaths.isEmpty()) {
      LOG.warn(
          "TacProgram.sourcePath() is null and no functionSourcePaths map was set; new DFA checker"
              + " findings will report filePath='unknown'");
    }
  }

  private FunctionSummary summariseOneFunction(AnalysisContext ctx, TacFunction fn) {
    return summariseOneFunction(ctx, fn, this.checkers);
  }

  /**
   * Summarise one function with an explicit checker list. The parallel worklist passes the worker's
   * own checkers, for the same reason {@link #analyseOneFunction(AnalysisContext,
   * io.github.maijunsec.plumb.tac.ir.TacFunction, List)} takes them: the summary is built from the
   * checker's per-function state, which belongs to one worker.
   */
  private FunctionSummary summariseOneFunction(
      AnalysisContext ctx, TacFunction fn, List<DfaChecker> checkers) {
    ctx.setCurrentFunction(fn);
    try {
      return summariseOneFunctionBody(ctx, fn, checkers);
    } catch (OutOfMemoryError oom) {
      // The summary is built from the checkers' state, and building it allocates.
      // An out-of-memory here must not take the scan down either: the function is
      // abandoned, so no summary is published and a caller that needs one finds
      // none -- which is the conservative answer, not a clean callee.
      abandonAfterOutOfMemory(ctx, fn, "summarising");
      return FunctionSummary.empty();
    }
  }

  /**
   * The body of {@link #summariseOneFunction(AnalysisContext, TacFunction, List)}.
   *
   * @param ctx the analysis context
   * @param fn the function to summarise
   * @param checkers the checkers whose state the summary is built from
   * @return the merged summary
   */
  private FunctionSummary summariseOneFunctionBody(
      AnalysisContext ctx, TacFunction fn, List<DfaChecker> checkers) {
    FunctionSummary merged = FunctionSummary.empty();
    for (DfaChecker c : checkers) {
      FunctionSummary s;
      if (!DfaEngine.isEnabled(c.config(ctx))) continue;
      // Same language gate as the analysis pass: a checker that does not handle this function's
      // language must not contribute a summary for it either, or the summary would carry
      // observations the checker never actually made.
      if (!supportsChecker(c, fn)) continue;
      try {
        s = c.summarizeFunction(ctx, fn);
      } catch (RuntimeException ex) {
        LOG.warn(
            "Checker {} summarizeFunction failed on {}: {}",
            new Object[] {c.name(), fn.signature(), ex.toString()});
        s = FunctionSummary.empty();
      }
      if (s == null) {
        s = FunctionSummary.empty();
      }
      merged = merged.merge(s);
    }
    // The points-to fact about the return value, attached to the summary.
    //
    // The points-to solver knows which objects a method may return, but that
    // knowledge stayed in the solver: nothing carried it into the summary, and
    // nothing read it back. The operation existed as a RECORD with no producer
    // and no consumer -- a declared capability that changed nothing.
    //
    // Attaching it here makes the return value's object identity travel with the
    // summary, so a caller can refine its own points-to set for the value it
    // received. That is what makes two instances of one class separable: the
    // caller's dest inherits the CALLEE's alloc sites rather than merging with
    // every other allocation of that type.
    merged = attachReturnPointsTo(ctx, fn, merged);
    return merged;
  }

  /**
   * Attach the function's return-value points-to set to its summary.
   *
   * <p>The set is the union over the method's contexts, which is a sound over-approximation: a
   * caller does not know which context it will run in, so it must be able to receive any of the
   * objects the method may return.
   *
   * <p>No operation is attached when the set is empty, so a method that returns nothing tracked
   * leaves its summary exactly as it was.
   *
   * @param ctx the analysis context
   * @param fn the function being summarised
   * @param summary the summary so far
   * @return the summary with the points-to operation attached
   */
  private static FunctionSummary attachReturnPointsTo(
      AnalysisContext ctx, TacFunction fn, FunctionSummary summary) {
    if (ctx == null || fn == null) return summary;
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver = ctx.pointsToSolver();
    if (solver == null) return summary;
    java.util.Set<io.github.maijunsec.plumb.dfa.points.AbstractObject.Obj> objects;
    try {
      objects =
          solver.returnObjectsOf(
              io.github.maijunsec.plumb.dfa.points.PointsToSolver.identityOf(fn));
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return summary;
    }
    if (objects == null || objects.isEmpty()) return summary;
    java.util.Set<String> labels = new java.util.LinkedHashSet<>();
    for (io.github.maijunsec.plumb.dfa.points.AbstractObject.Obj o : objects) {
      if (o != null) {
        try {
          labels.add(o.label());
        } catch (RuntimeException e) {
          // A malformed object label is skipped; the rest of the set still applies.
        }
      }
    }
    if (labels.isEmpty()) return summary;
    FunctionSummary.Builder b = new FunctionSummary.Builder(summary.signature());
    b.recordReturnOp(new io.github.maijunsec.plumb.dfa.summary.Operation.PointsToPropagate(labels));
    // The builder starts empty, so the ORIGINAL summary's observations have to be
    // carried over explicitly. Returning a summary that dropped them would erase
    // every taint fact the function published.
    FunctionSummary carried = summary.merge(b.build());
    return carried;
  }

  private void buildAndStoreMethodSummary(AnalysisContext ctx, TacFunction fn) {
    try {
      FunctionSignature sig = DfaEngine.parseFnSignature(fn);
      ctx.methodSummaryCache().put(sig, fn);
    } catch (RuntimeException ex) {
      LOG.warn(
          "MethodSummaryBuilder failed on {}: {}", (Object) fn.signature(), (Object) ex.toString());
    }
  }

  /**
   * The key a function's summary is stored under.
   *
   * <p>The key names the class that DECLARES the function. That class is what tells two same-named
   * methods of different classes apart; a key without it addresses every one of them at once, so
   * the summary that comes back may belong to a different method than the one that was called.
   *
   * <p>The class comes from the signature when the signature carries one — the bytecode lane writes
   * the canonical form {@code pkg.Class#method(args):ret} — and from the IR's enclosing class
   * otherwise. The source lane writes the signature as {@code method(args):ret}, which names no
   * class at all, and carries the declaring class beside it.
   *
   * <p>The package is dropped and the class is reduced to its simple name, because the call site
   * names the class the same way: it knows the receiver's type, not the package the receiver came
   * from. Two classes of the same simple name in different packages therefore share a key.
   *
   * @param fn the function to build the key for
   * @return the key
   */
  public static FunctionSignature parseFnSignature(TacFunction fn) {
    String s = fn.signature();
    String name = fn.name();
    String method = name == null ? SummaryApplier.NO_CLASS : name;
    String cls = null;
    FunctionSignature parsed = null;
    try {
      parsed = FunctionSignature.parse(s);
    } catch (RuntimeException runtimeException) {
      // empty catch block
    }
    if (parsed != null) {
      cls = SummaryApplier.simpleClassName(parsed.className());
      method = parsed.method();
    }
    if (cls == null) {
      cls = SummaryApplier.simpleClassName(fn.enclosingClass());
    }
    return new FunctionSignature(
        "", cls == null ? SummaryApplier.NO_CLASS : cls, method, List.of(), "?");
  }

  public static List<Integer> bbRpoOrder(TacFunction fn) {
    Object succs;
    Objects.requireNonNull(fn, "fn");
    TacCfg cfg = TacCfgBuilder.build((TacFunction) fn);
    if (cfg.blocks().isEmpty()) {
      return List.of();
    }
    ArrayList<Integer> postOrder = new ArrayList<Integer>();
    HashSet<Integer> visited = new HashSet<Integer>();
    ArrayDeque<int[]> stack = new ArrayDeque<int[]>();
    stack.push(new int[] {cfg.entryId(), 0});
    while (!stack.isEmpty()) {
      int[] top = (int[]) stack.peek();
      int blockId = top[0];
      int childIdx = top[1];
      if (childIdx == 0 && !visited.add(blockId)) {
        stack.pop();
        continue;
      }
      java.util.List<Integer> blockSuccs = cfg.succs(blockId);
      if (childIdx < blockSuccs.size()) {
        top[1] = childIdx + 1;
        int nextSucc = blockSuccs.get(childIdx);
        if (visited.contains(nextSucc)) continue;
        stack.push(new int[] {nextSucc, 0});
        continue;
      }
      stack.pop();
      postOrder.add(blockId);
    }
    ArrayList<Integer> rpoBlocks = new ArrayList<Integer>(postOrder.size());
    for (int i = postOrder.size() - 1; i >= 0; --i) {
      rpoBlocks.add((Integer) postOrder.get(i));
    }
    ArrayList<Integer> out = new ArrayList<Integer>();
    HashSet<Integer> seen = new HashSet<Integer>();
    java.util.Iterator<Integer> rpoIter = rpoBlocks.iterator();
    while (rpoIter.hasNext()) {
      int blockId = rpoIter.next();
      TacBasicBlock block = cfg.block(blockId);
      if (block == null) continue;
      java.util.Iterator<Integer> blockIter = block.indices().iterator();
      while (blockIter.hasNext()) {
        int idx = blockIter.next();
        out.add(idx);
        seen.add(idx);
      }
    }
    int n = fn.instructions().size();
    for (int i = 0; i < n; ++i) {
      if (seen.contains(i)) continue;
      out.add(i);
    }
    return out;
  }

  /**
   * The instruction order used by the forward dataflow analysis.
   *
   * <p>For a function with no loops this is exactly {@link #bbRpoOrder(TacFunction)}: the blocks in
   * reverse post-order, each block's instructions in source order.
   *
   * <p><b>Why a loop needs a different order.</b> The plain RPO is a valid topological order of the
   * CFG, but a loop makes it useless for a forward-flow analysis. In
   *
   * <pre>
   *   String x = "safe";
   *   while (i &lt; 3) { if (i == 1) x = userInput; i++; }
   *   exec(x);
   * </pre>
   *
   * the depth-first search that produces the RPO finishes the loop's <em>exit</em> block before the
   * loop's <em>body</em>: the exit is a short path, the body loops back to the condition, so the
   * body is popped from the stack first and therefore lands LAST in the post-order. The result is
   * that the assignment {@code x = userInput} is analysed <em>after</em> the sink that reads {@code
   * x}, and the analysis reports a clean program for code that hands attacker input to the
   * operating system.
   *
   * <p><b>The fix.</b> The order is computed so that every loop's body is visited before the loop's
   * exit. Concretely: the back edges are identified first, the natural loop of each back edge is
   * computed, and the depth-first search is then run with the successor order chosen so that a
   * successor which continues a loop is explored before a successor which leaves it.
   *
   * <p>This is a heuristic, not a fixpoint: a single pass still cannot see a taint that is produced
   * in the body and consumed at the exit on the FIRST pass through the exit block. The engine
   * compensates by re-walking the function until the tainted state stops growing -- see {@link
   * #analyseOneFunction(AnalysisContext, TacFunction)}. The ordering change is what makes that
   * re-walk converge in a couple of passes instead of one per loop level.
   *
   * @param fn the function to order
   * @return the instruction indices in analysis order
   */
  public static List<Integer> analysisOrder(TacFunction fn) {
    Objects.requireNonNull(fn, "fn");
    TacCfg cfg = TacCfgBuilder.build(fn);
    if (cfg.blocks().isEmpty()) {
      return List.of();
    }
    // The walk finds the back edges and the loops they close. It is the engine's ONE
    // implementation of "what is a loop": a checker that asks the same question about the
    // same graph reads the answer from here, so the two cannot drift apart.
    CfgWalk walk = CfgWalk.of(cfg);
    Set<Integer> loopHeaders = walk.loopHeaders;
    Set<Integer> inLoop = walk.blocksInLoop;
    if (loopHeaders.isEmpty()) {
      // No loop: the plain RPO is already a correct forward order.
      return bbRpoOrder(fn);
    }
    // Re-run the depth-first search with a successor order that leaves the loop as early as
    // possible: a successor that exits every loop is explored BEFORE one that stays inside a loop.
    //
    // The post-order is built by popping, and the RPO is its reverse, so the block that finishes
    // FIRST ends up LAST in the analysis order. Exploring the exit first therefore puts the loop
    // EXIT late in the order -- after the body -- which is exactly what a forward-flow analysis
    // needs: the body has already been analysed when the exit is reached.
    java.util.Map<Integer, java.util.List<Integer>> reordered = new HashMap<>();
    for (Map.Entry<Integer, java.util.List<Integer>> e : cfg.successors().entrySet()) {
      java.util.List<Integer> blockSuccs = e.getValue();
      java.util.List<Integer> sorted = new ArrayList<>(blockSuccs);
      // Stable partition: the successors that are NOT inside a loop come first.
      sorted.sort(
          new java.util.Comparator<Integer>() {
            @Override
            public int compare(Integer a, Integer b) {
              boolean aIn = inLoop.contains(a);
              boolean bIn = inLoop.contains(b);
              if (aIn == bIn) return 0;
              return aIn ? 1 : -1;
            }
          });
      reordered.put(e.getKey(), sorted);
    }
    ArrayList<Integer> postOrder = new ArrayList<>();
    HashSet<Integer> visited = new HashSet<>();
    ArrayDeque<int[]> stack = new ArrayDeque<>();
    stack.push(new int[] {cfg.entryId(), 0});
    while (!stack.isEmpty()) {
      int[] top = stack.peek();
      int blockId = top[0];
      int childIdx = top[1];
      if (childIdx == 0 && !visited.add(blockId)) {
        stack.pop();
        continue;
      }
      java.util.List<Integer> blockSuccs = reordered.get(blockId);
      if (blockSuccs == null) {
        blockSuccs = cfg.succs(blockId);
      }
      if (childIdx < blockSuccs.size()) {
        top[1] = childIdx + 1;
        int nextSucc = blockSuccs.get(childIdx);
        if (visited.contains(nextSucc)) continue;
        stack.push(new int[] {nextSucc, 0});
        continue;
      }
      stack.pop();
      postOrder.add(blockId);
    }
    ArrayList<Integer> rpoBlocks = new ArrayList<>(postOrder.size());
    for (int i = postOrder.size() - 1; i >= 0; --i) {
      rpoBlocks.add(postOrder.get(i));
    }
    ArrayList<Integer> out = new ArrayList<>();
    HashSet<Integer> seen = new HashSet<>();
    for (Integer blockId : rpoBlocks) {
      TacBasicBlock block = cfg.block(blockId);
      if (block == null) continue;
      for (Integer idx : block.indices()) {
        out.add(idx);
        seen.add(idx);
      }
    }
    int n = fn.instructions().size();
    for (int i = 0; i < n; ++i) {
      if (seen.contains(i)) continue;
      out.add(i);
    }
    return out;
  }

  /**
   * The instruction indexes that are inside some loop.
   *
   * <p><b>What it answers.</b> "Is this instruction in the body of a loop?" -- the question a
   * checker asks about a statement that runs once per iteration rather than once per call.
   *
   * <p><b>How it is computed.</b> From the same walk the analysis order uses, so the two agree
   * about what a loop is. A second implementation would drift, and the one that drifted would be
   * the one answering a question about the code.
   *
   * <p><b>When to call it.</b> It walks the whole function, so a checker should call it once per
   * function and only for the functions where the answer can change what it reports.
   *
   * @param fn the function
   * @return the indexes of the instructions inside a loop; empty when the function has none
   */
  public static Set<Integer> loopInstructionIndexes(TacFunction fn) {
    Objects.requireNonNull(fn, "fn");
    TacCfg cfg = TacCfgBuilder.build(fn);
    if (cfg.blocks().isEmpty()) {
      return Set.of();
    }
    CfgWalk walk = CfgWalk.of(cfg);
    if (walk.loopHeaders.isEmpty()) {
      return Set.of();
    }
    Set<Integer> out = new HashSet<>();
    for (Integer blockId : walk.blocksInLoop) {
      TacBasicBlock block = cfg.block(blockId);
      if (block == null) continue;
      out.addAll(block.indices());
    }
    return out;
  }

  private static List<TacFunction> orderedFunctions(TacProgram program, CallGraph cg) {
    ArrayList<TacFunction> out = new ArrayList<TacFunction>();
    HashSet<TacFunction> seen = new HashSet<TacFunction>();
    for (FunctionNode node : cg.reversePostOrder()) {
      TacFunction fn = program.function(node.signature());
      if (fn == null || !seen.add(fn)) continue;
      out.add(fn);
    }
    for (TacFunction fn : program.functions()) {
      if (!seen.add(fn)) continue;
      out.add(fn);
    }
    return out;
  }

  private static String r40AliasForFunction(TacFunction fn) {
    int close;
    String sig = fn.signature();
    if (sig == null || sig.isEmpty()) {
      return null;
    }
    int paren = sig.indexOf(40);
    if (paren <= 0) {
      return null;
    }
    String methodName = sig.substring(0, paren);
    int dot = methodName.lastIndexOf(46);
    if (dot >= 0) {
      methodName = methodName.substring(dot + 1);
    }
    if ((close = sig.indexOf(41, paren)) < 0) {
      return null;
    }
    String paramList = sig.substring(paren + 1, close);
    int arity = 0;
    if (!paramList.isEmpty()) {
      int depth = 0;
      int last = 0;
      for (int i = 0; i < paramList.length(); ++i) {
        char c = paramList.charAt(i);
        if (c == '<') {
          ++depth;
          continue;
        }
        if (c == '>') {
          --depth;
          continue;
        }
        if (c != ',' || depth != 0) continue;
        if (i > last) {
          ++arity;
        }
        last = i + 1;
      }
      if (paramList.length() > last) {
        ++arity;
      }
    }
    return methodName + "/" + arity;
  }

  private void r716putQualifiedAliasSummary(
      AnalysisContext ctx, TacFunction fn, FunctionSummary merged) {
    Object alias = DfaEngine.r40AliasForFunction(fn);
    if (alias == null || ((String) alias).equals(fn.signature())) {
      // The alias IS the signature -- nothing extra to store. But the CANONICAL key may
      // still differ from the signature, so that is stored below.
      putCanonicalSummary(ctx, fn, merged);
      return;
    }
    String enclosing = fn.enclosingClass();
    if (enclosing != null && !enclosing.isEmpty()) {
      alias = CalleeSummaryKeys.aliasKey(enclosing, (String) alias);
    }
    if (merged.hasBody()) {
      ctx.summaryCache().put((String) alias, merged);
    } else {
      // The alias key exists to say "this function HAS a body", so the copy is made with the body
      // flag set.
      //
      // It has to be a FAITHFUL copy. A summary that lost the return taint's CAUSES keeps the
      // return taint at every call site -- including the ones that pass nothing tainted -- so the
      // copy would answer a different question than the summary it was copied from, and the
      // lookup that finds it would report a false positive.
      ctx.summaryCache().put((String) alias, merged.aliasedAs((String) alias));
    }
    putCanonicalSummary(ctx, fn, merged);
  }

  /**
   * Publishes a function's summary under one key, when that key belongs to this function alone.
   *
   * <p>A key that more than one method of the program claims is not published. The engine stores
   * one summary under several spellings so that a call site finds it whichever way the callee is
   * named there, and some of those spellings -- the bare {@code name/arity}, and the function's own
   * signature -- name no class at all. Two classes that declare a method with the same name and
   * arity therefore contend for the same spelling, and the one that wins would be decided by the
   * engine's schedule rather than by the program.
   *
   * <p>Not publishing the key makes the call site find nothing there and fall through to the more
   * specific spellings. That is silence rather than a wrong answer.
   *
   * @param ctx the analysis context
   * @param fn the function the summary belongs to
   * @param key the key to publish it under
   * @param summary the summary
   */
  private void publishSummary(
      AnalysisContext ctx, TacFunction fn, String key, FunctionSummary summary) {
    if (key == null || key.isEmpty()) return;
    String identity = io.github.maijunsec.plumb.dfa.summary.SummaryKeyOwnership.identityOf(fn);
    if (!ctx.summaryKeyOwnership().isExclusivelyClaimedBy(key, identity)) return;
    ctx.summaryCache().put(key, summary);
  }

  /**
   * Stores a function's summary under its canonical callee key.
   *
   * <p><b>Why this is needed.</b> A function's own signature is whatever its frontend produced: a
   * Java method is {@code "run(java.lang.String):void"}, a Kotlin one is {@code
   * "callJava(java.lang.String):void"}, and a call site may name either target as {@code
   * "JavaSink.run/1"}. Those are three strings for one method.
   *
   * <p>The canonical key ({@code owner.method/arity}) is the one form every participant agrees on,
   * so a summary stored under it is findable from any call site's spelling. Without this, a
   * cross-language call finds no summary: the taint stops at the boundary, and the sink inside the
   * callee never sees the caller's data.
   *
   * <p>Both the qualified canonical form and the bare one are stored, because a function whose own
   * signature carries no owner (a top-level function) can only be reached by the bare key.
   *
   * <p><b>Which of them are stored is decided by the PROGRAM, not by the schedule.</b> The bare key
   * names no class at all, and the simple-name key names a class only by its simple name, so both
   * of them address EVERY method of that name and arity in the program. When two classes declare
   * such a method -- the ordinary case in a corpus with one file per test case -- only one of their
   * summaries can sit under that key, and which one it is would be decided by which method the
   * engine happened to write first. The engine's schedule decides that, so the summary a call site
   * reads would be a function of the analysis order, and the findings would move when the order
   * moves.
   *
   * <p>So a key that more than one method claims is not published at all. The call site then finds
   * no summary under it and falls through to the more specific keys; if none of those match either,
   * it finds nothing. That is silence rather than a wrong answer: a missing finding is recoverable,
   * a finding that carries another method's facts is not.
   */
  private void putCanonicalSummary(AnalysisContext ctx, TacFunction fn, FunctionSummary merged) {
    if (io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer.canonicalCalleeKey(fn.signature())
        == null) return;
    String identity = io.github.maijunsec.plumb.dfa.summary.SummaryKeyOwnership.identityOf(fn);
    for (String key : io.github.maijunsec.plumb.dfa.summary.SummaryKeyOwnership.publishedKeys(fn)) {
      if (key == null || key.isEmpty()) continue;
      if (key.equals(fn.signature())) continue;
      if (!ctx.summaryKeyOwnership().isExclusivelyClaimedBy(key, identity)) continue;
      FunctionSummary existing = ctx.summaryCache().get(key);
      // Do not overwrite a summary that is already there: another function may share the
      // bare key, and last-write-wins would pick an arbitrary one.
      if (existing != null && (!existing.isTrivial() || existing.hasBody())) continue;
      ctx.summaryCache().put(key, merged);
    }
  }

  private static boolean isEnabled(CheckerConfig cfg) {
    return cfg == null || cfg.enabled();
  }

  private static ThreadFactory namedThreadFactory(String prefix) {
    AtomicInteger n = new AtomicInteger(0);
    return r -> {
      Thread t = new Thread(r, prefix + "-" + n.incrementAndGet());
      t.setDaemon(true);
      return t;
    };
  }
}
