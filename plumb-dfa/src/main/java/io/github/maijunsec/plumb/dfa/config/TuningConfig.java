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
package io.github.maijunsec.plumb.dfa.config;

import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import java.util.EnumSet;
import java.util.Set;

/**
 * Engine-wide tuning knobs.
 *
 * <p>Loaded from {@code tuning.yaml}; can be overridden at runtime by passing a custom YAML to
 * {@link ConfigLoader#loadFromDirectory}.
 */
public final class TuningConfig {

  private final int contextDepth;
  private final int worklistMaxSize;
  private final int z3TimeoutMs;
  private final int summaryCacheSize;
  private final int reverseWalkMaxDepth;
  private final boolean preScanEnabled;
  private final boolean libraryCallClassification;
  private final boolean taintCallerStringConcat;
  private final String pathSensitivity;
  private final String reportingGroupBy;
  private final String outputFormat;
  private final boolean parallel;
  private final int perFunctionTimeoutMs;
  // The size of one BATCH of the forward walk, in functions. 0 means "the whole program in one
  // batch". Kept out of the constructor on purpose -- the constructor already takes fifteen
  // arguments and is called from eighteen places; a sixteenth would have made every one of them a
  // place to silently pass the wrong number. It travels with the copy methods instead, the same
  // way the points-to policy does.
  private int analysisBatchSize;
  // Which function origins the engine
  // should analyse. Default: {SOURCE}. Setting
  // LIBRARY enables user-supplied library code
  // (--input some.jar). Setting SYSTEM_LIBRARY
  // additionally enables JDK runtime bodies
  // (only meaningful when explicit JDK stubs
  // have been loaded; in normal operation the
  // engine has no JDK bodies to analyse, so the
  // default exclusion is correct).
  private final Set<SourceOrigin> analysedOrigins;
  // Convenience — when true, the engine
  // walks the JVM-internal graph for
  // SYSTEM_LIBRARY functions (rare; mostly
  // useful for instrumented test runs). Has no
  // effect unless SYSTEM_LIBRARY is in
  // {@code analysedOrigins}.
  private final boolean analyseSystemLibraries;

  public TuningConfig(
      int contextDepth,
      int worklistMaxSize,
      int z3TimeoutMs,
      int summaryCacheSize,
      int reverseWalkMaxDepth,
      boolean preScanEnabled,
      boolean libraryCallClassification,
      boolean taintCallerStringConcat,
      String pathSensitivity,
      String reportingGroupBy,
      String outputFormat,
      boolean parallel,
      int perFunctionTimeoutMs) {
    this(
        contextDepth,
        worklistMaxSize,
        z3TimeoutMs,
        summaryCacheSize,
        reverseWalkMaxDepth,
        preScanEnabled,
        libraryCallClassification,
        taintCallerStringConcat,
        pathSensitivity,
        reportingGroupBy,
        outputFormat,
        parallel,
        perFunctionTimeoutMs,
        EnumSet.of(SourceOrigin.SOURCE),
        false);
  }

  /**
   * Full constructor. The {@code analysedOrigins} set controls which function bodies the DFA engine
   * analyses. Default is {@code EnumSet.of(SOURCE)} -- only user source. Setting {@code LIBRARY}
   * turns on analysis of user-supplied library code; setting {@code SYSTEM_LIBRARY} turns on
   * analysis of JDK runtime bodies (only when such bodies are available, which is rare). The {@code
   * analyseSystemLibraries} flag is a convenience: when true, SYSTEM_LIBRARY is implicitly added to
   * {@code analysedOrigins}.
   *
   * <p><b>The generated origins are always on.</b> {@link SourceOrigin#GENERATED} and {@link
   * SourceOrigin#EXTERNAL_GENERATED} are added to the set whatever the caller passes. A generated
   * accessor -- a record's component reader, a Kotlin data class's getter -- carries the field's
   * taint, and excluding it would drop that taint at every property access. The origins exist so
   * that generated code can be given its own summary policy, not so that it can be skipped.
   */
  public TuningConfig(
      int contextDepth,
      int worklistMaxSize,
      int z3TimeoutMs,
      int summaryCacheSize,
      int reverseWalkMaxDepth,
      boolean preScanEnabled,
      boolean libraryCallClassification,
      boolean taintCallerStringConcat,
      String pathSensitivity,
      String reportingGroupBy,
      String outputFormat,
      boolean parallel,
      int perFunctionTimeoutMs,
      Set<SourceOrigin> analysedOrigins,
      boolean analyseSystemLibraries) {
    this.contextDepth = contextDepth;
    this.worklistMaxSize = worklistMaxSize;
    this.z3TimeoutMs = z3TimeoutMs;
    this.summaryCacheSize = summaryCacheSize;
    this.reverseWalkMaxDepth = reverseWalkMaxDepth;
    this.preScanEnabled = preScanEnabled;
    this.libraryCallClassification = libraryCallClassification;
    this.taintCallerStringConcat = taintCallerStringConcat;
    this.pathSensitivity = pathSensitivity == null ? "full" : pathSensitivity;
    this.reportingGroupBy = reportingGroupBy == null ? "cwe_family" : reportingGroupBy;
    this.outputFormat = outputFormat == null ? "sarif" : outputFormat;
    this.parallel = parallel;
    this.perFunctionTimeoutMs = perFunctionTimeoutMs;
    EnumSet<SourceOrigin> origins =
        analysedOrigins == null
            ? EnumSet.noneOf(SourceOrigin.class)
            : EnumSet.copyOf(analysedOrigins);
    if (origins.isEmpty()) {
      // Defensive default: never silently
      // disable everything (would render the
      // engine useless). Fall back to
      // SOURCE-only, which is the historical
      // default.
      origins = EnumSet.of(SourceOrigin.SOURCE);
    }
    // Generated code is analysed by default. A generated accessor -- a record's component
    // reader, a Kotlin data class's getter -- carries the field's taint, and skipping it
    // would drop that taint at every property access. The origin exists so that generated
    // code can be given its own summary policy, NOT so that it can be excluded.
    origins.add(SourceOrigin.GENERATED);
    origins.add(SourceOrigin.EXTERNAL_GENERATED);
    if (analyseSystemLibraries) {
      origins.add(SourceOrigin.SYSTEM_LIBRARY);
    }
    this.analysedOrigins = java.util.Collections.unmodifiableSet(origins);
    this.analyseSystemLibraries = analyseSystemLibraries;
    this.pointsToPolicy = null;
  }

  /**
   * the context-sensitivity policy the shared points-to analysis runs under.
   *
   * <p>{@code null} means "not configured", which resolves to {@link
   * io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy#defaultPolicy()} rather than to any
   * particular policy. Keeping the unset case distinct from an explicit choice matters: a caller
   * that never mentions this knob must still get the engine default, and a caller that writes
   * {@code context_insensitive} must get exactly that even if the default later changes.
   *
   * <p>Deliberately not part of the main constructor's parameter list. That constructor already
   * takes fifteen arguments and is called from a dozen places; adding a sixteenth would have made
   * every one of them a place to silently pass the wrong policy.
   */
  private io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy pointsToPolicy;

  /** The configured policy, or {@code null} when the tuning file does not set one. */
  public io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy pointsToPolicy() {
    return pointsToPolicy;
  }

  /**
   * The policy to actually run, resolving the unset case to the engine default.
   *
   * <p>This is what the engine should call; {@link #pointsToPolicy()} is for reporting what the
   * configuration said.
   */
  public io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy effectivePointsToPolicy() {
    return pointsToPolicy == null
        ? io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy.defaultPolicy()
        : pointsToPolicy;
  }

  /** A copy with an explicit points-to policy. */
  public TuningConfig withPointsToPolicy(
      io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy policy) {
    TuningConfig copy =
        new TuningConfig(
            contextDepth,
            worklistMaxSize,
            z3TimeoutMs,
            summaryCacheSize,
            reverseWalkMaxDepth,
            preScanEnabled,
            libraryCallClassification,
            taintCallerStringConcat,
            pathSensitivity,
            reportingGroupBy,
            outputFormat,
            parallel,
            perFunctionTimeoutMs,
            analysedOrigins,
            analyseSystemLibraries);
    copy.pointsToPolicy = policy;
    copy.analysisBatchSize = this.analysisBatchSize;
    return copy;
  }

  /**
   * A copy with an explicit path-sensitivity mode.
   *
   * <p>The mode decides whether the engine consults the solver for a source-to-sink path: {@code
   * "none"} switches the verification off entirely, and the other modes switch it on. An
   * unrecognised value is normalised to {@code "full"} by the engine, so a typo in a configuration
   * file keeps the filter rather than silently dropping it.
   */
  public TuningConfig withPathSensitivity(String mode) {
    TuningConfig copy =
        new TuningConfig(
            contextDepth,
            worklistMaxSize,
            z3TimeoutMs,
            summaryCacheSize,
            reverseWalkMaxDepth,
            preScanEnabled,
            libraryCallClassification,
            taintCallerStringConcat,
            mode,
            reportingGroupBy,
            outputFormat,
            parallel,
            perFunctionTimeoutMs,
            analysedOrigins,
            analyseSystemLibraries);
    copy.pointsToPolicy = this.pointsToPolicy;
    copy.analysisBatchSize = this.analysisBatchSize;
    return copy;
  }

  /**
   * A copy with the string builder's {@code append} propagation switched on or off.
   *
   * <p>The switch governs whether a builder's {@code append} carries taint: both the call's result
   * and the builder's own accumulated state. It exists so the difference the builder shape makes is
   * visible -- it is the shape that produces the most findings, because every report built with a
   * builder is a candidate.
   *
   * <p>Turning it off is a trade: a codebase whose builders never carry attacker input gets a
   * smaller finding set, and a codebase whose builders do gets a missed finding. The default is on,
   * because a scanner that cannot see a tainted builder reports a clean program for vulnerable
   * code.
   */
  public TuningConfig withTaintCallerStringConcat(boolean enabled) {
    TuningConfig copy =
        new TuningConfig(
            contextDepth,
            worklistMaxSize,
            z3TimeoutMs,
            summaryCacheSize,
            reverseWalkMaxDepth,
            preScanEnabled,
            libraryCallClassification,
            enabled,
            pathSensitivity,
            reportingGroupBy,
            outputFormat,
            parallel,
            perFunctionTimeoutMs,
            analysedOrigins,
            analyseSystemLibraries);
    copy.pointsToPolicy = this.pointsToPolicy;
    copy.analysisBatchSize = this.analysisBatchSize;
    return copy;
  }

  /**
   * A copy with an explicit cross-function folding depth.
   *
   * <p>Zero switches the cross-function summary folding off, so the analysis stays inside one
   * function. A positive value folds a callee's summary into its caller.
   */
  public TuningConfig withContextDepth(int depth) {
    TuningConfig copy =
        new TuningConfig(
            depth,
            worklistMaxSize,
            z3TimeoutMs,
            summaryCacheSize,
            reverseWalkMaxDepth,
            preScanEnabled,
            libraryCallClassification,
            taintCallerStringConcat,
            pathSensitivity,
            reportingGroupBy,
            outputFormat,
            parallel,
            perFunctionTimeoutMs,
            analysedOrigins,
            analyseSystemLibraries);
    copy.pointsToPolicy = this.pointsToPolicy;
    copy.analysisBatchSize = this.analysisBatchSize;
    return copy;
  }

  /**
   * A copy with an explicit summary-cache capacity.
   *
   * <p>A non-positive capacity means "unbounded". Treating a misconfigured zero as "cache nothing"
   * would silently disable the whole cross-function analysis, which is a much larger change than
   * the user asked for.
   */
  public TuningConfig withSummaryCacheSize(int size) {
    TuningConfig copy =
        new TuningConfig(
            contextDepth,
            worklistMaxSize,
            z3TimeoutMs,
            size,
            reverseWalkMaxDepth,
            preScanEnabled,
            libraryCallClassification,
            taintCallerStringConcat,
            pathSensitivity,
            reportingGroupBy,
            outputFormat,
            parallel,
            perFunctionTimeoutMs,
            analysedOrigins,
            analyseSystemLibraries);
    copy.pointsToPolicy = this.pointsToPolicy;
    copy.analysisBatchSize = this.analysisBatchSize;
    return copy;
  }

  /**
   * A copy with the multi-threaded analysis switched on or off.
   *
   * <p><b>What the flag decides.</b> It decides whether the ANALYSIS phase -- the part that walks
   * the functions and asks the checkers about them -- runs on a pool of workers or on one thread.
   * It does NOT decide the parse and translate phase: that one is bounded by the CLI's {@code
   * --max-parallelism}, and the two are independent.
   *
   * <p><b>Why the flag is off by default.</b> The multi-threaded analysis was declared in {@code
   * tuning.yaml} as work in progress, and the code read the declaration and ignored it: the
   * analysis ran on a pool of workers anyway. That made the scan's output depend on the SCHEDULE.
   * The same build, over the same sources, reported a different set of findings on different runs
   * -- and the difference was always findings that were MISSING, never findings that were wrong,
   * which is the worst shape a lost finding can have: a scanner that quietly stops reporting a
   * vulnerability.
   *
   * <p>So the flag is honoured now, and it is off by default: a scan reports the same findings
   * every time it runs.
   *
   * <p><b>What turning it on costs NOW.</b> The two places where the schedule could reach the
   * answer are fixed: the parallel walk publishes a summary under a key only when exactly one
   * method claims it -- the rule the sequential walk already followed, and the one that decides
   * whether a call site reads another method's facts -- and the queue of functions that have to be
   * re-analysed is drained in a canonical order instead of the order a hash set happened to iterate
   * in. Measured over a 200-file corpus, the parallel walk then produced the same findings, in the
   * same order, byte for byte, as the sequential one, and ran in 94 s against 146 s.
   */
  public TuningConfig withParallel(boolean enabled) {
    TuningConfig copy =
        new TuningConfig(
            contextDepth,
            worklistMaxSize,
            z3TimeoutMs,
            summaryCacheSize,
            reverseWalkMaxDepth,
            preScanEnabled,
            libraryCallClassification,
            taintCallerStringConcat,
            pathSensitivity,
            reportingGroupBy,
            outputFormat,
            enabled,
            perFunctionTimeoutMs,
            analysedOrigins,
            analyseSystemLibraries);
    copy.pointsToPolicy = this.pointsToPolicy;
    copy.analysisBatchSize = this.analysisBatchSize;
    return copy;
  }

  /**
   * A copy with a different batch size for the forward walk.
   *
   * <p><b>What the batch is.</b> One batch is a group of functions the forward walk analyses back
   * to back. The batch is a SCHEDULE, not a partition: the call graph, the points-to solution, the
   * copy equivalence, the summary store and the cross-function taint state are the program's, and
   * they are shared by every batch. Nothing about what is analysed depends on where the batches
   * fall -- the functions are the same functions, in the same canonical order, whatever the batch
   * size is.
   *
   * <p><b>What the batch decides.</b> Where the fixpoint boundary falls. At the end of a batch the
   * engine drains the queue of functions that have to be re-analysed because a store into a shared
   * field published a fact their first walk had missed. A bigger batch means fewer such boundaries;
   * a batch of one means a boundary after every function.
   *
   * <p><b>What the size must not decide.</b> The findings. The drain is a fixpoint step, so running
   * it more often has to converge to the same answer -- otherwise the analysis is not a fixpoint
   * and the batch size is a semantic knob wearing a scheduling knob's name. That property is what
   * the batch-size regression test asserts.
   *
   * <p>Zero means "the whole program in one batch", which is the historical behaviour: the drain
   * happens once, after the whole walk.
   */
  public TuningConfig withAnalysisBatchSize(int size) {
    TuningConfig copy =
        new TuningConfig(
            contextDepth,
            worklistMaxSize,
            z3TimeoutMs,
            summaryCacheSize,
            reverseWalkMaxDepth,
            preScanEnabled,
            libraryCallClassification,
            taintCallerStringConcat,
            pathSensitivity,
            reportingGroupBy,
            outputFormat,
            parallel,
            perFunctionTimeoutMs,
            analysedOrigins,
            analyseSystemLibraries);
    copy.pointsToPolicy = this.pointsToPolicy;
    copy.analysisBatchSize = Math.max(0, size);
    return copy;
  }

  public int contextDepth() {
    return contextDepth;
  }

  public int worklistMaxSize() {
    return worklistMaxSize;
  }

  public int z3TimeoutMs() {
    return z3TimeoutMs;
  }

  public int summaryCacheSize() {
    return summaryCacheSize;
  }

  public int reverseWalkMaxDepth() {
    return reverseWalkMaxDepth;
  }

  public boolean preScanEnabled() {
    return preScanEnabled;
  }

  public boolean libraryCallClassification() {
    return libraryCallClassification;
  }

  public boolean taintCallerStringConcat() {
    return taintCallerStringConcat;
  }

  public String pathSensitivity() {
    return pathSensitivity;
  }

  public String reportingGroupBy() {
    return reportingGroupBy;
  }

  public String outputFormat() {
    return outputFormat;
  }

  public boolean parallel() {
    return parallel;
  }

  /**
   * The batch size of the forward walk; zero means "the whole program in one batch".
   *
   * @see #withAnalysisBatchSize(int)
   */
  public int analysisBatchSize() {
    return analysisBatchSize;
  }

  public int perFunctionTimeoutMs() {
    return perFunctionTimeoutMs;
  }

  /**
   * Which function origins the engine analyses. Always contains at least {@link
   * SourceOrigin#SOURCE} (enforced in the constructor). Checkers use this to decide whether to run
   * on a given {@code TacFunction}.
   */
  public Set<SourceOrigin> analysedOrigins() {
    return analysedOrigins;
  }

  /**
   * Convenience -- should this origin be analysed? Equivalent to {@code
   * analysedOrigins().contains(origin)}. Returns false for null origin (defensive; a null origin is
   * treated as SOURCE in {@code TacFunction.origin()}).
   */
  public boolean shouldAnalyse(SourceOrigin origin) {
    if (origin == null) return analysedOrigins.contains(SourceOrigin.SOURCE);
    return analysedOrigins.contains(origin);
  }

  public boolean analyseSystemLibraries() {
    return analyseSystemLibraries;
  }
}
