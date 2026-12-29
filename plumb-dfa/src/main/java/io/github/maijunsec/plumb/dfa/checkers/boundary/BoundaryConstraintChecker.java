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
package io.github.maijunsec.plumb.dfa.checkers.boundary;

import io.github.maijunsec.plumb.dfa.checkers.StringConcatTracker;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.ConstantBranchReachability;
import io.github.maijunsec.plumb.dfa.engine.ExactValueBranches;
import io.github.maijunsec.plumb.dfa.solver.SolverZ3Bridge;
import io.github.maijunsec.plumb.dfa.summary.CalleeSummaryKeys;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.dfa.summary.Operation;
import io.github.maijunsec.plumb.dfa.taint.GuardTracker;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.FlowStep;
import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Abstract base for "boundary constraint" checkers -- those that fire when an arithmetic / division
 * / array-index operation could exceed the type's range, divide by zero, or step outside an array.
 *
 * <p>Each concrete subclass (Overflow / Underflow / DivZero / ArrayBounds) inherits the
 * range-propagation scaffolding here and only supplies the rule-specific bits:
 *
 * <ul>
 *   <li>{@link #isBoundarySensitive} -- does this instruction potentially overflow / underflow /
 *       divide by zero / array-OOB? (Subclass-specific.)
 *   <li>{@link #sinkPredicate} -- build the "is the path reachable?" predicate for {@code ins}
 *       given the current ranges (subclass-specific).
 *   <li>{@link #hazardKind} -- return the human-readable hazard name (e.g. {@code "overflow"},
 *       {@code "underflow"}, {@code "divide-by-zero"}, {@code "out-of-bounds"}).
 * </ul>
 *
 * <h2>Why the abstract base?</h2>
 *
 * <p>The user explicitly preferred separate checkers over a single combined one so the rules show
 * up individually in the report (CWE-190 / CWE-191 / CWE-369 / CWE-129 must be distinguishable).
 * But all four share the same range-propagation + GuardStore + GuardTracker infrastructure. This
 * class factors those out.
 *
 * <h2>Reverse + forward architecture</h2>
 *
 * <p>This checker reads ranges forward (BB-RPO order, intra-block forward per {@code
 * DfaEngine#bbRpoOrder}) but writes guards both forward (on BRANCH we push) and backward (we
 * register a per-var guard into the {@link GuardStore} so other checkers can ask "is var x
 * bounded?" via {@code ctx.guardStore().impliedGuard}). The reverse summary is built once per
 * function by the engine's {@code warmUpMethodSummaries} pre-pass and cached; the forward pass
 * consumes it.
 *
 * <h2>Constraint solving (, insight)</h2>
 *
 * <p>Before reporting a finding the checker asks {@link SolverZ3Bridge#check(String, Map)}: "given
 * the current path guards, is the sink-constraint predicate satisfiable?" If UNSAT, the path can't
 * actually be taken and the finding is suppressed. The user pointed out the original {@code
 * TaintedCheckerBase}-derived checkers had {@code solverBridge} wired up but never called it for
 * boundary checks -- this class fixes that.
 */
public abstract class BoundaryConstraintChecker extends TaintedCheckerBase {

  /**
   * Per-var interval lattice. Populated forward in {@link #checkInstruction}. Cleared in {@link
   * #initFunction}.
   */
  /**
   * The comparison forms the interval refuter reads.
   *
   * <p>They are compiled once. The refuter runs for every sink of every function, and a pattern
   * compiled per call is a large part of what a scan spends its time on.
   */
  private static final java.util.regex.Pattern ATOMIC_SIGNED_PATTERN =
      java.util.regex.Pattern.compile(
          "^[\\(\\s]*([A-Za-z_][A-Za-z_0-9]*)"
              + "(?:\\s*([+\\-])\\s*(-?\\d+))?"
              + "[\\)\\s]*"
              + "\\s*(==|!=|<=|<|>=|>)\\s*(-?\\d+)[\\s)]*$");

  /** The same form, with a multiplication allowed on the left of the comparison. */
  private static final java.util.regex.Pattern ATOMIC_PATTERN =
      java.util.regex.Pattern.compile(
          "^[\\(\\s]*([A-Za-z_][A-Za-z_0-9]*)"
              + "(?:\\s*([+\\-*])\\s*(-?\\d+))?"
              + "[\\)\\s]*"
              + "\\s*(==|!=|<=|<|>=|>)\\s*(-?\\d+)$");

  /** An arithmetic over two variables, compared against a literal. */
  private static final java.util.regex.Pattern TWO_VARIABLE_PATTERN =
      java.util.regex.Pattern.compile(
          "^\\(*\\s*([A-Za-z_][A-Za-z_0-9]*)\\s*([+\\-*])\\s*([A-Za-z_][A-Za-z_0-9]*)"
              + "\\s*\\)*\\s*(==|!=|<=|<|>=|>)\\s*(-?\\d+)$");

  /** A one-sided bound a guard puts on a variable. */
  private static final java.util.regex.Pattern GUARD_BOUND_PATTERN =
      java.util.regex.Pattern.compile("([A-Za-z_][A-Za-z_0-9]*)\\s*(<=|>=|<|>)\\s*(-?\\d+)");

  private final Map<TacOperand.TacVar, Range> ranges = new LinkedHashMap<>();

  /**
   * Per-var MOVE lineage. {@code lineage[x] = a} records that the most recent assignment to {@code
   * x} was {@code x = a} (a direct MOVE). When {@code a}'s range is later narrowed (e.g. by a
   * guard), every {@code y} such that {@code lineage[y] = a} inherits the narrower range -- this
   * lets us answer the user-insight pattern {@code int x = a; if (a < MAX-5) { x++; }} without
   * re-traversing MOVE chains.
   *
   * <p>Chain propagation (e.g. {@code y = x, x = a}): handled by re-running the propagation loop in
   * {@link #propagate} until stable.
   */
  private final Map<TacOperand.TacVar, TacOperand.TacVar> lineage = new LinkedHashMap<>();

  /**
   * Per-var string guard (DSL form), surfaced into {@link GuardStore} so other checkers can ask "is
   * var x bounded by ...?" and we can reuse cross-checker guards (e.g. DivZeroChecker records
   * {@code data != 0}, our overflow check consumes it).
   *
   * <p>value is a {@code List<GuardFact>} rather than a single string so that nested BRANCH guards
   * on the same variable (e.g. Juliet CWE-190 s67b goodB2GSink: {@code if (data > 0) { if (data <
   * Byte.MAX_VALUE/2) { data * 2 }}}) are all conjoined in the Z3 path condition. Previously this
   * map was {@code Map<TacVar, String>}; a second {@code emitGuard} call on the same var overwrote
   * the first, and nested guards never reached the solver.
   */
  private final Map<TacOperand.TacVar, java.util.List<GuardFact>> guards = new LinkedHashMap<>();

  /**
   * A guard, together with the instruction that established it.
   *
   * <p>The position matters. This table accumulates guards per variable for the whole function and
   * never removes one, so a guard proved on one branch used to reach a sink on another branch: the
   * bounds of the two branches were met together, the interval came out narrower than either
   * branch, and a multiplication that could underflow was refuted as impossible.
   *
   * <p>Carrying the instruction index lets a sink see only the guards that were established
   * <em>before</em> it, which is the path the program actually took to reach it.
   */
  private static final class GuardFact {
    final String desc;
    final int instructionIndex;

    /** The two-sided bound the guard puts on the variable; null when the guard is one-sided. */
    final Range bound;

    /**
     * The variable the guard bounds, its operator and its literal.
     *
     * <p>These three are what the engine's path-scoped snapshot carries, so they are what lets a
     * guard be matched against it: the snapshot answers "which guards hold HERE", and the answer
     * can only be used if the guard can be named in the snapshot's own terms. A guard the snapshot
     * cannot describe (an absolute-value bound, which has no comparison of its own) leaves them
     * null.
     */
    final String varName;

    final BinaryOperator op;
    final String literal;

    GuardFact(String desc, int instructionIndex) {
      this(desc, instructionIndex, null, null, null, null);
    }

    GuardFact(String desc, int instructionIndex, Range bound) {
      this(desc, instructionIndex, bound, null, null, null);
    }

    GuardFact(
        String desc,
        int instructionIndex,
        Range bound,
        String varName,
        BinaryOperator op,
        String literal) {
      this.desc = desc;
      this.instructionIndex = instructionIndex;
      this.bound = bound;
      this.varName = varName;
      this.op = op;
      this.literal = literal;
    }
  }

  /**
   * The index of the instruction currently being checked.
   *
   * <p>A guard is in force for a sink only if it was established at an earlier instruction. The
   * checker instance belongs to one analysis worker (the engine hands each worker its own set via a
   * supplier), so a plain field is safe here.
   */
  private int currentInstructionIndex = -1;

  /**
   * The guards in force on the path that reaches the instruction being checked.
   *
   * <p><b>Why this is not the checker's own tracker.</b> The engine walks a function's blocks in
   * reverse post-order, and that order visits a branch's FALSE arm before the TRUE arm's
   * terminator. A tracker fed in walk order therefore still holds the true arm's guard while the
   * false arm is analysed, and the guard refutes a sink on a path it does not hold — which hides
   * real findings. The engine's own snapshot is built in the translator's LINEAR layout and indexed
   * by instruction position, so it answers "what was true HERE?" instead of "what was true
   * somewhere in this function".
   */
  private java.util.List<GuardTracker.Guard> pathGuards = java.util.List.of();

  /**
   * The false-edge facts in force on the path that reaches the instruction being checked.
   *
   * <p>A false-edge fact says what the branch's condition does NOT hold on that edge. It belongs to
   * the code the branch falls through to, not to the arm the branch tested.
   */
  private java.util.List<GuardTracker.Guard> pathFalseEdgeGuards = java.util.List.of();

  /**
   * Whether {@link #pathGuards} comes from the engine's position-indexed snapshot.
   *
   * <p>When it does, the path scope is the authority on which guards hold, and a guard it does not
   * carry is not in force. When it does not -- the engine skips the guard pre-pass when path
   * verification is off -- the checker falls back to the position semantics it had before the
   * snapshot existed.
   */
  private boolean pathScopeKnown;

  /**
   * BRANCH/JUMP-aware literal comparison tracker (same machinery the strict taint checkers use).
   */
  private final GuardTracker guardTracker = new GuardTracker();

  /**
   * The argument of every {@code Math.abs} call in this function, keyed by the call's result
   * variable.
   *
   * <p>A guard on the absolute value says something about the value it was taken of: {@code
   * Math.abs(data) > 0.000001} proves {@code data} is not zero, because a zero has an absolute
   * value of zero. The guard itself is recorded on the RESULT of the call -- the guard's subject is
   * the temporary the call wrote, not the variable the caller cares about -- so without this map
   * the connection between the two cannot be made.
   *
   * <p>The engine has no semantics for {@code Math.abs} (it is a plain call in the IR), so this is
   * where the one fact the arithmetic rules need is recovered.
   */
  private final Map<TacOperand.TacVar, TacOperand.TacVar> absArguments = new LinkedHashMap<>();

  /**
   * The exact integer a square root of a constant has, keyed by the variable that holds it.
   *
   * <p>The engine has no semantics for {@code Math.sqrt}: the call is an ordinary call and its
   * result is a fresh temporary nobody knows the value of. The square root of a constant is a
   * constant, and the guard that uses it wants the integer it truncates to -- {@code (long)
   * Math.sqrt(Byte.MAX_VALUE)} is 11.
   */
  private final Map<TacOperand.TacVar, Long> sqrtResults = new LinkedHashMap<>();

  /**
   * The variable a narrowing cast reads, keyed by the variable the cast writes.
   *
   * <p>The cast is what turns the square root into the integer the comparison uses, so the link
   * from the cast's result back to the call is what makes the bound reachable.
   */
  private final Map<TacOperand.TacVar, TacOperand.TacVar> castSources = new LinkedHashMap<>();

  /**
   * The join of every range a variable has been assigned in this function.
   *
   * <p>The live {@link #ranges} map holds the value the last assignment wrote. When the function
   * has branches, that value can come from a sibling branch the current path never took, and a
   * refutation built on it hides a finding that is real. This map holds the join of every
   * assignment instead: an over-approximation of the value on every path.
   */
  private final Map<TacOperand.TacVar, Range> assignedRanges = new LinkedHashMap<>();

  /**
   * The value each variable holds NOW: the last value it was assigned.
   *
   * <p>This is one of the two maps a query is answered against. The live {@link #ranges} cannot be
   * one of them: a comparison writes into it as well, and a comparison states a fact about the PATH
   * the branch takes while the live map is shared by every path in the function -- a parameter
   * compared against 0 comes out of the comparison as [0, MAX], every path inherits that, and the
   * arm the branch falls through to -- reached exactly when the comparison does NOT hold -- is
   * refuted as impossible.
   *
   * <p>The sound {@link #assignedRanges} cannot be the only one either: it joins every value the
   * variable was given, which is right for two branches and wrong for two assignments in a row.
   * {@link #queryBaseRange} picks between them: the last assignment when the variable was assigned
   * in one block, the join when it was assigned in several.
   */
  private final Map<TacOperand.TacVar, Range> assignedLive = new LinkedHashMap<>();

  /**
   * The blocks each variable was assigned in.
   *
   * <p>A variable assigned in ONE block holds one value at a time: the last assignment before the
   * point being asked about, which is what {@link #assignedLive} says. A variable assigned in
   * SEVERAL blocks holds a different value on each path, and the last assignment in the linear
   * order is one of them -- the others are still live on the paths that reach the point. The sound
   * value there is the join, not the last one.
   *
   * <p>That is the difference between {@code int d = 0; d = 2;} (one block, so the value is two)
   * and a variable assigned in the two arms of a branch (two blocks, so the value is either).
   */
  private final Map<TacOperand.TacVar, java.util.Set<Integer>> assignmentBlocks =
      new LinkedHashMap<>();

  /**
   * The block a parameter's call-site constant is recorded in.
   *
   * <p>It is not a block of the function -- the constant comes from outside it -- but it has to be
   * a block of its own, so that a parameter the program also assigns keeps the join of the two.
   */
  private static final int PARAMETER_SEED_BLOCK = -1;

  /**
   * The block each instruction sits in: the number of LABELS that precede it.
   *
   * <p>The linear layout starts a new block at every LABEL, so the count names the block. It is
   * what tells an assignment in one arm of a branch from an assignment in the other, and an
   * assignment inside a loop body from the one before the loop.
   */
  private int[] blockOfIndex = new int[0];

  /**
   * The base map, kept until an assignment changes what it holds.
   *
   * <p>The map is asked for once per sink, and it is the same map for every sink between two
   * assignments -- so it is built once and reused. Rebuilding it per sink made the scan measurably
   * slower on a mixed-language corpus.
   */
  private Map<TacOperand.TacVar, Range> cachedBaseRanges;

  /** Whether {@link #cachedBaseRanges} is out of date. */
  private boolean baseRangesDirty = true;

  /**
   * The two-sided bounds a branch's condition establishes, keyed by the bounded variable.
   *
   * <p>These bounds are kept out of {@link #guards} on purpose: that map is read by the solver
   * bridge, which expects a comparison the solver understands, and a bound on both sides is not
   * one.
   */
  private final Map<TacOperand.TacVar, java.util.List<GuardFact>> boundGuards =
      new LinkedHashMap<>();

  /**
   * The absolute-value bound a comparison established, keyed by the temporary that holds the
   * comparison's result. A boolean conjunction carries the bounds of the comparisons it conjoins,
   * so a bound only counts when the branch that guards the sink asks for it.
   */
  private final Map<TacOperand.TacVar, java.util.Map<TacOperand.TacVar, Long>> absBoundFacts =
      new LinkedHashMap<>();

  /**
   * The variables a comparison proved different from the minimum of their type, keyed by the
   * temporary that holds the comparison's result.
   */
  private final Map<TacOperand.TacVar, java.util.Set<TacOperand.TacVar>> minExcludedFacts =
      new LinkedHashMap<>();

  /**
   * The join of every value each variable was given in this function.
   *
   * <p>The live {@link #ranges} map holds the value the last assignment wrote, and a GUARD narrows
   * that value in place: {@code if (data >= 0)} leaves the live range at {@code [0, MAX]}. The join
   * is not narrowed that way -- it is the values the program gave the variable, and nothing else.
   *
   * <p>So a question about the values a variable may hold has to be asked of this map, and a
   * question about the value a variable holds at a given point has to be asked of the live map. The
   * two answer different questions.
   *
   * @return the assignment join; empty when there is no function
   */
  protected Map<TacOperand.TacVar, Range> assignedRanges() {
    return assignedRanges;
  }

  /** The sound effective ranges for the instruction being checked, rebuilt when it changes. */
  private Map<TacOperand.TacVar, Range> soundEffectiveCache;

  /** The instruction the cached sound ranges belong to. */
  private int soundEffectiveIndex = -2;

  /**
   * The instructions this function's constant conditions make unreachable.
   *
   * <p>Code that cannot run says nothing about the values of the program: it is not read, and
   * nothing is reported on it. The dead arm of a constant branch is the case that matters:
   *
   * <pre>{@code
   * if (false) { data = 0.0f; } else { data = 2.0f; }
   * int result = (int) (100.0 / data);   // data is 2.0f here
   * }</pre>
   *
   * <p>The blocks are walked in reverse post-order, so the dead arm is often walked AFTER the live
   * one, and the value it assigns overwrites the value the live arm assigned. The division above
   * was reported as a divide by zero.
   *
   * <p>Computed per function in {@link #initFunction}, and cleared there.
   */
  private final Set<Integer> deadInstructions = new LinkedHashSet<>();

  /**
   * The values this function's comparisons know exactly, and the arms those values exclude.
   *
   * <p>A comparison against a value the program already knows does not narrow anything: the value
   * is what it is, and the comparison says which way it goes. The narrowing that the comparison
   * used to do threw the fact away, and a multiplication that cannot underflow was reported as one
   * that can.
   *
   * <p>Computed per function in {@link #initFunction}, and cleared there.
   */
  private ExactValueBranches.Facts exactFacts = ExactValueBranches.Facts.EMPTY;

  /**
   * The bounds the loops of this function put on the variables they count.
   *
   * <p>Computed per function in {@link #initFunction}, and cleared there.
   */
  private LoopBounds loopBounds;

  /**
   * Which values this function has shown to hold strings.
   *
   * <p>The arithmetic rules must not report a concatenation: adding two strings does not overflow.
   * A script front end types nothing, so the only evidence of a string is a literal next to the
   * operation -- and a concatenation whose string-ness is one step away had no evidence at all.
   */
  private final StringConcatTracker strings = new StringConcatTracker();

  /**
   * Set of "already-reported" (file, line, op) triples. The same subexpression might fire in
   * multiple positions (e.g. pre-pass + forward pass); this suppresses duplicates.
   */
  private final Set<String> reported = new LinkedHashSet<>();

  protected BoundaryConstraintChecker(TaintRule rule) {
    super(rule);
  }

  // ─────────── Subclass hooks ───────────

  /**
   * {@code "overflow"} / {@code "underflow"} / {@code "divide-by-zero"} / {@code "out-of-bounds"}.
   */
  protected abstract String hazardKind();

  /**
   * Is this instruction a sink for the subclass's hazard? E.g. Overflow returns true for {@code a +
   * b} on int / byte, DivZero returns true for {@code a / b} or {@code a % b}, ArrayBounds returns
   * true for {@code arr[i]} and {@code new T[i]}.
   */
  protected abstract boolean isBoundarySensitive(TacInstruction ins);

  /**
   * Build the "could this happen?" SMT predicate for the sink at {@code ins}, given the current
   * ranges. The predicate is in the grammar of {@link
   * io.github.maijunsec.plumb.dfa.solver.LocalSolverBridge} (arithmetic + comparison + boolean
   * subset).
   *
   * <p>Return {@code null} if the hazard is impossible (e.g. for a literal divisor non-zero, the
   * div-zero predicate is {@code "false"}).
   */
  protected abstract String sinkPredicate(TacInstruction ins, AnalysisContext ctx);

  /**
   * Whether the instruction being processed concatenates strings.
   *
   * <p>A subclass that watches an arithmetic hazard asks this before it reports: adding two strings
   * does not overflow, it builds a longer string. The answer carries the knowledge of the whole
   * function, not just of the one operation -- a concatenation produces a string, so the NEXT
   * concatenation can be recognised even when no literal sits next to it.
   */
  protected boolean isStringConcat(TacInstruction ins) {
    return strings.lastWasConcat();
  }

  /**
   * A bound this checker asks about itself.
   *
   * <p>The default is nothing: a rule that only asks the question {@link #sinkPredicate} builds has
   * no second question. A rule that asks about a fact the index's range cannot hold -- the array's
   * LENGTH, say -- overrides this. The hook runs once per instruction, inside the dead-instruction
   * guard and after the range propagation, so the subclass sees the same state the sink test sees.
   *
   * @param ins the instruction being checked
   * @param fn the function it sits in
   * @param ctx the analysis context
   */
  protected void checkOwnBound(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    /* no bound beyond the sink predicate by default */
  }

  // ─────────── Lifecycle ───────────

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    super.initFunction(ctx, fn);
    ranges.clear();
    lineage.clear();
    guards.clear();
    guardTracker.clear();
    pathGuards = java.util.List.of();
    pathFalseEdgeGuards = java.util.List.of();
    pathScopeKnown = false;
    reported.clear();
    strings.clear();
    absArguments.clear();
    sqrtResults.clear();
    castSources.clear();
    assignedRanges.clear();
    assignedLive.clear();
    assignmentBlocks.clear();
    cachedBaseRanges = null;
    baseRangesDirty = true;
    blockOfIndex = computeBlockMap(fn);
    boundGuards.clear();
    absBoundFacts.clear();
    minExcludedFacts.clear();
    soundEffectiveCache = null;
    soundEffectiveIndex = -2;
    // The code that cannot run. The control-flow graph is published by the engine before the
    // checkers walk the function, so the answer to "which instructions are unreachable" is
    // read from there -- a checker that built its own graph would answer about its own.
    deadInstructions.clear();
    TacCfg cfg = ctx == null ? null : ctx.currentFunctionCfg();
    if (cfg != null) {
      deadInstructions.addAll(ConstantBranchReachability.deadInstructions(fn, cfg));
      // The values the program already knows. A comparison against one of them decides itself,
      // and the arm it excludes cannot run.
      exactFacts = ExactValueBranches.of(fn, cfg, valueQueries(fn));
      deadInstructions.addAll(exactFacts.deadInstructions());
      loopBounds = LoopBounds.of(fn, cfg);
    } else {
      exactFacts = ExactValueBranches.Facts.EMPTY;
      loopBounds = null;
    }
    // The caller-seeded ranges are PER FUNCTION. They are cleared at every
    // CALL as well, but a function whose body has no call never clears them,
    // and the map's keys are variable names -- a TacVar is identified by its
    // name, so a seed recorded for the caller's "data" is the same key as the
    // callee's parameter "data". The next function the worker analyses would
    // therefore start with the previous function's seeds, and whether a
    // boundary finding fires or not would depend on which function happened
    // to be analysed before it -- a schedule, not a property of the program.
    callerSeededRanges.clear();
    // A parameter the program does not fill with a constant is unknown here. The sound map
    // needs an entry for it, or a guard that bounds it would have nothing to meet with.
    if (fn != null) {
      for (TacOperand.TacVar p : fn.params()) {
        assignedRanges.put(p, Range.BOTTOM);
      }
    }
    // The constants the program hands to itself across its call boundaries. The engine
    // analyses a callee BEFORE its callers, so the callee cannot learn the constant from
    // the call site on its own -- the whole-program pre-pass established it instead.
    seedParameterConstants(ctx, fn);
  }

  /**
   * The block each instruction sits in: the number of LABELS that precede it.
   *
   * <p>The linear layout starts a new block at every LABEL, so counting them names the block. A
   * function with no branch has one block, and every assignment in it is in the same one.
   *
   * @param fn the function being analysed
   * @return the block of each instruction, by instruction index
   */
  private static int[] computeBlockMap(TacFunction fn) {
    if (fn == null) return new int[0];
    int count = fn.instructionCount();
    int[] blocks = new int[Math.max(count, 1)];
    int block = 0;
    for (int i = 0; i < count; i++) {
      TacInstruction ins = fn.instructionAt(i);
      if (ins != null && ins.kind == TacInstruction.Kind.LABEL) block++;
      if (i < blocks.length) blocks[i] = block;
    }
    return blocks;
  }

  /**
   * The block the instruction being checked sits in, or {@code -1} when the position is unknown.
   */
  private int currentBlock() {
    if (currentInstructionIndex < 0 || currentInstructionIndex >= blockOfIndex.length) return -1;
    return blockOfIndex[currentInstructionIndex];
  }

  /**
   * Seed the parameter ranges with the constants every call site passes.
   *
   * <p>The engine analyses a callee before any of its callers, so when the callee's body is walked
   * the caller's assignment has not been seen yet. A parameter that every call site fills with the
   * same constant therefore looks like an entry boundary, and every arithmetic operation on it is
   * reported as a hazard it cannot have.
   *
   * <p>The pre-pass that established the constant is {@link
   * io.github.maijunsec.plumb.dfa.engine.CallBoundaryConstants}: a parameter only has one when
   * EVERY resolvable call site passes the SAME value, and a call site that cannot be resolved
   * leaves it unknown.
   *
   * @param ctx the analysis context
   * @param fn the function being analysed
   */
  private void seedParameterConstants(AnalysisContext ctx, TacFunction fn) {
    if (ctx == null || fn == null) return;
    io.github.maijunsec.plumb.dfa.engine.CallBoundaryConstants.Facts facts =
        ctx.callBoundaryConstants();
    if (facts == null || facts.isEmpty()) return;
    String fnKey = io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(fn);
    java.util.List<TacOperand.TacVar> params = fn.params();
    for (int i = 0; i < params.size(); i++) {
      Long c = facts.paramConstant(fnKey, i);
      if (c == null) continue;
      ranges.put(params.get(i), Range.ofConst(c));
      assignedRanges.put(params.get(i), Range.ofConst(c));
      // The constant is the parameter's value on every path, so it is the value the variable
      // holds -- and it is one value, so the flow-sensitive map is the right one for it.
      assignedLive.put(params.get(i), Range.ofConst(c));
      baseRangesDirty = true;
      assignmentBlocks
          .computeIfAbsent(params.get(i), k -> new java.util.LinkedHashSet<>())
          .add(PARAMETER_SEED_BLOCK);
    }
  }

  /**
   * Seed the result of a call with the constant the callee returns.
   *
   * <p>The callee is analysed before its callers, so a caller that receives a constant back from a
   * helper never learned it either. The pre-pass established the constant of every return site, so
   * the call's destination can start out holding it.
   *
   * @param ins the call instruction
   * @param fn the function the call sits in
   * @param ctx the analysis context
   */
  private void seedCallResultConstant(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ctx == null || fn == null) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    io.github.maijunsec.plumb.dfa.engine.CallBoundaryConstants.Facts facts =
        ctx.callBoundaryConstants();
    if (facts == null || facts.isEmpty()) return;
    Long c =
        facts.callResultConstant(
            io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(fn), currentInstructionIndex);
    if (c == null) return;
    ranges.put(dest, Range.ofConst(c));
  }

  /**
   * Seed the result of a LENGTH with the length it returns.
   *
   * <p><b>Why the length has to be a number here.</b> A program that asks how long an array is --
   * {@code len(items)} in Python, {@code items.length} in Java -- gets a NUMBER back, and a number
   * the analysis knows is what a loop's bound can be compared with. The loop counter of {@code for
   * i in range(len(items))} is below that number for every step it takes, so the counter's own
   * upper bound is a fact about the program rather than something the rule has to guess. Without it
   * the counter's range grows with the loop, and a rule that asks "can this index reach the end of
   * the array?" cannot answer.
   *
   * <p>The checker that knows the lengths is the one that tracks them, so it answers the question
   * here; a checker that does not track them says nothing, and the length stays unknown.
   *
   * @param ins the instruction
   * @param ctx the analysis context
   */
  private void seedKnownLength(TacInstruction ins, AnalysisContext ctx) {
    Long length = knownLengthValue(ins, ctx);
    if (length == null || length < 0) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    Range known = ranges.get(dest);
    if (known != null && !known.isBottom) {
      // Something else already knows what this value is, and it is not the length.
      return;
    }
    ranges.put(dest, Range.ofConst(length));
  }

  /**
   * The length an instruction returns, when this checker knows it.
   *
   * <p>The default is nothing: a checker that does not track the lengths of arrays cannot say how
   * long one is.
   *
   * @param ins the instruction
   * @param ctx the analysis context
   * @return the length, or null when this checker does not know it
   */
  protected Long knownLengthValue(TacInstruction ins, AnalysisContext ctx) {
    return null;
  }

  // ─────────── Cross-function range seed ───────────

  /**
   * emit a {@link Operation.RangeSeed} per parameter whose range is concrete (not BOTTOM). The
   * caller-side {@link BoundaryConstraintChecker#propagateRangeFromCalleeSummary} consults these at
   * every {@code CALL} site to narrow the callee's view of the parameter to whatever the caller
   * actually passed in.
   *
   * <p>Range tracking in this checker is intra-proc -- without this seed, the callee sees {@code
   * data} as BOTTOM and over-refutes (or fails to refute) on the wide range. With this seed, the
   * caller's known-bounded {@code data = Byte.MIN_VALUE} reaches the callee and the callee
   * correctly refutes / fires based on the caller's view.
   */
  @Override
  public FunctionSummary summarizeFunction(
      AnalysisContext ctx, io.github.maijunsec.plumb.tac.ir.TacFunction fn) {
    FunctionSummary base = super.summarizeFunction(ctx, fn);
    FunctionSummary.Builder b = new FunctionSummary.Builder(fn.signature());
    // 1. Carry forward the parent's taint / sink /
    //    passthrough observations verbatim.
    //    only adds range seeds on top.
    for (var entry : base.paramOps().entrySet()) {
      int i = entry.getKey();
      for (Operation op : entry.getValue()) {
        b.recordParamOp(i, op);
      }
    }
    for (Operation op : base.returnOps()) {
      b.recordReturnOp(op);
    }
    // 2. emit a RangeSeed per param whose range
    //    is concrete (not BOTTOM). The caller-side
    //    will pick this up via the summary cache and
    //    feed the seeded range into the effective
    //    range map at the call site.
    java.util.List<io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar> params = fn.params();
    for (int i = 0; i < params.size(); i++) {
      io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar p = params.get(i);
      Range r = ranges.get(p);
      if (r == null || r.isBottom) continue;
      // Caller-side will join this with the
      // caller's own range of the arg. If the
      // caller's range is wider, the join keeps
      // the caller's value; if the caller's is
      // narrower, the seed narrows the callee.
      b.recordParamOp(i, new Operation.RangeSeed(i, r));
    }
    return b.build();
  }

  /**
   * Record the argument of a {@code Math.abs} call, so a guard on the absolute value can be read
   * back as a statement about the value it was taken of.
   *
   * <p>The IR carries {@code Math.abs} as an ordinary call with no semantics attached: the result
   * is a fresh temporary and nothing else says what it holds. The one fact the arithmetic rules
   * need is the link between that temporary and the argument, and this is where it is kept.
   */
  private void recordAbsCall(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    String sig = ins.calleeSig;
    if (sig == null) return;
    if (!sig.equals("Math.abs/1") && !sig.equals("java.lang.Math.abs/1")) return;
    // args[0] is the synthesised receiver slot; the caller's argument is args[1].
    if (ins.args.size() < 2) return;
    if (!(ins.args.get(1) instanceof TacOperand.TacVar arg)) return;
    absArguments.put(dest, arg);
  }

  /**
   * Is {@code varName} provably non-zero because a guard in force here says its absolute value is
   * above a bound that excludes zero?
   *
   * <p>{@code Math.abs(x)} is never negative, so a guard that puts it strictly above a non-negative
   * bound proves {@code x} is not zero:
   *
   * <pre>{@code
   * if (Math.abs(data) > 0.000001) { 100.0 / data; }   // data cannot be zero here
   * }</pre>
   *
   * <p>The guard is read from the ENGINE's guard stack, which is built in the translator's linear
   * layout and snapshotted by instruction position. The checker's own tracker is fed in CFG order,
   * where a guard that leaks past the end of its block would make this refutation fire on a path
   * the guard does not hold -- and a leaked guard hides real findings, so the path-correct source
   * is the one to read.
   *
   * @param ctx the analysis context
   * @param varName the name of the variable the sink asks about
   * @return true when the variable is provably non-zero
   */
  private boolean isProvenNonZeroByAbsGuard(AnalysisContext ctx, String varName) {
    if (ctx == null || varName == null) return false;
    GuardTracker tracker = ctx.functionGuards();
    if (tracker == null) return false;
    List<GuardTracker.Guard> active;
    int index = ctx.currentInstructionIndex();
    if (tracker.hasRecordedPositions() && index >= 0) {
      active = tracker.guardsAt(index);
    } else {
      active = tracker.activeGuards();
    }
    if (active == null || active.isEmpty()) return false;
    for (GuardTracker.Guard g : active) {
      TacOperand.TacVar subject = g.boundedVar();
      if (subject == null) continue;
      TacOperand.TacVar argument = absArguments.get(subject);
      if (argument == null || !argument.name().equals(varName)) continue;
      String literal = g.literalDescription();
      if (literal == null) continue;
      if (g.op() == BinaryOperator.NE) {
        // `Math.abs(x) != 0` says the same thing as `x != 0`.
        return true;
      }
      double bound;
      try {
        bound = Double.parseDouble(literal.trim());
      } catch (NumberFormatException nfe) {
        // A bound that is not a number ("Byte.MAX_VALUE", "array.length") says nothing about
        // zero-ness.
        continue;
      }
      if (g.op() == BinaryOperator.GT && bound >= 0.0) {
        // |x| > bound >= 0  =>  |x| > 0  =>  x != 0
        return true;
      }
      if (g.op() == BinaryOperator.GE && bound > 0.0) {
        // |x| >= bound > 0  =>  |x| > 0  =>  x != 0
        return true;
      }
    }
    return false;
  }

  /**
   * at every {@code CALL}, consult the callee's {@link FunctionSummary} for {@link
   * Operation.RangeSeed}s and apply them to the corresponding caller-side arguments. Stores the
   * seeded ranges in {@link #callerSeededRanges} (a per-fn map keyed by the param's effective
   * {@link io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar} in the caller's view). The actual
   * meet happens at query time via {@link #withCallerSeededRanges} so {@link #ranges} is never
   * mutated.
   */
  private final Map<io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar, Range> callerSeededRanges =
      new LinkedHashMap<>();

  /**
   * Caller-side entry point -- invoked from {@code checkInstruction} for every {@code CALL} after
   * the parent class has updated its taint state. Reads the callee's summary from {@code
   * ctx.summaryCache().get(calleeSig)} (with the same fallback chain {@link
   * io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase#propagateTaintFromCalleeSummary} uses),
   * extracts the per-param {@link Operation.RangeSeed}s, and stores the
   * meet-of-caller-and-callee-seed in {@link #callerSeededRanges}.
   */
  private void propagateRangeFromCalleeSummary(
      io.github.maijunsec.plumb.tac.ir.TacInstruction ins, AnalysisContext ctx) {
    callerSeededRanges.clear();
    String calleeSig = ins.calleeSig;
    if (calleeSig == null) return;
    // Math.min / Math.max are clamp primitives, not ordinary calls. The
    // result's range is the intersection of the arguments' ranges, which is
    // exactly the narrowing a guard would express as
    // `if (x > LIMIT) x = LIMIT;`. Without this, `Math.min(n, 16)` left `n`
    // looking unbounded, so every downstream division / allocation check on the
    // clamped value fired -- a whole class of false positives.
    if (applyMathClamp(ins)) return;
    // The class the callee belongs to is part of the key the summary is stored under, so the
    // lookup goes through the one place that builds the candidate keys. Asking under the bare
    // key alone would read whichever class of that method name was written first.
    FunctionSummary calleeSummary =
        CalleeSummaryKeys.lookup(
                ctx.summaryCache(),
                calleeSig,
                ctx.currentClass(),
                ctx.classHierarchy(),
                ctx.classEdges())
            .summary();
    if (calleeSummary == null) return;
    for (var entry : calleeSummary.paramOps().entrySet()) {
      int i = entry.getKey();
      for (Operation op : entry.getValue()) {
        if (!(op instanceof Operation.RangeSeed seed)) continue;
        if (i >= ins.args.size()) continue;
        io.github.maijunsec.plumb.tac.ir.TacOperand arg = ins.args.get(i);
        if (!(arg instanceof io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar av)) {
          continue;
        }
        Range callerRange = ranges.getOrDefault(av, Range.BOTTOM);
        Range meet;
        if (callerRange.isBottom) {
          meet = seed.range();
        } else {
          meet = callerRange.meet(seed.range());
        }
        callerSeededRanges.put(av, meet);
      }
    }
  }

  /**
   * model {@code Math.min(a, b)} / {@code Math.max(a, b)} as a range clamp.
   *
   * <p>{@code min} yields a value no greater than either argument and no less than the lower of the
   * two; {@code max} is the dual. In range terms both are the MEET (intersection) of the argument
   * ranges when both are known, which is precisely the fact a guard-based narrowing would
   * establish. This is what makes {@code Math.min(n, 16)} suppress the overflow / divide-by-zero /
   * allocation findings that the equivalent {@code if (n > 16) n = 16;} already suppresses.
   *
   * <p>Returns {@code false} when the call is not a recognised clamp, so the caller falls through
   * to the normal summary path.
   */
  private boolean applyMathClamp(io.github.maijunsec.plumb.tac.ir.TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return false;
    String sig = ins.calleeSig;
    if (sig == null) return false;
    boolean isMin =
        sig.equals("Math.min/2")
            || sig.equals("java.lang.Math.min/2")
            || sig.startsWith("Math.min/")
            || sig.startsWith("java.lang.Math.min/");
    boolean isMax =
        sig.equals("Math.max/2")
            || sig.equals("java.lang.Math.max/2")
            || sig.startsWith("Math.max/")
            || sig.startsWith("java.lang.Math.max/");
    if (!isMin && !isMax) return false;
    // args[0] is the synthesised receiver slot; user args are args[1] and args[2].
    if (ins.args.size() < 3) return false;
    Range a = rangeOf(ins.args.get(1));
    Range b = rangeOf(ins.args.get(2));
    if (a.isBottom && b.isBottom) {
      // Neither argument bounded: the clamp tells us nothing.
      return true;
    }
    // A clamp bounds the result on ONE side even when the other argument is unknown:
    //   min(x, K) <= K   and   max(x, K) >= K
    // This is the fact that makes `Math.max(0, Math.min(index, 2))` provably safe
    // even though `index` has no range at all. A plain meet() would NOT work here:
    // meet() treats BOTTOM as "no information" and returns the other side unchanged,
    // which throws away the clamp.
    //
    // For the UNKNOWN side we substitute the declared type's full range, so the
    // arithmetic below behaves uniformly in both the known and unknown cases.
    Range ra = a.isBottom ? Range.ofType(dest.type()) : a;
    Range rb = b.isBottom ? Range.ofType(dest.type()) : b;
    Range result = isMin ? ra.meet(rb) : ra.join(rb);
    if (result.isBottom) {
      // Disjoint: min/max still yields one of the two. Keep the wider so we never
      // under-approximate and invent a false refutation.
      ranges.put(dest, ra.join(rb));
      return true;
    }
    ranges.put(dest, result.withReason(isMin ? "Math.min clamp" : "Math.max clamp"));
    if (ins.args.get(1) instanceof TacOperand.TacVar v1) {
      lineage.put(dest, v1);
    }
    return true;
  }

  /**
   * The ranges a query is answered against: what the program ASSIGNED to each variable.
   *
   * <p><b>Why not the live map.</b> The live map holds the value the last assignment wrote, and a
   * comparison writes into it as well. A comparison states a fact about the PATH the branch takes,
   * while the live map is shared by every path in the function: a parameter compared against 0
   * comes out of the comparison as [0, MAX], every path inherits that, and the arm the branch falls
   * through to -- reached exactly when the comparison does NOT hold -- is refuted as impossible.
   *
   * <p>The assigned map is the join of the values the variable was given, so it is the sound
   * over-approximation of what the variable can hold on any path. The comparison's bound still
   * reaches the variables it flows into: the copy of a bounded variable carries the bound, because
   * the copy was made where the bound held.
   *
   * <p>The caller-seeded ranges are joined in, not met: a seed says what the caller may pass, and
   * the caller may pass anything the program accepts.
   */
  private Map<io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar, Range> withCallerSeededRanges() {
    Map<io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar, Range> base = queryBaseRanges();
    if (callerSeededRanges.isEmpty()) return base;
    Map<io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar, Range> out = new LinkedHashMap<>(base);
    for (var entry : callerSeededRanges.entrySet()) {
      io.github.maijunsec.plumb.tac.ir.TacOperand.TacVar v = entry.getKey();
      Range seed = entry.getValue();
      Range live = out.getOrDefault(v, Range.BOTTOM);
      // Join: keep the wider interval. The
      // caller-seeded range is the
      // intersection of caller-known +
      // callee-summary; widening the live
      // range by it lets us keep the
      // over-approximation guarantee from
      // Range::join semantics.
      Range joined = live.join(seed);
      out.put(v, joined);
    }
    return out;
  }

  /**
   * The range one variable holds, as a query is answered against it.
   *
   * <p><b>Why the last assignment is not always the value.</b> A variable assigned in one block
   * holds one value at a time, and the last assignment before the point being asked about is that
   * value. A variable assigned in several blocks holds a DIFFERENT value on each path, and the last
   * assignment in the linear order is only one of them: the others are still live on the paths that
   * reach the point. The sound value there is the join.
   *
   * <p>The two cases are the difference between a finding and a gap:
   *
   * <ul>
   *   <li>{@code int d = 0; d = 2; 100 / d;} divides by two, not by something between zero and two
   *       -- one block, so the last assignment is the value;
   *   <li>a counter a loop decrements can be negative on the second iteration -- the declaration
   *       and the decrement are in different blocks, so the join is the value.
   * </ul>
   *
   * @param v the variable
   * @return the range, or {@code null} when the program assigns the variable no value it knows
   */
  private Range queryBaseRange(TacOperand.TacVar v) {
    Range joined = assignedRanges.get(v);
    Range live = assignedLive.get(v);
    if (joined != null && !joined.isBottom) {
      java.util.Set<Integer> blocks = assignmentBlocks.get(v);
      if (blocks != null && blocks.size() == 1) {
        if (live != null && !live.isBottom) return live;
      }
      return joined;
    }
    // The join is unknown: one of the values the variable was given is one the analysis
    // cannot see -- it came from outside the program, or from a read it could not resolve.
    // The LAST assignment is still the best statement about the variable, and it is the one
    // the live map has always made.
    if (live != null && !live.isBottom) return live;
    return null;
  }

  /**
   * The ranges a query is answered against, one per variable the program gave a value to.
   *
   * <p>A variable the program assigns no value to has no entry: it is a parameter whose value the
   * caller supplies, or a variable read from somewhere the analysis cannot see. The type's range is
   * what it can hold, and the guards that are in force are what narrow it.
   */
  private Map<TacOperand.TacVar, Range> queryBaseRanges() {
    if (baseRangesDirty || cachedBaseRanges == null) {
      cachedBaseRanges = buildBaseRanges();
      baseRangesDirty = false;
    }
    return cachedBaseRanges;
  }

  /** Build the base map from scratch. */
  private Map<TacOperand.TacVar, Range> buildBaseRanges() {
    Map<TacOperand.TacVar, Range> out = new LinkedHashMap<>();
    for (var entry : assignedRanges.entrySet()) {
      Range r = entry.getValue();
      if (r == null || r.isBottom) continue;
      out.put(entry.getKey(), r);
    }
    for (var entry : assignedLive.entrySet()) {
      TacOperand.TacVar v = entry.getKey();
      Range r = entry.getValue();
      if (r == null || r.isBottom) continue;
      Range joined = assignedRanges.get(v);
      if (joined != null && !joined.isBottom) {
        java.util.Set<Integer> blocks = assignmentBlocks.get(v);
        // Several blocks: the variable holds a different value on each path, and the join is
        // the sound one.
        if (blocks != null && blocks.size() > 1) continue;
      }
      out.put(v, r);
    }
    return out;
  }

  // ─────────── Forward pass ───────────

  /**
   * Read the guards and the false-edge facts that are in force at the instruction being checked.
   *
   * <p>The engine installs a position-indexed guard snapshot for the current function before the
   * checkers walk it. That snapshot is built in the translator's LINEAR layout, so it answers "what
   * was true at instruction N" — which is the path that reaches the instruction — and not "what was
   * true somewhere in this function".
   *
   * <p>The checker's OWN tracker cannot answer that question: the engine walks a function's blocks
   * in reverse post-order, and that order visits a branch's false arm before the true arm's
   * terminator, so a tracker fed in walk order still holds the true arm's guard while the false arm
   * is analysed. The tracker stays as the fallback for a run that has no snapshot (the engine skips
   * the guard pre-pass when path verification is off), which is the behaviour this checker had
   * before the snapshot existed.
   *
   * @param ctx the analysis context
   */
  private void refreshPathScope(AnalysisContext ctx) {
    GuardTracker shared = ctx == null ? null : ctx.functionGuards();
    if (shared != null && shared.hasRecordedPositions() && currentInstructionIndex >= 0) {
      pathGuards = shared.guardsAt(currentInstructionIndex);
      pathFalseEdgeGuards = shared.falseEdgeGuardsAt(currentInstructionIndex);
      pathScopeKnown = true;
      return;
    }
    pathGuards = guardTracker.activeGuards();
    pathFalseEdgeGuards = guardTracker.falseEdgeGuards();
    pathScopeKnown = false;
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    super.checkInstruction(ins, fn, ctx);
    // Where this instruction sits. A guard is in force for a sink only if the guard was
    // established at an earlier instruction, so the guards table is filtered by this index.
    currentInstructionIndex = ctx.currentInstructionIndex();
    // Code that cannot run says nothing about the values of the program. The base class has
    // already seen the instruction -- the taint rules walk the whole function and their
    // behaviour is not changed here -- but the boundary rules must not read a value the dead
    // code assigns, nor report a sink inside it.
    if (deadInstructions.contains(currentInstructionIndex)) return;
    // What was true HERE. The engine's snapshot is indexed by instruction position, so this is
    // the path that reaches this instruction and not the path the walk happens to be on.
    refreshPathScope(ctx);
    guardTracker.track(ins);
    // Note what the instruction holds, before the sink test below reads it: a
    // concatenation is not arithmetic, and the value it produces is a string
    // that the NEXT concatenation needs to know.
    strings.observe(ins);
    switch (ins.kind) {
      case MOVE -> propagateMove(ins);
      case BINOP -> propagateBinop(ins, ctx);
      case UNARYOP -> {
        propagateUnaryop(ins);
        emitNegatedGuard(ins);
      }
      case FIELDLOAD -> propagateFieldLoad(ins);
      case CALL -> {
        propagateRangeFromCalleeSummary(ins, ctx);
        recordAbsCall(ins);
        recordSqrtCall(ins);
        seedCallResultConstant(ins, fn, ctx);
      }
      case BRANCH -> emitConjunctiveGuards(ins);
      default -> {
        /* ARRAYLOAD / ARRAYSTORE / NEWARRAY handled below */
      }
    }
    // A LENGTH the program asked for is a number, and a number the analysis knows
    // is a bound the loop that uses it can be compared with.
    seedKnownLength(ins, ctx);
    recordAssignment(ins);
    // A bound the sink predicate cannot express. The index's range says what the INDEX
    // can be; it says nothing about how long the ARRAY is, and the two questions are
    // different halves of the same hazard.
    checkOwnBound(ins, fn, ctx);
    if (isBoundarySensitive(ins)) {
      String predicate = sinkPredicate(ins, ctx);
      if (predicate == null) return;
      // Ask Z3 whether the sink-constraint is
      // satisfiable given the current path
      // guards ranges.
      if (!isReachable(ctx, predicate, ins)) {
        return;
      }
      reportFinding(ins, fn, ctx, predicate);
    }
  }

  /**
   * Fold the value an instruction assigned into the sound map.
   *
   * <p>An unknown value poisons the join. The live map reads an unknown value as "nothing to add",
   * but here the unknown is the point: a variable that was read from the console can hold anything,
   * and no later assignment narrows that.
   */
  private void recordAssignment(TacInstruction ins) {
    switch (ins.kind) {
      case MOVE, BINOP, UNARYOP, FIELDLOAD, CALL -> {
        /* these assign the destination */
      }
      default -> {
        return;
      }
    }
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    Range r = ranges.get(dest);
    if (r == null) return;
    // The value the variable holds NOW. The sound map below joins every value the variable
    // was given, which is right for two branches and wrong for two assignments in a row:
    // `int d = 0; d = 2; 100 / d;` divides by two, not by something between zero and two.
    assignedLive.put(dest, r);
    baseRangesDirty = true;
    // The block this assignment sits in: an assignment in one block is the last one before
    // anything that follows it, while an assignment in another block may still be live on the
    // path that reaches the point being asked about.
    int block = currentBlock();
    if (block >= 0) {
      assignmentBlocks.computeIfAbsent(dest, k -> new java.util.LinkedHashSet<>()).add(block);
    }
    Range prev = assignedRanges.get(dest);
    if (prev == null) {
      assignedRanges.put(dest, r);
      return;
    }
    if (r.isBottom || prev.isBottom) {
      assignedRanges.put(dest, Range.BOTTOM);
      return;
    }
    assignedRanges.put(dest, prev.join(r));
  }

  private void propagateMove(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (ins.lhs1 instanceof TacOperand.TacVar src) {
      Range rawSrc = ranges.getOrDefault(src, Range.BOTTOM);
      // A copy carries the source's VALUE, so it carries the bounds the source proved
      // too. The live range is the source's ENVELOPE -- the join of every narrowing --
      // so a source that two comparisons bounded from both sides has an envelope that
      // lost one of the bounds. The guard-derived meet is what puts them back, and
      // without it the copy looks unbounded.
      Range effSrc = effectiveRangeOf(src);
      Range prev = ranges.get(dest);
      Range srcRange;
      if (effSrc.equals(rawSrc)) {
        // The source proved nothing beyond its envelope: keep the previous behaviour.
        srcRange = rawSrc;
      } else if (prev == null) {
        // The destination held nothing before: it holds the copy and nothing else.
        srcRange = effSrc;
      } else if (prev.isBottom) {
        // The destination held an unknown value on another path: unknown stays unknown.
        srcRange = prev;
      } else {
        // The destination may also hold a value from another path, so the union is the
        // sound combination. Dropping that value would hide a finding it causes.
        srcRange = prev.join(effSrc);
      }
      ranges.put(dest, srcRange);
      // Record direct lineage so a later
      // narrowing of `src`'s range can
      // cascade to `dest` (and through it
      // to whatever was MOVE-copied from
      // `dest`). Without this, 's
      // `int x = a; if (a < MAX-5) { x++; }`
      // pattern leaves x with the OLD range
      // of a (BOTTOM), and Z3 can't prove
      // x++ is safe.
      lineage.put(dest, src);
    } else if (ins.lhs1 instanceof TacOperand.Const c) {
      // `MOVE dest = Const` — IR uses MOVE
      // for both var and const sources;
      // we treat constants here so the
      // range is set, not just left as
      // BOTTOM.
      Long lv = constantValue(c);
      if (lv != null) {
        ranges.put(dest, Range.ofConst(lv));
        // Const sources don't have a
        // lineage (they don't change);
        // drop any prior lineage so the
        // const wins.
        lineage.remove(dest);
      } else {
        ranges.put(dest, Range.BOTTOM.withReason("const non-numeric"));
        lineage.remove(dest);
      }
    }
    // A new value for this variable: the guards proved about the OLD value say nothing about it.
    // `if (data > 100) { ... } data = 5; data * 2;` -- the `data > 100` bound does not hold after
    // the assignment, and keeping it would let the rule refute a multiplication that can overflow.
    guards.remove(dest);
  }

  /**
   * Cascade a narrowed range through the MOVE graph: BFS from {@code source}, narrowing every
   * {@code y} whose lineage ultimately points back at {@code source} (chains {@code z = y; y = x; x
   * = a}).
   */
  /**
   * The range a variable has, narrowed by the guards that are in force where it stands.
   *
   * <p>The live map holds the ENVELOPE of every narrowing the variable has seen, because a
   * path-insensitive map cannot know which narrowing happened on the path that reaches the sink.
   * Two comparisons that bound the variable from both sides therefore leave an envelope that lost
   * one of the bounds. The guards hold the bounds themselves, and their meet is what puts them back
   * together.
   *
   * <p>This is the same meet {@link #withGuardsMetRanges} performs at query time, applied to one
   * variable: a copy of the variable has to carry it too.
   *
   * <p>The guards that are in force are the ones the engine's path-scoped snapshot carries at this
   * position, so the meet is path-scoped: a guard that holds on one arm does not narrow the other
   * arm, and a guard that holds on neither arm of a join does not narrow what follows the join.
   */
  private Range effectiveRangeOf(TacOperand.TacVar v) {
    Range base = queryBaseRange(v);
    Range r = base == null ? Range.BOTTOM : base;
    java.util.List<GuardFact> facts = guards.get(v);
    if (facts == null) return r;
    Range narrowed = r;
    for (GuardFact gf : facts) {
      if (!isInForce(gf)) continue;
      Range bound = guardInterval(gf.desc);
      if (bound == null) continue;
      Range met = narrowed.meet(bound);
      // A disjoint intersection cannot happen on a sound path, and keeping the wider range
      // is the conservative direction.
      if (!met.isBottom) narrowed = met;
    }
    return narrowed;
  }

  /**
   * The range a variable has where the instruction being checked stands, narrowed by the guards
   * that are in force there.
   *
   * <p>A subclass asks this when the question it has is about a value OTHER than the one the sink
   * predicate names -- the LENGTH an allocation was given, say, whose bound the index's own range
   * cannot hold.
   *
   * @param v the variable
   * @return the range at this position; {@link Range#BOTTOM} when nothing is known
   */
  protected Range effectiveRangeAt(TacOperand.TacVar v) {
    return effectiveRangeOf(v);
  }

  /**
   * The interval a guard's description puts on its variable, or {@code null} when the description
   * is not a comparison against a literal.
   */
  private static Range guardInterval(String desc) {
    if (desc == null) return null;
    java.util.regex.Matcher m = GUARD_BOUND_PATTERN.matcher(desc);
    if (!m.find()) return null;
    String sym = m.group(2);
    long lit;
    try {
      lit = Long.parseLong(m.group(3));
    } catch (NumberFormatException nfe) {
      return null;
    }
    return switch (sym) {
      case "<" -> Range.of(Long.MIN_VALUE / 2, lit - 1);
      case "<=" -> Range.of(Long.MIN_VALUE / 2, lit);
      case ">" -> Range.of(lit + 1, Long.MAX_VALUE / 2);
      case ">=" -> Range.of(lit, Long.MAX_VALUE / 2);
      default -> null;
    };
  }

  /**
   * The value an operand holds, when the analysis knows it exactly.
   *
   * @param op the operand
   * @return the value, or {@code null} when it is not known
   */
  protected Long knownValueOf(TacOperand op) {
    Range r = rangeOf(op);
    if (r == null || r.isBottom || r.lo != r.hi) {
      return null;
    }
    return r.lo;
  }

  /**
   * The upper bound a LOOP puts on the variable, where the instruction being checked stands.
   *
   * <p><b>Why the counter of a loop needs this.</b> The counter is incremented AFTER the access
   * that uses it, and the engine walks every block once, so the values the counter was assigned do
   * not say how far it counted -- they say it started at zero. The loop's condition says the rest:
   * {@code for (int i = 0; i &lt; items.length; i++)} holds in the body, so the counter is below
   * the length there.
   *
   * <p><b>Why the loop's condition and not a guard.</b> A guard states an upper bound, and an upper
   * bound is not a value the program reaches: {@code int i = 5; if (i &lt; 10) { arr[i] = 1; }}
   * says the index is at most 9, and the index is 5. The loop's condition is different: the counter
   * walks up to the bound, so the bound IS a value the counter takes.
   *
   * @param v the variable
   * @return the upper bound, or {@code null} when no loop bounds it here
   */
  protected Long loopUpperBoundOn(TacOperand.TacVar v) {
    if (v == null || currentInstructionIndex < 0 || loopBounds == null) {
      return null;
    }
    Long bound = null;
    for (LoopBounds.Loop loop : loopBounds.loopsAt(currentInstructionIndex)) {
      if (!loop.counted().equals(v)) {
        continue;
      }
      Long c = knownValueOf(loop.bound());
      if (c == null) {
        // The bound is a number the analysis does not know: the loop says nothing the rule can
        // use.
        continue;
      }
      long upper = loop.inclusive() ? c : c - 1;
      // Two loops that bound the same variable hold at once, so the tighter of the two is the
      // bound.
      if (bound == null || upper < bound) {
        bound = upper;
      }
    }
    return bound;
  }

  private void propagate(TacOperand.TacVar source) {
    Deque<TacOperand.TacVar> queue = new ArrayDeque<>();
    Set<TacOperand.TacVar> visited = new LinkedHashSet<>();
    queue.add(source);
    while (!queue.isEmpty()) {
      TacOperand.TacVar cur = queue.poll();
      if (!visited.add(cur)) continue;
      Range curRange = ranges.get(cur);
      if (curRange == null || curRange.isBottom) continue;
      for (var e : lineage.entrySet()) {
        TacOperand.TacVar y = e.getKey();
        TacOperand.TacVar parent = e.getValue();
        if (parent != cur) continue;
        Range oldY = ranges.getOrDefault(y, Range.BOTTOM);
        Range joined = oldY.join(curRange);
        if (!joined.equals(oldY)) {
          ranges.put(y, joined);
          queue.add(y);
        }
      }
    }
  }

  private void propagateConst(TacInstruction ins) {
    // No-op: TAC constants arrive via
    // MOVE dest = Const (no dedicated CONST
    // kind). propagateMove handles them.
  }

  private void propagateBinop(TacInstruction ins, AnalysisContext ctx) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    Range a = rangeOf(ins.lhs1);
    Range b = rangeOf(ins.lhs2);
    Range result =
        switch (ins.binop) {
          case ADD -> a.add(b);
          case SUB -> a.sub(b);
          case MUL -> a.mul(b);
          case DIV, MOD -> {
            // Division: if divisor is a known
            // non-zero constant, the result is
            // a finite range; otherwise
            // BOTTOM (we can't reason about
            // the result safely).
            if (b.isBottom || b.canBeZero()) {
              yield Range.BOTTOM.withReason("divisor may be 0");
            }
            // Two integer constants fold to a known integer. The operands have to be
            // integer literals: integer division truncates and stays an integer, while
            // floating-point division does neither, so folding `100.0 / 3.0` to 33 would
            // put a number in the lattice that the program never holds.
            //
            // This is what makes a bound written as a folded constant visible. Juliet's
            // CWE-191 safe form guards the multiplication with `data > (Byte.MIN_VALUE/2)`,
            // which the IR reaches as `(-128 DIV 2)`; while the division stayed unevaluated
            // the guard's bound was unknown, the multiplication looked unbounded, and the
            // rule reported a multiplication that cannot underflow.
            if (ins.lhs1 instanceof TacOperand.Const c1
                && ins.lhs2 instanceof TacOperand.Const c2) {
              Long x = asLong(c1);
              Long y = asLong(c2);
              if (x != null && y != null && y != 0) {
                if (ins.binop == BinaryOperator.DIV) {
                  // Long.MIN_VALUE / -1 overflows, and the program would see the wrapped
                  // value rather than the mathematical one. Leave it unknown.
                  if (x == Long.MIN_VALUE && y == -1) {
                    yield Range.BOTTOM.withReason("division overflows");
                  }
                  yield Range.ofConst(x / y);
                }
                yield Range.ofConst(y == -1 ? 0 : x % y);
              }
            }
            yield Range.BOTTOM; // safe range is hard; keep BOTTOM
          }
          default -> Range.BOTTOM;
        };
    ranges.put(dest, result);
    // Also handle guarded comparisons:
    // if this is `BRANCH t` we
    // already handled it in guardTracker.track.
    if (ins.binop == BinaryOperator.LT
        || ins.binop == BinaryOperator.LE
        || ins.binop == BinaryOperator.GT
        || ins.binop == BinaryOperator.GE) {
      // On `c = a < b` we can refine `a`'s
      // range when `b` is a known single-
      // point value — either a literal
      // constant (existing case) or a
      // single-point TacVar (
      // `a < MAX-5` where MAX-5 was
      // computed into a temp). The
      // single-point TacVar case was
      // missed before , which is
      // why the safe-guard case in the
      // user brief still fired.
      if (ins.lhs2 instanceof TacOperand.Const c && ins.lhs1 instanceof TacOperand.TacVar lv) {
        Long cv = constantValue(c);
        if (cv != null) {
          Long exact = exactValue(lv.name());
          if (exact != null) {
            // The value is known exactly, so the comparison cannot narrow it: it says which way
            // the value goes, not what the value is. Narrowing here would join the two ranges
            // into an envelope that is neither -- a byte of 2 compared with 0 would end up in
            // [-128, 2], and a multiplication of that looks like an underflow.
            ranges.put(lv, Range.ofConst(exact));
            // A comparison that does not hold for this value is not a fact about this path.
            // Emitting it would put a contradiction into the path condition of every sink that
            // comes after it, and a contradiction refutes findings that are real.
            if (holdsExactly(exact, ins.binop, cv)) {
              emitGuard(lv, ins.binop, String.valueOf(cv));
            }
            propagate(lv);
          } else {
            ranges.merge(
                lv, narrowFromCompare(lv, ins.binop, cv, assignedRanges.get(lv)), Range::join);
            emitGuard(lv, ins.binop, String.valueOf(cv));
            propagate(lv);
          }
        }
      }
      if (ins.lhs1 instanceof TacOperand.Const c && ins.lhs2 instanceof TacOperand.TacVar rv) {
        Long cv = constantValue(c);
        if (cv != null) {
          Long exact = exactValue(rv.name());
          if (exact != null) {
            ranges.put(rv, Range.ofConst(exact));
            if (holdsExactly(exact, flipOp(ins.binop), cv)) {
              emitGuard(rv, flipOp(ins.binop), String.valueOf(cv));
            }
            propagate(rv);
          } else {
            ranges.merge(
                rv,
                narrowFromCompare(rv, flipOp(ins.binop), cv, assignedRanges.get(rv)),
                Range::join);
            emitGuard(rv, flipOp(ins.binop), String.valueOf(cv));
            propagate(rv);
          }
        }
      }
      // Single-point TacVar RHS.
      // If `b` is a known single-point var
      // (e.g. `t_t2 = MAX-5` followed by
      // `a < t_t2`), use its concrete
      // range to narrow `a`.
      if (ins.lhs1 instanceof TacOperand.TacVar lv && ins.lhs2 instanceof TacOperand.TacVar rv) {
        Range rhsRange = ranges.get(rv);
        if (rhsRange != null && !rhsRange.isBottom && rhsRange.lo == rhsRange.hi) {
          long cv = rhsRange.lo;
          ranges.merge(
              lv, narrowFromCompare(lv, ins.binop, cv, assignedRanges.get(lv)), Range::join);
          emitGuard(lv, ins.binop, String.valueOf(cv));
          propagate(lv);
        }
        Range lhsRange = ranges.get(lv);
        if (lhsRange != null && !lhsRange.isBottom && lhsRange.lo == lhsRange.hi) {
          long cv = lhsRange.lo;
          ranges.merge(
              rv,
              narrowFromCompare(rv, flipOp(ins.binop), cv, assignedRanges.get(rv)),
              Range::join);
          emitGuard(rv, flipOp(ins.binop), String.valueOf(cv));
          propagate(rv);
        }
      }
      // The comparison may be against the RESULT of an absolute value. The bound then says
      // something about the value the absolute value was taken of, and that value is the one the
      // arithmetic downstream uses. The bound is recorded as a fact of the comparison's result;
      // it becomes a guard only where a branch asks for it.
      recordAbsBoundFact(ins);
    }
    if (ins.binop == BinaryOperator.NE
        && ins.lhs1 instanceof TacOperand.TacVar nv
        && ins.lhs2 instanceof TacOperand.Const nc
        && ins.dest instanceof TacOperand.TacVar ndest) {
      // A comparison that proves a variable different from the minimum of its type. The
      // absolute value of the minimum is the minimum itself, so `abs(x) <= k` says nothing
      // about it unless the program ruled it out first.
      Long lit = asLong(nc);
      Long min = typeMinimum(nv.type());
      if (lit != null && min != null && lit.longValue() == min.longValue()) {
        minExcludedFacts.computeIfAbsent(ndest, k -> new java.util.LinkedHashSet<>()).add(nv);
      }
    }
    if (ins.binop == BinaryOperator.LAND && ins.dest instanceof TacOperand.TacVar conjDest) {
      // A conjunction carries the facts of the comparisons it conjoins.
      java.util.Map<TacOperand.TacVar, Long> bounds =
          absBoundFacts.computeIfAbsent(conjDest, k -> new java.util.LinkedHashMap<>());
      java.util.Set<TacOperand.TacVar> excluded =
          minExcludedFacts.computeIfAbsent(conjDest, k -> new java.util.LinkedHashSet<>());
      for (TacOperand side : new TacOperand[] {ins.lhs1, ins.lhs2}) {
        if (!(side instanceof TacOperand.TacVar sv)) continue;
        java.util.Map<TacOperand.TacVar, Long> sb = absBoundFacts.get(sv);
        if (sb != null) bounds.putAll(sb);
        java.util.Set<TacOperand.TacVar> se = minExcludedFacts.get(sv);
        if (se != null) excluded.addAll(se);
      }
    }
  }

  private void propagateUnaryop(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    recordCast(ins);
    // The operand is not always a variable: `data = -1.0f` reaches the IR as a negation of a
    // literal, and a literal is a known value. Reading the operand through rangeOf keeps that
    // fact instead of dropping it on the floor, which left every float initialiser looking
    // unknown to the rules.
    Range srcRange = rangeOf(ins.lhs1);
    Range result =
        switch (ins.unop) {
          case NEG -> srcRange.neg();
          case PRE_INC, POST_INC -> srcRange.add(Range.ofConst(1));
          case PRE_DEC, POST_DEC -> srcRange.sub(Range.ofConst(1));
          default -> Range.BOTTOM;
        };
    ranges.put(dest, result);
    // Note: do NOT remove lineage[dest].
    // PRE_INC on `x` updates x in-place;
    // x may still inherit narrowing from its
    // original source (e.g. `int x = a;
    // ++x` means x is a+1 but lineage[x] =
    // a). Removing the lineage breaks the
    // cascade for in-place unary
    // ops on MOVE-copied vars.
  }

  private void propagateFieldLoad(TacInstruction ins) {
    // FIELDLOAD: dest = lhs1.fieldName
    //
    // — special-case well-known
    // static-final constants. The receiver
    // (lhs1) is the Class object; we look
    // up the value by (className, fieldName)
    // so `Integer.MAX_VALUE` (2147483647)
    // and `Byte.MAX_VALUE` (127) get the
    // correct type-aware range.
    //
    // General field-range tracking (for
    // instance fields) is out of scope
    // here — that's territory.
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    String className = receiverClassName(ins.lhs1);
    Range known = lookupStaticFinal(className, ins.fieldName);
    if (known != null) {
      ranges.put(dest, known);
    } else {
      ranges.put(dest, Range.BOTTOM.withReason("field-load"));
    }
    lineage.remove(dest);
  }

  /**
   * Return the simple class name of the FIELDLOAD receiver (lhs1), or null if we can't determine
   * it. The receiver type is what tells us whether {@code MAX_VALUE} is {@code Integer.MAX_VALUE}
   * (2147483647) or {@code Byte.MAX_VALUE} (127).
   *
   * <p>Heuristic: when {@code lhs1} has no recorded class (TacType.UNKNOWN), fall back to the
   * receiver var name. The TacTranslator often assigns {@code newTemp(TacType.UNKNOWN)} but keeps
   * the simple class name in the var name when the source-level expression was a class reference.
   */
  private static String receiverClassName(TacOperand lhs1) {
    if (!(lhs1 instanceof TacOperand.TacVar v)) return null;
    TacType t = v.type();
    if (t != null && t.kind() == TacType.Kind.CLASS) {
      String fqn = t.className();
      if (fqn != null) {
        int dot = fqn.lastIndexOf('.');
        return dot >= 0 ? fqn.substring(dot + 1) : fqn;
      }
    }
    // Fallback: parse the var name. The
    // IR often uses the simple class name
    // as the temp var name when the value
    // is a Class object (e.g. `t_t0` named
    // "Integer" for `Integer.class`).
    String name = v.name();
    // Strip trailing dots etc.
    if (name.isEmpty()) return null;
    // Skip generic-sounding names like t_t0.
    if (name.startsWith("t_t") || name.startsWith("_")) return null;
    return name;
  }

  /**
   * Return the concrete Range of a well-known static-final field given the simple class name and
   * the field name. Returns null if the field is not in the table (e.g. user-defined constants ?
   * those go through FIELDSTORE tracking which is out of scope here).
   */
  private static Range lookupStaticFinal(String className, String fieldName) {
    if (className == null || fieldName == null) return null;
    // Map of (className, fieldName) → Range.
    // Encoding: pre-built static map keyed
    // by `className + "." + fieldName`.
    return STATIC_FINAL_TABLE.get(className + "." + fieldName);
  }

  /**
   * Table of well-known static-final field values. Only compile-time constants that appear as
   * FIELDLOAD in TAC (not as literal Const).
   */
  private static final Map<String, Range> STATIC_FINAL_TABLE = new LinkedHashMap<>();

  static {
    // Integer family
    STATIC_FINAL_TABLE.put("Integer.MAX_VALUE", Range.ofConst(2147483647L));
    STATIC_FINAL_TABLE.put("Integer.MIN_VALUE", Range.ofConst(-2147483648L));
    STATIC_FINAL_TABLE.put("Integer.SIZE", Range.ofConst(32L));
    STATIC_FINAL_TABLE.put("Integer.BYTES", Range.ofConst(4L));
    // Long family
    STATIC_FINAL_TABLE.put("Long.MAX_VALUE", Range.ofConst(Long.MAX_VALUE));
    STATIC_FINAL_TABLE.put("Long.MIN_VALUE", Range.ofConst(Long.MIN_VALUE));
    STATIC_FINAL_TABLE.put("Long.SIZE", Range.ofConst(64L));
    STATIC_FINAL_TABLE.put("Long.BYTES", Range.ofConst(8L));
    // Short family
    STATIC_FINAL_TABLE.put("Short.MAX_VALUE", Range.ofConst(32767L));
    STATIC_FINAL_TABLE.put("Short.MIN_VALUE", Range.ofConst(-32768L));
    // Byte family
    STATIC_FINAL_TABLE.put("Byte.MAX_VALUE", Range.ofConst(127L));
    STATIC_FINAL_TABLE.put("Byte.MIN_VALUE", Range.ofConst(-128L));
    STATIC_FINAL_TABLE.put("Byte.SIZE", Range.ofConst(8L));
    STATIC_FINAL_TABLE.put("Byte.BYTES", Range.ofConst(1L));
    // Character family
    STATIC_FINAL_TABLE.put("Character.MAX_VALUE", Range.ofConst(65535L));
    STATIC_FINAL_TABLE.put("Character.MIN_VALUE", Range.ofConst(0L));
    STATIC_FINAL_TABLE.put("Character.SIZE", Range.ofConst(16L));
    STATIC_FINAL_TABLE.put("Character.BYTES", Range.ofConst(2L));
  }

  private void propagatePhi(TacInstruction ins) {
    // TAC doesn't have a dedicated PHI kind
    // (uses MOVE / MOVE-merge at join
    // blocks). No-op for now; future +
    // work can introduce explicit phi
    // tracking if needed.
  }

  // ─────────── Guards ───────────

  /**
   * Was the value of {@code v} bounded by {@code op} against literal {@code literal}? Push the
   * guard onto the {@link GuardStore} so other checkers can consume it.
   */
  private void emitGuard(TacOperand.TacVar v, BinaryOperator op, String literal) {
    // emit the operator as a Z3 DSL symbol
    // (`<`, `>`, `<=`, `>=`) rather than the Java
    // enum's `toString()` form (`LT`, `GT`, ...),
    // which the LocalSolverBridge does not
    // recognise and would silently leave the guard
    // uninterpreted (forcing a conservative SAT
    // and a spurious finding). Flip the operator
    // for the `literal on LHS, var on RHS` case
    // upstream before calling emitGuard, so the
    // raw `op` here is always in the
    // `var <op> literal` shape.
    String opSym =
        switch (op) {
          case LT -> "<";
          case LE -> "<=";
          case GT -> ">";
          case GE -> ">=";
          default -> op.toString();
        };
    String desc = v.name() + " " + opSym + " " + literal;
    // append rather than overwrite so nested
    // BRANCH guards on the same variable stack up
    // and all reach the Z3 conjunction in isReachable.
    //
    // The instruction index travels with the guard: a sink may only use the guards that were
    // established before it, otherwise a guard proved on a sibling branch narrows the bounds of
    // this branch too.
    guards
        .computeIfAbsent(v, k -> new java.util.ArrayList<>())
        .add(new GuardFact(desc, currentInstructionIndex, null, v.name(), op, literal));
  }

  /**
   * Record the bound that the NEGATION of a comparison establishes.
   *
   * <p><b>Why the checker needs its own copy of it.</b> The path condition this checker hands to
   * the solver is built from {@link #guards} -- the table this checker fills at every comparison --
   * and a guard from that table only joins the conjunction when the engine's path snapshot carries
   * an equivalent one. The comparison {@code v < L} puts {@code v < L} in the table, and the branch
   * that tests {@code !(v < L)} establishes {@code v >= L}. The two do not match, so the
   * comparison-as-written is left out of the path condition, and the negated bound is not in the
   * table to be left in.
   *
   * <p>That is why a guard written as a negation behaved differently from the same guard written
   * the other way round: the negated arm was analysed with an EMPTY path condition, and an empty
   * path condition refutes nothing.
   *
   * <p>The bound comes from the tracker, which is where the negation was resolved -- see {@link
   * GuardTracker#negatedBoundFor}.
   *
   * @param ins the instruction
   */
  private void emitNegatedGuard(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    for (GuardTracker.Guard g : guardTracker.negatedBoundFor(dest)) {
      if (g.boundedVar() == null) continue;
      emitGuard(g.boundedVar(), g.op(), g.literalDescription());
    }
  }

  /**
   * Is the guard in force at the instruction being checked?
   *
   * <p><b>The scope is the PATH, not the position.</b> A guard is a fact about the path that
   * reaches the sink, so the question is not "was this guard established before the sink?" but
   * "does this guard hold on the path the sink is on?".
   *
   * <p>The two questions differ, and the difference is where real findings go missing. In
   *
   * <pre>{@code
   * if (length >= 0 && length < data.length) {
   *   int ok = data[length];    // in bounds: the guard holds here
   * } else {
   *   int bad = data[length];    // OUT of bounds: the guard does NOT hold here
   * }
   * }</pre>
   *
   * the guard is established before BOTH accesses, so the position says it is in force at both, and
   * the else arm's access is refuted as impossible -- a finding that is real. The path says
   * otherwise: the engine's snapshot carries the guard at the first access and carries nothing at
   * the second, because the else arm is reached exactly when the guard fails.
   *
   * <p>The engine's snapshot is built in the translator's LINEAR layout, so it answers "what was
   * true at instruction N". It is the same snapshot every other path-sensitive consumer reads.
   *
   * <p>When there is no snapshot (the engine skips the guard pre-pass when path verification is
   * off) the answer falls back to the position, which is the behaviour this checker had before the
   * snapshot existed. A guard the snapshot cannot describe -- an absolute-value bound, which has no
   * comparison of its own -- falls back to the position as well.
   *
   * @param gf the guard
   * @return true when the guard holds on the path that reaches the instruction being checked
   */
  private boolean isInForce(GuardFact gf) {
    if (currentInstructionIndex < 0) return true;
    if (!pathScopeKnown || gf.varName == null || gf.op == null) {
      return gf.instructionIndex < currentInstructionIndex;
    }
    return pathCarries(gf);
  }

  /**
   * Does the engine's path-scoped snapshot carry this guard at the instruction being checked?
   *
   * <p>The snapshot names a guard by the variable it bounds, the operator and the literal, which is
   * exactly what a {@link GuardFact} records, so the two can be compared field by field.
   *
   * @param gf the guard
   * @return true when the snapshot carries an equivalent guard
   */
  private boolean pathCarries(GuardFact gf) {
    for (GuardTracker.Guard g : pathGuards) {
      if (g.boundedVar() == null) continue;
      if (!g.boundedVar().name().equals(gf.varName)) continue;
      if (g.op() != gf.op) continue;
      if (!sameLiteral(g.literalDescription(), gf.literal)) continue;
      return true;
    }
    return false;
  }

  /**
   * Does the path that reaches the instruction being checked prove that the index is a valid
   * position in the array?
   *
   * <p><b>Why the question is asked of the PATH and not of the index's range.</b> The index's range
   * says what values the program GAVE it, and a guard says what values it may hold HERE. A program
   * that guards its index -- {@code if (i < items.length) { items[i] = 1; }} -- proves the access
   * is inside the array, and a rule that reports it anyway reports a fact the program already
   * refuted.
   *
   * <p><b>Why both bounds are needed.</b> An index that is only bounded from above may still be
   * negative, and a negative index is out of bounds too -- in every language, and in Python most of
   * all, where a negative index counts from the end.
   *
   * @param index the index the program uses
   * @param array the array the index goes into
   * @return true when the index is proven to be inside the array on this path
   */
  protected boolean isIndexProvenInRange(TacOperand.TacVar index, TacOperand.TacVar array) {
    return guardTracker.isIndexProvenInRange(pathGuards, pathFalseEdgeGuards, index, array);
  }

  /**
   * Do the two sides spell the same bound?
   *
   * <p>The two sides read the same literal in different vocabularies: the checker reads the value
   * it knows, which is an integer ({@code "0"}), while the tracker reads the constant as it was
   * written, which in a language without an integer type is a floating-point one ({@code "0.0"}).
   * The numbers are the same, so the bounds are the same.
   *
   * <p>A literal that is not a number at all -- a constant's name, {@code "Byte.MAX_VALUE"} -- is
   * compared as text.
   */
  private static boolean sameLiteral(String a, String b) {
    if (a == null || b == null) return java.util.Objects.equals(a, b);
    if (a.equals(b)) return true;
    Double da = parseDoubleLiteral(a);
    Double db = parseDoubleLiteral(b);
    if (da == null || db == null) return false;
    return da.equals(db);
  }

  /** The number a literal description denotes, or {@code null} when it denotes none. */
  private static Double parseDoubleLiteral(String literal) {
    if (literal == null) return null;
    String text = literal.trim();
    if (text.isEmpty()) return null;
    try {
      return Double.parseDouble(text);
    } catch (NumberFormatException nfe) {
      return null;
    }
  }

  /**
   * Test whether the sink predicate is reachable given the current path guards + ranges.
   *
   * <p>The test is: can the conjunction of (all known path guards) AND (sink predicate) be
   * satisfied? If UNSAT, the path can't reach the sink and we don't report.
   *
   * <p>Three-tier:
   *
   * <ol>
   *   <li><b>Range fast-path</b> — if all sink variables have concrete single-point ranges and the
   *       predicate is trivially false under those values, UNSAT without calling the bridge.
   *   <li>Bridge check (conjoin all known guards + sink predicate, ask SAT).
   * </ol>
   */
  private boolean isReachable(AnalysisContext ctx, String sinkPredicate, TacInstruction ins) {
    // Tier -2 NE-zero quick check. See
    // isRefutedByNonZeroGuard for full rationale.
    // Short version: the classic CWE-369 false positive is
    // `if (data != 0) { 100 / data; }`. Tier 0
    // (range bounds) can't refute `data == 0`
    // because the range is wide; Tier 1 (Z3) is
    // missing the NE guard string because
    // `emitGuard` only emits BOUNDING_OPS. This
    // hook fires BEFORE Tier 0 so the cheap
    // NE-vs-sink check short-circuits both tiers.
    if (sinkPredicate != null && isRefutedByNonZeroGuard(ctx, sinkPredicate)) {
      return false;
    }
    // Tier -1 type-bound refutation. The
    // classic /772a-blind cases look like
    // `(data < -2147483648)` (data is int — that
    // literal is below Integer.MIN_VALUE, so the
    // comparison is provably false regardless of
    // the data range). Tier 0 only handles
    // ranges recorded in `ranges`/`guards`; the
    // type's own [-MIN, MAX] bound is not in those
    // structures, so these semantic-impossible
    // predicates fall through to Tier 1, where
    // the LocalSolverBridge treats `data` as a
    // free variable and conservatively returns
    // SAT. parses the predicate and refutes
    // any compare whose literal is provably
    // outside the var's declared type.
    //
    // E2E outcome ( investigation):
    // 2016 over-refutations of `((t_t0 - -128)) <
    // -2147483648` style predicates where the
    // arithOp shifts the var's value out of the
    // type range entirely (e.g. byte `t_t0 + 128`
    // is always ≥ 0, so `< MIN` is always true
    // and the predicate IS reachable, not
    // refutable). 's `adjLit` adjustment
    // trick (treating `(var + k) < lit` as
    // `var < lit - k` and comparing against
    // typeR.lo) is correct in the *single-var-no-
    // shift* case but under-refutes the post-shift
    // value (a byte + 128 is in [0, 255], not in
    // [-128, 127]). Reverted before ship; the
    // LocalSolverBridge already correctly handles
    // the no-shift case (see smoke test
    // in TestSolver3.java), so is redundant
    // for the case it tries to address.
    //
    // reverted: do not invoke the helper.
    // temporarily meet the in-ranges map
    // with ranges derived from the active guard
    // stack (one-shot, no Map mutation — preserves
    // the `Range::join` path-insensitive
    // over-approximation between BRANCH back-edges).
    // This lets Tier 0 (`intervalRefutesSinkPredicate`)
    // see the conjuncted range and refute nested-guard
    // patterns like `if (data > 0) { if (data < 63) {
    // data * 2 }}` without requiring a worklist
    // re-analysis (the blocker 1 of ).
    //
    // also fold in the per-fn caller-seeded
    // ranges from the most recent CALL (if any).
    // Layered: live ranges -> guards meet -> caller
    // seeds join. Same read-only discipline as
    // never mutates `ranges`.
    Map<TacOperand.TacVar, Range> effective = withGuardsMetRanges(withCallerSeededRanges());
    if (intervalRefutesSinkPredicateWith(sinkPredicate, effective)) {
      return false;
    }
    // Tier 1: build bindings from single-point
    // ranges per-variable range guard clauses.
    Map<String, Object> bindings = new LinkedHashMap<>();
    StringBuilder conjunction = new StringBuilder();
    for (var entry : effective.entrySet()) {
      Range r = entry.getValue();
      if (!r.isBottom) {
        if (r.lo == r.hi) {
          bindings.put(entry.getKey().name(), r.lo);
        } else {
          String g =
              "("
                  + entry.getKey().name()
                  + " >= "
                  + r.lo
                  + " && "
                  + entry.getKey().name()
                  + " <= "
                  + r.hi
                  + ")";
          if (conjunction.length() > 0) conjunction.append(" && ");
          conjunction.append(g);
        }
      }
    }
    for (java.util.List<GuardFact> guardList : guards.values()) {
      for (GuardFact gf : guardList) {
        if (!isInForce(gf)) continue;
        if (conjunction.length() > 0) conjunction.append(" && ");
        conjunction.append("(").append(gf.desc).append(")");
      }
    }
    if (conjunction.length() > 0) {
      conjunction.append(" && ");
    }
    conjunction.append("(").append(sinkPredicate).append(")");
    SolverZ3Bridge bridge = solverBridge();
    if (bridge == null) return true;
    SolverZ3Bridge.Result r;
    try {
      r = bridge.check(conjunction.toString(), bindings);
    } catch (NoClassDefFoundError ncde) {
      // in rare cases (e.g. shade-plugin inner-class loader
      // issues when scanning very large merged directories), the
      // bridge's transitive classes may not be loadable. Treat as
      // "solver unavailable" → conservatively report (SAT) so the
      // scanner can finish rather than crashing mid-run. The next
      // scan with the same JAR will re-evaluate.
      return true;
    } catch (RuntimeException re) {
      // Malformed predicate or unexpected solver failure: report
      // conservatively. Same rationale as above.
      return true;
    }
    if (r == SolverZ3Bridge.Result.UNSAT) {
      return false;
    }
    return true; // SAT / UNKNOWN → report
  }

  /**
   * Tier -2 NE-zero quick check. The classic CWE-369 false positive comes from Juliet {@code good*}
   * functions that gate a divisor with an explicit non-zero check, e.g.:
   *
   * <pre>{@code
   * if (data != 0) {
   *     IO.writeLine("" + (100 / data));
   * }
   * }</pre>
   *
   * <p>Plumb's DivZero sink predicate is {@code "(data == 0)"}. Tier 0 (interval ranges) cannot
   * refute it because the {@code data} range is {@code [-Integer.MAX_VALUE, +Integer.MAX_VALUE]} —
   * a range that includes 0. Tier 1 (Z3 SMT) <em>would</em> refute the conjunction {@code (data ==
   * 0) ∧ (data != 0)}, but the active guard for {@code data} is recorded only in {@link
   * GuardTracker#activeGuards} (NON_ZERO_OPS path); the {@code BoundaryConstraintChecker#guards}
   * map (which Tier 1 consults via {@link #emitGuard}) only carries BOUNDING_OPS guards
   * (LT/LE/GT/GE), and the {@code withGuardsMetRanges} Tier-0 helper doesn't recognise NE either.
   * So the NE guard never reaches Z3 and the finding fires as a false positive.
   *
   * <p>This helper is the cheap Tier-2 patch: parse the sink predicate to extract the {@code (var
   * <op> <literal>)} shape, then scan the active guard stack for a matching {@code (var NE
   * <literal>)} guard. If found, the conjunction is UNSAT (the divisor can't equal the literal
   * because the guard says it can't) → return {@code true} → don't fire.
   *
   * <h2>Limitation (deliberate)</h2>
   *
   * <p>Only handles the literal-on-RHS shape {@code var != <literal>} (and the symmetric {@code
   * <literal> != var} emitted via {@code recordCompareIfApplicable}'s flipped branch). General
   * {@code data < c1 || data > c2} ranges that exclude 0 are not handled here -- Tier 0's {@code
   * withGuardsMetRanges} already meets those into the effective range and refutes when the literal
   * 0 is outside. Future R-Round could lift this helper to a generic "active-guards vs.
   * sink-predicate" SMT mini- solver, but keeps the surface tight.
   *
   * <h2>Why not just emit NE into {@code guards}</h2>
   *
   * <p>NE guards carry no useful <em>narrowing</em> information for the Range lattice (the variable
   * could still be any value except the literal), so emitting them would inflate the Tier-1
   * conjunction without helping Tier 0. The proper destination is a separate {@code nonZeroGuards}
   * map consulted only by refutation helpers -- that's a larger refactor. For we read GuardTracker
   * directly because it already holds the right set and is the same source of truth the {@code
   * isGuardedBy(rhs, NE)} query would consult.
   */
  private boolean isRefutedByNonZeroGuard(AnalysisContext ctx, String sinkPredicate) {
    if (sinkPredicate == null || guardTracker == null) return false;
    // Parse the sink predicate for the
    // `var <op> <literal>` shape (optionally
    // with `var +/- k` arith on the LHS, as
    // emitted by some Boundary sinks).
    java.util.regex.Matcher m = ATOMIC_SIGNED_PATTERN.matcher(sinkPredicate.trim());
    if (!m.matches()) return false;
    String sinkVar = m.group(1);
    String sinkArithOp = m.group(2);
    String sinkArithLit = m.group(3);
    String sinkOp = m.group(4);
    long sinkLit = Long.parseLong(m.group(5));
    // Only refute when the sink predicate is
    // an equality (==) or inequality (!=)
    // against a specific literal. The
    // classic case is `(var == 0)`; we also
    // handle `(var != 0)` (which is itself
    // trivially refutable if a positive
    // `var NE 0` guard exists, but only
    // for symmetry — both directions
    // (==/!=) are checked below).
    if (!("==".equals(sinkOp) || "!=".equals(sinkOp))) return false;
    // Account for `var + k` LHS arith: a
    // sink `(var + k) == L` is satisfiable
    // iff `var == L - k`. The matching NE
    // guard would be `var != L - k`. So we
    // shift the literal to the "value of
    // var" axis.
    long adjustedLit = sinkLit;
    if ("+".equals(sinkArithOp)) {
      adjustedLit = sinkLit - Long.parseLong(sinkArithLit);
    } else if ("-".equals(sinkArithOp)) {
      adjustedLit = sinkLit + Long.parseLong(sinkArithLit);
    } else if (sinkArithOp != null) {
      // * not handled here — the only
      // sinks that use arith on the LHS
      // are array-out-of-bounds (k is
      // usually 0 or 1) and integer
      // boundary. Multiplicative sinks
      // (`var * k == L`) are rare; fall
      // through to Tier 0/1.
      return false;
    }
    // The guard may not name the variable at all: a guard on `Math.abs(data)` still says
    // something about `data`. This is the shape the corpus uses to guard a divisor --
    // `if (Math.abs(data) > 0.000001) { 100.0 / data; }` -- and the divisor is not zero there.
    if ("==".equals(sinkOp) && adjustedLit == 0 && isProvenNonZeroByAbsGuard(ctx, sinkVar)) {
      return true;
    }
    // Scan the guards that are in force HERE for a matching NE on the same var against
    // the same adjusted literal. We match
    // `var != 0` specially (the most
    // common form) and `var != <lit>` in
    // general. We do NOT match `var !=
    // <different-literal>` — that wouldn't
    // refute the sink.
    //
    // The set read here is the PATH-scoped one. The guard that proves `value != 0` belongs to
    // the arm the branch tested; reading the function-wide union instead would refute the
    // division in the sibling arm, where the guard does not hold — and the division there is
    // real.
    for (GuardTracker.Guard g : pathGuards) {
      if (g.op() != BinaryOperator.NE) continue;
      if (!g.boundedVar().name().equals(sinkVar)) continue;
      String litDesc = g.literalDescription();
      if (litDesc == null) continue;
      try {
        long guardLit = Long.parseLong(litDesc.trim());
        if (guardLit == adjustedLit) return true;
      } catch (NumberFormatException nfe) {
        // Field-load constants (e.g.
        // "Byte.MAX_VALUE") — fall back
        // to string equality against
        // the sink's literal
        // description. We need the sink
        // literal's string form; for
        // ints we can recover it from
        // the parsed number.
        if (litDesc.trim().equals(String.valueOf(adjustedLit))) {
          return true;
        }
      }
    }
    // the early-return guard idiom.
    //
    //   if (data == 0) { return 0; }
    //   return a / data;
    //
    // The `data == 0` guard is pushed when the BRANCH is seen and popped by the JUMP
    // at the end of the if-block, so it is long gone from the active stack by the time
    // the division is reached -- the code after an if-block is the FALSE branch, where
    // the condition provably does not hold. GuardTracker.onJump now records that
    // fall-through fact (an EQ guard excludes its literal from here on), which is what
    // this consults. Without it the classic CWE-369 safe idiom is a false positive
    // while the symmetric `if (data != 0) { ... }` form was already suppressed.
    //
    // The fact is read from the PATH-scoped table for the same reason as the guard above: the
    // arm the branch tested does not get the branch's false-edge fact. `if (data == 0) { a /
    // data; }` divides by zero for certain, and the fact that would suppress that report
    // belongs to the code AFTER the branch.
    for (GuardTracker.Guard g : pathFalseEdgeGuards) {
      if (g.boundedVar() == null) continue;
      if (!g.boundedVar().name().equals(sinkVar)) continue;
      String litDesc = g.literalDescription();
      if (litDesc == null) continue;
      if (litDesc.trim().equals(String.valueOf(adjustedLit))) return true;
    }
    return false;
  }

  /**
   * Tier-0 interval-only check. Returns {@code true} when the sink predicate is provably
   * unsatisfiable given the concrete ranges of every variable it references (no bridge needed).
   *
   * <p>Only handles the simple {@code var <op> <literal>} shape we emit; complex predicates fall
   * through to the bridge. If any referenced var has no range entry, we conservatively return
   * {@code false} (don't refute).
   */
  private boolean intervalRefutesSinkPredicate(String sinkPredicate) {
    // build an effective-range map that
    // meets every active guard's derived range
    // into the corresponding `ranges` entry,
    // then run the standard Tier 0 check against
    // that effective map. This is read-only —
    // it does NOT mutate `this.ranges`, so the
    // path-insensitive over-approximation
    // (Range::join) is preserved between BRANCH
    // back-edges.
    return intervalRefutesSinkPredicateWith(sinkPredicate, withGuardsMetRanges());
  }

  /**
   * returns a copy of {@code base} with each var's range intersected with the range implied by the
   * bounds proved on a branch's FALSE edge.
   *
   * <p>The early-return idiom proves its range on the fall-through path, not on the branch's true
   * edge:
   *
   * <pre>
   *   if (index &lt; 0 || index &gt; 2) { return null; }
   *   return arr[index];              // index is in [0,2] here
   * </pre>
   *
   * <p>The true edge of that branch proves nothing -- a disjunction being true implies only that
   * one arm is true -- so the fact lives on the false edge. Without meeting it in, {@code index}'s
   * range stayed wide, the sink predicate {@code (index < 0)} stayed satisfiable, and the guarded
   * access was reported as unchecked.
   *
   * @param base the ranges to start from; treated as read-only
   * @return the ranges with the false-edge bounds met in
   */
  private Map<TacOperand.TacVar, Range> withFalseEdgeBoundsMet(Map<TacOperand.TacVar, Range> base) {
    Map<TacOperand.TacVar, Range> effective = new LinkedHashMap<>(base);
    for (var entry : new java.util.ArrayList<>(base.entrySet())) {
      TacOperand.TacVar v = entry.getKey();
      Range r = entry.getValue();
      // A variable the program never assigned has no range in the base, and the type's range
      // is what it can hold: the bound the false edge proves is met into that.
      Range narrowed = r == null || r.isBottom ? Range.ofType(v.type()) : r;
      for (GuardTracker.Guard g : pathFalseEdgeGuards) {
        if (g.boundedVar() == null || !g.boundedVar().equals(v)) continue;
        if (!g.isNumeric()) continue;
        Long lit = parseGuardLiteral(g.literalDescription());
        if (lit == null) continue;
        Range bound =
            switch (g.op()) {
              case GE -> Range.of(lit, Long.MAX_VALUE / 2);
              case GT -> Range.of(lit + 1, Long.MAX_VALUE / 2);
              case LE -> Range.of(Long.MIN_VALUE / 2, lit);
              case LT -> Range.of(Long.MIN_VALUE / 2, lit - 1);
              default -> null;
            };
        if (bound == null) continue;
        Range met = narrowed.meet(bound);
        // An empty intersection means the bound contradicts what was known. That cannot happen on
        // a sound path, and keeping the wider range is the conservative direction: it can only
        // regain a false positive, never hide a finding.
        narrowed = met.isBottom ? narrowed : met;
      }
      effective.put(v, narrowed);
    }
    // A variable the program never assigned has no entry in the base, and a false-edge bound
    // about it would have nothing to meet with. Its type's range is what it can hold, so that
    // is the range the bound is met into.
    for (GuardTracker.Guard g : pathFalseEdgeGuards) {
      TacOperand.TacVar v = g.boundedVar();
      if (v == null || effective.containsKey(v)) continue;
      if (!g.isNumeric()) continue;
      Long lit = parseGuardLiteral(g.literalDescription());
      if (lit == null) continue;
      Range bound =
          switch (g.op()) {
            case GE -> Range.of(lit, Long.MAX_VALUE / 2);
            case GT -> Range.of(lit + 1, Long.MAX_VALUE / 2);
            case LE -> Range.of(Long.MIN_VALUE / 2, lit);
            case LT -> Range.of(Long.MIN_VALUE / 2, lit - 1);
            default -> null;
          };
      if (bound == null) continue;
      Range met = Range.ofType(v.type()).meet(bound);
      if (!met.isBottom) effective.put(v, met);
    }
    return effective;
  }

  /** Parses a guard's literal description as a long, or returns {@code null}. */
  private static Long parseGuardLiteral(String literalDescription) {
    if (literalDescription == null) return null;
    try {
      return Long.parseLong(literalDescription.trim());
    } catch (NumberFormatException nfe) {
      return null;
    }
  }

  /**
   * returns a copy of {@code ranges} with each var's range intersected with the range derived from
   * every active guard on that var. Returns the original map unchanged when no guards are present
   * (so existing case is a no-op).
   *
   * <p>Guard strings are in the canonical {@code "<name> <sym> <literal>"} format that {@link
   * #emitGuard} emits (post-). We parse them to recover the implied range and meet it with the
   * current range.
   */
  private Map<TacOperand.TacVar, Range> withGuardsMetRanges() {
    return withGuardsMetRanges(queryBaseRanges());
  }

  /**
   * same as {@link #withGuardsMetRanges()} but operates on a caller-supplied range map. Used to
   * layer the guard-derived meet on top of the caller-seeded meet. The input map is treated as
   * read-only; we copy.
   */
  private Map<TacOperand.TacVar, Range> withGuardsMetRanges(Map<TacOperand.TacVar, Range> base) {
    Map<TacOperand.TacVar, Range> withFalseEdges = withFalseEdgeBoundsMet(base);
    if (guards.isEmpty() && boundGuards.isEmpty()) return withFalseEdges;
    Map<TacOperand.TacVar, Range> effective = new LinkedHashMap<>(withFalseEdges);
    for (var entry : boundGuards.entrySet()) {
      TacOperand.TacVar v = entry.getKey();
      Range r = effective.get(v);
      if (r == null) continue;
      Range narrowed = r;
      for (GuardFact gf : entry.getValue()) {
        if (!isInForce(gf)) continue;
        if (gf.bound == null) continue;
        narrowed = narrowed.meet(gf.bound);
      }
      if (!narrowed.equals(r)) {
        effective.put(v, narrowed);
      }
    }
    for (var entry : guards.entrySet()) {
      TacOperand.TacVar v = entry.getKey();
      java.util.List<GuardFact> guardList = entry.getValue();
      if (guardList == null) continue;
      Range r = withFalseEdges.get(v);
      // A variable the program never assigned still has a type, and that is the range it can
      // hold. Without this the guard of a PARAMETER would have nothing to meet with, and the
      // bound the branch proves would be lost.
      Range start = r == null || r.isBottom ? Range.ofType(v.type()) : r;
      // A guard that holds widens the base the way the comparison widened it. The comparison
      // states ONE end and the value the variable was given supplies the other, so the value may
      // have walked from where it was towards where the comparison says it is. A loop counter
      // that walks down to its bound is the shape that needs this: the counter starts at zero and
      // the guard says it is still above -5, so it may be negative inside the loop.
      //
      // Only the guards that hold on this path widen it. A guard the branch fell through to does
      // not, and widening by it would say the value may be somewhere the path never reaches.
      Range widened = start;
      for (GuardFact gf : guardList) {
        if (!isInForce(gf)) continue;
        if (gf.op == null) continue;
        Long lit = parseGuardLiteral(gf.literal);
        if (lit == null) continue;
        Range shaped = narrowFromCompare(v, gf.op, lit, assignedRanges.get(v));
        if (shaped == null || shaped.isBottom) continue;
        widened = widened.join(shaped);
      }
      // And the bounds the guards state narrow it again.
      for (GuardFact gf : guardList) {
        if (!isInForce(gf)) continue;
        Range guardR = guardInterval(gf.desc);
        if (guardR == null) continue;
        Range met = widened.meet(guardR);
        // A disjoint intersection cannot happen on a sound path, and keeping the wider range
        // is the conservative direction: it can only regain a false positive, never hide a
        // finding.
        if (!met.isBottom) widened = met;
      }
      if (!widened.equals(start)) {
        effective.put(v, widened);
      }
    }
    return effective;
  }

  /**
   * Tier-0 refutation check using a caller-supplied range map (so we can run it against the
   * effective ranges after meeting in active guards, without mutating {@link #ranges}).
   */
  private boolean intervalRefutesSinkPredicateWith(
      String sinkPredicate, Map<TacOperand.TacVar, Range> effectiveRanges) {
    // Recursively strip outer parens.
    String p = sinkPredicate.trim();
    while (p.startsWith("(") && p.endsWith(")") && matchedParens(p)) {
      p = p.substring(1, p.length() - 1).trim();
    }
    // Disjunction: refuted only if BOTH
    // branches are refuted.
    int orIdx = findTopLevelOr(p);
    if (orIdx >= 0) {
      String left = p.substring(0, orIdx).trim();
      String right = p.substring(orIdx + 2).trim();
      return intervalRefutesSinkPredicateWith(left, effectiveRanges)
          && intervalRefutesSinkPredicateWith(right, effectiveRanges);
    }
    // Conjunction: refuted only if EITHER
    // branch is refuted.
    int andIdx = findTopLevelAnd(p);
    if (andIdx >= 0) {
      String left = p.substring(0, andIdx).trim();
      String right = p.substring(andIdx + 2).trim();
      return intervalRefutesSinkPredicateWith(left, effectiveRanges)
          || intervalRefutesSinkPredicateWith(right, effectiveRanges);
    }
    // Atomic: var <op> literal — look up range
    // in the supplied effective map.
    return atomicRefutesWith(p, effectiveRanges);
  }

  /**
   * Tier -1 type-bound refutation. Walks the sink predicate and refutes any atomic compare whose
   * literal is provably outside the instruction's destination type's [lo, hi] range. Catches the
   * classic free-var-conservative-SAT cases that Tier 0 cannot see (e.g. `(data < -2147483648)` for
   * an int `data`).
   *
   * <p>Same shape as {@link #atomicRefutesWith} but uses the <b>type's</b> type range (not the
   * recorded per-var range), since the type range is the most-over-approximated possible bound for
   * any value of the var. Combined with the active guard stack, this gives the free `data` var a
   * useful refutation context.
   */
  // helper methods removed (reverted before
  // ship — see SUMMARY for full root cause).

  /**
   * like {@link #atomicRefutes} but consults a caller-supplied range map instead of the live {@link
   * #ranges}. The supplied map is what {@link #withGuardsMetRanges} produced (live ranges already
   * met with guard-derived ranges for each var).
   */
  private boolean atomicRefutesWith(String p, Map<TacOperand.TacVar, Range> effective) {
    Boolean overTwo = atomicRefutesOverTwoVariables(p, soundEffective());
    if (overTwo != null) return overTwo;
    java.util.regex.Matcher m = ATOMIC_PATTERN.matcher(p.trim());
    if (!m.matches()) return false;
    String name = m.group(1);
    String arithOp = m.group(2);
    String arithLit = m.group(3);
    String op = m.group(4);
    long lit = Long.parseLong(m.group(5));
    Range r = null;
    for (var e : effective.entrySet()) {
      if (e.getKey().name().equals(name)) {
        r = e.getValue();
        break;
      }
    }
    if (r == null || r.isBottom) return false;
    if ("*".equals(arithOp)) {
      long k = Long.parseLong(arithLit);
      if (k == 0) return false;
      long loK = r.lo * k;
      long hiK = r.hi * k;
      long loProd = Math.min(loK, hiK);
      long hiProd = Math.max(loK, hiK);
      return switch (op) {
        case ">" -> hiProd < lit;
        case ">=" -> hiProd < lit;
        case "<" -> loProd > lit;
        case "<=" -> loProd > lit;
        case "==" -> loProd > lit || hiProd < lit;
        case "!=" -> loProd == lit && hiProd == lit;
        default -> false;
      };
    }
    long adjustedLit = lit;
    if ("+".equals(arithOp)) adjustedLit = lit - Long.parseLong(arithLit);
    else if ("-".equals(arithOp)) adjustedLit = lit + Long.parseLong(arithLit);
    else if (arithOp != null) return false;
    return switch (op) {
      case "==" -> r.lo > adjustedLit || r.hi < adjustedLit;
      case "!=" -> r.lo == adjustedLit && r.hi == adjustedLit;
      case "<" -> r.lo >= adjustedLit;
      case "<=" -> r.lo > adjustedLit;
      case ">" -> r.hi <= adjustedLit;
      case ">=" -> r.hi < adjustedLit;
      default -> false;
    };
  }

  /**
   * Refute an arithmetic over TWO variables, when both of them are known.
   *
   * <p>{@code data * data} is just as common as {@code data * 2}, and the form the refuter reads
   * above is a variable and a literal. When both sides are variables, the interval of the
   * arithmetic encloses every value it can take, and the comparison against the literal is settled
   * by that interval.
   *
   * @param p the comparison
   * @param effective the ranges in force
   * @return whether the comparison is refuted, or null when the comparison is not of this shape
   */
  private static Boolean atomicRefutesOverTwoVariables(
      String p, Map<TacOperand.TacVar, Range> effective) {
    java.util.regex.Matcher both = TWO_VARIABLE_PATTERN.matcher(p.trim());
    if (!both.matches()) return null;
    Range left = rangeNamed(effective, both.group(1));
    Range right = rangeNamed(effective, both.group(3));
    if (left == null || right == null || left.isBottom || right.isBottom) return null;
    Range value = arithmeticRange(left, right, both.group(2));
    if (value == null) return null;
    String op = both.group(4);
    long lit = Long.parseLong(both.group(5));
    return switch (op) {
      case ">" -> value.hi < lit;
      case ">=" -> value.hi < lit;
      case "<" -> value.lo > lit;
      case "<=" -> value.lo > lit;
      case "==" -> value.lo > lit || value.hi < lit;
      case "!=" -> value.lo == lit && value.hi == lit;
      default -> false;
    };
  }

  /**
   * The range a variable has, looked up by name in the effective ranges.
   *
   * @param effective the ranges in force
   * @param name the variable's name
   * @return the range, or null when the variable has none
   */
  /**
   * The ranges in force for the instruction being checked, built from the sound map.
   *
   * <p>The live map's value for a variable can come from a branch the current path never took. The
   * sound map holds the join of every assignment, so a refutation built on it cannot hide a finding
   * that is real.
   */
  private Map<TacOperand.TacVar, Range> soundEffective() {
    if (soundEffectiveCache != null && soundEffectiveIndex == currentInstructionIndex) {
      return soundEffectiveCache;
    }
    soundEffectiveCache = withGuardsMetRanges(assignedRanges);
    soundEffectiveIndex = currentInstructionIndex;
    return soundEffectiveCache;
  }

  private static Range rangeNamed(Map<TacOperand.TacVar, Range> effective, String name) {
    for (var e : effective.entrySet()) {
      if (e.getKey().name().equals(name)) return e.getValue();
    }
    return null;
  }

  /**
   * The interval an arithmetic over two intervals takes.
   *
   * <p>The endpoints are the extremes of the four products (or the two sums, or the two
   * differences), so the interval encloses every value the arithmetic can take. An overflow returns
   * null: the caller then refuses to refute anything.
   *
   * @param a the left interval
   * @param b the right interval
   * @param op the operator
   * @return the interval, or null when it cannot be computed
   */
  private static Range arithmeticRange(Range a, Range b, String op) {
    try {
      switch (op) {
        case "+" -> {
          return Range.of(a.lo + b.lo, a.hi + b.hi);
        }
        case "-" -> {
          return Range.of(a.lo - b.hi, a.hi - b.lo);
        }
        case "*" -> {
          long p1 = a.lo * b.lo;
          long p2 = a.lo * b.hi;
          long p3 = a.hi * b.lo;
          long p4 = a.hi * b.hi;
          return Range.of(
              Math.min(Math.min(p1, p2), Math.min(p3, p4)),
              Math.max(Math.max(p1, p2), Math.max(p3, p4)));
        }
        default -> {
          return null;
        }
      }
    } catch (ArithmeticException overflow) {
      return null;
    }
  }

  /**
   * True iff the leading {@code (} matches the trailing {@code )} (not a paren of an inner
   * expression that happens to be at position 0 of the string).
   */
  private static boolean matchedParens(String s) {
    int depth = 0;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '(') depth++;
      else if (c == ')') {
        depth--;
        if (depth == 0) return i == s.length() - 1;
      }
    }
    return false;
  }

  /** Find the index of {@code ||} at paren-depth 0, or -1. */
  private static int findTopLevelOr(String s) {
    int depth = 0;
    for (int i = 0; i < s.length() - 1; i++) {
      char c = s.charAt(i);
      if (c == '(') depth++;
      else if (c == ')') depth--;
      else if (depth == 0 && c == '|' && s.charAt(i + 1) == '|') {
        return i;
      }
    }
    return -1;
  }

  /** Find the index of {@code &&} at paren-depth 0, or -1. */
  private static int findTopLevelAnd(String s) {
    int depth = 0;
    for (int i = 0; i < s.length() - 1; i++) {
      char c = s.charAt(i);
      if (c == '(') depth++;
      else if (c == ')') depth--;
      else if (depth == 0 && c == '&' && s.charAt(i + 1) == '&') {
        return i;
      }
    }
    return -1;
  }

  /**
   * Single {@code name <op> <literal>} form. Returns {@code true} when the range of {@code name}
   * makes the comparison impossible.
   */
  private boolean atomicRefutes(String p) {
    // Match either
    //   <ident> (<op>) <literal>
    //   (<ident> +|-|* <literal>) (<op>) <literal>
    //   (<ident> - <literal>) (<op>) <literal>
    // so we can handle the `(x + 1) > 127`
    // and the `(x * 2) > 127` shapes that
    // overflow / underflow predicates take
    // without needing Z3. extended the
    // arith-op group to include `*` (
    // blocker 3) so the classic CWE-190 /
    // CWE-191 overflow predicate
    // `((data * 2)) > 127` can be refuted
    // directly from the Range lattice when
    // `data` is provably bounded.
    //
    // arithLit is optional — when absent,
    // the predicate is just `<name> <op>
    // <lit>`.
    java.util.regex.Matcher m = ATOMIC_PATTERN.matcher(p.trim());
    if (!m.matches()) return false;
    String name = m.group(1);
    String arithOp = m.group(2);
    String arithLit = m.group(3);
    String op = m.group(4);
    long lit = Long.parseLong(m.group(5));
    // Look up the range.
    Range r = null;
    for (var e : ranges.entrySet()) {
      if (e.getKey().name().equals(name)) {
        r = e.getValue();
        break;
      }
    }
    if (r == null || r.isBottom) return false;
    // when arithOp is `*`, we cannot
    // simply `adjustedLit = lit - arithV` like
    // +/- (which is linear). Instead, the
    // entire `<expr> <op> <lit>` shape is
    // reduced to a pure interval-arithmetic
    // refutation:
    //   (data * k) > C  refutes iff  range.hi * k < C
    //   (data * k) < C  refutes iff  range.lo * k > C
    //   (data * k) >= C refutes iff  range.hi * k < C
    //   (data * k) <= C refutes iff  range.lo * k > C
    //   (data * k) == C refutes iff  range is
    //                          disjoint from {C/k}
    //   (data * k) != C: never refute from a
    //                          single range alone
    // (Same for `*` with k possibly negative,
    // the range is preserved on lo/hi extremes
    // by sign of k — handled below.)
    if ("*".equals(arithOp)) {
      long k = Long.parseLong(arithLit);
      if (k == 0) return false; // 0 * k always 0, no refutation
      // Apply mul: new_lo = min(lo*k, hi*k),
      // new_hi = max(lo*k, hi*k) so that the
      // resulting range reflects what
      // (data * k) can take.
      long loK = r.lo * k;
      long hiK = r.hi * k;
      long loProd = Math.min(loK, hiK);
      long hiProd = Math.max(loK, hiK);
      return switch (op) {
        case ">" -> hiProd < lit;
        case ">=" -> hiProd < lit;
        case "<" -> loProd > lit;
        case "<=" -> loProd > lit;
        case "==" -> loProd > lit || hiProd < lit;
        case "!=" -> loProd == lit && hiProd == lit;
        default -> false;
      };
    }
    long adjustedLit = lit;
    if ("+".equals(arithOp)) adjustedLit = lit - Long.parseLong(arithLit);
    else if ("-".equals(arithOp)) adjustedLit = lit + Long.parseLong(arithLit);
    else if (arithOp != null) return false;
    return switch (op) {
      case "==" -> r.lo > adjustedLit || r.hi < adjustedLit;
      case "!=" -> r.lo == adjustedLit && r.hi == adjustedLit;
      case "<" -> r.lo >= adjustedLit;
      case "<=" -> r.lo > adjustedLit;
      case ">" -> r.hi <= adjustedLit;
      case ">=" -> r.hi < adjustedLit;
      default -> false;
    };
  }

  // ─────────── Reporting ───────────

  protected void reportFinding(
      TacInstruction ins, TacFunction fn, AnalysisContext ctx, String sinkPred) {
    // Dedup key: line + column + hazard. Per-function dedup because
    // initFunction clears `reported`, so collisions across functions
    // are impossible.
    String key = fnKey(ins, hazardKind());
    if (!reported.add(key)) return;
    String title = hazardKind();
    if (!title.isEmpty()) {
      title = Character.toUpperCase(title.charAt(0)) + title.substring(1);
    }
    String flow = hazardKind() + ": " + sinkPred;
    // emit a single-step violation FlowStep with the enclosing
    // function's signature so ScanRunner.toReporterFinding can lift it
    // into the NDJSON `sink_function` field. Boundary series fire at
    // the hazard point itself (no taint propagation), so role="violation"
    // and expr=flow are the correct shape.
    FlowStep step =
        new FlowStep(
            "violation",
            "",
            ins.line,
            ins.column,
            fn == null ? "" : (fn.signature() == null ? "" : fn.signature()),
            flow);
    Finding f =
        Finding.dfa(
            this.rule.ruleId(),
            this.rule.ruleId(),
            title + " risk: " + ins,
            this.rule.severity(),
            this.rule.cwe(),
            "",
            ins.line,
            ins.column,
            flow,
            java.util.List.of(step));
    ctx.reporter().report(f);
  }

  // ─────────── Helpers ───────────

  private Range rangeOf(TacOperand op) {
    if (op instanceof TacOperand.TacVar v) {
      return ranges.getOrDefault(v, Range.BOTTOM);
    }
    if (op instanceof TacOperand.Const c) {
      Long lv = constantValue(c);
      if (lv != null) return Range.ofConst(lv);
    }
    return Range.BOTTOM;
  }

  /**
   * The exact integer value of a constant operand, or {@code null} when the constant is not an
   * exact integer.
   *
   * <p>A floating-point literal counts only when it denotes an integer exactly. {@code 2.0f} is the
   * value 2; {@code 2.5f} is not, and neither is {@code 0.1f} (whose nearest double is not the
   * rational number one tenth). Putting a non-integral float into the lattice as an integer would
   * put a wrong number there, and every bound derived from it would be wrong in the direction that
   * hides findings.
   *
   * <p>The magnitude bound is 2^53: past that a {@code double} cannot represent every integer, so
   * the cast back to {@code long} would not be the number that was written.
   */
  protected static Long constantValue(TacOperand.Const c) {
    Object v = c.value();
    if (v instanceof Long lv) return lv;
    if (v instanceof Integer iv) return (long) iv;
    if (v instanceof Short sv) return (long) sv;
    if (v instanceof Byte bv) return (long) bv;
    if (v instanceof Character cv) return (long) (int) cv;
    if (v instanceof Float fv) return exactIntegral(fv.doubleValue());
    if (v instanceof Double dv) return exactIntegral(dv);
    return null;
  }

  /** The value of a floating-point constant when it denotes an integer exactly, else null. */
  private static Long exactIntegral(double d) {
    if (Double.isNaN(d) || Double.isInfinite(d)) return null;
    if (d != Math.rint(d)) return null;
    if (Math.abs(d) > 9007199254740992.0d) return null; // 2^53
    return (long) d;
  }

  /**
   * The integer value of a constant operand, or {@code null} when the constant is not an integer.
   *
   * <p>Where {@link #constantValue} answers "what number is this", this answers "is this number an
   * integer". The difference matters wherever the answer decides a fold: integer division truncates
   * and stays an integer, while floating-point division does neither.
   */
  private static Long asLong(TacOperand.Const c) {
    Object v = c.value();
    if (v instanceof Long lv) return lv;
    if (v instanceof Integer iv) return (long) iv;
    if (v instanceof Short sv) return (long) sv;
    if (v instanceof Byte bv) return (long) bv;
    if (v instanceof Character cv) return (long) (int) cv;
    return null;
  }

  private static BinaryOperator flipOp(BinaryOperator op) {
    return switch (op) {
      case LT -> BinaryOperator.GT;
      case LE -> BinaryOperator.GE;
      case GT -> BinaryOperator.LT;
      case GE -> BinaryOperator.LE;
      default -> op;
    };
  }

  /**
   * The value a variable holds at the instruction being checked, when that value is known exactly.
   *
   * @param varName the variable
   * @return the value, or {@code null} when it is not known
   */
  protected Long exactValue(String varName) {
    if (exactFacts == null || currentInstructionIndex < 0) return null;
    return exactFacts.exactValueAt(currentInstructionIndex, varName);
  }

  /**
   * The variable whose exact value this instruction wants to know.
   *
   * <p>The engine knows the value of a variable at a point when every write that reaches that point
   * put the same constant there. A rule that asks about such a value -- the index of an array
   * access, say -- asks here, and gets the answer the reaching writes agree on. The default is
   * nothing, so a rule that does not ask gets nothing.
   *
   * @param ins the instruction
   * @return the name of the variable, or {@code null} when this instruction wants no value
   */
  protected String valueOfInterest(TacInstruction ins) {
    return null;
  }

  /**
   * The points where this checker wants to know a variable's exact value.
   *
   * @param fn the function
   * @return the instruction index to the variable names
   */
  private Map<Integer, Set<String>> valueQueries(TacFunction fn) {
    Map<Integer, Set<String>> queries = new LinkedHashMap<>();
    if (fn == null) return queries;
    List<TacInstruction> instructions = fn.instructions();
    for (int index = 0; index < instructions.size(); index++) {
      String name = valueOfInterest(instructions.get(index));
      if (name == null || name.isEmpty()) continue;
      queries.computeIfAbsent(index, k -> new LinkedHashSet<>()).add(name);
    }
    return queries;
  }

  /**
   * Does the comparison hold for this value?
   *
   * @param value the value the variable holds
   * @param op the comparison
   * @param literal the other side of the comparison
   * @return true when the comparison holds
   */
  private static boolean holdsExactly(long value, BinaryOperator op, long literal) {
    return switch (op) {
      case LT -> value < literal;
      case LE -> value <= literal;
      case GT -> value > literal;
      case GE -> value >= literal;
      default -> false;
    };
  }

  /**
   * Narrow the argument of an absolute value from a comparison against it.
   *
   * <p>{@code Math.abs(data) <= 11} says that {@code data} is between -11 and 11. The comparison is
   * against the RESULT of the call, so narrowing that result says nothing about the number the
   * arithmetic downstream uses -- and the arithmetic is what the boundary rules look at.
   *
   * <p>The bound is the integer square root of a constant, which the IR keeps as a call and a cast.
   * The call's exact value and the cast's link are recorded when they are walked; this method puts
   * the two together.
   *
   * @param ins the comparison instruction
   */
  /**
   * Record the bound an absolute value's comparison puts on the value it was taken of.
   *
   * <p>Only the comparisons that say the absolute value is at most the bound say anything: {@code
   * abs(x) >= k} says {@code x} is outside the interval, and that is not an interval.
   *
   * <p>The bound is a fact of the comparison's result, not a narrowing of the variable. The
   * variable may be used before the comparison, and a bound the comparison established says nothing
   * about that use.
   */
  private void recordAbsBoundFact(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (ins.binop != BinaryOperator.LE && ins.binop != BinaryOperator.LT) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar lv)) return;
    TacOperand.TacVar arg = absArguments.get(lv);
    if (arg == null) return;
    Long bound = absBound(ins.lhs2);
    if (bound == null) return;
    long limit = ins.binop == BinaryOperator.LT ? bound - 1 : bound;
    if (limit < 0) return;
    absBoundFacts.computeIfAbsent(dest, k -> new java.util.LinkedHashMap<>()).put(arg, limit);
  }

  /**
   * Turn the bounds a branch's condition carries into guards on the variables.
   *
   * <p>The condition is a conjunction of comparisons, and the bound on an absolute value only holds
   * when the program also ruled out the minimum of the type: the absolute value of the minimum is
   * the minimum, so {@code abs(x) <= k} is true for it. The branch is where the whole condition
   * comes together, and the bound is recorded with the branch's index, so it applies to the code
   * the branch guards and not to the code before it.
   */
  private void emitConjunctiveGuards(TacInstruction ins) {
    for (TacOperand side : new TacOperand[] {ins.lhs1, ins.lhs2}) {
      if (!(side instanceof TacOperand.TacVar cond)) continue;
      java.util.Map<TacOperand.TacVar, Long> bounds = absBoundFacts.get(cond);
      if (bounds == null || bounds.isEmpty()) continue;
      java.util.Set<TacOperand.TacVar> excluded = minExcludedFacts.get(cond);
      for (var entry : bounds.entrySet()) {
        TacOperand.TacVar v = entry.getKey();
        // The absolute value of the minimum of an int or a long is the minimum itself, so a bound
        // on the absolute value says nothing about that value unless the program ruled it out
        // first. A narrower type cannot reach the problem: Math.abs widens it to an int.
        if (typeMinimum(v.type()) != null && (excluded == null || !excluded.contains(v))) continue;
        long limit = entry.getValue();
        if (limit < 0) continue;
        Range bound = Range.of(-limit, limit).narrowToType(v.type());
        boundGuards
            .computeIfAbsent(v, k -> new java.util.ArrayList<>())
            .add(
                new GuardFact(
                    v.name() + " in [" + bound.lo + "," + bound.hi + "]",
                    currentInstructionIndex,
                    bound));
      }
    }
  }

  /**
   * The integer bound the other side of the comparison carries.
   *
   * <p>The bound is a literal, or the integer square root of a constant -- the IR keeps the square
   * root as a call and the integer it truncates to as a cast, so the two have to be put back
   * together before the comparison can be read.
   *
   * @param op the other side of the comparison
   * @return the bound, or null when the other side carries no known bound
   */
  private Long absBound(TacOperand op) {
    if (op instanceof TacOperand.Const c) {
      return asLong(c);
    }
    if (!(op instanceof TacOperand.TacVar v)) return null;
    Long direct = sqrtResults.get(v);
    if (direct != null) return direct;
    TacOperand.TacVar src = castSources.get(v);
    if (src == null) return null;
    return sqrtResults.get(src);
  }

  /**
   * Record the exact integer a square root of a constant has.
   *
   * <p>{@code Math.sqrt} is an ordinary call in the IR, so the result is a fresh temporary nobody
   * knows the value of, and a comparison against it cannot be resolved.
   *
   * @param ins the call instruction
   */
  private void recordSqrtCall(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    String sig = ins.calleeSig;
    if (sig == null) return;
    if (!sig.equals("Math.sqrt/1") && !sig.equals("java.lang.Math.sqrt/1")) return;
    // args[0] is the synthesised receiver slot; the caller's argument is args[1].
    if (ins.args.size() < 2) return;
    if (!(ins.args.get(1) instanceof TacOperand.Const c)) return;
    Long arg = asLong(c);
    if (arg == null || arg < 0) return;
    sqrtResults.put(dest, integerSqrt(arg));
  }

  /**
   * Record what a narrowing cast reads.
   *
   * @param ins the instruction
   */
  private void recordCast(TacInstruction ins) {
    if (ins.unop != UnaryOperator.CAST) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar src)) return;
    castSources.put(dest, src);
  }

  /**
   * The integer the square root of a non-negative value truncates to.
   *
   * @param value the value under the root
   * @return the truncated square root
   */
  private static long integerSqrt(long value) {
    if (value <= 0) return 0;
    long r = (long) Math.sqrt((double) value);
    while (r > 0 && r * r > value) r--;
    while ((r + 1) * (r + 1) <= value) r++;
    return r;
  }

  /**
   * The smallest value of a type whose absolute value is itself, or null for every other type.
   *
   * <p>Only the signed types that Math.abs does not widen have one: the absolute value of
   * Integer.MIN_VALUE is Integer.MIN_VALUE, and so is the absolute value of Long.MIN_VALUE. A byte
   * or a short is widened to an int before the absolute value is taken, so their minima come out
   * positive and no bound can let them through.
   */
  private static Long typeMinimum(io.github.maijunsec.plumb.tac.ir.TacType type) {
    if (type == null) return null;
    return switch (type.kind()) {
      case INT -> (long) Integer.MIN_VALUE;
      case LONG -> Long.MIN_VALUE;
      default -> null;
    };
  }

  /**
   * The interval a comparison with a constant puts on a variable.
   *
   * <p><b>Why the interval keeps the end the variable was GIVEN.</b> A comparison states ONE bound:
   * {@code x < c} bounds x from above, {@code x > c} bounds it from below. The other end of the
   * interval is the type's minimum or maximum, and that end says nothing at all.
   *
   * <p>So the interval takes the end the comparison states and the end the variable was last GIVEN
   * -- the range of the values the variable was assigned, which is the tightest statement about
   * where it can be. The type's end is what that range says when the variable came from outside and
   * nothing is known about it.
   *
   * <p>The end comes from the ASSIGNED range and not from the live one because the live range
   * already carries the ends of the comparisons that came before. Two comparisons that a
   * disjunction joins are facts about DIFFERENT paths, and the live range is the envelope of both;
   * taking its end for a third comparison would cut the envelope down to one arm of the
   * disjunction, and the guard that proves the bounds of the path that falls through would then
   * contradict it.
   *
   * @param v the variable the comparison is about
   * @param op the comparison
   * @param c the literal the comparison is against
   * @param given the range of the values the variable was assigned, or null when nothing is known
   * @return the interval the comparison implies, bounded by the variable's type
   */
  private static Range narrowFromCompare(
      TacOperand.TacVar v, BinaryOperator op, long c, Range given) {
    Range typeRange = Range.ofType(v.type());
    boolean known = given != null && !given.isBottom;
    long lo = known ? given.lo : typeRange.lo;
    long hi = known ? given.hi : typeRange.hi;
    Range implied =
        switch (op) {
          case LT -> Range.of(lo, c - 1);
          case LE -> Range.of(lo, c);
          case GT -> Range.of(c + 1, hi);
          case GE -> Range.of(c, hi);
          default -> Range.BOTTOM;
        };
    return implied.narrowToType(v.type());
  }

  /**
   * Make a stable dedup key for the (line, column, hazard-kind) tuple. Per-function because
   * initFunction clears `reported`.
   */
  private static String fnKey(TacInstruction ins, String hazard) {
    return ins.line + ":" + ins.column + ":" + hazard;
  }
}
