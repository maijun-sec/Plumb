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

import io.github.maijunsec.plumb.dfa.config.BreakoutContext;
import io.github.maijunsec.plumb.dfa.config.CheckerConfig;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.config.SinkFamily;
import io.github.maijunsec.plumb.dfa.engine.AnalysisBudget;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds;
import io.github.maijunsec.plumb.dfa.fact.Fact;
import io.github.maijunsec.plumb.dfa.solver.CachedZ3Bridge;
import io.github.maijunsec.plumb.dfa.solver.SolverZ3Bridge;
import io.github.maijunsec.plumb.dfa.solver.Z3Bridge;
import io.github.maijunsec.plumb.dfa.summary.CalleeSummaryKeys;
import io.github.maijunsec.plumb.dfa.summary.FieldOp;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.dfa.summary.Operation;
import io.github.maijunsec.plumb.dfa.summary.ReturnDependency;
import io.github.maijunsec.plumb.dfa.summary.StringOp;
import io.github.maijunsec.plumb.dfa.types.CalleeReturnTypes;
import io.github.maijunsec.plumb.dfa.types.TypeCompatibility;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.FlowStep;
import io.github.maijunsec.plumb.reporter.trace.OperandRef;
import io.github.maijunsec.plumb.reporter.trace.Trace;
import io.github.maijunsec.plumb.reporter.trace.TraceBuilder;
import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacAccessPath;
import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacCfgBuilder;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacMemberKind;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Base class for taint-style dataflow checkers.
 *
 * <p>A subclass picks a {@link TaintRule} and inherits the full dataflow machinery:
 *
 * <ul>
 *   <li><b>initFunction</b> : every parameter is provisionally marked "potentially tainted" (the
 *       engine later confirms via the caller's {@code TaintPropagate} summary or via an explicit
 *       {@code UntrustedSource} fact).
 *   <li><b>checkInstruction</b> : handles three instruction kinds:
 *       <ol type="a">
 *         <li>{@code MOVE} / {@code BINOP} : propagate taint along the data-flow edge (any tainted
 *             operand taints the result).
 *         <li>{@code CALL} : when the callee matches the rule's {@link TaintRule#sinkFamilyKey()},
 *             look at the call's argument list; any argument that is tainted fires a finding AND
 *             records a {@link Operation.Sink} on the function's summary so callers can see "this
 *             function has a SQL/Command/... sink" without re-analysing the body. When the callee
 *             has its own summary with a {@link Operation.TaintPropagate} on a parameter, the
 *             corresponding caller argument is marked tainted (cross-function taint flow).
 *         <li>{@code RETURN} : propagate any tainted operand to the function's returnOps so callers
 *             see "this function returns tainted data".
 *       </ol>
 *   <li><b>summarizeFunction</b> : assembles a {@link FunctionSummary} with one {@link
 *       Operation.TaintPropagate} per tainted parameter and one {@link Operation.Sink} per observed
 *       sink call (so the caller's cross-function pass sees the taint in one look-up).
 * </ul>
 *
 * <h2>Subclassing</h2>
 *
 * <p>A concrete checker is typically a 3-line subclass:
 *
 * <pre>
 *   public final class SqlInjectionChecker extends TaintedCheckerBase {
 *       public SqlInjectionChecker() {
 *           super(TaintRule.of(
 *               "dfa-taint-sql-injection",
 *               BuiltinFactKinds.UNTRUSTED_SOURCE,
 *               "sql.sinks",
 *               "CWE-89",
 *               TaintDomain.StringTaint.INSTANCE));
 *       }
 *   }
 * </pre>
 *
 * <p>Subclasses can override:
 *
 * <ul>
 *   <li>{@link #isSourceFact(Fact)} : to reject facts that don't qualify as a taint source for this
 *       rule (e.g. some rules want the source id to match a specific prefix).
 *   <li>{@link #sinkArgumentIndex(SinkFamily, TacInstruction)} : to override the "arg 0 is the
 *       tainted value" default for families with a non-standard signature (e.g. a sink that
 *       consumes its taint as arg 2).
 *   <li>{@link #findingMessage(TacInstruction, SinkFamily, TacOperand)} : to customise the finding
 *       message.
 * </ul>
 *
 * <h2>General DFA framework, not just SQL taint</h2>
 *
 * <p>The framework supports any dataflow category where:
 *
 * <ol>
 *   <li>The set of "potentially-tainted" operands is small enough to track per-function in a {@link
 *       HashMap}.
 *   <li>Propagation follows the SSA def-use chain (MOVE / BINOP).
 *   <li>Sinks are recognised by function name pattern (the {@link SinkFamily} catalog).
 *   <li>Cross-function taint flow goes through a {@link FunctionSummary}.
 * </ol>
 *
 * <p>Subclasses for non-taint categories (e.g. {@code NumericOverflowChecker} using {@link
 * BuiltinFactKinds#NUMERIC_OVERFLOW_HAZARD} as the source kind) follow the same shape but with a
 * different source kind. The framework is intentionally general-purpose.
 */
public abstract class TaintedCheckerBase implements DfaChecker {

  /**
   * How many ancestors the class-hierarchy walk follows.
   *
   * <p>A hierarchy that loops back on itself would otherwise make the walk spin.
   */
  private static final int MAX_HIERARCHY_WALK = 16;

  private static final org.slf4j.Logger LOG =
      org.slf4j.LoggerFactory.getLogger(TaintedCheckerBase.class);

  /** The rule this checker fires for. */
  protected final TaintRule rule;

  /**
   * Public accessor for the rule : used by tests and by tooling that introspects the checker's
   * wiring (verifying that each checker binds the right CWE / sink family / source fact).
   */
  public TaintRule rule() {
    return rule;
  }

  /**
   * Optional path-condition verification bridge. When set, the checker asks the bridge whether the
   * source-to-sink path is satisfiable (e.g. via the {@link
   * io.github.maijunsec.plumb.dfa.solver.LocalSolverBridge} or a Z3 native bridge) before emitting
   * a finding. UNSAT results suppress the finding. Default {@code null} (no verification : every
   * finding fires).
   */
  protected SolverZ3Bridge solverBridge;

  /**
   * The path-sensitivity mode this checker runs under, normalised to one of {@code "none"}, {@code
   * "windowed"} or {@code "full"}.
   *
   * <p>This is read from {@code tuning.path_sensitivity}. Until the mode is wired to the solver,
   * the only mode with an observable effect is {@code "none"}, which switches the path-condition
   * verification off entirely: every finding fires, and the solver is never consulted. The other
   * two modes behave identically for now, because the predicate source they would select over is
   * not populated yet -- see {@code docs/tech/ENGINE-GAP-ANALYSIS.md} (item G1).
   *
   * <p>The default is {@code "full"}: an unknown or absent configuration must not silently disable
   * a false-positive filter.
   */
  private String pathSensitivityMode = "full";

  /** The normalised path-sensitivity mode. Never {@code null}. */
  protected String pathSensitivityMode() {
    return pathSensitivityMode;
  }

  /**
   * Set the path-sensitivity mode explicitly. A {@code null} or blank value restores the default
   * ({@code "full"}); an unrecognised value is also treated as {@code "full"} for the same reason.
   */
  public void setPathSensitivityMode(String mode) {
    this.pathSensitivityMode = normalisePathSensitivity(mode);
  }

  /**
   * Normalise a configured path-sensitivity value to the three known modes.
   *
   * <p>Anything unrecognised becomes {@code "full"}, which is the conservative choice: the engine
   * keeps whatever filtering it has rather than losing it because of a typo in a configuration
   * file.
   */
  public static String normalisePathSensitivity(String mode) {
    if (mode == null) return "full";
    String m = mode.trim().toLowerCase(java.util.Locale.ROOT);
    switch (m) {
      case "none":
        return "none";
      case "windowed":
        return "windowed";
      case "full":
        return "full";
      default:
        return "full";
    }
  }

  /** Is the path-condition verification switched on for this checker? */
  protected boolean pathVerificationEnabled() {
    return !"none".equals(pathSensitivityMode);
  }

  /**
   * How many levels of cross-function summary folding this checker performs.
   *
   * <p>ZERO means no cross-function folding at all: a callee's facts never reach its callers, so
   * every finding is about a flow inside one function. That is a real, useful setting -- it is the
   * fast mode, and it is what a reader of a report can check the findings against.
   *
   * <p>A positive value folds the callee's summary into the caller. The engine's summary is itself
   * a fold -- a function's summary holds the facts its own callees contributed -- so a chain of
   * calls accumulates into one summary and the depth of the chain is not separately bounded. The
   * setting therefore distinguishes "no cross-function analysis" from "there is cross-function
   * analysis"; it does not yet distinguish a k-CFA depth.
   */
  private int contextDepth = 1;

  /** The cross-function folding depth, or {@code 0} for no cross-function folding. */
  protected int contextDepth() {
    return contextDepth;
  }

  /**
   * Whether a string builder's {@code append} propagates taint.
   *
   * <p><b>What the switch is for.</b> The builder's {@code append} is a shape that can produce a
   * lot of findings: every report built with a builder is a candidate. Turning the propagation off
   * is a way to see the difference the builder shape makes, and to trade that precision for a
   * smaller finding set on a codebase where the builders are not attacker-controlled.
   *
   * <p><b>Why the default is on.</b> A builder that carries attacker input into a sink is a real
   * defect, and a scanner that cannot see it reports a clean program for vulnerable code. The
   * conservative direction is to propagate, so the default propagates.
   *
   * <p><b>Why the default cannot be the other way round.</b> An absent or unreadable configuration
   * must not silently disable a false-negative filter -- the same rule the path-sensitivity mode
   * follows.
   */
  private boolean taintCallerStringConcat = true;

  /**
   * Whether a string builder's {@code append} propagates taint.
   *
   * @return true when the propagation is on
   */
  protected boolean taintCallerStringConcat() {
    return taintCallerStringConcat;
  }

  /**
   * The set of variables known to carry taint in the current function, keyed by the variable
   * itself. The value is the taint FACT -- a {@link TaintFact}, which carries the label a finding
   * names (e.g. {@code "param:id"} or the concrete {@code Fact.value} from the caller's fact bag)
   * together with the KIND of value the tainted thing is. Cleared at every function boundary by
   * {@link #initFunction}.
   *
   * <p>The fact is one value rather than two maps on purpose: a label and its kind are two
   * properties of one fact, and a finding names the label and is judged against the kind.
   */
  protected final Map<TacOperand.TacVar, TaintFact> taintedVars = new LinkedHashMap<>();

  /**
   * The facts an assignment removed, waiting for the block they happened in to end.
   *
   * <p><b>What this is for.</b> An assignment overwrites a variable with a value that carries no
   * taint, and the variable then holds that value: the taint is gone. The engine's analysis is
   * path-insensitive, though, and a variable can be reached by more than one path. A kill on one
   * path does not reach a use on another path -- so removing the fact outright would delete a taint
   * that is still live somewhere else, and the sink that really is reached by the tainted path
   * would go unreported.
   *
   * <p>So the kill holds for the rest of the block it sits in, and the fact comes back when the
   * block ends -- UNLESS the analysis can prove that the fact is absent on every path into the next
   * block. That exception is the join rule: when every predecessor of a block killed the fact,
   * there is no path into the block that carries it, so the fact is absent there for real.
   *
   * <p><b>What it does not claim.</b> A kill in one block does not reach a use in a later block
   * that the kill does not dominate -- the fact comes back and the finding is reported. A
   * conservative answer that keeps the true positive is the right direction for this lattice: taint
   * is a MAY-property, and a lattice that loses a may-property loses findings.
   *
   * <p>Cleared at every function boundary by {@link #initFunction}.
   */
  private final Map<TacOperand.TacVar, TaintFact> killedTaints = new LinkedHashMap<>();

  /**
   * The paths that went with the facts in {@link #killedTaints}. Kept beside them because a
   * restored fact needs its path back too: a finding names the source and shows the way it got
   * there, and a fact without its path would produce a trace that starts in the middle.
   */
  private final Map<TacOperand.TacVar, List<FlowStep>> killedPaths = new LinkedHashMap<>();

  /**
   * Kill the taint of a variable: the assignment overwrites it with a value that carries none.
   *
   * <p>The fact leaves {@link #taintedVars} immediately -- the variable holds a clean value from
   * here to the end of the block -- and is remembered in {@link #killedTaints} so that {@link
   * #enterBlock} can put it back when the block ends.
   *
   * <p>A fact established by the instruction being processed is NOT killed: that fact is the
   * instruction's own output, and "the right-hand side carries no taint" says nothing about it.
   *
   * @param v the variable whose value was overwritten
   */
  private void killTaint(TacOperand.TacVar v) {
    if (v == null) return;
    if (establishedHere.contains(v)) return;
    TaintFact fact = taintedVars.remove(v);
    List<FlowStep> path = taintPaths.remove(v);
    if (fact != null) {
      killedTaints.put(v, fact);
    }
    if (path != null) {
      killedPaths.put(v, path);
    }
  }

  /**
   * The variables whose taint was established by the instruction being processed.
   *
   * <p>Used by {@link #killTaint} so that an instruction's own output is not taken back by that
   * same instruction.
   */
  private final Set<TacOperand.TacVar> establishedHere = new HashSet<>();

  /**
   * What one walked block proved about the taint.
   *
   * <p>Both facts are about "the taint is gone here", and they answer different questions:
   *
   * <ul>
   *   <li>{@code killed} -- the variables an assignment overwrote inside this block with a value
   *       that carries no taint, and that were still dead when the block ended.
   *   <li>{@code mustDeadOut} -- the variables that are <b>absent on every path</b> at the end of
   *       this block: the ones killed here, plus the ones already absent on entry, minus the ones
   *       that are alive again.
   * </ul>
   *
   * <p>The difference matters at a join. "This block killed it" is a statement about one block;
   * "absent on every path" is a statement about the program's control flow, and only the second one
   * may be used to drop a fact.
   */
  private static final class BlockFacts {
    final Set<TacOperand.TacVar> killed = new java.util.LinkedHashSet<>();
    final Set<TacOperand.TacVar> mustDeadOut = new java.util.LinkedHashSet<>();
  }

  /**
   * The facts each walked block proved, keyed by block id.
   *
   * <p>Per function: cleared by {@link #initFunction}.
   */
  private final Map<Integer, BlockFacts> blockFacts = new LinkedHashMap<>();

  /**
   * The variables that are absent on every path at the entry of the block being walked.
   *
   * <p>Empty means "nothing is proved absent", which is the answer for every block the analysis
   * cannot decide -- and the answer that keeps a finding.
   */
  private Set<TacOperand.TacVar> mustDeadHere = Set.of();

  /** The block the walk is currently in, or {@code -1} before the first block. */
  private int currentBlockId = -1;

  /**
   * The normal predecessors of every block, keyed by block id. {@code null} when there is no graph.
   */
  private Map<Integer, List<Integer>> normalPredecessors;

  /** The blocks that can reach a block by throwing, keyed by block id. */
  private Map<Integer, List<Integer>> exceptionPredecessors;

  /** The graph the two maps above were computed from. */
  private TacCfg predecessorsOf;

  /**
   * The blocks that feed a block, read off the control-flow graph.
   *
   * <p>The graph comes from the engine (the one it walks), not from a second copy built here: two
   * graphs of the same function can disagree about where a branch joins, and a checker that
   * answered "is this a join" from its own graph would answer it from a different truth than the
   * engine walks.
   *
   * <p>The result is cached per graph. The engine analyses one function at a time per checker, and
   * the graph object is the engine's own cached one, so the identity comparison is enough.
   *
   * @param ctx the analysis context
   */
  private void ensurePredecessors(AnalysisContext ctx) {
    TacCfg cfg = ctx.currentFunctionCfg();
    if (cfg == null) {
      normalPredecessors = null;
      exceptionPredecessors = null;
      predecessorsOf = null;
      return;
    }
    if (cfg == predecessorsOf) return;
    Map<Integer, List<Integer>> normal = new LinkedHashMap<>();
    for (Map.Entry<Integer, List<Integer>> e : cfg.successors().entrySet()) {
      for (int s : e.getValue()) {
        normal.computeIfAbsent(s, k -> new ArrayList<>()).add(e.getKey());
      }
    }
    Map<Integer, List<Integer>> exception = new LinkedHashMap<>();
    for (Map.Entry<Integer, List<Integer>> e : cfg.exceptionSuccessors().entrySet()) {
      for (int s : e.getValue()) {
        exception.computeIfAbsent(s, k -> new ArrayList<>()).add(e.getKey());
      }
    }
    this.normalPredecessors = normal;
    this.exceptionPredecessors = exception;
    this.predecessorsOf = cfg;
  }

  /**
   * The variables that are absent on every path at the entry of a block.
   *
   * <p>This is the join rule, and it is a <b>must</b> question: a variable is absent here only if
   * it is absent at the end of <em>every</em> predecessor. One predecessor that still carries the
   * taint is enough to keep it -- the value at the join may be the tainted one.
   *
   * <p>Three cases answer "nothing is proved absent", and all three are on the conservative side:
   *
   * <ul>
   *   <li>the block has no predecessor -- it is the entry, and nothing is dead before the program
   *       starts;
   *   <li>a predecessor has not been walked yet -- a loop's back edge, which the engine reaches
   *       after the header, so the header cannot know what the loop body will do;
   *   <li>the block can be reached by throwing -- the throwing block may have thrown BEFORE the
   *       assignment that kills the taint ran, so on that path the taint is still there.
   * </ul>
   *
   * @param blockId the block being entered
   * @return the variables that are absent on every path into the block
   */
  private Set<TacOperand.TacVar> computeMustDeadIn(int blockId) {
    if (normalPredecessors == null) return Set.of();
    List<Integer> preds = normalPredecessors.get(blockId);
    if (preds == null || preds.isEmpty()) return Set.of();
    if (exceptionPredecessors != null && exceptionPredecessors.containsKey(blockId))
      return Set.of();
    Set<TacOperand.TacVar> acc = null;
    for (int p : preds) {
      BlockFacts f = blockFacts.get(p);
      if (f == null) return Set.of();
      if (acc == null) {
        acc = new java.util.LinkedHashSet<>(f.mustDeadOut);
      } else {
        acc.retainAll(f.mustDeadOut);
      }
      if (acc.isEmpty()) return Set.of();
    }
    return acc == null ? Set.of() : acc;
  }

  /**
   * Record what the block being left proved, and hand the walk over to the next block.
   *
   * <p>The facts recorded here are what the join rule reads: "which variables did this block kill"
   * and "which variables are absent on every path at the end of this block".
   */
  private void leaveBlock() {
    if (currentBlockId < 0) return;
    BlockFacts f = new BlockFacts();
    for (TacOperand.TacVar v : killedTaints.keySet()) {
      // A variable that was killed and then tainted again inside the block is not dead at the
      // block's end: the later assignment is the value the variable holds now.
      if (!taintedVars.containsKey(v)) f.killed.add(v);
    }
    // Absent on every path at the end of the block: what was already absent, plus what this
    // block killed, minus what is alive again (the may-state is the upper bound on "present").
    f.mustDeadOut.addAll(mustDeadHere);
    f.mustDeadOut.addAll(f.killed);
    f.mustDeadOut.removeAll(taintedVars.keySet());
    blockFacts.put(currentBlockId, f);
  }

  /**
   * The end of a basic block, and the beginning of the next one.
   *
   * <p>Two things happen at a block boundary.
   *
   * <p><b>The facts a kill removed come back</b> -- unless the analysis can prove they are absent
   * on every path into the new block. The engine's analysis is path-insensitive and a variable can
   * be reached by more than one path, so a kill on one path does not reach a use on another one.
   * That is why a bare kill is local to its block. But a join is different: if EVERY predecessor
   * killed the fact, then there is no path into the join that carries it, and the fact is absent
   * there for real.
   *
   * <p><b>The block that was left is recorded</b>, so the next join can read what it proved.
   *
   * <p>A variable that was re-tainted after the kill keeps its NEW fact: the value it holds now is
   * the one the later assignment put there, not the one the kill removed.
   *
   * @param ctx the analysis context
   * @param fn the function being analysed
   * @param blockId the block the analysis just entered
   */
  @Override
  public void enterBlock(AnalysisContext ctx, TacFunction fn, int blockId) {
    ensurePredecessors(ctx);
    leaveBlock();
    currentBlockId = blockId;
    mustDeadHere = computeMustDeadIn(blockId);
    // What is absent on every path leaves the state: the variable holds a clean value here,
    // on every way in.
    for (TacOperand.TacVar v : mustDeadHere) {
      taintedVars.remove(v);
      taintPaths.remove(v);
    }
    if (killedTaints.isEmpty()) return;
    for (Map.Entry<TacOperand.TacVar, TaintFact> e : killedTaints.entrySet()) {
      TacOperand.TacVar v = e.getKey();
      if (mustDeadHere.contains(v)) continue;
      if (taintedVars.containsKey(v)) continue;
      taintedVars.put(v, e.getValue());
      List<FlowStep> path = killedPaths.get(v);
      if (path != null) {
        taintPaths.put(v, path);
      }
    }
    killedTaints.clear();
    killedPaths.clear();
  }

  /**
   * The label a variable carries, or {@code null} when it is not tainted.
   *
   * <p>Most readers want the label, not the whole fact: the label is what a finding names. This is
   * the one way to read it, so a reader cannot accidentally use the fact's string form where the
   * label was meant.
   *
   * @param v the variable to look up
   * @return the label, or {@code null}
   */
  protected String labelOf(TacOperand.TacVar v) {
    TaintFact fact = taintedVars.get(v);
    return fact == null ? null : fact.label();
  }

  /**
   * The label an operand carries, or {@code null} when it is not a variable or is not tainted.
   *
   * <p>An operand that is not a variable -- a constant, for instance -- carries no taint, and the
   * lookup says so instead of failing.
   *
   * @param op the operand to look up
   * @return the label, or {@code null}
   */
  protected String labelOf(TacOperand op) {
    return (op instanceof TacOperand.TacVar v) ? labelOf(v) : null;
  }

  /**
   * The longest a taint label may be.
   *
   * <p><b>Why a label needs a bound at all.</b> A label names where a taint came from, but it is
   * also built by JOINING the labels of the parts a value was made of, and a join copies both
   * sides. A value that is assembled from other tainted values therefore doubles the label at every
   * level: the label of a value built from two tainted halves is twice the length of one half, and
   * the label of a value built from two of THOSE is twice that again. The growth is exponential in
   * the number of joins, not linear.
   *
   * <p><b>What that costs.</b> The label is carried by the taint fact, by the flow summary and by
   * the flow steps, so an unbounded label is an unbounded finding: the report of ONE finding grew
   * to 17.8 MB of label (814,347 components, of which six were distinct), and the report of one PHP
   * file grew to 425 MB. The same growth is paid in the heap while the scan runs, because every
   * tainted variable holds its own copy of the label it was given.
   *
   * <p><b>What the bound keeps.</b> The HEAD of the label, because the head is the origin: it is
   * what {@link #taintOriginOf} unwraps and what {@link #resolveUpstreamOrigin} reads to answer
   * "did this come from the caller?". And the TAIL, because the tail is the most recent hop: it
   * says where the value was last seen. The middle says the same thing over and over -- a hop the
   * program took twice is listed twice -- so it is the part that can go.
   */
  static final int MAX_TAINT_LABEL_LENGTH = 256;

  /**
   * Join two taint labels, keeping the result within {@link #MAX_TAINT_LABEL_LENGTH}.
   *
   * <p>The two sides are joined with the same {@code "+"} the labels have always used, so a label
   * that fits is byte-for-byte what it was before the bound existed. Only a label that does not fit
   * changes, and it keeps its head and its tail with the elision spelled out -- a reader can see
   * that something was left out rather than believe the label was short.
   *
   * @param left the label of the left side; may be {@code null}
   * @param right the label of the right side; may be {@code null}
   * @return the joined label, bounded
   */
  static String joinTaintLabels(String left, String right) {
    if (left == null) return right;
    if (right == null) return left;
    long joined = (long) left.length() + 1L + right.length();
    if (joined <= MAX_TAINT_LABEL_LENGTH) {
      return left + "+" + right;
    }
    int keep = (MAX_TAINT_LABEL_LENGTH - ELISION_ROOM) / 2;
    String head = left.length() > keep ? left.substring(0, keep) : left;
    String tail = right.length() > keep ? right.substring(right.length() - keep) : right;
    return head + elisionMarker(joined - head.length() - tail.length()) + tail;
  }

  /**
   * Keep a taint label within {@link #MAX_TAINT_LABEL_LENGTH}.
   *
   * <p>The same rule as {@link #joinTaintLabels}, applied to a label that was assembled some other
   * way: the head and the tail stay, and the middle says how much of it was left out.
   *
   * @param label the label; may be {@code null}
   * @return the label, bounded
   */
  static String capTaintLabel(String label) {
    if (label == null || label.length() <= MAX_TAINT_LABEL_LENGTH) {
      return label;
    }
    int keep = (MAX_TAINT_LABEL_LENGTH - ELISION_ROOM) / 2;
    String head = label.substring(0, keep);
    String tail = label.substring(label.length() - keep);
    return head + elisionMarker(label.length() - head.length() - tail.length()) + tail;
  }

  /**
   * The room the elision marker needs inside the bound.
   *
   * <p>The marker carries the number of characters left out, and that number has no fixed width, so
   * the room is reserved for the widest one that can occur: a {@code long} in decimal.
   */
  private static final int ELISION_ROOM = 48;

  /**
   * The marker that says how much of a label was left out.
   *
   * @param elided how many characters were left out
   * @return the marker
   */
  private static String elisionMarker(long elided) {
    return "…(" + elided + " chars elided)…";
  }

  /**
   * A taint fact for a variable, with the kind derived from that variable's type.
   *
   * <p>The kind of a value is what the DESTINATION variable's type says it is, so deriving it here
   * means no propagation chain has to be kept in step: a value that flows into a variable of
   * another kind changes kind on the way, and the fact says so for free. When the type is unknown
   * the kind is {@link TaintDomain.MixedTaint}, which flows into every sink -- an unknown kind
   * never suppresses a finding.
   *
   * <p>The label is bounded here, which is the ONE place every taint fact passes through: a label
   * that grew without bound would otherwise be carried by the fact, by the summary and by the flow
   * steps, and would end up in the report.
   *
   * @param v the variable the fact is attached to; may be {@code null}
   * @param label the label the fact carries
   * @return the fact
   */
  protected static TaintFact factFor(TacOperand.TacVar v, String label) {
    return TaintFact.of(capTaintLabel(label), TaintDomain.of(v == null ? null : v.type()));
  }

  /**
   * A taint fact for a variable that received a value from another variable.
   *
   * <p>The kind of a copy is the kind of what was copied, and the DESTINATION's declared type is
   * the answer for everything else -- a well-typed program puts a value into a variable of its own
   * kind, so reading the type off the destination says the same thing.
   *
   * <p>Two exceptions, and both are about a value that was cast to a number.
   *
   * <p><b>A copy into a variable whose type says nothing keeps what it copied.</b> The kind used to
   * be read off the destination's type alone, so a number copied into an untyped variable -- every
   * variable in a script language -- became "unknown", and "unknown" widened the fact back to
   * "might be anything".
   *
   * <p><b>A cast to a string of a number is still a number's text.</b> The text of a number is not
   * the client's text: a number cannot carry a payload into a string sink. The fact is kept rather
   * than dropped, because a number is still the attacker's number -- a sink that asks about numbers
   * still sees it.
   *
   * @param v the variable the fact is attached to; may be {@code null}
   * @param label the label the fact carries
   * @param sourceDomain the kind of the value being copied; {@code null} for "no kind"
   * @param ins the instruction that produced the copy; {@code null} when there is none
   * @return the fact
   */
  protected static TaintFact factFor(
      TacOperand.TacVar v, String label, TaintDomain sourceDomain, TacInstruction ins) {
    return factFor(v, label, sourceDomain, ins, null);
  }

  /**
   * A taint fact for a copy, with the bound on the characters the copy's tainted part may contain.
   *
   * @param v the variable the fact is attached to; may be {@code null}
   * @param label the label the fact carries
   * @param sourceDomain the kind of the value being copied
   * @param ins the instruction that produced the copy
   * @param restriction the bound on the characters, or null when there is none
   * @return the fact
   */
  protected static TaintFact factFor(
      TacOperand.TacVar v,
      String label,
      TaintDomain sourceDomain,
      TacInstruction ins,
      CharsetRestriction restriction) {
    TaintFact fact;
    // A number's TEXT is still a number's text. A cast says so in the languages that have casts,
    // and a RENDERING says so in the languages that do not: `String(x)` is the text of `x`, so
    // the text of a number is not the client's text. A DESTINATION that declares a string says
    // the same thing, and says it for the same reason: the program put the value into text.
    if (TaintDomain.NumericTaint.INSTANCE.equals(sourceDomain)
        && (isCastToString(ins) || isStringRendering(ins) || declaresNoKind(v) || holdsText(v))) {
      fact = TaintFact.of(capTaintLabel(label), TaintDomain.NumericTaint.INSTANCE);
    } else {
      fact = factFor(v, label);
    }
    return restriction == null ? fact : fact.withRestriction(restriction);
  }

  /**
   * The kind of value an operand holds, when the engine knows one.
   *
   * <p>The kind is a property of the VALUE, so it travels with the value: arithmetic on a number
   * produces a number, and a rendering of a number produces the text of a number. Re-deriving the
   * kind from the destination's type would lose it wherever the front end could not type the
   * destination -- which, in the script languages, is everywhere.
   *
   * @param operand the operand to ask about
   * @return the kind, or {@code null} when the operand carries no taint or no kind
   */
  private TaintDomain domainOf(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar v)) {
      return null;
    }
    TaintFact fact = taintedVars.get(v);
    return fact == null ? null : fact.domain();
  }

  /**
   * Whether the template this sink renders escapes everything it renders.
   *
   * <p>The catalogue says which sinks render a template and which argument holds it; this method
   * reads that argument and asks the template. Only a LITERAL template is decided: a template the
   * program built at runtime is the program's own doing, and the engine has no proof to offer
   * there.
   *
   * @param ins the sink instruction
   * @param fn the enclosing function
   * @param family the sink family
   * @param calleeSig the callee signature at the call site
   * @return true when the template escapes every value it renders
   */
  private boolean templateEscapesEverything(
      TacInstruction ins, TacFunction fn, SinkFamily family, String calleeSig) {
    if (ins == null || family == null) return false;
    int templateUserIdx =
        family.templateArgIndexFor(calleeSig, fn == null ? null : fn.sourceLanguage());
    if (templateUserIdx < 0) return false;
    // The receiver (or the owner constant, for a static call) sits at slot 0, so the first
    // user argument is at slot 1 -- the same offset the sink check uses for the tainted value.
    int argIdx = templateUserIdx + 1;
    if (argIdx < 0 || argIdx >= ins.args.size()) return false;
    if (!(ins.args.get(argIdx) instanceof TacOperand.Const template)) return false;
    Object value = template.value();
    if (!(value instanceof String text)) return false;
    return TemplateEscaping.escapesEverything(text);
  }

  /**
   * Whether the instruction casts its operand to a string.
   *
   * <p>A cast is the one place where the destination's type says what the value BECAME rather than
   * what it was, so the cast is what decides.
   *
   * @param ins the instruction; may be {@code null}
   * @return true when the instruction is a cast to a string
   */
  private static boolean isCastToString(TacInstruction ins) {
    if (ins == null || ins.unop != UnaryOperator.CAST) return false;
    TacType castType = ins.castType;
    return castType != null && castType.kind() == TacType.Kind.STRING;
  }

  /**
   * Whether the variable declares no kind at all.
   *
   * <p>A variable with no declared type says nothing about the value it holds, so it cannot
   * contradict what was copied into it. A variable with a declared kind can: a {@code String} holds
   * a string, whatever was copied into it.
   *
   * @param v the variable; may be {@code null}
   * @return true when the variable's type is missing or unknown
   */
  private static boolean declaresNoKind(TacOperand.TacVar v) {
    if (v == null) return false;
    TacType type = v.type();
    return type == null || type.kind() == TacType.Kind.UNKNOWN;
  }

  /**
   * Whether the destination declares that it holds TEXT.
   *
   * <p>The program says so when it puts a value into a string, and the text of a number is still a
   * number's text: {@code String.valueOf(42)} is {@code "42"}, and no payload can be written into
   * it. So a number the program turned into text keeps the number's kind, and the rules that ask
   * about the client's TEXT have nothing to say about it -- while the rules that ask about NUMBERS
   * still see it, because the number is still the caller's number.
   *
   * <p>This is the same claim the cast and the rendering make, witnessed by the third shape: the
   * destination that declares a string. The question is asked of the destination's declared KIND,
   * the same way {@link TaintDomain#of} asks it, so a front end that names the type as the {@code
   * java.lang.String} class says the same thing as one that says the string kind.
   *
   * @param v the destination; may be {@code null}
   * @return true when the destination's declared kind is a string
   */
  private static boolean holdsText(TacOperand.TacVar v) {
    if (v == null) return false;
    return TaintDomain.StringTaint.INSTANCE.equals(TaintDomain.of(v.type()));
  }

  /**
   * How many interprocedural hops each taint LABEL took to reach the current function.
   *
   * <p>The depth is tracked per LABEL rather than per variable, because a label names one taint
   * fact and therefore one provenance: a taint that arrived through a callee's summary has a label
   * the fold created, and that label's depth is the callee's own depth plus the call edge that was
   * crossed. A variable that copies another variable's taint keeps the label, and with it the depth
   * -- so the copies need no bookkeeping at all, and a copy that cannot be missed cannot be
   * miscounted.
   *
   * <p>A label that is not in the map has depth 0: the taint was established inside this function
   * (a source read here, or a parameter the caller supplied). Treating an unrecorded label as
   * shallow is the safe direction: a depth that is too small lets the engine follow one hop too
   * far, while a depth that is too large would drop a finding.
   *
   * <p>Cleared at every function boundary by {@link #initFunction}, like the taint state beside it:
   * a depth is relative to the frame it was measured in.
   */
  private final Map<String, Integer> taintLabelDepth = new HashMap<>();

  /**
   * The depth of a taint label in the current function.
   *
   * @param label the taint label
   * @return the number of interprocedural hops the label took to get here; 0 when the label is
   *     unknown or was established inside this function
   */
  private int depthOfLabel(String label) {
    if (label == null) {
      return 0;
    }
    Integer depth = taintLabelDepth.get(label);
    return depth == null ? 0 : depth.intValue();
  }

  /**
   * Record the depth of a taint label in the current function.
   *
   * <p>The shallowest depth wins: a label that is reached by two routes is provable by the shorter
   * one, and a summary is a may-fact.
   *
   * @param label the taint label
   * @param depth the number of interprocedural hops the label took
   */
  private void recordLabelDepth(String label, int depth) {
    if (label == null || depth <= 0) {
      return;
    }
    Integer existing = taintLabelDepth.get(label);
    if (existing == null || depth < existing.intValue()) {
      taintLabelDepth.put(label, depth);
    }
  }

  /**
   * Report that the context-depth budget cut a call's taint off.
   *
   * <p>This is a budget exhaustion, not a finding: it says "the analysis of this call site was
   * incomplete", and it travels on the same channel as every other budget exhaustion (the summary
   * cache filling up, a per-function timeout), so a reader of the run sees that the findings are a
   * subset of what a deeper budget would have found.
   *
   * @param ctx the analysis context
   * @param calleeSig the callee whose taint was not folded
   * @param hops how many hops away the taint was
   */
  private void recordContextDepthTruncation(AnalysisContext ctx, String calleeSig, int hops) {
    if (ctx == null || ctx.budget() == null) {
      return;
    }
    ctx.budget()
        .record(
            AnalysisBudget.Dimension.CONTEXT_DEPTH,
            contextDepth,
            "callee "
                + calleeSig
                + " carries taint "
                + hops
                + " hop(s) away, past the context depth of "
                + contextDepth);
  }

  /**
   * Whether a field write made by one function may be read by another.
   *
   * <p>The program-wide field stores are shared by every function in a run, so a field written in
   * one function is visible in another. That is a CROSS-FUNCTION hop, and a context depth of zero
   * means the analysis stays inside one function -- so at depth zero a read may only consume a
   * write made by the function that is reading.
   *
   * <p>A write whose author is unknown counts as another function's: the store cannot prove the
   * write was made here, and a setting that promises "every finding is inside one function" may not
   * lean on a fact it cannot establish.
   *
   * @param writerFunction the function that made the write, or null when it is unknown
   * @param reader the function that is reading
   * @return true when the read may consume the write
   */
  private boolean mayConsumeFieldTaintFrom(String writerFunction, TacFunction reader) {
    return mayConsumeFieldTaintFrom(
        contextDepth, writerFunction, reader == null ? null : reader.signature());
  }

  /**
   * Whether a field write made by one function may be read by another, at a given context depth.
   *
   * <p>The rule, in one place so it can be pinned by a test:
   *
   * <ul>
   *   <li>A depth of one or more allows it: the program-wide field view is a coarse program-level
   *       approximation, and the depth budget is spent on the call edges the summary fold follows,
   *       not on this view.
   *   <li>A depth of zero forbids it: at that depth the analysis stays inside one function, so a
   *       write made by another function may not be consumed.
   *   <li>A write whose author is unknown is treated as another function's: the store cannot prove
   *       the write was made here, and a setting that promises "every finding is inside one
   *       function" may not lean on a fact it cannot establish.
   * </ul>
   *
   * @param contextDepth the configured context depth
   * @param writerFunction the function that made the write, or null when it is unknown
   * @param readerSignature the function that is reading, or null when it is unknown
   * @return true when the read may consume the write
   */
  static boolean mayConsumeFieldTaintFrom(
      int contextDepth, String writerFunction, String readerSignature) {
    if (contextDepth > 0) {
      return true;
    }
    if (writerFunction == null || readerSignature == null) {
      return false;
    }
    return writerFunction.equals(readerSignature);
  }

  /**
   * What the data flow knows about the TYPE of each value in the current function, keyed by the
   * variable.
   *
   * <p><b>Why the analysis needs this.</b> The taint domain is a string domain: every tainted value
   * is treated as a string. That is right most of the time and wrong in one observable way -- a
   * value that is PROVABLY a number is not a string, so a tainted number reaching a sink that needs
   * a string is not that vulnerability. Without a type in the data flow the engine has no way to
   * say so, and reports it.
   *
   * <p>The set is cleared at every function boundary, like the taint state beside it.
   */
  protected final TypeEnv typeEnv = new TypeEnv();

  /**
   * The type every callee in the program returns.
   *
   * <p>Built once per program and read at every sink that asks about a type. It is NOT cleared at a
   * function boundary: it is a property of the program, not of the function being analysed.
   */
  private CalleeReturnTypes calleeReturnTypes;

  /** The program {@link #calleeReturnTypes} was built from. */
  private io.github.maijunsec.plumb.tac.ir.TacProgram calleeReturnTypesProgram;

  /**
   * Parallel to {@link #taintedVars}: each tainted operand's source-to-here path. The list is
   * ordered source-first, sink-last. Propagators copy the path and append a "propagate" step;
   * cross-function summary appliers append a "summary-fold" step. Read by {@link
   * #checkSinkForFamily} when emitting a finding so reporters can render the full source-to-sink
   * trace.
   */
  protected final Map<TacOperand.TacVar, List<FlowStep>> taintPaths = new LinkedHashMap<>();

  /**
   * Records every sink call observed during the current function's analysis. Used by {@link
   * #summarizeFunction} to write {@link Operation.Sink} entries into the summary so callers can see
   * "this function has a sink" without re-analysing it.
   */
  private final List<SinkObservation> sinkObservations = new ArrayList<>();

  /**
   * caller, so the caller can decide whether to inherit taint via the cross-function summary.
   * Populated in {@link #checkInstruction}'s {@code RETURN} branch; consumed in {@link
   * #summarizeFunction} to write {@link Operation.TaintPropagate} entries on the {@code returnOps}
   * so callers see "this function returns tainted data". Cleared at every function boundary by
   * {@link #initFunction}.
   */
  /**
   * A value this function hands back to its caller, and the RESULT SLOT it lands in.
   *
   * <p>Slot 0 is the ordinary return value -- the one the caller reads as the call's destination.
   * The slots past it are the further results of a call that produces several values (Go's {@code
   * v, err := f()}): the error result, the "ok" of a comma-ok assignment.
   *
   * <p>Populated in {@link #checkInstruction}'s {@code RETURN} branch, and in its {@code THROW}
   * branch: an exceptional exit can hand results back too. Go's {@code return 0, err} returns two
   * values while exiting exceptionally, and the caller binds both of them -- so the error's taint
   * has to travel with the THROW, or it is lost at the call boundary.
   *
   * <p>Consumed in {@link #summarizeFunction} to write {@link Operation.TaintPropagate} entries on
   * the summary's {@code returnOps} (slot 0) and {@code resultOps} (the slots past it) so callers
   * see "this function returns tainted data" AND "this function returns tainted data as its SECOND
   * result". Cleared at every function boundary by {@link #initFunction}.
   */
  private record PassedOut(int resultIndex, TacOperand.TacVar value) {}

  // The sites where a TAINTED value leaves this function, and the conditions under which
  // each of them does.
  //
  // A return site is not "the function returns tainted data": it is "ON THIS PATH the
  // function returns tainted data". The difference is the whole point -- `return n` inside
  // a branch whose condition no value satisfies never happens, so the taint does not leave
  // through it.
  //
  // The conditions are recorded AT the return site, while the analysis is standing there,
  // because that is the only place where "the guards in force" means what it says.
  private final List<ReturnGuardSite> returnGuardSites = new ArrayList<>();

  /** One site where a tainted value leaves the function, and the conditions under which it does. */
  private record ReturnGuardSite(
      int slot,
      java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
          facts) {}

  // The conditions under which the values that arrived from CALLEES were released there,
  // keyed by the caller's variable that received them.
  //
  // A callee publishes the condition under which each of its tainted returns happens (see
  // Operation.ReturnGuardFacts). The caller keeps those conditions with the variable it
  // received, because the condition is a statement about the VALUE, and the value is what
  // reaches the sink.
  //
  // The value is a LIST of ALTERNATIVES: a callee with two tainted returns releases the
  // taint under one condition OR the other, so the conditions are a disjunction, not a
  // conjunction.
  private final Map<
          String,
          java.util.List<
              java.util.List<
                  io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>>>
      importedReturnConditions = new LinkedHashMap<>();

  private final List<PassedOut> passedOutTaint = new ArrayList<>();

  /**
   * Per-function accumulator of the taint this function writes INTO its formal parameters.
   *
   * <p>A by-reference argument (C#'s {@code out} / {@code ref}) is written by the callee and read
   * by the caller, so the value that crosses the call boundary travels through the FORMAL rather
   * than through a result. The summary needs to say so, or a caller that passed an {@code out}
   * variable never learns that the callee wrote tainted data into it -- the variable stays a
   * variable nothing writes, which is indistinguishable from a clean one, and a sink that consumed
   * it is never reported.
   *
   * <p>Each entry is a {@link ParamWrite} recording the formal parameter's index and the label of
   * the value that was written into it. Consumed by {@link #summarizeFunction}, which is where the
   * label is matched against the formals' own labels to find WHICH formal the written taint flows
   * through -- the same question {@code returnTaintCauses} answers for the return value.
   *
   * <p>{@code targetLabelBefore} is the label the written-into formal carried BEFORE this write. It
   * is the only way to tell a `ref` parameter (whose value the callee derived from what it was
   * given, so the taint flows through that very formal) from an `out` parameter (which the callee
   * filled with a value of its own, so the taint comes from nowhere the caller can narrow it).
   *
   * <p>Cleared at every function boundary by {@link #initFunction}.
   */
  private record ParamWrite(int formalIndex, String label, String targetLabelBefore) {}

  private final List<ParamWrite> paramWrites = new ArrayList<>();

  /**
   * Per-function accumulator of string-passthrough operations (e.g. {@code arg.toLowerCase()})
   * observed during {@link #checkInstruction}. Each entry is a {@link StringOp} recording the
   * passthrough method name plus the source operand's current param index (when the source is a
   * function param; -1 for non-param sources). Consumed by {@link #summarizeFunction} to populate
   * the function summary's {@link FunctionSummary#stringOps()} list. Cleared at every function
   * boundary by {@link #initFunction}.
   */
  private final List<StringOp> stringOps = new ArrayList<>();

  /**
   * Per-function accumulator of field-write operations (e.g. {@code this.data = d}) observed during
   * {@link #checkInstruction}. Each entry is a {@link FieldOp} recording the field name and the
   * source's param index (or -1 for non-param sources). Consumed by {@link #summarizeFunction} to
   * populate the function summary's {@link FunctionSummary#fieldOps()} list. Cleared at every
   * function boundary by {@link #initFunction}.
   */
  private final List<FieldOp> fieldOps = new ArrayList<>();

  /**
   * Per-function {@code this.f} taint tracker. Records field writes (via {@link
   * #recordFieldOpForStore}) and restores taint on field reads (via {@link #propagateMOVE} when the
   * ins is a {@code FIELDLOAD}). Also seeded by {@link #propagateTaintFromCalleeSummary} when the
   * callee's summary has {@code fieldOps} entries. Cleared at every function boundary by {@link
   * #initFunction}.
   */
  private final FieldTaintTracker fieldTaintTracker = new FieldTaintTracker();

  /**
   * Field taint keyed by LOCATION rather than by receiver name.
   *
   * <p>The {@link FieldTaintTracker} keys a field by {@code "receiver.fieldName"}, and the receiver
   * is a variable NAME, so two different objects reached through the same name share one slot. This
   * store keys the same taint by an access path whose root is the object's identity, so two
   * allocations of one class are two locations.
   *
   * <p>The store is a REFINEMENT, not a replacement: the coarse tracker still answers every query
   * it answered before, and the store answers additionally. When the points-to solver cannot say
   * which object a receiver holds, there is no path, and the coarse answer is the only one there
   * is. That direction is deliberate -- a coarse key can over-report, while a missing path would
   * under-report, and over-reporting is the safer of the two.
   *
   * <p><b>Why it is static.</b> The location has to survive the call boundary. The caller writes
   * the field on an object and the callee reads it back: the write is recorded under the caller's
   * object identity, and the read resolves the callee's parameter to that same object. A
   * per-function store would put the write and the read in different places, and the whole point is
   * to join them. It is cleared at the end of each engine run, alongside the other cross-function
   * state.
   */
  private static final AccessPathTaintStore accessPathTaintStore = new AccessPathTaintStore();

  /**
   * Per-function tracker of which names hold the SAME VALUE.
   *
   * <p>A path condition is a statement about a value, not about a name. The guard on a value and
   * the sink that receives it are usually written with different names — the guard is on the
   * variable, the sink's argument is a temporary — so the guards of the value have to be found
   * through the value, not through the name. This tracker is that link: a copy makes two names one
   * value, and a guard on either of them constrains the other.
   *
   * <p>Cleared at every function boundary, like the other per-function trackers.
   */
  private final ValueAliasTracker valueAliases = new ValueAliasTracker();

  /**
   * The names that hold the SAME VALUE as {@code name} at {@code atIndex}.
   *
   * <p>A guard is written about a value, and the value is often carried by more than one name: the
   * guard is on {@code copy} and the sink receives {@code n}, but {@code int copy = n} made them
   * one value. So a checker that wants to know "what does the guard say about THIS value" has to
   * ask about the value, not about the name -- and the answer is this set.
   *
   * <p>The set always contains {@code name} itself, so a caller that only cares about a guard on
   * the same name can use it unchanged. It contains the other members only when the group was
   * already in being at {@code atIndex}, and an assignment removes a name from its group, so the
   * answer never claims that two names hold one value when they do not.
   *
   * @param name the name to ask about
   * @param atIndex the instruction index to ask at
   * @return the names holding the same value (never empty)
   */
  protected java.util.Set<String> valueAliasGroup(String name, int atIndex) {
    return valueAliases.groupAt(name, atIndex);
  }

  /**
   * Per accumulator: the names of the values that went INTO it.
   *
   * <p>An accumulator's state keeps a taint LABEL, and a label says nothing about the value — so a
   * reader of the accumulator cannot tell that the value it reads back is the value a guard talks
   * about. The names are what carry that, and they are what lets the path condition reach a sink
   * whose argument is the element read out of the container.
   *
   * <p>Cleared at every function boundary, like the other per-function trackers.
   */
  private final Map<String, java.util.Set<String>> accumulatorValueOrigins = new LinkedHashMap<>();

  /**
   * The index of the instruction being processed, or {@code -1} when it is unknown.
   *
   * <p>The engine publishes it on the context before every instruction; this field is the checker's
   * own copy of it, so the propagation helpers can record WHERE a fact was established without
   * having to thread the context through every signature.
   */
  private int currentInstructionIndex = -1;

  /**
   * Per-function per-element array taint tracker ( T1). Tracks {@code a[i] = tainted} writes and
   * propagates the taint to {@code x = a[i]} reads. Promotes the array to {@link
   * ArrayTaintTracker#ANY} when the index itself is tainted (one tainted write touches all
   * subsequent reads). Cleared at every function boundary; cross-function array taint goes through
   * the {@link io.github.maijunsec.plumb.dfa.summary.FunctionSummary} cache.
   */
  private final ArrayTaintTracker arrayTaintTracker = new ArrayTaintTracker();

  /**
   * Per-function iterator taint: the iterator variable → the taint of the elements it yields.
   *
   * <p>An enhanced-for loop is lowered to {@code it = arr.iterator(); ... s = it.next(); ...}. The
   * taint of an array element has to cross that indirection: the iterator hands out the array's
   * elements, so a tainted element makes every value the iterator returns tainted.
   *
   * <p>Without this the loop variable came out clean and a program that iterated an array of
   * attacker-controlled values into a command was reported as clean.
   */
  private final Map<TacOperand.TacVar, ArrayTaintTracker.TaintedEntry> iteratorTaint =
      new HashMap<>();

  /**
   * the equality-allowlist proof.
   *
   * <p>Kept as its own tracker rather than folded into {@link #stringOps} because it answers a
   * different question: not "was this string built from a tainted piece" but "is this variable
   * still allowed to hold anything a user typed". Only the second one can license suppressing a
   * finding, so it has to be a separate, auditable fact.
   */
  private final EqualityAllowlistTracker equalityAllowlists = new EqualityAllowlistTracker();

  /**
   * the allowlist-guard proof: a check that narrows the characters a value may contain.
   *
   * <p>Kept as its own tracker because it answers a different question from the equality
   * allowlist's: that one asks "is this variable still allowed to hold anything the user typed",
   * this one asks "which characters may this value's tainted part contain". Only the second one can
   * say that a path traversal or an XPath injection is no longer expressible.
   *
   * <p>The tracker reads every shape of that check: the regular-expression guard, the set
   * allowlist, and the schema validation. They are read by one object so that the caller sees ONE
   * stream of proofs and does not have to know which recogniser produced which.
   */
  private final ValidationGuards validationGuards = new ValidationGuards();

  /**
   * Per-function: the taint sources whose values ARE the host of a URL.
   *
   * <p><b>Why the engine cares about a host.</b> A request goes where its URL says, and a URL's
   * host is what says where. So a program that reads the host out of an untrusted URL and then
   * validates that host against an allow-list has said something exact: the destination is not the
   * caller's to choose. The value the sink receives is the URL or the host, and neither of them
   * carries that proof, because the proof was established about a DIFFERENT variable -- the one the
   * allow-list named.
   *
   * <p>So the engine records which taint source each host came from, and a guard that enumerates
   * such a value marks that source's host as validated.
   *
   * <p>The key is the taint SOURCE (see {@link #sourceKeyOf}), not the variable: the host the
   * program validated and the host the sink consumes are two variables holding one value, and they
   * are only recognisable as the same value by where they came from.
   */
  private final java.util.Map<TacOperand.TacVar, java.util.Set<String>> hostSourceLabels =
      new java.util.HashMap<>();

  /**
   * Per-function: the taint sources whose URL was PARSED into an object the program reads a host
   * out of.
   *
   * <p><b>Why this is a separate fact from the host's.</b> The host is what says where a request
   * goes, and the engine needs to know that the value a guard checked is the host of the URL the
   * sink consumes. That takes TWO links the program spells out: the call that parses the URL, and
   * the read that takes the host out of the parsed URL. The first link is this map -- it says that
   * a value is the parsed form of a URL that came from a given source -- and the second link is
   * {@link #hostSourceLabels}, which says that a value is the host of such a URL.
   *
   * <p>The key is the taint SOURCE (see {@link #sourceKeyOf}), not the variable, for the same
   * reason the host's map is keyed that way: the URL the program parsed and the URL the sink
   * consumes are two variables holding one value, and what says they are the same is where they
   * came from.
   *
   * @see #hostSourceLabels
   */
  private final java.util.Map<TacOperand.TacVar, java.util.Set<String>> urlSourceLabels =
      new java.util.HashMap<>();

  /**
   * Per-function: the taint sources whose host was validated against an allow-list.
   *
   * @see #hostSourceLabels
   */
  private final java.util.Set<String> hostAllowlistedSources = new java.util.HashSet<>();

  /**
   * Per-function: where a value sits in the text it is built from.
   *
   * <p>The chain of concatenations is the function's own, so this is cleared at every function
   * boundary like the other trackers.
   */
  private final LiteralContextTracker literalContexts = new LiteralContextTracker();

  /**
   * The owner of a value, when the program said what it is.
   *
   * <p>The front end names a receiver it could not type with a placeholder, so a catalogue written
   * against real owners cannot match the call. The program itself says what the receiver is, and
   * this tracker reads that out of the assignments.
   */
  private final ReceiverTypeTracker receiverTypes = new ReceiverTypeTracker();

  /**
   * Per-function: where a value sits, as a dotted path.
   *
   * <p>A store into a container is a sink only when the container is a TRUSTED store, and the only
   * thing that says so is the path of the container. The chain of loads is the function's own, so
   * this is cleared at every function boundary like the other trackers.
   */
  private final StorePathTracker storePaths = new StorePathTracker();

  /**
   * Per-function: which values were written into which container.
   *
   * <p>A copy into a container puts the SOURCE's contents into the target, so what crosses the
   * target is what was written into the source. The per-element records keep a label and a path,
   * and a label does not carry the bound a guard established, so the values themselves are kept
   * here: the bound a value carries has to be readable at the copy.
   */
  private final ContainerMemberTracker containerMembers = new ContainerMemberTracker();

  /**
   * The characters each sink family's attack needs in the tainted value.
   *
   * <p>A family is listed here when its attack CANNOT be expressed without one of these characters,
   * so an allowlist that excludes all of them removes the attack. A family that is not listed is
   * never suppressed by a character bound: the engine has no proof to offer about it.
   *
   * <ul>
   *   <li>{@code file-path.sinks} -- a traversal needs a separator to leave the directory the
   *       program meant to open. Without one the value can only name a file beside it.
   *   <li>{@code xpath.sinks} -- an XPath injection leaves the string literal the value sits in,
   *       and a literal is ended by a quote. Without a quote the value stays inside it.
   * </ul>
   *
   * <p>The families that are NOT here are the interesting half: a SQL statement, a command line and
   * a header all accept an alphanumeric payload, so an allowlist of letters and digits does not
   * remove their attacks, and this table must not pretend otherwise.
   *
   * <p><b>Why that is a statement about the CONTEXT and not about the family.</b> A SQL statement
   * accepts an alphanumeric payload when the tainted value IS the statement's text -- there the
   * value can be a whole second statement. The same value placed inside a quoted literal can only
   * change the statement by leaving that literal, and leaving it needs the quote. So a family that
   * is not listed here is not suppressed by a character bound on its own: it asks the CONTEXT
   * instead, and a family that IS listed keeps its own characters whatever the context is. And the
   * context answers only for a family whose sink receives quoted text -- see {@link
   * #CONFINING_QUOTES_BY_FAMILY}.
   */
  private static final Map<String, Set<Character>> BREAKOUT_CHARACTERS_BY_FAMILY =
      Map.of(
          "file-path.sinks", Set.of('/', '\\'),
          "xpath.sinks", Set.of('\'', '"'));

  /**
   * The families whose sink receives QUOTED TEXT, and the quote characters that confine a value
   * inside it.
   *
   * <p><b>Why the family has to be named.</b> The question "can the value leave the literal it is
   * in" only has an answer for a sink that receives quoted text. A SQL statement is quoted text:
   * the characters inside a string literal are the string, and the only way out of it is the quote
   * that ends it. A command line is not -- inside a shell's double quotes the shell still expands
   * {@code $(...)} and backticks, so a value there does not need the quote to attack, and a bound
   * that excludes the quote says nothing about it. A header is not quoted text at all: the
   * characters an attacker needs there are CR and LF. Neither is a redirect target, a JSON
   * document, an LDAP filter, an XPath expression or a template -- and JSON and LDAP escape with a
   * backslash rather than by doubling the quote, so the model of a literal would be the wrong one
   * for them anyway.
   *
   * <p><b>Why the quote characters are named and not the family alone.</b> The confinement is the
   * quote's: a value inside a {@code '} literal is confined by the {@code '} and a value inside a
   * {@code "} literal by the {@code "}. A family that receives text in both forms is confined by
   * whichever of them the value actually sits in, and the engine reads that off the text.
   *
   * <p><b>Why a family that is not listed keeps its finding.</b> The engine has no proof to offer
   * there. It is better to report a finding the program did not need than to drop one it did: a
   * false positive is a nuisance, a false negative is a vulnerability nobody sees.
   */
  private static final Map<String, Set<Character>> CONFINING_QUOTES_BY_FAMILY =
      Map.of("sql.sinks", Set.of('\'', '"'));

  /**
   * Whether this sink family is the deserialization family.
   *
   * <p>The deserialization filter is only meaningful for it: a JEP-290 {@code ObjectInputFilter} on
   * an {@code ObjectInputStream} says nothing about a SQL statement or a command line, and applying
   * it there would suppress findings that have nothing to do with it.
   */
  private static boolean isDeserializationFamily(SinkFamily family) {
    return family != null && "deserialization.sinks".equals(family.name());
  }

  /**
   * The deserialization filter tracker: which streams have a JEP-290 filter that can reject.
   *
   * <p>Kept as its own tracker for the same reason as the allowlist: it answers a different
   * question, and only it can license suppressing a finding. A filter is a property of the STREAM,
   * not of the bytes, so the answer is "is this stream filtered" rather than "is this value clean".
   */
  private final DeserializationFilterTracker deserializationFilters =
      new DeserializationFilterTracker();

  /**
   * eager dual-write: v2 trace accumulator. Parallel to {@link #taintPaths} (the v1 {@code
   * List<FlowStep>} list): each entry maps a tainted {@link TacOperand.TacVar} to the v2 {@link
   * TraceNode} id that represents the "latest" node on its path. The full DAG is held in {@link
   * #v2Builder}; per-variable handles here give the propagate sites a cheap O(1) parent-id lookup.
   *
   * <p>Cleared by {@link #initFunction} at every function boundary, same as {@link #taintPaths}.
   */
  private final Map<TacOperand.TacVar, Integer> v2TraceHandle = new LinkedHashMap<>();

  /**
   * eager dual-write: per-function {@link TraceBuilder}. Each {@code addSource} / {@code
   * addPropagate} / {@code addSink} call appends a node to the builder, wires the parent edges, and
   * returns a node id. The builder is reset at every function boundary (see {@link #initFunction}).
   */
  private TraceBuilder v2Builder = new TraceBuilder();

  /**
   * follow-up: protected getter for the per-var v2 trace handle. Lets subclasses (e.g. {@code
   * ResourceExhaustionChecker}) wire their own sink/violation nodes back to the taint source by id,
   * without re-exposing the full {@code v2TraceHandle} map.
   *
   * @param var the {@link TacOperand.TacVar} to look up
   * @return the v2 handle, or {@code -1} if {@code var} was not registered (e.g. not tainted, or
   *     initFunction has reset the per-function map)
   */
  protected int v2TraceHandleFor(TacOperand.TacVar var) {
    Integer h = v2TraceHandle.get(var);
    return h == null ? -1 : h;
  }

  /**
   * follow-up: protected getter for the per-var taint source label (e.g. "input
   * java.io.BufferedReader.readLine/0"). Lets subclasses build a v2 source node with the same
   * free-text label the base class uses, for consistency in the rendered trace.
   *
   * @param var the {@link TacOperand.TacVar} to look up
   * @return the source label, or {@code null} if {@code var} is not tainted
   */
  protected String taintSourceLabelFor(TacOperand.TacVar var) {
    return labelOf(var);
  }

  /**
   * strip the intra-procedural bookkeeping prefixes off a taint label so the remainder can be
   * published as a summary entry's caller-side {@code origin}.
   *
   * <p>The per-function fold writes labels like {@code "callee:<sig>"}, {@code
   * "rcv-passthrough:<label>"} and {@code "param:<name>"} as it propagates. Those prefixes describe
   * <em>how</em> the value reached this function, not <em>where it came from</em>, so carrying them
   * into the next hop's finding would just move the mis-attribution one level up. Unwrapping a
   * {@code rcv-passthrough:} wrapper recursively keeps the inner real source. Anything we don't
   * recognise is returned unchanged, so an unknown label degrades to today's behaviour rather than
   * to {@code null}.
   */
  private static String taintOriginOf(String label) {
    if (label == null) return null;
    String s = label.trim();
    while (s.startsWith("rcv-passthrough:") || s.startsWith("callee:")) {
      String next = s.substring(s.indexOf(':') + 1).trim();
      // Guard against a label that is only the prefix (nothing to unwrap).
      if (next.isEmpty() || next.equals(s)) break;
      s = next;
    }
    return s.isEmpty() ? null : s;
  }

  /**
   * resolve a taint label that is still stuck at this function's own entry boundary ({@code
   * "param:<name>"}) into the origin the CALLER actually passed in.
   *
   * <p>Callees are analysed before callers (reverse post-order), so a summary lookup at sink-emit
   * time cannot see where the value came from — the caller's {@link FunctionSummary} simply does
   * not exist yet. That is why {@code beginFunction}'s unconditional {@code param:<name>} seeding
   * is what a sink method reports, and why cross-file taint looked absent even though propagation
   * worked.
   *
   * <p>The resolution therefore comes from {@link AnalysisContext#paramOrigin(String, int)}, which
   * the engine populates in a pre-pass (before the analysis loop) from the method-summary warm-up.
   * Only origins the engine could establish unambiguously are published; when callers disagree, or
   * the only known origin is another function's own entry boundary, nothing is recorded and the
   * original {@code param:} label stands.
   *
   * @param label the current taint label for the sink argument
   * @return the resolved origin, or {@code null} to keep {@code label}
   */
  private String resolveUpstreamOrigin(String label, TacFunction fn, AnalysisContext ctx) {
    if (label == null || !label.startsWith("param:") || fn == null || ctx == null) return null;
    // A framework-bound parameter carries a qualifier after the name
    // ("param:customer@spring-mvc:RequestParam"), so compare the NAME
    // rather than the whole label.
    String paramName = FrameworkEntryPoints.paramNameOf(label);
    if (paramName == null) return null;
    // A FRAMEWORK entry point outranks the caller's origin. The value was
    // bound to this parameter by the framework from the HTTP request; no
    // caller can supply a more specific origin for it, and the caller's
    // label would name an unrelated parameter in an unrelated class.
    if (FrameworkEntryPoints.qualifierOf(label) != null) {
      return null;
    }
    for (int i = 0; i < fn.params().size(); i++) {
      if (("param:" + fn.params().get(i).name()).equals(label)
          || (paramName.equals(fn.params().get(i).name()))) {
        String r = ctx.paramOrigin(fn.signature(), i);
        return r;
      }
    }
    return null;
  }

  /**
   * follow-up: protected accessor for the per-function {@link TraceBuilder}. Lets subclasses append
   * their own nodes (sink / violation) onto the same DAG the base class has been populating with
   * MARK_SOURCE + PROPAGATE nodes.
   */
  protected TraceBuilder v2Builder() {
    return v2Builder;
  }

  /**
   * Per-function map from {@link TacOperand.TacVar} to its "effective class name" for the
   * static-field chain.
   *
   * <p>The IR builder encodes static field access via a class name (e.g. {@code Helper.config = u})
   * as a <b>chained field access</b>:
   *
   * <pre>
   *   t_t1 = this.Helper   // FIELDLOAD lhs1=this field=Helper
   *   t_t1.config = u      // FIELDSTORE lhs1=t_t1 field=config
   * </pre>
   *
   * The per-function {@code (receiver, field)} tracker keys on the literal {@code TacVar} of the
   * FIELDSTORE's {@code lhs1} : for the write above, that's {@code t_t1}, but the "real" receiver
   * is the class name {@code Helper}. This map records {@code t_t1 : "Helper"} so the
   * FIELDSTORE/FIELDLOAD can route to the {@code ("Helper", "config")} tracker key.
   *
   * <p>Populated by {@link #recordClassRef} when a FIELDLOAD with {@code lhs1 = this} and a
   * class-name-looking {@code fieldName} is seen. Cleared at every function boundary by {@link
   * #initFunction}.
   */
  private final java.util.Map<TacOperand.TacVar, String> classRefVars = new java.util.HashMap<>();

  /**
   * Per-function path-condition fragments accumulated from CALLEE summaries. Each CALL's callee
   * summary may contain {@link Operation.SolverZ3Predicate} entries; we collect them so the bridge
   * can verify the full path condition (local guard + callee conditions) before emitting a finding.
   * Reset by {@link #initFunction}.
   */
  private final List<String> pathConditionFragments = new ArrayList<>();

  /**
   * Clear the cross-function class-field tracker. Called from {@link #finish} at the end of each
   * {@code DfaEngine} run so a subsequent run on a different program starts with a clean slate.
   */
  protected void clearCrossFunctionState() {
    crossFnClassFieldTaint.clear();
    crossFnClassFieldSource.clear();
    crossFnClassFieldReaders.clear();
    pendingRerunFns.clear();
    // The location-keyed field taint is cross-function state too: the caller's write and the
    // callee's read have to meet in the same place.
    accessPathTaintStore.clear();
  }

  /**
   * drain the queue of {@link TacFunction}s that must be re-analysed because a {@code FIELDSTORE}
   * populated {@link #crossFnClassFieldTaint} for a field they had already read (so their first
   * analysis missed the cross-fn taint). Called by {@code DfaEngine} after the main worklist
   * finishes. Each re-analysed function gets a fresh taintedVars state (the per-function tracker
   * clears on {@link #initFunction}) so the re-walked {@code FIELDLOAD} sees the now-populated
   * {@link #crossFnClassFieldTaint} entry and marks its dest tainted.
   *
   * @param engine the engine instance (used to invoke {@code analyseOneFunction} / {@code
   *     summariseOneFunction})
   * @param ctx the active analysis context
   * @param rerunOne a {@link BiConsumer}-style callback that re-analyses + re-summarises one
   *     function. The DfaEngine supplies this so the checkers don't reach into engine internals.
   */
  public static void drainRerunFns(
      java.util.function.BiConsumer<TacFunction, AnalysisContext> rerunOne, AnalysisContext ctx) {
    if (rerunOne == null || pendingRerunFns.isEmpty()) return;
    // Snapshot to avoid CME if a re-analysis enqueues more.
    java.util.List<TacFunction> snap = new java.util.ArrayList<>(pendingRerunFns);
    pendingRerunFns.clear();
    // The CANONICAL order of the drain.
    //
    // The queue is a set of function OBJECTS, and a TacFunction does not override equals or
    // hashCode: the set therefore orders its members by their IDENTITY hash, and the identity
    // hash is a fresh number in every JVM run. So the order the queue was drained in was
    // different in every run -- and the findings the re-analysis produced came out in that
    // order, so two runs of the same sources reported the same findings in a different
    // sequence. That is not only cosmetic: a re-analysis writes the cross-function field taint
    // that a LATER re-analysis reads, so the order is part of the answer, and an order that
    // changes per run is an answer that changes per run.
    //
    // The drain therefore sorts by the function's IDENTITY IN THE PROGRAM -- its declaring class
    // and its signature -- which is a property of the program and not of the run. The sort is
    // stable, so two functions that claim the same identity keep the order they were queued in.
    snap.sort(
        java.util.Comparator.comparing(
            (TacFunction fn) ->
                io.github.maijunsec.plumb.dfa.summary.SummaryKeyOwnership.identityOf(fn),
            java.util.Comparator.nullsFirst(java.util.Comparator.naturalOrder())));
    for (TacFunction fn : snap) {
      try {
        rerunOne.accept(fn, ctx);
      } catch (RuntimeException ex) {
        LOG.warn("re-analysis failed for {}: {}", fn.signature(), ex.toString());
      }
    }
  }

  /**
   * enqueue a {@link TacFunction} for re-analysis after the main worklist. Called from the {@code
   * FIELDSTORE} path after a fresh {@link #crossFnClassFieldTaint} entry is written, for each
   * previously-observed reader of the same {@code (ClassName, fieldName)} pair.
   */
  static void requestRerun(TacFunction fn) {
    if (fn == null) return;
    pendingRerunFns.add(fn);
  }

  /**
   * register {@code fn} as a reader of the field whose key is {@code "ClassName.fieldName"}. Called
   * from the {@code FIELDLOAD} path so a later {@code FIELDSTORE} can locate the reader and request
   * re-analysis.
   */
  static void recordFieldReader(String classFieldKey, TacFunction fn) {
    if (classFieldKey == null || classFieldKey.isEmpty() || fn == null) return;
    java.util.Set<TacFunction> set =
        crossFnClassFieldReaders.computeIfAbsent(
            classFieldKey, k -> java.util.concurrent.ConcurrentHashMap.newKeySet());
    set.add(fn);
  }

  /**
   * snapshot the current readers for a {@code "ClassName.fieldName"} key (used by the {@code
   * FIELDSTORE} path to enqueue re-analysis).
   */
  static java.util.Set<TacFunction> readersOf(String classFieldKey) {
    if (classFieldKey == null || classFieldKey.isEmpty()) {
      return java.util.Collections.emptySet();
    }
    java.util.Set<TacFunction> set = crossFnClassFieldReaders.get(classFieldKey);
    if (set == null) return java.util.Collections.emptySet();
    return java.util.Collections.unmodifiableSet(set);
  }

  @Override
  public void initEngine(AnalysisContext ctx) {
    // The deserialization filter's lambda bodies are indexed ONCE, before any
    // function is visited, because a filter's lambda may be defined in a
    // different function than the one that installs it.  The bodies are a
    // property of the program, not of the function being analysed.
    //
    // It has to be here and not in finish(): the sink check asks "is this
    // stream filtered?" while the instruction walk is still running, and a
    // filter installed by a LAMBDA can only be answered if the lambda's body
    // has already been read.  Indexing at the end would leave every lambda
    // filter looking like no filter at all, and the finding would stand.
    deserializationFilters.indexLambdaBodies(ctx.program().functions());
    // Pick up the engine's path-sensitivity setting. This is where a knob that used to be
    // declared in tuning.yaml and read by nobody becomes a knob the analysis obeys: with
    // "none" the solver is not consulted for a sink, so every finding fires.
    applyConfiguredPathSensitivity(ctx);
  }

  /**
   * Read the engine's path-sensitivity and context-depth configuration and apply them to this
   * checker.
   *
   * <p>Kept separate from {@link #initEngine} so a test can drive it with a context that has no
   * configuration attached, in which case the defaults are kept.
   */
  private void applyConfiguredPathSensitivity(AnalysisContext ctx) {
    if (ctx == null) return;
    try {
      io.github.maijunsec.plumb.dfa.config.EngineConfig cfg = ctx.config();
      if (cfg == null || cfg.tuning() == null) return;
      setPathSensitivityMode(cfg.tuning().pathSensitivity());
      this.contextDepth = Math.max(0, cfg.tuning().contextDepth());
      this.taintCallerStringConcat = cfg.tuning().taintCallerStringConcat();
    } catch (RuntimeException e) {
      // A configuration problem must not take the analysis down: the default mode keeps the
      // existing filtering behaviour, which is the conservative outcome.
    }
  }

  @Override
  public void finish(AnalysisContext ctx) {
    // Per-function trackers (fieldTaintTracker / classRefVars) are
    // already cleared in initFunction; here we just reset the
    // cross-function state shared across checker instances.
    clearCrossFunctionState();
  }

  /**
   * Field-source record. The unified cross-function field tracker stores a {@code FieldSource} per
   * key so the read path can reconstruct a path that distinguishes <i>static</i> writes (receiver
   * is a class name) from <i>aliased</i> writes (receiver has a declared class type). The {@code
   * kind} field is one of {@link #KIND_STATIC} or {@link #KIND_ALIASED}.
   *
   * <p><b>Why there is no trace node id here.</b> A v2 {@code Trace} node id names a node in the
   * builder that issued it, and the builder is per function. This map is program-level and shared
   * by every worker thread, so an id stored here belongs to whichever worker wrote the field, and
   * the reader -- a different function, possibly a different thread -- cannot use it: the node it
   * names is not in the trace the reader is building. Using it anyway either named a node that does
   * not exist (the trace builder threw, the checker stopped, and the finding was never reported)
   * or, worse, named an unrelated node that happens to have the same index (the trace claimed a
   * flow from a node that had nothing to do with it). A reader in the SAME function gets its handle
   * from the per-function {@link FieldTaintTracker}, whose ids are valid there.
   */
  private record FieldSource(String functionSig, String kind, FieldWriteOrder.Identity writer) {
    // Receiver is a class name; the write is a "static" cross-class
    // flow: ClassA.secret = u visible to any reader of ClassA.secret.
    static final String KIND_STATIC = "STATIC";
    // Receiver has a declared class type but is not a class name; the
    // write is an "aliased" flow: receivers of the same declared
    // type may share state.
    static final String KIND_ALIASED = "ALIASED";
  }

  /**
   * Unified cross-function field taint tracker. Holds the most-recent tainted write to each {@code
   * "ClassName.fieldName"} pair seen anywhere in the program. Both static fields (receiver is a
   * class name) and aliased instance fields (receiver has a declared class type) update the same
   * map; the {@link FieldSource} tag distinguishes them so the read path can emit a meaningful path
   * message.
   *
   * <p>The key is {@code "ClassName.fieldName"}. For static fields the class name comes from the
   * resolved receiver (the IR builder encodes {@code t = this.ClassName; t.f = x}; {@code t}
   * resolves to {@code ClassName} via {@link #classRefVars}). For aliased fields the class name
   * comes from the receiver's declared {@code TacType} (the {@code classNameOfType} helper).
   *
   * <p>Static (shared across all checker instances in the same JVM). Cleared at the end of each
   * {@code DfaEngine} run via {@link #clearCrossFunctionState()}.
   */
  private static final Map<String, String> crossFnClassFieldTaint =
      new java.util.concurrent.ConcurrentHashMap<>();

  /**
   * Companion to {@link #crossFnClassFieldTaint}, records {@code (functionSig, kind)} for each key.
   * The {@code kind} is {@link FieldSource#KIND_STATIC} or {@link FieldSource#KIND_ALIASED}.
   */
  private static final Map<String, FieldSource> crossFnClassFieldSource =
      new java.util.concurrent.ConcurrentHashMap<>();

  /**
   * per {@code "ClassName.fieldName"} key, the set of functions whose standalone analysis ran a
   * {@code FIELDLOAD} of that field. Populated by {@link #restoreFieldTaintOnLoad} so a later
   * cross-fn {@code FIELDSTORE} (which only fires when the caller has seen a tainted value) can
   * locate the affected readers and request re-analysis. Without re-analysis, a callee whose {@code
   * FIELDLOAD} ran BEFORE the caller's {@code FIELDSTORE} would never see the field taint (the
   * {@link #crossFnClassFieldTaint} map was empty when the callee walked its IR the first time).
   * The map is <i>class-shared</i>: every {@code FIELDLOAD} of {@code this.<f>} registers the
   * enclosing function. Cleared at the end of each {@code DfaEngine} run via {@link
   * #clearCrossFunctionState()}.
   */
  private static final Map<String, java.util.Set<TacFunction>> crossFnClassFieldReaders =
      new java.util.concurrent.ConcurrentHashMap<>();

  /**
   * The functions that have READ a keyed entry and found NOTHING there, keyed by the LOCATION they
   * read.
   *
   * <p><b>Why a keyed entry needs this and the class-field path above already has it.</b> The
   * keyed-container path keeps its taint in one program-wide store, so a write in one function and
   * a read in another meet in the same place -- but only when the write happens FIRST. The engine
   * analyses functions in call-graph order, and that order does not put the writer before the
   * reader: a program with two classes that declare a method of the same name is analysed in an
   * order that puts one class's reader before its own writer. The taint is then written after the
   * read has already been decided, and the read never learns about it -- the finding is lost, and
   * it is lost for a reason that has nothing to do with the program.
   *
   * <p>The class-field map above answers the same problem the same way: a reader registers itself,
   * and a later write to the same location asks for the reader to be re-analysed, so the second
   * walk sees the taint the first one missed.
   *
   * <p><b>Why only a reader that found nothing is registered.</b> A reader that found the taint has
   * already reported what it found; re-analysing it would report the same thing twice. A reader
   * that found NOTHING is a reader whose answer may still change.
   *
   * <p>The key is the LOCATION, not the name of the entry: a read of {@code this.payload} and a
   * write of {@code this.payload} are one location however the two functions spell the receiver.
   */
  private static final Map<String, java.util.Set<TacFunction>> keyedEntryReaders =
      new java.util.concurrent.ConcurrentHashMap<>();

  /**
   * queue of {@link TacFunction}s that must be re-analysed after the main worklist finishes. A
   * function is enqueued when a {@code FIELDSTORE} writes a fresh entry to {@link
   * #crossFnClassFieldTaint} for a field the function had previously read (so the read taint was
   * empty when the function ran the first time). The {@code DfaEngine} drains this queue after the
   * main worklist completes. See {@link #requestRerunForFieldReaders} for the enqueue path.
   */
  private static final java.util.Set<TacFunction> pendingRerunFns =
      java.util.concurrent.ConcurrentHashMap.newKeySet();

  /**
   * Compose the local path condition (from {@link #pathConditionForSink}) with the accumulated
   * callee-supplied fragments into a single conjunction. Returns the empty string if neither is
   * present, in which case the bridge isn't called.
   */
  protected String composePathCondition(String local) {
    if (pathConditionFragments.isEmpty()) {
      return local == null ? "" : local;
    }
    StringBuilder sb = new StringBuilder();
    if (local != null && !local.isEmpty()) {
      sb.append("(").append(local).append(")");
    }
    for (String frag : pathConditionFragments) {
      if (sb.length() > 0) sb.append(" && ");
      sb.append("(").append(frag).append(")");
    }
    return sb.toString();
  }

  /**
   * Subclass-visible hook to add a path-condition fragment. The default {@code
   * propagateTaintFromCalleeSummary} uses this to feed {@link Operation.SolverZ3Predicate} entries
   * from callee summaries. Tests and subclasses can also call it directly.
   */
  protected void addPathConditionFragment(String fragment) {
    if (fragment != null && !fragment.isEmpty()) {
      pathConditionFragments.add(fragment);
    }
  }

  /** A record of one observed sink call within the current function. */
  private record SinkObservation(SinkFamily family, int argIndex) {}

  /**
   * The sink family key this checker watches. Convenience: same as {@code rule.sinkFamilyKey()}.
   */
  protected final String sinkFamilyKey;

  /** Default arg index for a sink (0 = first user-visible arg). */
  protected static final int DEFAULT_SINK_ARG_INDEX = 0;

  protected TaintedCheckerBase(TaintRule rule) {
    this.rule = Objects.requireNonNull(rule, "rule");
    this.sinkFamilyKey = rule.sinkFamilyKey();
    // Auto-wire the path-condition verification bridge. The default
    // is Z3Bridge, which tries the real Z3 native library first and
    // falls back to LocalSolverBridge on any failure (missing native
    // lib, etc.). Tests that need a specific bridge can override via
    // setSolverBridge; explicit null disables the bridge.
    this.solverBridge = new CachedZ3Bridge(new Z3Bridge());
  }

  @Override
  public final String name() {
    return rule.ruleId();
  }

  /**
   * Language gate, driven by the rule's language restriction.
   *
   * <p>A rule with no language restriction applies everywhere. A rule that names languages (say a
   * Kotlin-specific {@code Result<T>} check) only runs against code written in those languages.
   *
   * <p>This is a skip, not an error: the checker simply does not run, and produces no finding for
   * the other languages. A rule that does not apply to a language says nothing about that
   * language's safety.
   */
  @Override
  public boolean supports(io.github.maijunsec.plumb.tac.ir.TacFunction fn) {
    if (fn == null) return true;
    return rule.appliesTo(fn.sourceLanguage());
  }

  /**
   * Mark a variable as a taint source and record a {@code "source"} {@link FlowStep} at the call
   * site. Used by the framework's seeders (function params, input-source calls, explicit {@code
   * UntrustedSource} facts) so the source-to-sink trace has a real first step (not just a
   * propagated chain). Subclasses (the numeric checkers, etc.) call this from {@link
   * #checkInstruction} when they recognise a taint-introducing call.
   *
   * <p>Replaces any prior taint on {@code v}; the new path is exactly one step (a {@code "source"}
   * step). Subsequent {@code MOVE}/{@code BINOP} propagations copy this seed path and append.
   *
   * @param v the variable that becomes tainted
   * @param label the {@link #taintedVars} label (e.g. {@code "param:data"} or {@code
   *     "input:readLine"})
   * @param ins the call / instruction that introduces taint, or {@code null} for function-param
   *     seeds (whose location is the function entry)
   * @param fnSig the enclosing function's signature; used in the {@link FlowStep#functionSig()}
   *     field so the trace can be disambiguated when a file has multiple methods with the same
   *     simple name
   * @param expr the human-readable expression that produced the taint (e.g. {@code "param:data"} or
   *     {@code "input readLine"})
   */
  protected void markSource(
      TacOperand.TacVar v, String label, TacInstruction ins, String fnSig, String expr) {
    markSource(v, label, ins, fnSig, expr, null);
  }

  /**
   * Mark a value as a source, and say what KIND of value it is.
   *
   * <p>The kind is a claim the program makes about the value, and it is the claim that decides
   * which rules the value can reach: a rule that consumes a string asks "is this the client's
   * text?", and a number is not the client's text whatever it was made from. A parser's result is
   * such a value -- {@code parseInt("1; DROP TABLE users")} is {@code 1} -- so the seed names the
   * kind instead of leaving it to the front end's type, which the script front ends cannot give.
   *
   * @param v the value the source sits in
   * @param label the label the fact carries
   * @param ins the instruction that established the source
   * @param fnSig the enclosing function's signature
   * @param expr the human-readable expression that produced the taint
   * @param domain the kind of value, or {@code null} when the kind is whatever the type says
   */
  protected void markSource(
      TacOperand.TacVar v,
      String label,
      TacInstruction ins,
      String fnSig,
      String expr,
      TaintDomain domain) {
    taintedVars.put(
        v, domain == null ? factFor(v, label) : TaintFact.of(capTaintLabel(label), domain));
    // The fact was established BY THIS INSTRUCTION. A kill in the same instruction must not
    // remove it: the script languages read their input out of a container, and the read is an
    // ARRAYLOAD whose own handler marks the destination as the source. The MOVE propagation of
    // that same instruction then sees a base that carries no taint -- the container is clean,
    // the ENTRY is the source -- and would take the "the value carries no taint" branch. Killing
    // there would erase the source the instruction had just established, and the value would
    // never reach the sink.
    establishedHere.add(v);
    int line = ins == null ? -1 : ins.line;
    int col = ins == null ? -1 : ins.column;
    String sig = fnSig == null ? "" : fnSig;
    taintPaths.put(v, java.util.List.of(new FlowStep("source", "", line, col, sig, expr)));
    // dual-write v2 SOURCE node. The op
    // is "MARK_SOURCE" with the param name as the
    // sole operand (Var). The function signature
    // becomes the functionSig field; for parameter
    // sources (ins == null) we still want a real
    // line/column for downstream consumers, so
    // we use line=1, col=1 as a stable sentinel.
    int srcLine = ins == null ? 1 : line;
    int srcCol = ins == null ? 1 : col;
    int srcHandle =
        v2Builder.addSource(
            TraceNode.Op.MARK_SOURCE,
            List.of(new OperandRef.Var(v.name(), 0)),
            expr == null ? "" : expr,
            "",
            srcLine,
            srcCol,
            sig);
    v2TraceHandle.put(v, srcHandle);
  }

  /**
   * Mark the value read at a declared source ENTRY.
   *
   * <p>A source is not always a call and not always a variable: the script languages' process-level
   * inputs are entries of a container, and the read that names the entry is what the catalogue
   * points at. Measured against the side cars, {@code process.env.HOME} lowers to an {@code
   * ARRAYLOAD} whose base is the variable {@code process} and whose index is the constant {@code
   * "env"}; the key is in the IR, so no synthetic call is needed.
   *
   * <p>The declaration names the entry and not the container, because the rest of the container is
   * the program's own: {@code process.pid} and {@code process.cwd} are facts about the machine, not
   * about the attacker.
   *
   * @param ins the container access
   * @param fn the function under analysis
   * @param ctx the analysis context
   */
  private void markSourceEntryOnLoad(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins == null || fn == null || ctx == null) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar base)) return;
    if (!(ins.lhs2 instanceof TacOperand.Const key)) return;
    if (key.kind() != TacOperand.Const.Kind.STRING) return;
    Object value = key.value();
    if (!(value instanceof String name)) return;
    if (!ctx.config()
        .sinkFamilies()
        .sourceVariables()
        .isEntry(fn.sourceLanguage(), base.name(), name)) {
      return;
    }
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (taintedVars.containsKey(dest)) return;
    String label = "input:" + base.name() + "." + name;
    markSource(dest, label, ins, fn.signature(), "input " + base.name() + "." + name);
  }

  /**
   * Mark all parameters of the function as "potentially tainted" : the engine will refine this set
   * during the function's analysis (a {@code Sink} summary in the caller's context may un-taint, an
   * {@code UntrustedSource} fact may confirm taint, etc.). Cleared at the start of every function.
   *
   * <p>Each parameter is seeded with a {@code "source"} {@link FlowStep} (via {@link #markSource});
   * the role is semantically a "source" because a function parameter IS a trust-boundary entry
   * point from the function's perspective (a caller-supplied value that may carry taint).
   */
  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    taintedVars.clear();
    taintLabelDepth.clear();
    typeEnv.clear();
    taintPaths.clear();
    killedTaints.clear();
    killedPaths.clear();
    blockFacts.clear();
    mustDeadHere = Set.of();
    currentBlockId = -1;
    sinkObservations.clear();
    pathConditionFragments.clear();
    thrownTaintByInsnIdentity.clear();
    passedOutTaint.clear();
    returnGuardSites.clear();
    importedReturnConditions.clear();
    paramWrites.clear();
    // Per-function accumulators: stringOps, fieldOps, the field-taint
    // tracker, and class-ref TacVars are all local to one function.
    // Cross-function flow goes through the FunctionSummary cache, not
    // through these trackers.
    stringOps.clear();
    fieldOps.clear();
    fieldTaintTracker.clear();
    arrayTaintTracker.clear();
    valueAliases.clear();
    accumulatorValueOrigins.clear();
    literalContexts.clear();
    receiverTypes.clear();
    storePaths.clear();
    containerMembers.clear();
    currentInstructionIndex = -1;
    iteratorTaint.clear();
    classRefVars.clear();
    // per-function allowlist proof. Carried per checker like the other trackers, because the
    // proof is about names in one method's scope.
    equalityAllowlists.reset(fn.signature());
    // The allowlist guard is read from the function's own instructions, so its state is
    // per-function too.
    validationGuards.reset(fn.signature());
    // The host of a URL, and the proof that it was validated, are facts about ONE function's
    // instructions, so they are cleared with the other per-function state.
    hostSourceLabels.clear();
    urlSourceLabels.clear();
    hostAllowlistedSources.clear();
    // The deserialization filter is installed and read in the same
    // function, so its state is per-function too.  The lambda BODIES are
    // not: they are indexed once per program in finish().
    deserializationFilters.clear();
    // clear the v2 trace accumulator. The
    // builder is reset so node ids restart from 0
    // for the new function (avoids cross-function
    // id collisions in the rare case a node id
    // from fn N is used as a parent in fn N+1).
    v2TraceHandle.clear();
    v2Builder = new TraceBuilder();
    for (int paramIndex = 0; paramIndex < fn.params().size(); paramIndex++) {
      TacOperand.TacVar p = fn.params().get(paramIndex);
      // ins=null means "no specific call site : the function entry
      // itself is the boundary".
      //
      // A parameter bound by a FRAMEWORK entry point (@RequestParam,
      // @PathVariable, @QueryParam, ...) is a stronger source than a bare
      // parameter: the framework put a request-supplied value there. Label it
      // with the framework annotation so a finding names the actual trust
      // boundary instead of an opaque parameter name.
      String frameworkLabel = FrameworkEntryPoints.sourceLabelFor(fn, p.name());
      if (frameworkLabel != null) {
        markSource(p, frameworkLabel, null, fn.signature(), frameworkLabel);
        continue;
      }
      // A CONTAINER parameter (@RestBeanParam, @BeanParam, @RequestBean) is
      // a CARRIER, not a source: the request values it carries are its
      // FIELDS, each bound by its own annotation. Marking the parameter as
      // a source would claim the whole bean came from the request, which is
      // a different (and unproven) statement -- and it would let a finding
      // name "the bean" as the origin instead of the field that actually
      // entered the program.
      //
      // So the container is labelled as a carrier, and its fields become the
      // sources when they are read (see markContainerBoundFieldSource).
      if (FrameworkFieldBindings.containerAnnotationFor(fn, p.name()) != null) {
        markCarrier(p, fn);
        continue;
      }
      // The RECEIVER of a Python method is not input.
      //
      // A script language has no types, so every parameter of every function
      // is a trust boundary: the value came from outside the program. The
      // receiver is the one parameter that did NOT come from outside -- it is
      // the object the method was called on -- and treating it as untrusted
      // makes every read of an attribute a finding, on a program that read a
      // constant: the finding then names "param:self" as the origin, which is
      // not where the value came from.
      //
      // Python's own convention says which parameter is the receiver: the
      // first one, named `self` (or `cls` for a class method). A static method
      // has no receiver, so its first parameter is an ordinary one and is
      // left alone.
      if (isReceiverParameter(fn, paramIndex, p.name())) {
        continue;
      }
      // A parameter whose EVERY observed call site passes a value the analysis
      // can prove clean is not a source.
      //
      // Seeding it anyway is what makes "the caller passed something harmless"
      // inexpressible: the method reports the flaw regardless of what any
      // caller passed, and no amount of precision work elsewhere can fix it.
      // The proof the contract demands is a positive one -- the caller passes a
      // literal, or a variable whose every definition is provably clean, or a
      // parameter that every call site of THAT parameter proves clean (which is
      // what makes the proof transitive, and what lets a value survive a chain
      // of helper methods) -- so this says "clean", never "probably clean".
      //
      // A parameter NOBODY calls stays a source: the entry boundary really is
      // a trust boundary there, and that is the conservative answer.
      //
      // A CONTAINER parameter is a second case: what the callee reads out of it is what
      // the caller STORED into it, so the proof that matters is about the contents, not
      // about the reference. A container whose every stored value is provably clean
      // carries nothing the attacker controls, so it is not a source either.
      if (ctx != null
          && (ctx.isParamAlwaysClean(fn, paramIndex)
              || ctx.isParamContentAlwaysClean(fn, paramIndex))) {
        continue;
      }
      markSource(p, "param:" + p.name(), null, fn.signature(), "param:" + p.name());
    }
    // A source that is NOT a call. The catalogue names callee signatures, so
    // every source it declares is a call -- except in a language where the
    // untrusted value is read out of a VARIABLE. PHP's superglobals are that
    // case: $_GET['user'] is a container access, so there is no signature to
    // point a pattern at, and the value arrives with no marker at all.
    //
    // They are seeded here, at the function entry and beside the parameters,
    // because a superglobal is a trust-boundary entry point in exactly that
    // sense: the request reached the program through it. The label is the
    // "input:" one the rest of the engine already understands, so the value
    // keeps its taint across a constant assignment the way a parameter's does.
    //
    // The names come from the catalogue and are scoped BY LANGUAGE, so the
    // name "_GET" means the request's query string in PHP and nothing at all
    // in a Java file.
    for (String name : ctx.config().sinkFamilies().sourceVariables().seeds(fn.sourceLanguage())) {
      seedSourceVariable(name, fn);
      // A language's variable sigil is not part of the variable's NAME. The
      // catalogue names the name without it -- `_GET`, not `$_GET` -- and the
      // front end may write either, so the sigil form is seeded as well.
      // Which spelling a front end writes is the front end's business, and a
      // rule that dies when that changes has a hidden dependency.
      //
      // Only the sigil form of the DECLARED name is seeded, so a user's own
      // `$GET` is not the superglobal and stays clean.
      if (!name.startsWith("$")) seedSourceVariable("$" + name, fn);
    }
  }

  /**
   * Whether a parameter is the RECEIVER of the function it belongs to.
   *
   * <p>The receiver is the object a method was called on. It is not input: it is whatever the
   * program already had, and a value read out of it carries what was stored there -- not what an
   * attacker sent.
   *
   * <p>Only Python has a receiver that is also a parameter. In Java, Kotlin, C# and Go the receiver
   * is not in the parameter list at all, and in JavaScript and TypeScript it is a local named
   * {@code this}. Python is the one language that passes the object explicitly, and it says which
   * parameter it is by name: {@code self} for an instance method, {@code cls} for a class method.
   *
   * <p>A static method has no receiver, so its first parameter is an ordinary one and keeps being a
   * trust boundary.
   *
   * @param fn the function the parameter belongs to
   * @param index the parameter's position
   * @param name the parameter's name
   * @return true when the parameter is the receiver
   */
  private static boolean isReceiverParameter(TacFunction fn, int index, String name) {
    if (fn == null || index != 0) {
      return false;
    }
    if (fn.sourceLanguage() != SourceLanguage.PYTHON3) {
      return false;
    }
    if (!"self".equals(name) && !"cls".equals(name)) {
      return false;
    }
    TacMemberKind kind = fn.memberKind();
    return kind == TacMemberKind.METHOD
        || kind == TacMemberKind.GETTER
        || kind == TacMemberKind.SETTER;
  }

  /**
   * Mark a variable as a source, at the function entry.
   *
   * @param name the variable's name
   * @param fn the function under analysis
   */
  private void seedSourceVariable(String name, TacFunction fn) {
    TacOperand.TacVar v = new TacOperand.TacVar(name, TacType.UNKNOWN, false);
    if (taintedVars.containsKey(v)) return;
    markSource(v, "input:" + name, null, fn.signature(), "input " + name);
  }

  /**
   * Mark a parameter as a CARRIER of request-bound values, rather than as a source itself.
   *
   * <p>A carrier holds values that came from the request, but it is not itself one of them. The
   * difference matters in the report: a finding that names a carrier points at the bean, while a
   * finding that names a source points at the value that actually entered the program.
   *
   * <p>The label keeps the {@code "param:"} prefix -- the parameter IS a parameter -- and adds a
   * {@code "carrier:"} qualifier, so every consumer that understands a parameter label still
   * understands this one.
   */
  private void markCarrier(TacOperand.TacVar v, TacFunction fn) {
    String label = "param:" + v.name() + "@carrier";
    taintedVars.put(v, factFor(v, label));
    taintPaths.put(v, java.util.List.of(new FlowStep("carrier", "", 1, 1, fn.signature(), label)));
    int handle =
        v2Builder.addSource(
            TraceNode.Op.MARK_SOURCE,
            List.of(new OperandRef.Var(v.name(), 0)),
            label,
            "",
            1,
            1,
            fn.signature());
    v2TraceHandle.put(v, handle);
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    // The instruction being processed starts here, so the set of facts it establishes is
    // the set it establishes from now on.
    establishedHere.clear();
    // Where this instruction sits. The engine publishes it on the context; the
    // checker's own copy is what the propagation helpers record against, so a
    // fact knows WHEN it was established and not merely that it was.
    currentInstructionIndex = ctx == null ? -1 : ctx.currentInstructionIndex();
    // The instruction that produced each value is recorded as it is seen, so that a sink can
    // walk back the chain of concatenations that built its argument and learn WHERE in the
    // text the tainted part sits. The record happens before the per-kind handlers, because
    // the handler for this instruction is what produces the value the next one reads.
    literalContexts.observe(ins, currentInstructionIndex);
    // The owner of a value is a fact about the function's own assignments, and it is read the
    // same way: before the per-kind handlers, because the handler for this instruction is what
    // produces the value the next one reads.
    receiverTypes.observe(ins, currentInstructionIndex);
    // The chain of loads that produced each value is recorded as it is seen, so that a store can
    // be told WHERE it stores: a write into a session is a different thing from a write into a
    // list, and the difference is the path of the container.
    storePaths.observe(ins);
    // The values written into each container are recorded too, so that a COPY of a container --
    // `Object.assign(target, source)` -- can be read as the writes it really is.
    containerMembers.observe(ins);
    // observe BEFORE the per-kind handlers, so the MOVE handler can see a completed
    // allowlist proof when it decides whether to keep the prior input label.
    //
    // Clearing the taint label happens in propagateMOVE rather than here: the sink argument is the
    // BINOP temp (`t_t6`), never the allowlisted name, so a name-based check at the sink cannot
    // work at all. Clearing at the MOVE lets ordinary propagation carry the cleanliness through the
    // concatenation and leaves every rule's sink code untouched.
    equalityAllowlists.observe(ins, fn);
    // The allowlist guard: a check that rejects a value the program does not want -- a regular
    // expression, a set of allowed values, or a schema the value has to match. The proof is about
    // the VALUE's characters, so it is read here and attached to the value's fact; everything
    // downstream inherits it with the fact.
    for (ValidationGuards.GuardProof proof : validationGuards.observe(ins, fn)) {
      // A host that was checked against an allow-list of literal hosts says the DESTINATION of a
      // request is not the caller's to choose. The proof is about the value the allow-list named,
      // which is not the value the sink receives, so it is recorded against the SOURCE they both
      // come from.
      //
      // This part does NOT need the named value to be tainted. The host of a URL the client chose
      // is a piece of the client's own text, and the engine does not model that taint -- but the
      // proof stands either way: what the program checked is the host of the URL the sink
      // consumes, and the check was against a list of literal hosts.
      if (proof.restriction() != null && proof.restriction().isEnumerated()) {
        java.util.Set<String> hostSources = hostSourceLabels.get(proof.variable());
        if (hostSources != null) {
          hostAllowlistedSources.addAll(hostSources);
        }
      }
      TaintFact fact = taintedVars.get(proof.variable());
      if (fact == null) continue;
      taintedVars.put(proof.variable(), fact.withRestriction(proof.restriction()));
    }
    // The deserialization filter is observed for the same reason and at the
    // same place: the filter is installed by a CALL, and the read that
    // follows it has to be able to ask about it.
    deserializationFilters.observeLambdaBindings(ins);
    deserializationFilters.observe(ins);
    // A MOVE into a FORMAL parameter is a write into that parameter. When the value written is
    // tainted, the taint crosses the call boundary through the parameter -- which is what a
    // by-reference argument (C#'s `out` / `ref`) carries.
    //
    // It is observed BEFORE the per-kind handlers, because the handler for a MOVE is what puts
    // the written value's label onto the formal: once the MOVE has run, the formal carries the
    // label of what was just written into it. A search for "which formal does this taint flow
    // through" that runs afterwards matches the formal with ITSELF -- and that is not evidence of
    // flow-through, it is the tautology of a label that was just copied there.
    if (ins.kind == TacInstruction.Kind.MOVE) {
      recordParamWrite(ins, fn);
    }
    switch (ins.kind) {
      case MOVE -> propagateMOVE(ins);
      // FIELDLOAD: dest = this.f
      // (or any other field). For
      // "this.f" loads, the tracker
      // may have a taint state for
      // the field; restore it on the
      // dest after the standard MOVE
      // propagation. Cross-class /
      // non-this loads are
      // path-insensitive and do not
      // touch the tracker.
      case FIELDLOAD -> {
        propagateMOVE(ins);
        recordClassRef(ins);
        // A host read out of a parsed URL: `parsed.hostname`. The value is the host of the URL
        // the program parsed, so the engine remembers which source that URL came from.
        recordHostExtraction(ins);
        // A request bean's FIELD is the entry point, not the bean parameter.
        // The parameter only names the container; the binding annotation
        // lives on the field, so the taint flow starts at the field load.
        // This runs BEFORE restoreFieldTaintOnLoad so the framework label
        // is the one the reader sees.
        markContainerBoundFieldSource(ins, fn, ctx);
        // pass ctx so the FIELDLOAD path
        // can consult ctx.staticFields() and
        // attach a real parent to a static
        // field access instead of falling
        // through to the orphan-SOURCE shape.
        restoreFieldTaintOnLoad(ins, fn, ctx);
      }
      case BINOP -> propagateBINOP(ins, fn, ctx);
      case ARRAYLOAD -> {
        // T1: per-element array taint.
        // Standard propagation first (whole-array
        // MOVE handles the case where the array
        // itself is tainted). Then restore the
        // per-element taint from the tracker, so
        // a tainted `arr[0] = v; x = arr[0]`
        // pattern flows correctly even when `arr`
        // is not directly tainted.
        //
        // In a language whose subscripts name a
        // KEYED namespace rather than an array
        // position, the tracker consulted here is
        // the keyed one: an entry's identity is the
        // pair (object, key), and an unresolved key
        // stands for every key.
        //
        // A source can also be an ENTRY of a container: the script
        // languages read their process-level inputs out of one
        // (`process.env`, `sys.argv`), and the key is right there
        // in the IR -- the index of this very read. When the
        // catalogue declares that entry, the value read here is
        // the source, and it is marked BEFORE the propagation, so
        // the propagation carries it onwards.
        markSourceEntryOnLoad(ins, fn, ctx);
        propagateMOVE(ins);
        restoreArrayTaintOnLoad(ins, fn, ctx);
        // A host read out of a parsed URL: `parsed.hostname`. The script languages lower an
        // attribute read this way, so the key is the attribute's NAME.
        recordHostExtraction(ins);
      }
      case UNARYOP -> propagateMOVE(ins);
      // ARRAYSTORE: arr[index] = value. If the
      // value (dest) is tainted OR the index is
      // tainted, record the write in the per-fn
      // array tracker so subsequent ARRAYLOADs
      // through the same (or any) index see the
      // taint. T1.
      case ARRAYSTORE -> {
        recordArrayStore(ins, fn, ctx);
        checkStoreSink(ins, fn, ctx);
      }
      // FIELDSTORE: y.f = x. If the
      // receiver (lhs1) is `this` and the
      // stored value (dest) is currently
      // tainted from a parameter, record a
      // FieldOp on the per-function
      // accumulator. The receiver is
      // `this` when lhs1's name is
      // "this" or (in the static-method
      // case) when the receiver is the
      // function's enclosing class. Cross-class
      // field writes are deferred.
      case FIELDSTORE -> {
        recordFieldOpForStore(ins, fn, ctx);
        checkStoreSink(ins, fn, ctx);
      }
      case CALL -> {
        // Input-source seeding so ALL 29 taint
        // checkers (SQL, Command, XSS, ...)
        // benefit uniformly. The call
        // checks the input-source catalogue
        // and seeds a "source" step on the
        // dest if the callee matches. The
        // check is conservative: it only
        // seeds when the dest is a fresh
        // local (not already tainted) so we
        // don't override a summary-fold
        // result.
        if (ins.dest instanceof TacOperand.TacVar d
            && isInputSourceCall(ins.calleeSig, ctx)
            && !taintedVars.containsKey(d)) {
          // A parser's result is a NUMBER. The value is still the caller's -- it was made from
          // their input -- but a number is not their TEXT: `parseInt("1; DROP TABLE users")` is
          // 1, and there is no payload in it whatever the sink is. The script front ends cannot
          // type the result, so without this the value would be MIXED and would flow into every
          // rule, including the ones that ask whether the client's text reached a string sink.
          markSource(
              d,
              "input:" + ins.calleeSig,
              ins,
              fn.signature(),
              "input " + ins.calleeSig,
              NumericParsers.isNumericParser(ins.calleeSig)
                  ? TaintDomain.NumericTaint.INSTANCE
                  : null);
        }
        // Early sanitizer short-circuit.
        // Integer.parseInt, Long.parseLong, etc.
        // produce a primitive that's provably CLEAN
        // regardless of input taint. We must check
        // this BEFORE checkSinkAtCall (which walks
        // args for sinks) and BEFORE the
        // summary-fold path. The dest is set to
        // CLEAN unconditionally for these calls.
        //
        // BUT parseInt/parseLong are ALSO in
        // InputSourcePatterns : the dest was JUST
        // seeded with `input:parseInt` five lines
        // above (line ~556). The sanitizer would
        // immediately undo that seed, leaving the
        // numeric dest clean even though it's
        // attacker-controlled. That's exactly the
        // CWE-789 / CWE-190 / CWE-191 attack
        // pattern: tainted String : parseInt :
        // tainted int : memory allocation /
        // arithmetic. Skip the sanitizer when the
        // call is itself an input-source call so
        // the input-source label survives and
        // downstream numeric-taint sinks fire.
        if (isSanitizer(ins.calleeSig, ctx)
            && ins.dest instanceof TacOperand.TacVar sanDv
            && !isInputSourceCall(ins.calleeSig, ctx)) {
          taintedVars.remove(sanDv);
          taintPaths.remove(sanDv);
        }
        // C: passthrough propagation MUST run BEFORE
        // checkSinkAtCall so the sink check sees taint on
        // concat / append / split / substring / etc. results.
        // Otherwise a pattern like
        //     response.setHeader("X", "/foo" + tainted);
        // silently drops the taint at the concat call:
        // checkSinkAtCall sees the (clean) concat result
        // before propagateStringPassthroughs marks it
        // tainted, returns silently, and the finding never
        // fires. (Lesson 1049.)
        propagateStringPassthroughs(ins, ctx);
        // A NUMERIC PARSER turns its argument into a number, and a number that
        // came from the client is still the client's number. `int(userInput)`
        // is the CWE-789 / CWE-190 / CWE-191 shape: the value is no longer
        // text, but it is still the attacker's, and a sink that asks about
        // numbers must see it.
        //
        // The domain is lowered to NUMERIC on purpose. A number cannot carry a
        // payload into a string sink -- `int("1; DROP TABLE users")` is 1 --
        // so a rule that asks about strings must NOT see this taint. Lowering
        // the domain is what keeps the finding in the numeric rules and out of
        // the string ones.
        propagateNumericParseTaint(ins, ctx);
        // Accumulator objects (StringBuilder, collections, writers) carry
        // taint in their STATE, not along an expression edge. The mutator
        // taints the receiver, the accumulator read hands the state back
        // out. Without this the classic
        //     sb.append(userInput); exec(sb.toString());
        // reports a clean program.
        propagateAccumulatorTaint(ins, fn, ctx);
        // A call that reads the HOST out of a tainted URL produces a value that IS that host.
        // The engine remembers which source it came from, because a program that validates that
        // host against an allow-list has said the request's destination is not the caller's to
        // choose -- and the value the sink receives is a different variable.
        recordHostExtraction(ins);
        // A call that PARSES a tainted URL produces an object the program reads a host out of.
        // That object is the first link between the guard and the sink: the host it hands out is
        // the host of the URL the sink consumes.
        recordUrlParsing(ins);
        // An iterator hands out an array's elements one at a time, so the
        // taint of a tainted element crosses the iterator indirection.
        propagateIteratorTaint(ins, fn, ctx);
        // If the callee was a known
        // passthrough, also record a StringOp
        // on the per-function
        // accumulator so the function's
        // summary exposes the passthrough.
        // The cross-function fold re-applies
        // these at the call site.
        recordStringPassthroughsForSummary(ins, fn);
        checkSinkAtCall(ins, fn, ctx);
        // A copy into a container is a store into that container, so it is checked as one.
        checkCopyStoreSink(ins, fn, ctx);
        // Fold the callee summary (recorded param / return
        // taint) back onto the caller state so a value that
        // entered the callee clean and left it tainted is
        // re-tainted at this call site.
        propagateTaintFromCalleeSummary(ins, ctx);
        // If the callee was a known
        // passthrough, also record a StringOp
        // on the function's per-function
        // accumulator so the function's
        // summary exposes the passthrough.
        // The cross-function fold re-applies
        // these at the call site.
        recordStringPassthroughsForSummary(ins, fn);
      }
      // HAVOC: the frontend could not model this value, so it is unknown.
      //
      // The destination is NOT marked tainted. "Unknown" is not "attacker-controlled", and
      // treating it as tainted would report findings the code may not deserve. But it is also
      // not marked clean: a checker that asks whether a value is provably untainted must not be
      // told "yes" about a value the engine knows nothing about. So the dest is simply left
      // untracked, which is what "unknown" means everywhere else in this engine.
      //
      // The incompleteness itself is reported by the frontend through the FunctionProblem
      // channel, so the user learns that the function was only partly modelled rather than
      // silently getting a clean result.
      case HAVOC -> {
        if (ins.dest instanceof TacOperand.TacVar havocDv) {
          // Drop any taint the dest may have carried from an earlier assignment: the
          // frontend is saying this value is unknown, so a stale label would be a lie.
          taintedVars.remove(havocDv);
          taintPaths.remove(havocDv);
        }
      }
      // UNINTERPRETED: a call whose internals the engine cannot see.
      //
      // The conservative treatment, and the one that suits a low-false-negative bar: the call
      // is assumed to preserve its arguments' taint, and its result is assumed to be tainted
      // when any argument was tainted. A call the engine cannot see inside is a hole in the
      // analysis, and assuming the hole is clean is how a real vulnerability gets missed.
      //
      // The difference from HAVOC is that here the unknown is about a CALL, so the
      // taint-preserving treatment applies to the arguments rather than to a value.
      case UNINTERPRETED -> {
        if (ins.dest instanceof TacOperand.TacVar unDv) {
          // A catalogue SOURCE family may name a call the engine cannot see
          // inside. The framework's request getters are the canonical case: a
          // black-box call whose RESULT is the untrusted input and whose
          // arguments say nothing about it (the name it is asked for is a
          // constant). The CALL path seeds those; without this one, a
          // language whose third-party calls are all black boxes -- PHP, where
          // every library call is UNINTERPRETED -- has NO sources at all, and
          // every sink downstream of the request is blind.
          //
          // Only the CATALOGUE is consulted, not the substring list. The
          // substring list names calls whose taint comes from their ARGUMENTS
          // (parseInt of a tainted string), and the argument path below
          // already carries that. The catalogue names calls whose RESULT is
          // the input, and the arguments cannot say that.
          if (isCatalogueSourceCall(ins.calleeSig, fn, ctx) && !taintedVars.containsKey(unDv)) {
            markSource(
                unDv, "input:" + ins.calleeSig, ins, fn.signature(), "input " + ins.calleeSig);
          }
        }
        // A call the front end could not model can still be a call to a function of THIS
        // project.
        //
        // The front end of a script language lowers a file with the declarations of THAT file
        // only, so a call into another file arrives as UNINTERPRETED: the engine is told "there
        // is a call here" and not "what it does". The global store knows the whole project, so
        // the callee's SUMMARY is here when the callee is one of this project's own functions
        // -- and that summary is the truth about the call, where the conservative treatment
        // below is only a guess.
        //
        // The guess overstates the call in one direction and understates it in the other. It
        // overstates it for a callee that does not pass its argument on: the caller's value is
        // called tainted when the callee threw it away, and the sink downstream reports a
        // vulnerability that is not there. It understates it for a callee that produces a tainted
        // value of its own -- from a source inside it -- where the caller's argument says
        // nothing about the result, so the taint never crosses the call at all.
        //
        // A call to a third-party function has no summary here and keeps the conservative
        // treatment: the engine cannot see inside it, and a hole in the analysis is not a clean
        // result.
        boolean summaryDecided = foldBlackBoxCalleeSummary(ins, ctx);
        if (!summaryDecided && ins.dest instanceof TacOperand.TacVar unDv) {
          io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics semantics = semanticsFor(ctx);
          if (semantics.preservesTaint(ins.calleeSig)) {
            for (int argIdx : passthroughArgIndices(ins)) {
              if (argIdx >= ins.args.size()) continue;
              if (!(ins.args.get(argIdx) instanceof TacOperand.TacVar av)) continue;
              // The argument may be CLEAN and still carry the taint: a container
              // holds it in its ELEMENTS, and the callee receives the elements.
              // The question is asked the same way everywhere else -- the
              // argument passthrough of a RESOLVED call asks it with
              // elementTaintOf -- and asking it twice with two answers is how a
              // taint stops at a call and a finding goes missing.
              if (labelOf(av) == null && elementTaintOf(av, fn, ctx) == null) continue;
              markSource(
                  unDv,
                  "uninterpreted:" + ins.calleeSig,
                  ins,
                  fn.signature(),
                  "uninterpreted call " + ins.calleeSig);
              break;
            }
          }
        }
        // A black box that READS THE HOST out of a URL is still a host read: PHP has no
        // separate class for the standard library's own functions, so `parse_url($v,
        // PHP_URL_HOST)` arrives here as a call the front end could not model. The value it
        // produces is the host of the URL the program parsed, and a program that validates
        // that host against an allow-list has said where the request may go.
        recordHostExtraction(ins);
        // The call may also be a sink. A black-box call that receives tainted data is exactly
        // the case a taint engine must not skip.
        checkSinkAtCall(ins, fn, ctx);
      }
      // NEW instructions (constructors)
      // must also flow through the sink /
      // source / passthrough pipeline. Any
      // sink family targeting a ctor
      // (mem-alloc.sinks, file-path.sinks,
      // sql.sinks for `new PreparedStatement`)
      // never fired. The calleeSig is the
      // FQN.<init>/arity form, so
      // the same sink-pattern catalogue
      // matches both CALL and NEW. The args
      // list is the constructor argument
      // list (no receiver prepended) which
      // means the receiver-offset +1 in
      // checkSinkForFamily must be SKIPPED
      // here. We pass a flag to indicate
      // the call is a NEW so the offset
      // doesn't apply.
      case NEW -> {
        if (ins.calleeSig != null) {
          // 2026-10-08 (audit): the in-progress debug
          // block above (a `hasData` boolean, a
          // StringBuilder dump, a `System.err.println`,
          // and an empty `if (hasData) { }` body)
          // was left in by a previous round and
          // spammed t_t10... lines to stderr on every
          // `new` instruction during a scan. The
          // `checkSinkAtNew` call is the only thing
          // that did real work; keep that, drop the
          // rest.
          checkSinkAtNew(ins, fn, ctx);
        }
        // A construction that PARSES a tainted URL -- the script languages' `new URL(...)` --
        // produces an object the program reads a host out of. That object is the first link
        // between the guard and the sink.
        recordUrlParsing(ins);
        // forward taint through the
        // constructor. If any constructor
        // arg is currently tainted, the
        // freshly-built object is tainted
        // too. Without it, two big patterns
        // miss silently:
        //
        //   CWE113 addCookieServlet
        //   --------------------------
        //     Cookie cookieSink =
        //         new Cookie("lang", data);  // data tainted
        //     response.addCookie(cookieSink); // sink
        //
        //   CWE789 uncontrolled-mem-alloc
        //   ------------------------------
        //     ArrayList xs = new ArrayList(data); // data tainted
        //     // ArrayList constructor stores
        //     // `data` as the internal capacity.
        //     // A later call on `xs` (add,
        //     // get, etc.) that sinks into an
        //     // indexed fetch or a
        //     // sensitive.leak surface would
        //     // be reachable if we modelled
        //     // the forward propagation here.
        //
        //   CWE89 generic-collection cases
        //   -----------------------------
        //     List<String> names = data.split("-");
        //     sqlStatement.execute("... IN ("
        //         String.join(",", names)
        //         ")");
        //
        // The earlier code skipped this case
        // because Cookie.<init> is a JDK
        // constructor with no plumb-side
        // summary (so the summary-fold path
        // doesn't apply). Treating the dest
        // as tainted for any tainted arg is
        // the cheapest correct fix; the FP
        // cost is paid only on
        // constructor-into-sink chains,
        // which the Juliet variants are
        // either correctly TP (the bad()
        // path) or correctly TN (the
        // good() path uses a constant).
        propagateNewTaint(ins);
      }
      case RETURN -> {
        // summarizeFunction can write a
        // TaintPropagate op on the returnOps.
        // Without this, taint would never
        // cross function boundaries through
        // return values, and the cross-function
        // summary-fold path would silently miss
        // any "helper(s) -> s" style
        // propagation.
        recordPassedOutResults(ins, ctx);
      }
      // try / catch / finally IR.
      //
      // CATCH_HANDLER marks the entry of a catch
      // handler. The dest is the catch parameter
      // (a synthetic local that represents the
      // exception value). Java semantics: the catch
      // parameter is the thrown exception object;
      // it is not null on entry. We ensure the catch
      // parameter is cleared from any
      // may-be-null / taint bookkeeping so a
      // subsequent dereference or sink-use of the
      // catch parameter is treated as safe (which
      // matches reality: the runtime guarantees
      // non-null for any throw that actually
      // reaches a matched catch). If the throw
      // operand was itself tainted (e.g. a tainted
      // string thrown via `throw tainted;`), the
      // matching THROW below records the throw
      // operand's taint so this catch handler can
      // pick it up. Without that, catch parameter
      // taint would be lost in the dataflow,
      // silently dropping findings that should
      // fire when the catch handler later sinks
      // the value (e.g. `catch (Exception e) {
      // logger.error(e.getMessage()); }`).
      case CATCH_HANDLER -> handleCatchHandler(ins, fn);
      // A THROW inside a try block must
      // record the thrown operand's current
      // taint so the matching CATCH_HANDLER can
      // propagate that taint into the catch
      // parameter. The mapping is by
      // (throw insn idx -> taint label). The
      // catch handler then looks up the most
      // recent throw instruction that flows to
      // it via the CFG exception-successor
      // edges and adopts the recorded taint.
      case THROW -> {
        handleThrow(ins);
        // A THROW can hand results back too.
        //
        // Go's `return 0, err` returns TWO values while exiting exceptionally, and the
        // caller binds both of them: `v, err := f()`. The THROW names those results, so
        // the error's taint travels with it.
        //
        // Without this, the error was lost at the call boundary: the callee's summary
        // had no entry for the second result, so the caller's `err` variable stayed
        // clean, and a sink that consumed that error was never reported. The THROW's
        // own semantics -- the exception exit, the thrown type, the catch matching -- are
        // untouched by this; the results only ride along.
        recordPassedOutResults(ins, ctx);
      }
      default -> {}
    }
  }

  /**
   * Record a tainted write into one of this function's formal parameters.
   *
   * <p>Only a MOVE can write a formal: a MOVE is the one instruction whose destination may be a
   * parameter (a local is written by a MOVE too, and is not a formal -- that is what the parameter
   * list decides). The value written has to be TAINTED: a clean value written into an {@code out}
   * parameter leaves the caller's variable clean, and recording that as a tainted write would be a
   * false positive.
   *
   * <p>The label recorded is the written value's OWN label, read at the moment of the write. That
   * is what {@link #summarizeFunction} matches against the formals' labels to find which formal the
   * written taint flows through.
   *
   * @param ins the MOVE instruction
   * @param fn the function being analysed
   */
  private void recordParamWrite(TacInstruction ins, TacFunction fn) {
    if (fn == null) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar source)) return;
    String label = labelOf(source);
    if (label == null) return;
    List<TacOperand.TacVar> params = fn.params();
    for (int i = 0; i < params.size(); i++) {
      if (params.get(i).name().equals(dest.name())) {
        // The label the formal carried BEFORE this write, read through the formal's own variable
        // so that it is the same entry the summary looks at. It says whether the written taint
        // came from the formal itself (a `ref` parameter) or from somewhere else (an `out`
        // parameter the callee filled with a value of its own).
        String before = labelOf(params.get(i));
        paramWrites.add(new ParamWrite(i, label, before));
        return;
      }
    }
  }

  /**
   * Record every result slot this instruction hands back, so the summary can say which of them
   * carry taint.
   *
   * <p>EVERY slot is recorded, not just the first: a function that returns several values hands
   * back several, and the caller's variables for the ones past the first are bound to the results
   * this instruction names. The instruction's own result list is the authority on which variable
   * holds which result, so the slot index and the variable are read from the same place.
   *
   * <p>Called for {@code RETURN} and for {@code THROW}. A THROW that names no results contributes
   * nothing, which is the ordinary case for an exception.
   */
  private void recordPassedOutResults(TacInstruction ins, AnalysisContext ctx) {
    int resultCount = ins.resultCount();
    for (int slot = 0; slot < resultCount; slot++) {
      if (ins.resultDestAt(slot) instanceof TacOperand.TacVar ret) {
        passedOutTaint.add(new PassedOut(slot, ret));
        recordReturnGuardSite(slot, ret, ctx);
      }
    }
  }

  /**
   * Record the conditions under which a TAINTED value leaves this function through the given result
   * slot.
   *
   * <p>The facts are the guards in force AT this return site, about the value the site hands back.
   * They are read here, while the analysis stands at the site, because "the guards in force" only
   * means something at a position -- the function-wide union would be a statement about no path at
   * all.
   *
   * <p>The facts are re-spelled with the RETURNED value's name, so that the contradiction check can
   * compare them with each other: two facts about the same value have to carry the same name to be
   * comparable at all.
   *
   * <p>A clean return records nothing. There is no taint to constrain, so there is no condition to
   * publish -- and a caller that asks "can the tainted return happen?" must not be told about a
   * return that carries no taint.
   *
   * @param slot the result slot the value leaves through
   * @param ret the value the site hands back
   * @param ctx the analysis context, which holds the path-scoped guard facts
   */
  private void recordReturnGuardSite(int slot, TacOperand.TacVar ret, AnalysisContext ctx) {
    if (ret == null) return;
    // The taint is read HERE, at the site, and not at the end of the function: a function
    // that returns a tainted value on one path and a constant on another must publish the
    // condition of the tainted path only, and the end-of-function state cannot tell the two
    // apart.
    if (!taintedVars.containsKey(ret)) return;
    java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact> facts =
        new ArrayList<>();
    io.github.maijunsec.plumb.dfa.taint.GuardTracker tracker =
        ctx == null ? null : ctx.functionGuards();
    if (tracker != null && tracker.hasRecordedPositions() && currentInstructionIndex >= 0) {
      // The guards that talk about the VALUE leaving here -- not only about the returned
      // variable's own NAME. A copy makes two names one value, and the guard is usually
      // written on one of them.
      java.util.Set<String> sameValue = valueAliases.groupAt(ret.name(), currentInstructionIndex);
      for (io.github.maijunsec.plumb.dfa.taint.GuardTracker.Guard g :
          tracker.guardsAt(currentInstructionIndex)) {
        if (g == null) continue;
        String guarded = g.boundedVar() == null ? null : g.boundedVar().name();
        if (guarded == null || !sameValue.contains(guarded)) continue;
        facts.add(
            new io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact(
                ret.name(), g.op(), g.literalDescription(), g.isArrayLengthBound()));
      }
    }
    returnGuardSites.add(new ReturnGuardSite(slot, facts));
  }

  /**
   * Handle a {@code CATCH_HANDLER} instruction. The catch parameter ({@code ins.dest}) starts as a
   * fresh exception object : guaranteed non-null by the JVM. We clear it from any may-be-null /
   * taint bookkeeping so subsequent uses see a clean local. If a throw instruction in a try block
   * has recorded its thrown operand's taint (see {@link #handleThrow}), the catch handler adopts
   * that taint label. Taint propagation through throw is intentionally an opt-in path so subclasses
   * that want to ignore it (e.g. simple "exception swallowed" rules) can override {@link
   * #catchParamInheritsThrowTaint} to return {@code false}.
   */
  private void handleCatchHandler(TacInstruction ins, TacFunction fn) {
    if (!(ins.dest instanceof TacOperand.TacVar catchParam)) {
      return;
    }
    // Always: ensure the catch param is not
    // tagged as null / taint, regardless of any
    // pre-existing state (e.g. an earlier
    // compilation pass that pre-initialized the
    // local).
    if (!catchParamInheritsThrowTaint()) {
      taintedVars.remove(catchParam);
      return;
    }
    // Look up the most recent throw whose
    // exception-successor list points to this
    // catch handler. If we find one, adopt its
    // thrown operand's taint.
    TacCfg cfg = TacCfgBuilder.build(fn);
    String throwTaint = lookupThrowTaintForCatch(cfg, ins, fn);
    if (throwTaint != null) {
      taintedVars.put(catchParam, factFor(catchParam, throwTaint));
    } else {
      taintedVars.remove(catchParam);
    }
  }

  /**
   * Hook for subclasses. Default {@code true}: the catch parameter inherits the taint of the
   * matching throw operand. Override to {@code false} for rules where the catch parameter is opaque
   * (e.g. "do not log the exception value" style rules).
   */
  protected boolean catchParamInheritsThrowTaint() {
    return true;
  }

  /**
   * Walk the function's CFG exception edges and find the most recent THROW instruction (in
   * instruction-index order) whose exception-successor list includes the block that starts with the
   * given CATCH_HANDLER. Return that throw's recorded taint label, or {@code null} if no such throw
   * exists.
   */
  private String lookupThrowTaintForCatch(TacCfg cfg, TacInstruction catchIns, TacFunction fn) {
    // Find the catch block id (block whose
    // first instruction is the LABEL emitted
    // immediately before this CATCH_HANDLER;
    // the translator emits LABEL then
    // CATCH_HANDLER on consecutive
    // instructions).
    int catchBlockId = -1;
    int catchIdx = catchIns == null ? -1 : fn.instructions().indexOf(catchIns);
    if (catchIdx < 0) return null;
    // The LABEL is the previous instruction.
    if (catchIdx > 0) {
      TacInstruction prev = fn.instructionAt(catchIdx - 1);
      if (prev.kind == TacInstruction.Kind.LABEL && prev.label != null) {
        for (TacBasicBlock b : cfg.blocks()) {
          if (b.firstIndex() == catchIdx - 1) {
            catchBlockId = b.id();
            break;
          }
        }
      }
    }
    if (catchBlockId < 0) {
      // Fallback: find a block whose first
      // instruction is the CATCH_HANDLER
      // itself (some front-ends may emit
      // CATCH_HANDLER without a LABEL).
      for (TacBasicBlock b : cfg.blocks()) {
        if (b.firstIndex() == catchIdx) {
          catchBlockId = b.id();
          break;
        }
      }
    }
    if (catchBlockId < 0) return null;
    // Walk exception-successors-of-try-body
    // blocks: for any block that has
    // exception-successor including
    // catchBlockId, scan its instructions for a
    // THROW and return the last such throw's
    // recorded taint label.
    String result = null;
    for (TacBasicBlock b : cfg.blocks()) {
      List<Integer> exc = cfg.exceptionSuccs(b.id());
      if (!exc.contains(catchBlockId)) continue;
      TacInstruction lastThrow = null;
      for (int idx : b.indices()) {
        TacInstruction ti = fn.instructionAt(idx);
        if (ti.kind == TacInstruction.Kind.THROW) {
          lastThrow = ti;
        }
      }
      if (lastThrow == null) continue;
      String t = thrownTaintByInsnIdentity.get(System.identityHashCode(lastThrow));
      if (t != null) result = t;
    }
    return result;
  }

  /**
   * Record a THROW instruction's thrown operand's taint so the matching CATCH_HANDLER (resolved via
   * CFG exception-successor edges) can adopt it. Reset between functions by {@link #initFunction}.
   */
  private final Map<Integer, String> thrownTaintByInsnIdx = new HashMap<>();

  /**
   * Handle a {@code THROW} instruction. If the thrown operand is a {@link TacOperand.TacVar}
   * currently in {@link #taintedVars}, record the taint label keyed by the throw instruction's
   * index in the parent function. The catch handler that eventually receives this throw reads this
   * map to decide whether the catch parameter is tainted.
   */
  private void handleThrow(TacInstruction ins) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar thrown)) return;
    String t = labelOf(thrown);
    // We don't have the parent fn here, so
    // the catch handler looks up the throw
    // by walking the function's instructions
    // and matching TacInstruction instances
    // by identity. We use a small wrapper:
    // map identityHashCode -> taint so we
    // don't need to thread fn through this
    // method.
    thrownTaintByInsnIdentity.put(System.identityHashCode(ins), t);
  }

  /** Throw insn identity hash -> taint label at throw time. */
  private final Map<Integer, String> thrownTaintByInsnIdentity = new HashMap<>();

  /**
   * Is this call one that returns a value derived from a {@link Throwable}'s own state -- its
   * message, its cause, or its string form?
   *
   * <p>The recognition is by METHOD NAME rather than by an exhaustive list of declaring types. The
   * owner in a callee signature is the static type the IR could prove, and for an exception that is
   * very often a concrete subclass: {@code IOException}, {@code SQLException}, {@code
   * IllegalArgumentException}, or a user-defined exception. A list of owners would have to name
   * every subclass in existence, and every one it missed silently dropped the taint -- so a program
   * that logged an attacker-controlled exception message into a command was reported as clean.
   *
   * <p>Matching the name is sound for the throwable family: {@code getMessage}, {@code
   * getLocalizedMessage}, {@code toString} and {@code getCause} all return a value derived from the
   * receiver, and the receiver is what carries the taint.
   *
   * @param calleeSig the callee signature in {@code owner.method/arity} form
   * @return true when the call returns the receiver's throwable state
   */
  static boolean isThrowableMessageMethod(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null || !parts.hasArity()) return false;
    return switch (parts.method()) {
      case "getMessage", "getLocalizedMessage", "toString", "getCause" -> true;
      default -> false;
    };
  }

  /**
   * The semantics table for the language of the function being analysed.
   *
   * <p>The table is per language family: Java's library and Kotlin's library have different
   * spellings for the same behaviour, and only the language's own table knows both. A function
   * whose language has no table gets the empty one, which makes every callee unknown, which the
   * engine treats as taint-preserving.
   */
  private static io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics semanticsFor(
      AnalysisContext ctx) {
    if (ctx == null) {
      return io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.empty(
          io.github.maijunsec.plumb.tac.ir.SourceLanguage.UNKNOWN);
    }
    io.github.maijunsec.plumb.tac.ir.TacFunction fn = ctx.currentFunction();
    io.github.maijunsec.plumb.tac.ir.SourceLanguage lang =
        fn == null ? io.github.maijunsec.plumb.tac.ir.SourceLanguage.UNKNOWN : fn.sourceLanguage();
    return ctx.config().languageSemantics().forLanguage(lang);
  }

  /**
   * The language of the function being analysed.
   *
   * @param ctx the analysis context
   * @return the language, or {@code UNKNOWN} when it cannot be determined
   */
  protected static io.github.maijunsec.plumb.tac.ir.SourceLanguage languageFor(
      AnalysisContext ctx) {
    if (ctx == null) return io.github.maijunsec.plumb.tac.ir.SourceLanguage.UNKNOWN;
    io.github.maijunsec.plumb.tac.ir.TacFunction fn = ctx.currentFunction();
    return fn == null
        ? io.github.maijunsec.plumb.tac.ir.SourceLanguage.UNKNOWN
        : fn.sourceLanguage();
  }

  /**
   * Whether the callee is a taint source, asking BOTH the substring list and the catalogue.
   *
   * <p><b>Why both.</b> The catalogue declares eleven source families with anchored patterns naming
   * the API that carries untrusted data in; the substring list covers sources the catalogue does
   * not declare, such as the numeric parsers. Neither subsumes the other, so the answer is their
   * union. See {@link SourceFamilyMatcher} for the measurement.
   *
   * <p><b>Why it matters.</b> A declared source the engine does not recognise is a false NEGATIVE:
   * the value is read from an untrusted place, the engine calls it clean, and every sink downstream
   * of it is blind.
   *
   * @param callee the callee signature
   * @param ctx the analysis context
   * @return true when either list says this is an input source
   */
  protected static boolean isInputSourceCall(String callee, AnalysisContext ctx) {
    if (callee == null) return false;
    if (InputSourcePatterns.isInputSourceCall(callee)) return true;
    if (ctx == null) return false;
    return InputSourcePatterns.defaults()
        .matches(callee, ctx.config().sinkFamilies(), languageFor(ctx));
  }

  /**
   * Whether the CATALOGUE says this callee is a source -- and only the catalogue.
   *
   * <p><b>Why this is separate from {@link #isInputSourceCall}.</b> The union of the catalogue and
   * the substring list is the right answer for a CALL: the substring list names calls whose taint
   * comes from their ARGUMENTS (a number parsed out of a tainted string), and the CALL path already
   * carries that through the argument. But the substring list is deliberately broad -- it matches a
   * method NAME anywhere -- so applying it to a call the engine cannot see inside would taint every
   * {@code parseInt} and every {@code getString} result in the program, whether or not anything
   * untrusted reached it.
   *
   * <p>The catalogue is anchored and language-scoped: it names the specific API that carries
   * untrusted data IN, and the result of such a call is untrusted by definition. That is the claim
   * this method asks, and it is the claim a black-box call needs.
   *
   * @param callee the callee signature
   * @param fn the function being analysed
   * @param ctx the analysis context
   * @return true when a catalogue source family matches the callee in this language
   */
  private static boolean isCatalogueSourceCall(String callee, TacFunction fn, AnalysisContext ctx) {
    if (callee == null || ctx == null || fn == null) return false;
    return ctx.config().sinkFamilies().sourceFamilyMatcher().matches(callee, fn.sourceLanguage());
  }

  /**
   * The method name of a callee, without its owner.
   *
   * <p>Used by the classification helpers below, which recognise a call by what it does rather than
   * by which owner declared it.
   */

  /**
   * Whether a callee's method name is one of the given names, IGNORING CASE.
   *
   * <p><b>Why case-insensitive.</b> The same operation has different spellings in different
   * languages, and the difference is a naming CONVENTION, not a different behaviour: Java writes
   * {@code s.trim()}, Kotlin writes {@code s.trim()}, and .NET writes {@code s.Trim()}. The
   * classification helpers below recognise a call by what it DOES, so a case-sensitive comparison
   * silently failed to recognise every .NET spelling of a passthrough.
   *
   * <p>The consequence of that was a <em>false negative</em>, which is the expensive kind: {@code
   * input.Trim()} dropped the taint at the call, the sink downstream was never reached, and the
   * scan reported a clean program for code that flows user input into a command. The same held for
   * {@code Substring}, {@code Split}, {@code Replace}, {@code ToUpper}, {@code ToString}, {@code
   * Append}, {@code Format}, {@code Join}, {@code ToCharArray} and {@code GetBytes}.
   *
   * <p>Case-insensitive matching is safe here because these helpers only ever compare a method name
   * against a fixed vocabulary of well-known operations. It cannot make an unrelated method match:
   * {@code TRIM} and {@code Trim} and {@code trim} are the same operation in every language that
   * has it.
   *
   * @param calleeSig the callee signature
   * @param names the method names to accept
   * @return true when the callee's method name matches one of them, ignoring case
   */
  private static boolean isMethodNamed(String calleeSig, String... names) {
    String m = methodNameOf(calleeSig);
    if (m == null || m.isEmpty()) return false;
    for (String name : names) {
      if (m.equalsIgnoreCase(name)) return true;
    }
    return false;
  }

  /**
   * {@code String.split} and its equivalents: the result is a piece of the input.
   *
   * <p>Python splits with the same name, and it splits twice more: {@code rsplit} splits from the
   * right and {@code splitlines} splits on the line breaks. All three hand back pieces of the
   * input.
   */
  private static boolean isSplitLike(String calleeSig) {
    return isMethodNamed(calleeSig, "split", "splitToSequence", "rsplit", "splitlines");
  }

  /**
   * {@code String.substring} and its equivalents.
   *
   * <p><b>Why the script spellings are here.</b> The list names the operations by what they DO, and
   * a script language spells the same operation differently: JavaScript cuts a string with {@code
   * substring}, {@code slice} or {@code substr}, and all three hand back a piece of the input. A
   * list that knew only the Java spelling would drop the taint at the two the list missed -- and
   * the drop is invisible, because the program then reports itself clean.
   */
  private static boolean isSubstringLike(String calleeSig) {
    return isMethodNamed(
        calleeSig,
        "substring",
        "substringAfter",
        "substringBefore",
        "slice",
        "substr",
        // Python takes the affixes off with two methods of their own.
        "removeprefix",
        "removesuffix");
  }

  /**
   * Operations whose result is the input, reshaped: padded, repeated, normalized.
   *
   * <p><b>Why this category exists.</b> The other categories each describe one SHAPE of operation
   * -- a piece of the input, a case change, a join. Reshaping the input without changing what it
   * says is a fourth shape, and it had no home: a script language's {@code padStart} and {@code
   * zfill} had nowhere to go, so a table that said they preserve taint had no way to say so to the
   * engine. A table entry that cannot reach the engine is a comment.
   */
  private static boolean isDerivedLike(String calleeSig) {
    return isMethodNamed(
        calleeSig,
        "padStart",
        "padEnd",
        "repeat",
        "normalize",
        "zfill",
        "center",
        "ljust",
        "rjust",
        "expandtabs");
  }

  /** {@code String.trim} and its equivalents: whitespace removal keeps the content's taint. */
  private static boolean isTrimLike(String calleeSig) {
    return isMethodNamed(
        calleeSig,
        "trim",
        "strip",
        "stripLeading",
        "stripTrailing",
        "trimIndent",
        "trimStart",
        "trimEnd",
        // Python says which END it strips instead of saying it once.
        "lstrip",
        "rstrip");
  }

  /** Case conversion and replacement: the result is derived from the input. */
  private static boolean isCaseLike(String calleeSig) {
    return isMethodNamed(
        calleeSig,
        "toLowerCase",
        "toUpperCase",
        "lowercase",
        "uppercase",
        // .NET spells the case conversions WITHOUT the "Case" suffix: s.ToUpper(),
        // s.ToLower(), s.ToUpperInvariant(), s.ToLowerInvariant().
        "toLower",
        "toUpper",
        "toLowerInvariant",
        "toUpperInvariant",
        "replace",
        "replaceAll",
        "replaceFirst",
        // Python's case conversions have no "Case" in the name at all.
        "lower",
        "upper",
        "casefold",
        "title",
        "capitalize",
        "swapcase");
  }

  /**
   * Rendering a value as text, and concatenation.
   *
   * <p>{@code String.valueOf} and the wrapper {@code toString} render the value; {@code concat}
   * joins two strings. Both carry the taint of what they render.
   */
  private static boolean isValueOfLike(String calleeSig) {
    // "str" is Python's own rendering of a value as text. The name is short and generic, so it
    // only takes effect where a table says so: the per-language semantics table scopes it.
    if (isMethodNamed(calleeSig, "valueOf", "concat", "concatToString", "str")) return true;
    // The Throwable case is excluded: e.getMessage() is handled by its own category.
    return isMethodNamed(calleeSig, "toString") && !isThrowableMessageMethod(calleeSig);
  }

  /**
   * The mutating string builders: {@code append} adds to the receiver.
   *
   * <p><b>Why the rule is asked of the catalogue rather than written here.</b> The engine asks two
   * questions about a builder's {@code append}: does it MUTATE the receiver (the accumulator's
   * question), and does the call's RESULT carry the builder's content (this question). Both need
   * the same answer to "is this a builder", and the answer was written down twice -- once with the
   * match on the type's name and once with a slightly different spelling of it.
   *
   * <p>Two copies of one rule is a rule with two futures. The moment they disagree, one path taints
   * and the other does not, and the difference shows up as a chain that loses its taint half-way
   * rather than as an error. So the rule lives in {@link AccumulatorCatalog}, next to the
   * accumulator's own matcher, and both callers ask it.
   *
   * <p><b>Why the owner is matched on the NAME.</b> The package is exactly what differs between the
   * languages -- {@code java.lang.StringBuilder}, {@code kotlin.text.StringBuilder} (an alias of
   * the Java class, so its signature is the Java one), {@code System.Text.StringBuilder} -- while
   * the type's name is what they agree on.
   */
  private static boolean isAppendLike(String calleeSig) {
    return AccumulatorCatalog.isStringBuilderAppend(calleeSig);
  }

  /** Tokenizers and scanners: the result is a piece of the input. */
  private static boolean isTokenizerLike(String calleeSig) {
    return isMethodNamed(calleeSig, "nextToken", "next", "nextLine", "group");
  }

  /** Formatting and joining: the result is assembled from the arguments. */
  private static boolean isFormatterLike(String calleeSig) {
    return isMethodNamed(calleeSig, "format", "join", "formatted", "format_map");
  }

  /**
   * Conversion to bytes or characters, and the extraction of a secret's bytes.
   *
   * <p>These carry the taint of what they render: {@code password.toCharArray()} is still the
   * password, and a rule that reports a hardcoded credential must see it.
   */
  private static boolean isCharByteLike(String calleeSig) {
    return isMethodNamed(
        calleeSig,
        "toCharArray",
        "getBytes",
        "getEncoded",
        "getPassword",
        "clone",
        // Python's spelling of the same idea: the text, in another encoding.
        "encode",
        "decode");
  }

  /**
   * Whether the callee is a sanitizer: the built-in list, plus the ones the project declares.
   *
   * <p>The built-in list is the engine's knowledge about the standard library (see {@link
   * #isBuiltinSanitizer}). A project has trust boundaries of its own -- its own escaping helper,
   * its own validator -- and the engine cannot know them, so the project declares them in {@code
   * sanitizers.yaml} and the table reaches the checker through the engine configuration.
   *
   * <p>The two are ADDITIVE: the built-in list is not the project's to turn off, because it is
   * knowledge about the standard library rather than about this project.
   */
  private boolean isSanitizer(String calleeSig, AnalysisContext ctx) {
    if (isBuiltinSanitizer(calleeSig)) {
      return true;
    }
    if (ctx == null) {
      return false;
    }
    io.github.maijunsec.plumb.dfa.config.EngineConfig cfg = ctx.config();
    if (cfg == null || cfg.sanitizers() == null) {
      return false;
    }
    return cfg.sanitizers().isSanitizer(calleeSig);
  }

  /**
   * Sanitizer check. A "sanitizer" is a function whose return value is provably CLEAN regardless of
   * input taint. The classic example is {@code Integer.parseInt(String)}: the input is a tainted
   * String but the return is a bounded int. Adding sanitizers to this list eliminates false
   * positives where the source-side taint would otherwise reach a sink via the parsed value.
   *
   * <p>Each entry matches the callee signature prefix (FQN.method/arity form, see {@code
   * TacTranslator.methodSig}). Adding an entry is a deliberate decision: only add methods that have
   * a documented trust boundary (parse / validate / whitelist / canonicalize).
   */
  private static boolean isBuiltinSanitizer(String calleeSig) {
    if (calleeSig == null) return false;
    // Integer / Long / Short / Byte / Float /
    // Double / Boolean : primitive parse
    // functions. They throw on malformed input,
    // and on success the return is bounded to the
    // primitive's domain (not the input string).
    // Match both FQN ("java.lang.Integer.parseInt/1")
    // and short form ("Integer.parseInt/1") because
    // plumb-tac may not resolve the FQN when the
    // symbol solver can't find the type. The slash
    // separates the method name from the arity.
    if (calleeSig.startsWith("Integer.parseInt/")
        || calleeSig.startsWith("Integer.parseUnsignedInt/")
        || calleeSig.startsWith("Long.parseLong/")
        || calleeSig.startsWith("Long.parseUnsignedLong/")
        || calleeSig.startsWith("Short.parseShort/")
        || calleeSig.startsWith("Byte.parseByte/")
        || calleeSig.startsWith("Float.parseFloat/")
        || calleeSig.startsWith("Double.parseDouble/")
        || calleeSig.startsWith("Boolean.parseBoolean/")
        || calleeSig.startsWith("java.lang.Integer.parseInt/")
        || calleeSig.startsWith("java.lang.Integer.parseUnsignedInt/")
        || calleeSig.startsWith("java.lang.Long.parseLong/")
        || calleeSig.startsWith("java.lang.Long.parseUnsignedLong/")
        || calleeSig.startsWith("java.lang.Short.parseShort/")
        || calleeSig.startsWith("java.lang.Byte.parseByte/")
        || calleeSig.startsWith("java.lang.Float.parseFloat/")
        || calleeSig.startsWith("java.lang.Double.parseDouble/")
        || calleeSig.startsWith("java.lang.Boolean.parseBoolean/")) {
      return true;
    }
    // javax.crypto.Cipher.doFinal : the canonical
    // cryptographic trust-boundary crossing. ENCRYPT_MODE
    // produces fresh ciphertext bytes (not derived from the
    // input bytes semantically); DECRYPT_MODE produces
    // plaintext bytes (whose secrecy is the whole point of
    // the cipher). Either way, the dest cannot carry the
    // caller's input taint. Without this, Juliet
    // CWE-319 connect_tcp_passwordAuth_*.goodB2G :
    //   password = readerBuffered.readLine();   // tainted
    //   aesCipher.init(Cipher.DECRYPT_MODE, ...);
    //   password = new String(
    //       aesCipher.doFinal(password.getBytes("UTF-8")),
    //       "UTF-8");
    // : would still mark password as tainted (because
    // doFinal doesn't have a summary), and the subsequent
    //   new PasswordAuthentication("user", password.toCharArray())
    // would spuriously fire CWE-319 / CWE-256. Treating
    // doFinal as a sanitizer matches the cryptographic
    // reality and silences the FP without losing any
    // real coverage (the inputs to doFinal remain tainted
    // for upstream analysis).
    if (calleeSig.startsWith("javax.crypto.Cipher.doFinal/")
        || calleeSig.startsWith("Cipher.doFinal/")) {
      return true;
    }
    // .NET's numeric parsers. The owner spelling differs from Java's
    // (`java.lang.Integer.parseInt` vs `System.Int32.Parse`), so the Java
    // prefixes above never matched them. Without these, a C# program that
    // parses untrusted input into an int reported the parsed value as still
    // tainted -- a false POSITIVE on correct, defensive code.
    if (calleeSig.startsWith("System.Int32.Parse/")
        || calleeSig.startsWith("System.Int32.TryParse/")
        || calleeSig.startsWith("System.Int64.Parse/")
        || calleeSig.startsWith("System.Int64.TryParse/")
        || calleeSig.startsWith("System.Double.Parse/")
        || calleeSig.startsWith("System.Double.TryParse/")
        || calleeSig.startsWith("System.Decimal.Parse/")
        || calleeSig.startsWith("System.Decimal.TryParse/")
        || calleeSig.startsWith("System.Boolean.Parse/")
        || calleeSig.startsWith("System.Boolean.TryParse/")) {
      return true;
    }
    return false;
  }

  /**
   * MOVE / UNARYOP / LOAD: the dest is tainted iff the source is tainted.
   *
   * <p>: also propagates the source-to-here path: the new var gets a copy of the source's path plus
   * a fresh {@code "propagate"} step recording this instruction's line / column / destination name.
   * If the source isn't tainted, the destination's path (if any) is removed.
   */
  private void propagateMOVE(TacInstruction ins) {
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dv)) {
      return;
    }
    // The destination now holds a NEW value, so it leaves whatever group it was
    // in. The alias is re-established below when the new value is a copy of the
    // source's. (The kill comes first on purpose: an assignment ends the old
    // relation even when the new value is another copy.)
    valueAliases.kill(dv.name(), currentInstructionIndex);
    // A MOVE that copies an array reference makes the destination name the SAME
    // array. The per-element taint recorded against the source therefore
    // applies to the destination too. This is what makes an array initializer
    // work: the TAC allocates the array into a fresh temp, stores the
    // initializer's elements against that temp, and then MOVEs the reference
    // into the user's variable -- so the user reads the elements through a
    // different name than they were written under.
    if (ins.lhs1 instanceof TacOperand.TacVar arraySrc) {
      arrayTaintTracker.alias(arraySrc, dv);
    }
    // A copy of a host is still that host. The property travels with the VALUE, not with the
    // taint, so it is carried whether or not the copy happens to be tainted: a program that
    // validated a host it read out of a URL it parsed has said where the request may go, and
    // that is a fact about the URL rather than about the taint.
    if (ins.lhs1 instanceof TacOperand.TacVar hostSrc) {
      carryHostExtraction(hostSrc, dv);
      // A copy of a parsed URL is that URL.
      carryUrlParsing(hostSrc, dv);
    }
    if (ins.lhs1 instanceof TacOperand.TacVar sv && taintedVars.containsKey(sv)) {
      // A COPY makes the two names one value. A guard on either of them then
      // constrains the other, which is what lets a path condition reach a sink
      // whose argument is a temporary. A UNARYOP derives its value FROM the
      // source, so the source's bounds still constrain it -- the guard facts
      // keep their own names, so the arithmetic itself is never claimed to be
      // the same value. A FIELDLOAD / ARRAYLOAD is NOT a copy: the element is
      // not the container, so no alias is made there.
      if (ins.kind == TacInstruction.Kind.MOVE || ins.kind == TacInstruction.Kind.UNARYOP) {
        valueAliases.alias(dv.name(), sv.name(), currentInstructionIndex);
      }
      taintedVars.put(
          dv,
          factFor(
              dv,
              labelOf(sv),
              taintedVars.get(sv).domain(),
              ins,
              carriedRestriction(ins, taintedVars.get(sv))));
      List<FlowStep> srcPath = taintPaths.get(sv);
      List<FlowStep> newPath = new ArrayList<>();
      if (srcPath != null) newPath.addAll(srcPath);
      newPath.add(
          new FlowStep(
              "propagate", "", ins.line, ins.column, "", "MOVE " + sv.name() + " -> " + dv.name()));
      taintPaths.put(dv, java.util.Collections.unmodifiableList(newPath));
      // dual-write v2 PROPAGATE node with
      // op=MOVE. The parent is the v2 handle of
      // the source; the new handle becomes the
      // dest's latest node on the path.
      int parentHandle = v2TraceHandle.getOrDefault(sv, -1);
      if (parentHandle >= 0) {
        int handle =
            v2Builder.addPropagate(
                TraceNode.Op.MOVE,
                List.of(new OperandRef.Var(sv.name(), 0), new OperandRef.Var(dv.name(), 0)),
                parentHandle,
                "MOVE " + sv.name() + " -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                "");
        v2TraceHandle.put(dv, handle);
      }
    } else {
      // Path-insensitive taint preservation.
      // The standard semantics of an unconditional MOVE
      // to a constant is "the variable now holds this
      // constant; drop any prior taint". But this is a
      // single path statement; in another path the same
      // variable may still hold the tainted value. The
      // conservative interpretation for an interprocedural
      // taint analysis is: a variable that ever carried a
      // "param:" or "input:" taint label could be tainted
      // on entry AND may be re-tied to a non-tainted value
      // at some point. Without per-path fact tracking we
      // cannot resolve this; the cheapest correct fix is to
      // KEEP the prior "param:" / "input:" label when the
      // new RHS is a literal constant / null. That
      // preserves the "potentially tainted" semantics
      // across the path join. Without this fix, the Juliet
      // CWE-89/78/22/51/53/61/66/79/80/81/83/601/113/134/15
      // /256/319/643 family silently drops cross-TU
      // taint: the `bad` branch reads from a tainted
      // source (param or .readLine / .getParameter) and
      // passes the value across files, while the dead-
      // code `good` branch reassigns the same variable to
      // null; the unconditional MOVE on the null-
      // reassignment kills the taint globally and the
      // sink never fires.
      //
      // C: extend to cover RHS being a
      // CLEAN TacVar too. The original condition
      // excluded TacVar RHS, which silently killed
      // taint when a good-branch reassigned the
      // variable to a sanitizer-clean TacVar (e.g.
      // URLEncoder.encode(data, ...)) before the path
      // rejoined. Juliet _12 / _31 / _41 / _51 family
      // exactly exercises this pattern:
      //     bad: data = source; ... data (tainted)
      //     good: data = URLEncoder.encode(data, ...); data (clean)
      //     setHeader("X", "/foo" + data);
      // The good-branch MOVE `data = t_t40` (clean
      // TacVar) clobbered the input label; after path
      // join, BINOP `"/foo" + data` saw data as clean
      // and the bad-sink at the join point silently
      // dropped. (Lesson 1050.)
      String priorLabel = labelOf(dv);
      // an allowlist proof outranks the entry-boundary label.
      //
      // The branch below deliberately keeps a `param:` label across a reassignment, because the
      // MOVE is path-insensitive and the bad path may still carry the input. An allowlist is the
      // exception, and provably so: it required a NEGATED guard, so every path that could hold an
      // unlisted value was closed by the substitution. There is no surviving bad path, so the
      // prior label must go -- otherwise `col` stays tainted forever and the substitution is
      // invisible.
      if (equalityAllowlists.isAllowlisted(dv)) {
        taintedVars.remove(dv);
        taintPaths.remove(dv);
        return;
      }
      // The value is overwritten with something that carries no taint -- a literal, or a
      // clean TacVar (the -C extension). The variable holds that value from here on, so
      // the taint is killed.
      //
      // The kill holds for the rest of THIS block, and not one instruction longer. The
      // reason it used to be kept is still true -- the bad path may still carry the
      // input -- but "the bad path" is a different BLOCK, and the fact is restored when
      // the block ends. So the two requirements stop fighting: within the block the
      // variable really does hold the clean value, and past the block the taint is back
      // for the paths that never ran the assignment.
      //
      // The difference is visible in the corpus: `data = source; data = "literal"; sink(data)`
      // in one straight-line region is not a finding any more, while the Juliet shape where
      // the reassignment sits in a sibling branch still reports.
      //
      // The LABEL of the taint does not change this. A taint is a MAY-property, and a kill
      // on one path says nothing about the other paths into the join -- the join rule
      // decides, and it drops the fact only when every path into the join killed it.
      //
      // The taint of a call the front end could not model inside -- every library call in
      // PHP -- carries the label "uninterpreted:", and it used to take the older path: the
      // fact was dropped outright, with nothing to bring it back. The default that PHP's
      // `??` writes on one branch therefore erased the client's value for good, and the
      // path the client chose never reached the sink.
      if (priorLabel != null) {
        killTaint(dv);
        return;
      }
      taintedVars.remove(dv);
      taintPaths.remove(dv);
      // const-source emission. When the
      // RHS is a literal constant (e.g.
      // {@code this.Level = Level.WARNING} in
      // Juliet CWE89 logger scaffolding), the dest
      // does NOT carry a tainted label and is
      // not a param — but the FIELDLOAD later will
      // still want a v2 parent so AI dedup can
      // tell "log-level WARN" apart from a free
      // input. Emit a fresh v2 MARK_SOURCE with
      // the const as the sole operand and record
      // its handle under `dv`. The companion
      // hook in recordFieldOpForStore picks this
      // up via v2TraceHandle.containsKey(valueVar)
      // and writes it into the per-function
      // FieldTaintTracker with label "const-source"
      // — the FIELDLOAD side then attaches the
      // recovered handle as a real parent
      // ( follow-up sites 8/9/10) instead
      // of an orphan SOURCE. Suppress for
      // param: / input: prior labels above; this
      // branch only fires when the var is fully
      // clean.
      if (ins.lhs1 instanceof TacOperand.Const c) {
        OperandRef constOperand = renderConst(c);
        int handle =
            v2Builder.addSource(
                TraceNode.Op.MARK_SOURCE,
                List.of(constOperand),
                "const " + constOperand.render(),
                "",
                ins.line,
                ins.column,
                "");
        v2TraceHandle.put(dv, handle);
      }
    }
  }

  /**
   * turn a {@link TacOperand.Const} into its structured {@link OperandRef} counterpart so the const
   * shows up in the v2 trace DAG as a typed operand (ConstInt / ConstStr / ConstFloat / ConstNull)
   * rather than a free-text blob. Renders CHAR and BOOL as quoted strings since the SARIF /
   * AI-dedup consumers prefer a single text channel for those.
   */
  private static OperandRef renderConst(TacOperand.Const c) {
    return switch (c.kind()) {
      case INT, LONG -> new OperandRef.ConstInt(((Number) c.value()).longValue());
      case FLOAT, DOUBLE -> new OperandRef.ConstFloat(((Number) c.value()).doubleValue());
      case STRING -> new OperandRef.ConstStr((String) c.value());
      case NULL -> new OperandRef.ConstNull();
      case BOOL -> new OperandRef.ConstStr(((Boolean) c.value()).toString());
      case CHAR -> new OperandRef.ConstStr("'" + c.value() + "'");
      // A decimal is kept in its text form, because its scale is part of its
      // value and parsing it into a double would lose it.
      case DECIMAL -> new OperandRef.ConstStr(String.valueOf(c.value()));
    };
  }

  /**
   * forward taint through a {@code NEW} (constructor) instruction. If any of the constructor's
   * TacVar arguments is currently tainted, mark the freshly-built object as tainted too.
   *
   * <p>This unlocks three Juliet FN classes that the previous code missed:
   *
   * <ul>
   *   <li><b>CWE113 addCookieServlet</b> : {@code new Cookie("lang", data)} followed by {@code
   *       response.addCookie(...)} silently dropped taint at the constructor because Cookie.<init>
   *       has no plumb-side summary.
   *   <li><b>CWE789</b> : {@code new ArrayList(data)} carries the tainted size forward into
   *       downstream operations on the collection.
   *   <li><b>CWE89 generic-collection</b> : {@code new ArrayList<>(taintedSource)} carries taint
   *       through the constructor into subsequent indexed access.
   * </ul>
   *
   * <p>The trade-off: any constructor that receives a tainted arg will mark the dest as tainted,
   * even when the constructor is semantically a sanitizer (e.g. {@code new
   * BigDecimal(taintedString)}). Juliet variants that exercise such sanitizers only test the
   * goodB2G path, which uses a hardcoded constant, so the FP cost is bounded to the bad() / goodG2B
   * paths that would have been FN anyway.
   */
  private void propagateNewTaint(TacInstruction ins) {
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dv)) {
      return;
    }
    if (ins.args == null || ins.args.isEmpty()) return;
    // Find the first tainted arg + its label
    // and path. If none is tainted, no-op.
    TacOperand.TacVar src = null;
    for (TacOperand a : ins.args) {
      if (a instanceof TacOperand.TacVar tv && taintedVars.containsKey(tv)) {
        src = tv;
        break;
      }
    }
    if (src == null) return;
    // fix: don't override a param-derived
    // label that survived the path-insensitive
    // MOVE merge. A literal-null MOVE that
    // landed just after the NEW would otherwise
    // clobber the taint we just seeded.
    String prev = labelOf(dv);
    if (prev != null && (prev.startsWith("param:") || prev.startsWith("input:"))) {
      return;
    }
    String label = labelOf(src);
    taintedVars.put(dv, factFor(dv, label));
    List<FlowStep> srcPath = taintPaths.get(src);
    List<FlowStep> newPath = new ArrayList<>();
    if (srcPath != null) newPath.addAll(srcPath);
    newPath.add(
        new FlowStep(
            "propagate",
            "",
            ins.line,
            ins.column,
            ins.calleeSig == null ? "" : ins.calleeSig,
            ins.calleeSig + " -> " + dv.name()));
    taintPaths.put(dv, java.util.Collections.unmodifiableList(newPath));
    // dual-write v2 PROPAGATE node. The op
    // is CALL_INSTANCE because this is the
    // "tainted arg in ctor/new flows to dest"
    // path. (Future follow-up: split into
    // CALL_CTOR for new T and CALL_INSTANCE for
    // static method calls; P2 only has the
    // "first tainted arg drives dest" semantic.)
    int parentHandle = v2TraceHandle.getOrDefault(src, -1);
    if (parentHandle >= 0) {
      String calleeSig = ins.calleeSig == null ? "" : ins.calleeSig;
      int handle =
          v2Builder.addPropagate(
              TraceNode.Op.CALL_INSTANCE,
              List.of(new OperandRef.Var(src.name(), 0), new OperandRef.Var(dv.name(), 0)),
              parentHandle,
              calleeSig + " -> " + dv.name(),
              "",
              ins.line,
              ins.column,
              calleeSig);
      v2TraceHandle.put(dv, handle);
    }
  }

  /**
   * BINOP: the dest is tainted iff either operand is tainted. The label is the join of the two
   * sources (or whichever one fired).
   *
   * <p>: propagates the path: when one operand is tainted, the dest inherits its path plus a fresh
   * {@code "propagate"} step. When both operands are tainted, the longer path is used (arbitrary
   * tie-break by operand order) and merged with a "BINOP" step that names both operands.
   *
   * <p><b>A CONTAINER operand is a source too.</b> The operator assembles a value out of its
   * operands, and a container's text is the text of what the container HOLDS. Python's {@code "git
   * clone %s" % (url,)} hands the operator a TUPLE: the taint is on an ELEMENT of the tuple and the
   * tuple itself is clean, so the operand's own label said nothing and the taint stopped at the
   * operator -- and a command built out of a formatted value looked clean.
   */
  private void propagateBINOP(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dv)) {
      return;
    }
    // The destination holds a NEW value: it leaves whatever group it was in, and
    // the operands join it below. A concatenation is the shape that matters most
    // here -- the sink's argument is usually the temporary a concatenation
    // produces, and the guard is on the value that went into it.
    valueAliases.kill(dv.name(), currentInstructionIndex);
    String l1Label =
        (ins.lhs1 instanceof TacOperand.TacVar lv && taintedVars.containsKey(lv))
            ? labelOf(lv)
            : null;
    String l2Label =
        (ins.lhs2 instanceof TacOperand.TacVar rv && taintedVars.containsKey(rv))
            ? labelOf(rv)
            : null;
    // The destination is derived FROM the tainted operand, so the guards of that
    // operand's value constrain it. This is the shape that lets a path condition
    // reach a sink whose argument is the temporary a concatenation produced.
    if (l1Label != null && ins.lhs1 instanceof TacOperand.TacVar lv) {
      valueAliases.alias(dv.name(), lv.name(), currentInstructionIndex);
    }
    if (l2Label != null && ins.lhs2 instanceof TacOperand.TacVar rv) {
      valueAliases.alias(dv.name(), rv.name(), currentInstructionIndex);
    }
    List<FlowStep> l1Path = (ins.lhs1 instanceof TacOperand.TacVar lv) ? taintPaths.get(lv) : null;
    List<FlowStep> l2Path = (ins.lhs2 instanceof TacOperand.TacVar rv) ? taintPaths.get(rv) : null;
    int l1Handle =
        ins.lhs1 instanceof TacOperand.TacVar lv ? v2TraceHandle.getOrDefault(lv, -1) : -1;
    int l2Handle =
        ins.lhs2 instanceof TacOperand.TacVar rv ? v2TraceHandle.getOrDefault(rv, -1) : -1;
    // A CONTAINER operand: the value is assembled from what the container HOLDS.
    //
    // Python's "git clone %s" % (url,) hands the operator a TUPLE, so the taint is
    // on an ELEMENT of the tuple and the tuple itself is clean: the operand's own
    // label said nothing, the taint stopped at the operator, and a command built
    // out of a formatted value looked clean.
    //
    // The question is asked with the same reader the iterator path asks -- "what
    // does this container hand out?" -- so the two paths cannot answer it
    // differently for the same container.
    //
    // Only an ADDITION assembles a value out of its parts. A comparison produces
    // a BOOLEAN, and a boolean that carries a container's taint is a claim the
    // program does not make.
    if (ins.binop == BinaryOperator.ADD) {
      if (l1Label == null && ins.lhs1 instanceof TacOperand.TacVar container) {
        ArrayTaintTracker.TaintedEntry carried = elementTaintOf(container, fn, ctx);
        if (carried != null) {
          l1Label = carried.label();
          l1Path = carried.path();
          l1Handle = carried.v2Handle();
        }
      }
      if (l2Label == null && ins.lhs2 instanceof TacOperand.TacVar container) {
        ArrayTaintTracker.TaintedEntry carried = elementTaintOf(container, fn, ctx);
        if (carried != null) {
          l2Label = carried.label();
          l2Path = carried.path();
          l2Handle = carried.v2Handle();
        }
      }
    }
    if (l1Label != null && l2Label != null) {
      // Two tainted parts in one value: the value carries both, so it admits the characters of
      // either. A part with no bound makes the whole thing unbounded.
      String joinedLabel = joinTaintLabels(l1Label, l2Label);
      taintedVars.put(
          dv,
          factFor(
              dv,
              joinedLabel,
              TaintDomain.join(domainOf(ins.lhs1), domainOf(ins.lhs2)),
              ins,
              CharsetRestriction.merge(restrictionOf(ins.lhs1), restrictionOf(ins.lhs2))));
      // The combined label is provable by whichever side is nearer, so it takes the shallower
      // of the two depths.
      recordLabelDepth(joinedLabel, Math.min(depthOfLabel(l1Label), depthOfLabel(l2Label)));
      List<FlowStep> newPath = new ArrayList<>();
      (l1Path != null ? l1Path : List.<FlowStep>of()).forEach(newPath::add);
      newPath.add(
          new FlowStep("propagate", "", ins.line, ins.column, "", "BINOP lhs+rhs -> " + dv.name()));
      taintPaths.put(dv, java.util.Collections.unmodifiableList(newPath));
      // dual-write v2 PROPAGATE node with
      // op=BINOP_ADD. Two parents (lhs, rhs)
      // — an ALIAS role in v2. We synthesise
      // the multi-parent DAG node via the
      // addAlias helper (which still uses
      // addNode internally and gets
      // the ALIAS role for free).
      int lh = l1Handle;
      int rh = l2Handle;
      if (lh >= 0 && rh >= 0) {
        int handle =
            v2Builder.addAlias(
                TraceNode.Op.BINOP_ADD,
                List.of(
                    new OperandRef.Var(((TacOperand.TacVar) ins.lhs1).name(), 0),
                    new OperandRef.Var(((TacOperand.TacVar) ins.lhs2).name(), 0),
                    new OperandRef.Var(dv.name(), 0)),
                List.of(lh, rh),
                "BINOP lhs+rhs -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                "");
        v2TraceHandle.put(dv, handle);
      }
    } else if (l1Label != null) {
      taintedVars.put(dv, factFor(dv, l1Label, domainOf(ins.lhs1), ins, restrictionOf(ins.lhs1)));
      List<FlowStep> newPath = new ArrayList<>();
      if (l1Path != null) newPath.addAll(l1Path);
      newPath.add(
          new FlowStep("propagate", "", ins.line, ins.column, "", "BINOP lhs -> " + dv.name()));
      taintPaths.put(dv, java.util.Collections.unmodifiableList(newPath));
      // single-parent BINOP_ADD.
      int lh = l1Handle;
      if (lh >= 0) {
        int handle =
            v2Builder.addPropagate(
                TraceNode.Op.BINOP_ADD,
                List.of(
                    new OperandRef.Var(((TacOperand.TacVar) ins.lhs1).name(), 0),
                    new OperandRef.Var(dv.name(), 0)),
                lh,
                "BINOP lhs -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                "");
        v2TraceHandle.put(dv, handle);
      }
    } else if (l2Label != null) {
      taintedVars.put(dv, factFor(dv, l2Label, domainOf(ins.lhs2), ins, restrictionOf(ins.lhs2)));
      List<FlowStep> newPath = new ArrayList<>();
      if (l2Path != null) newPath.addAll(l2Path);
      newPath.add(
          new FlowStep("propagate", "", ins.line, ins.column, "", "BINOP rhs -> " + dv.name()));
      taintPaths.put(dv, java.util.Collections.unmodifiableList(newPath));
      // single-parent BINOP_ADD (rhs).
      int rh = l2Handle;
      if (rh >= 0) {
        int handle =
            v2Builder.addPropagate(
                TraceNode.Op.BINOP_ADD,
                List.of(
                    new OperandRef.Var(((TacOperand.TacVar) ins.lhs2).name(), 0),
                    new OperandRef.Var(dv.name(), 0)),
                rh,
                "BINOP rhs -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                "");
        v2TraceHandle.put(dv, handle);
      }
    } else {
      taintedVars.remove(dv);
      taintPaths.remove(dv);
      // if both labels are null, the
      // dest loses its v2 handle too.
      v2TraceHandle.remove(dv);
    }
  }

  /**
   * CALL handling: if the callee matches a sink family this rule watches, look at the configured
   * arg index; if the arg is tainted, fire a finding. Then look at the callee's summary for a
   * {@link Operation.TaintPropagate} and propagate to the caller-side operands.
   */
  private void checkSinkAtCall(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null) return;
    // The front end names a receiver it could not type with a placeholder, and a catalogue
    // written against real owners cannot match that. The program itself says what the receiver
    // is, so the engine fills the placeholder in before it asks the catalogue.
    String effectiveSig = receiverTypes.refine(calleeSig, ins.args);
    // A callee may match multiple
    // sink families (e.g. Logger#info
    // matches both sensitive.exfil.sinks
    // and pii.exfil.sinks). Iterate all
    // matches; emit a finding for each
    // family the current rule watches.
    List<SinkFamily> families =
        ctx.config().sinkFamilies().lookupAll(effectiveSig, fn.sourceLanguage());
    if (families.isEmpty()) return;
    for (SinkFamily family : families) {
      if (!rule.matchesSinkFamily(family.name())) continue;
      checkSinkForFamily(ins, fn, ctx, family, effectiveSig);
    }
  }

  /**
   * The calls that copy their SOURCE into a container they are given.
   *
   * <p><b>Why a copy is a store.</b> {@code Object.assign(target, source)} puts the source's
   * contents INTO the target, so a value that crosses into a trusted store crosses it there and not
   * only where a program writes a property. The write is not an assignment instruction, so the
   * store machinery never sees it -- and the trust boundary is crossed either way.
   *
   * <p>The names are the engine's own callee keys, without the arity.
   */
  private static final Set<String> COPY_INTO_TARGET_CALLS =
      Set.of("ObjectConstructor.assign", "Object.assign");

  /**
   * A copy into a container is a store into that container.
   *
   * <p>The call says which container is written into (its first argument) and what is written (its
   * second), and the container's PATH is what says whether the store is a TRUSTED one. So the copy
   * is presented to the store machinery as the store it is: a synthetic write of the source into
   * the target, which then goes through the same path-based catalogue as every other write.
   *
   * <p><b>Why the copy is presented member by member.</b> {@code Object.assign(target, source)}
   * puts the CONTENTS of the source into the target, so what crosses into the target is what was
   * written into the source -- not the source variable itself, which in these languages is an
   * object the program built and whose own taint says nothing about its members. Presenting the
   * members one by one is also what keeps the BOUND a member carries: the bound belongs to the
   * value, and the value is what is written into the trusted store.
   *
   * <p>The property the copy writes is not modelled, and does not have to be: the catalogue asks
   * which CONTAINERS are trusted stores, not which properties of them.
   *
   * @param ins the copy call
   * @param fn the enclosing function
   * @param ctx the analysis context
   */
  private void checkCopyStoreSink(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (fn == null || ctx == null) return;
    if (ins.calleeSig == null) return;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    if (parts == null) return;
    // The qualified name is the signature without its arity; a signature that carries no
    // arity -- or whose arity stands at the very front -- is taken as it is spelled.
    String qualified =
        parts.hasArity() && !parts.qualified().isEmpty() ? parts.qualified() : ins.calleeSig;
    if (!COPY_INTO_TARGET_CALLS.contains(qualified)) return;
    // The target is the first user argument and the source the second: the TAC keeps a slot at
    // args[0] for the receiver, which is the Object constructor itself.
    if (ins.args == null || ins.args.size() < 3) return;
    if (!(ins.args.get(1) instanceof TacOperand.TacVar target)) return;
    if (!(ins.args.get(2) instanceof TacOperand.TacVar source)) return;
    boolean copied = false;
    for (ContainerMemberTracker.Member member : containerMembers.membersOf(source)) {
      TacOperand.TacVar value = member.value();
      if (!taintedVars.containsKey(value)) continue;
      copied = true;
      checkStoreSink(storeInto(ins, target, value, member.key()), fn, ctx);
    }
    if (copied) return;
    // The source itself is the tainted value: the whole container is attacker-controlled, and
    // there are no members to read the taint from.
    if (!taintedVars.containsKey(source)) return;
    checkStoreSink(storeInto(ins, target, source, "value"), fn, ctx);
  }

  /**
   * The write a copy is presented as.
   *
   * @param at the copy call, which is where the crossing happens
   * @param container the container written into
   * @param value the value written
   * @param key the key the value is written under
   * @return the write
   */
  private static TacInstruction storeInto(
      TacInstruction at, TacOperand.TacVar container, TacOperand.TacVar value, String key) {
    return TacInstruction.builder(TacInstruction.Kind.ARRAYSTORE)
        .dest(value)
        .lhs1(container)
        .lhs2(
            new TacOperand.Const(
                TacOperand.Const.Kind.STRING, key, TacType.ofClass("java.lang.String")))
        .line(at.line)
        .column(at.column)
        .build();
  }

  /**
   * The suffix a store's synthetic callee signature ends with.
   *
   * <p>A write is not a call, but the catalogue matches sinks by the symbol they name. So a store
   * is presented to the catalogue as a call on the container it writes into, with this suffix --
   * the name a keyed assignment has in every language the engine reads. Nothing calls it, so the
   * only way a signature with this suffix comes to exist is a store.
   */
  private static final String STORE_CALLEE_SUFFIX = ".__setitem__";

  /**
   * A store into a TRUSTED store is a sink.
   *
   * <p>A call is recognised by the symbol it calls, and a write is not a call: {@code
   * request.session["data"] = value} is a store, and the only thing that says "this is the session"
   * is the path of the container the value goes into. So the store is presented to the catalogue as
   * a call on that container, and the catalogue decides which containers are trusted stores.
   *
   * <p>The tainted value is the one being STORED -- that is what crosses the boundary -- so the
   * synthetic call carries it as its first argument.
   *
   * @param ins the store instruction
   * @param fn the enclosing function
   * @param ctx the analysis context
   */
  private void checkStoreSink(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (fn == null || ctx == null) return;
    if (!(ins.dest instanceof TacOperand.TacVar stored)) return;
    if (!taintedVars.containsKey(stored)) return;
    // The container: the receiver of a field write, the base of a keyed write.
    if (!(ins.lhs1 instanceof TacOperand.TacVar container)) return;
    String path = storePaths.pathOf(container);
    if (path == null || path.isEmpty()) return;
    String calleeSig = path + STORE_CALLEE_SUFFIX;
    List<SinkFamily> families =
        ctx.config().sinkFamilies().lookupAll(calleeSig, fn.sourceLanguage());
    if (families.isEmpty()) return;
    // The synthetic call: the container is the receiver, the stored value is the first argument.
    TacInstruction synthetic =
        TacInstruction.builder(TacInstruction.Kind.CALL)
            .calleeSig(calleeSig)
            .args(
                List.of(
                    new TacOperand.Const(
                        TacOperand.Const.Kind.STRING, path, TacType.ofClass("java.lang.String")),
                    stored))
            .line(ins.line)
            .column(ins.column)
            .build();
    for (SinkFamily family : families) {
      if (!rule.matchesSinkFamily(family.name())) continue;
      // A store is a local write, not a parameter that flows to a sink, so it is NOT recorded as
      // a sink observation: the finding is reported here, at the write itself, and recording it
      // would make the caller report the same crossing a second time.
      checkSinkForFamily(synthetic, fn, ctx, family, calleeSig, false);
    }
  }

  /**
   * Known taint-passthrough string methods. The callee-summary path misses these because the JDK
   * methods have no plumb-side summary. Without this, the classic Juliet CWE-89 pattern
   *
   * <pre>
   *     String[] names = data.split("-");
   *     String sql = "..." + names[i] + "...";
   *     stmt.addBatch(sql);
   * </pre>
   *
   * silently drops the taint at the .split call site. Every entry below is a pure passthrough: it
   * returns a String derived from its argument; no new trust boundary.
   */
  /**
   * Whether a CALL's first argument is a TYPE constant rather than a receiver.
   *
   * <p>The TAC's CALL convention prepends the receiver to the argument list. For an instance call
   * that is the object; for a STATIC call there is no receiver, and the translator emits a string
   * constant naming the type instead (so the callee signature can be fully qualified).
   *
   * <p>The recognition is exact rather than heuristic: the receiver is a string CONSTANT whose text
   * is a dotted type name. A tainted value is never a constant, so a constant receiver can only be
   * the type placeholder.
   *
   * @param ins the CALL instruction
   * @return true when args[0] is the type placeholder, so the first real argument is at args[1]
   */
  private static boolean isStaticCallee(TacInstruction ins) {
    if (ins == null || ins.args == null || ins.args.isEmpty()) return false;
    if (!(ins.args.get(0) instanceof TacOperand.Const c)) return false;
    if (c.kind() != TacOperand.Const.Kind.STRING) return false;
    Object raw = c.value();
    if (!(raw instanceof String)) return false;
    String text = (String) raw;
    if (text.isEmpty()) return false;
    // A type name: a dotted name whose last segment starts with an uppercase letter.
    // `java.lang.String` qualifies; `safe` does not.
    int dot = text.lastIndexOf('.');
    String last = dot < 0 ? text : text.substring(dot + 1);
    if (last.isEmpty() || !Character.isUpperCase(last.charAt(0))) return false;
    return true;
  }

  /**
   * The argument indices a string-passthrough call may take its taint from.
   *
   * <p>The TAC's CALL convention prepends the receiver to the argument list. For an instance call
   * that is the object (args[0]); for a STATIC call there is no receiver, and the translator
   * prepends a constant naming the TYPE instead -- so the first real argument is at args[1].
   *
   * <p>Both the local propagation and the summary recording used to look only at args[0]. For a
   * static callee that inspected the TYPE CONSTANT, found it clean, and dropped the taint at the
   * call: `String.valueOf(tainted)`, `String.format("%s", tainted)` and `String.join(",", tainted)`
   * all lost the taint, and the analysis reported a clean program for code that flows user input
   * into a command.
   *
   * <p>The indices are computed ONCE here so the two callers cannot drift apart -- which is exactly
   * how the summary path came to miss what the local path caught.
   *
   * @param ins the CALL instruction
   * @return the argument indices to inspect, in order
   */
  private static java.util.List<Integer> passthroughArgIndices(TacInstruction ins) {
    java.util.List<Integer> out = new java.util.ArrayList<>();
    if (ins == null || ins.args == null) return out;
    int first = isStaticCallee(ins) ? 1 : 0;
    for (int i = first; i < ins.args.size(); i++) {
      out.add(i);
    }
    return out;
  }

  /**
   * A numeric parser's result carries the NUMERIC kind of its argument's taint.
   *
   * <p><b>Why this is a rule and not a passthrough.</b> The argument-passthrough table is the place
   * for "this call returns its argument's taint", and the numeric conversions are DELIBERATELY not
   * in it: {@code int(x)} is a number, not x's text, so a rule that asks about strings must not see
   * it. The number is still the client's number, though, and the rules that ask about NUMBERS are
   * exactly the ones that must see it -- that is the CWE-789 (uncontrolled allocation size),
   * CWE-190 (integer overflow) and CWE-191 (integer underflow) shape.
   *
   * <p>So the taint crosses the call in the NUMERIC domain: it reaches the numeric rules and not
   * the string ones. The distinction is the whole point of the domain, and it is why this is not a
   * table entry.
   *
   * <p><b>Why a SANITIZER still wins.</b> A sanitizer is a documented trust boundary: the project's
   * own validator, or a standard-library call that provably returns a clean value. A call that is
   * declared a sanitizer is left alone, whatever it is called.
   *
   * <p><b>Why the argument has to be tainted already.</b> {@code int("42")} parses a constant, and
   * the result is a constant. Only a tainted argument gives the result something to carry.
   *
   * @param ins the CALL instruction
   * @param ctx the analysis context
   */
  private void propagateNumericParseTaint(TacInstruction ins, AnalysisContext ctx) {
    String calleeSig = ins == null ? null : ins.calleeSig;
    if (calleeSig == null) return;
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dv)) return;
    if (!NumericParsers.isNumericParser(calleeSig)) return;
    // A sanitizer is a trust boundary the project declared: leave it alone.
    if (isSanitizer(calleeSig, ctx)) return;
    for (int argIdx : passthroughArgIndices(ins)) {
      if (argIdx < 0 || argIdx >= ins.args.size()) continue;
      TacOperand arg = ins.args.get(argIdx);
      if (!(arg instanceof TacOperand.TacVar av)) continue;
      if (!taintedVars.containsKey(av)) continue;
      String label = labelOf(av);
      if (label == null) continue;
      taintedVars.put(dv, TaintFact.of(label, TaintDomain.NumericTaint.INSTANCE));
      taintPaths.put(dv, taintPaths.get(av));
      return;
    }
  }

  private void propagateStringPassthroughs(TacInstruction ins, AnalysisContext ctx) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null) return;
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dv)) return;
    // Sanitizer methods: Integer.parseInt,
    // Long.parseLong, Boolean.parseBoolean, etc. take
    // a tainted String and return a primitive
    // (int/long/boolean) that is provably NOT tainted
    // (the parse either succeeds with a sanitized value
    // or throws NumberFormatException : either way the
    // result is bounded to the parsed type's domain).
    // Treat these as taint sinks: the dest is CLEAN
    // even if the input was tainted. Missing sanitizers
    // on Integer.parseInt have been observed to fire FP
    // findings.
    if (isSanitizer(calleeSig, ctx)) {
      // skip when the call is itself
      // an input-source. The input-source
      // seeding on line ~556 put `input:parseInt`
      // on the dest; unconditionally removing
      // here would undo the seed and leave
      // numeric-taint sinks (CWE-789 / CWE-190
      // / CWE-191) blind. Mirrors the fix in
      // the early sanitizer short-circuit
      // earlier in the CALL handler.
      if (isInputSourceCall(calleeSig, ctx)) {
        // Skip : keep the seed.
      } else {
        taintedVars.remove(dv);
        taintPaths.remove(dv);
      }
      return;
    }
    // Callee sig format is FQN.method/arity
    // (TacTranslator.methodSig), not the legacy
    // FQN#method JVM signature. Patterns below
    // match the slash-arity form, with the
    // arity kept loose so we cover
    // split/1, split/2, substring/1, substring/2, etc.
    //
    // The catalogue of which library calls carry taint through is NOT here. It
    // lives in the per-language semantics table
    // (LanguageSemanticsRegistry), which the engine reaches through the
    // configuration. That table is the single source of truth for "does this
    // call preserve its argument's taint", and it is per language: Kotlin's
    // stdlib has its own names for the same behaviour, and the table knows
    // both.
    io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics semantics = semanticsFor(ctx);
    io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour behaviour =
        semantics.behaviourOf(calleeSig);
    boolean isSplit =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isSplitLike(calleeSig);
    boolean isSub =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isSubstringLike(calleeSig);
    boolean isTrim =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isTrimLike(calleeSig);
    boolean isCase =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isCaseLike(calleeSig);
    boolean isValueOf =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isValueOfLike(calleeSig);
    // The builder's append. This is the ONLY passthrough the configuration can
    // switch off, because it is the one that produces the most findings: every
    // report built with a builder is a candidate. The switch exists so the
    // difference the builder shape makes is visible, and so a codebase whose
    // builders are not attacker-controlled can trade that precision for a
    // smaller finding set.
    //
    // The other passthroughs are not switchable: they are the shape of a
    // defect (a tainted value rendered into a command), not a stylistic
    // choice.
    boolean isAppend =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && taintCallerStringConcat
            && isAppendLike(calleeSig);
    // 2026-10-08 (audit): the -C debug block that
    // spammed `[R759C-DEBUG] propagateStringPassthroughs ...`
    // to stderr on every concat / StringBuilder call is
    // removed. It shipped in the 9-26 dist and polluted
    // scan output (see audit report C-3 follow-up).
    // (-C was the round that introduced this; the
    // production code path does not need it.)
    // StringTokenizer / Scanner / regex
    // matchers all surface tainted substrings
    // out of a tainted haystack. Juliet CWE89
    // __getQueryString_Servlet_execute parses
    // "id=foo" out of the query string with
    // StringTokenizer.nextToken() : without
    // this passthrough, the call to
    // Statement.execute() never sees the
    // upstream taint.
    boolean isTokenizer =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isTokenizerLike(calleeSig);
    // String formatting and joining.
    //
    // `String.format("%s", tainted)` and `String.join(",", taintedParts)` both
    // return a String derived from their arguments. They were missing from the
    // catalogue, so the taint was dropped at the call: the analysis reported a
    // clean program for code that formats user input into a command.
    //
    // `String.format` takes the format string FIRST, so the tainted argument is
    // not necessarily the first one -- the argument selection below looks at
    // every value argument for a tainted one.
    boolean isFormatter =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isFormatterLike(calleeSig);
    // Throwable message passthrough.
    // Juliet CWE209 / CWE81 (XSS in Error Message)
    // and many try-with-resources / catch chains
    // do `catch (Exception e) { ... e.getMessage() ... }`
    // or `e.toString()`. The catch param `e` is
    // tainted ( path-insensitive MOVE
    // preserves the `param:` / `input:` label
    // across joins, and the CATCH_HANDLER
    // wires the thrown taint to the catch
    // param), but `e.getMessage()` returns a
    // fresh String : without this passthrough
    // the call to logger / response.getWriter()
    // never sees the upstream taint.
    // Both `java.lang.Throwable.*` and the
    // subclass forms (`java.lang.Exception.*`,
    // `java.lang.RuntimeException.*`) are
    // included because the IR builder resolves
    // `e.getMessage()` to whichever static type
    // it can prove (Throwable if it lost track).
    //
    // The recognition is by METHOD NAME, not by an exhaustive list of owner
    // types. The owner in the callee signature is the STATIC type the IR
    // could prove, and that type is often a concrete subclass the list did
    // not anticipate (`IOException`, `SQLException`, `IllegalArgumentException`,
    // a user-defined exception). Listing owners meant every unlisted subclass
    // silently lost the taint: `catch (IOException e) { exec(e.getMessage()); }`
    // reported a clean program because the catalogue knew
    // `java.lang.Throwable.getMessage/` but not `IOException.getMessage/`.
    //
    // Matching the name is sound here: `getMessage`, `getLocalizedMessage`,
    // `toString` and `getCause` return a value derived from the receiver for
    // every Throwable and every subclass of it, and the receiver is what
    // carries the taint.
    boolean isThrowableMsg = isThrowableMessageMethod(calleeSig);
    // String.toCharArray / String.getBytes /
    // SecretKey.getEncoded / PasswordAuthentication.getPassword /
    // Object.clone. The classic Juliet CWE-319 pattern
    //     password = readerBuffered.readLine();
    //     new PasswordAuthentication("user", password.toCharArray());
    // silently drops the taint at the .toCharArray()
    // call site: the dest of the CALL is a fresh
    // TacVar (not the password itself), so without
    // propagation, args[1] of the ctor is CLEAN and
    // the db.credential.sinks rule never fires.
    boolean isCharBytePassthrough =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isCharByteLike(calleeSig);
    // The input, reshaped.
    boolean isDerived =
        behaviour
                == io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour
                    .PRESERVES
            && isDerivedLike(calleeSig);
    if (!(isSplit
        || isSub
        || isTrim
        || isCase
        || isValueOf
        || isAppend
        || isTokenizer
        || isFormatter
        || isThrowableMsg
        || isCharBytePassthrough
        || isDerived)) {
      return;
    }
    // Pick the tainted source operand.
    // The TAC CALL builder
    // (ExpressionTranslator.emitCall at
    // plumb-tac) prepends the receiver to
    // the args list, so for instance methods
    // the source object is args[0], NOT
    // ins.lhs1 (which is always null on
    // CALLs). Reading ins.lhs1 would
    // always return null here, so the
    // passthrough would never fire.
    // For static methods args[0] is the
    // first user-visible arg.
    // For append/concat, both args[0]
    // (receiver) and args[1] (appended
    // value) may carry taint.
    java.util.List<TacOperand> sources = new java.util.ArrayList<>();
    if (isAppend || calleeSig.startsWith("java.lang.String.concat/")) {
      // Append: receiver (this StringBuilder)
      // the appended value both can be
      // tainted.
      if (!ins.args.isEmpty()
          && ins.args.get(0) instanceof TacOperand.TacVar t0
          && taintedVars.containsKey(t0)) {
        sources.add(t0);
      }
      if (ins.args.size() > 1
          && ins.args.get(1) instanceof TacOperand.TacVar t1
          && taintedVars.containsKey(t1)) {
        sources.add(t1);
      }
    } else {
      // All other passthroughs: args[0] is either the receiver (instance
      // method) or the first argument (static method) : both are the source.
      //
      // For a STATIC callee the translator prepends a constant naming the
      // TYPE rather than a receiver object, so the first real argument is at
      // args[1]. Looking only at args[0] meant every static passthrough --
      // String.valueOf, String.format, Integer.toString -- inspected the TYPE
      // CONSTANT, found it clean, and dropped the taint at the call.
      for (int argIdx : passthroughArgIndices(ins)) {
        if (ins.args.get(argIdx) instanceof TacOperand.TacVar pv && taintedVars.containsKey(pv)) {
          sources.add(pv);
        }
      }
    }
    if (sources.isEmpty()) return;
    // Compose a single label + path.
    String composedLabel = null;
    java.util.List<FlowStep> path = new java.util.ArrayList<>();
    for (TacOperand s : sources) {
      // The same join as everywhere else, so the composed label cannot outgrow the bound.
      composedLabel =
          joinTaintLabels(composedLabel, String.valueOf(labelOf((TacOperand.TacVar) s)));
      java.util.List<FlowStep> p = taintPaths.get((TacOperand.TacVar) s);
      if (p != null) path.addAll(p);
    }
    path.add(
        new FlowStep(
            "propagate",
            "",
            ins.line,
            ins.column,
            calleeSig,
            calleeSig + " passthrough -> " + dv.name()));
    // A string RENDERING carries the bound about the text: the text of the value is what the
    // guard bounded, and the text is what the rendering produces.
    CharsetRestriction rendered = null;
    if (isStringRendering(ins)) {
      for (TacOperand s : sources) {
        CharsetRestriction one = restrictionOf(s);
        if (one == null) {
          rendered = null;
          break;
        }
        rendered = rendered == null ? one : CharsetRestriction.merge(rendered, one);
      }
    }
    // The KIND of what arrives is the KIND of what came in. A rendering of a number is the
    // number's text, and a number's text is not the client's text -- so the kind travels with
    // the value, joined the way the label is joined: two sources of different kinds make a
    // value of no particular kind, which flows into every rule.
    TaintDomain sourceDomain = null;
    for (TacOperand s : sources) {
      TaintFact sourceFact = taintedVars.get((TacOperand.TacVar) s);
      if (sourceFact == null) continue;
      sourceDomain = TaintDomain.join(sourceDomain, sourceFact.domain());
    }
    taintedVars.put(dv, factFor(dv, composedLabel, sourceDomain, ins).withRestriction(rendered));
    taintPaths.put(dv, java.util.Collections.unmodifiableList(path));
    // dual-write v2 SUMMARY_FOLD node
    // (op=SUMMARY_PASS_THROUGH) for the
    // single-source passthrough case. For
    // multi-source (append / concat) the v2
    // emit becomes an ALIAS node with the
    // two source handles as parents — this
    // gives a richer DAG than the v1 flat
    // path list. We use CALL_INSTANCE for
    // the op since these are all instance
    // method calls (e.g. `s.toLowerCase()`,
    // `sb.append(x)`).
    java.util.List<Integer> parentHandles = new java.util.ArrayList<>();
    for (TacOperand s : sources) {
      int h = v2TraceHandle.getOrDefault((TacOperand.TacVar) s, -1);
      if (h >= 0) parentHandles.add(h);
    }
    if (!parentHandles.isEmpty()) {
      java.util.List<OperandRef> operands = new java.util.ArrayList<>();
      operands.add(new OperandRef.CallRef(calleeSig));
      for (TacOperand s : sources) {
        operands.add(new OperandRef.Var(((TacOperand.TacVar) s).name(), 0));
      }
      operands.add(new OperandRef.Var(dv.name(), 0));
      int handle;
      if (parentHandles.size() == 1) {
        handle =
            v2Builder.addPropagate(
                TraceNode.Op.SUMMARY_PASS_THROUGH,
                operands,
                parentHandles.get(0),
                calleeSig + " passthrough -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                calleeSig);
      } else {
        // multi-source passthrough (append
        // with two tainted args) becomes an
        // ALIAS role node with multiple
        // parents — closer to the real DAG
        // shape than v1's flat path.
        handle =
            v2Builder.addAlias(
                TraceNode.Op.SUMMARY_PASS_THROUGH,
                operands,
                parentHandles,
                calleeSig + " passthrough -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                calleeSig);
      }
      v2TraceHandle.put(dv, handle);
    }
  }

  /**
   * Propagate taint through an <em>accumulator</em>: an object whose state collects values, and
   * whose later reads hand that collected state back out.
   *
   * <p>The classic shape is {@code StringBuilder}:
   *
   * <pre>
   *   StringBuilder sb = new StringBuilder();
   *   sb.append(userInput);
   *   Runtime.getRuntime().exec(sb.toString());
   * </pre>
   *
   * <p>The taint travels through the <em>state</em> of {@code sb}, not along an expression edge.
   * {@code append} returns the builder itself, so the call result carries the taint, but the
   * builder object stays clean -- and the later {@code toString()} reads a clean receiver and
   * produces a clean result. A taint model that only follows "argument flows into result" therefore
   * reports this program as clean.
   *
   * <p>Two directions are handled here:
   *
   * <ul>
   *   <li>a <b>mutator</b> (e.g. {@code append}, {@code add}, {@code put}, {@code write}) taints
   *       its <em>receiver</em> when one of its arguments is tainted -- the value has entered the
   *       receiver's state;
   *   <li>an <b>accumulator read</b> (e.g. {@code toString}) propagates the receiver's taint to the
   *       call result -- the result is derived from what the receiver holds.
   * </ul>
   *
   * <p>Both directions only ever ADD taint. A mutator never clears the receiver's taint, and a read
   * never removes it, so a clean write cannot launder a tainted object and a tainted object cannot
   * be laundered clean by reading it.
   */
  private void propagateAccumulatorTaint(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null || calleeSig.isEmpty()) return;
    if (ins.args == null || ins.args.isEmpty()) return;

    // ---- direction 1: the receiver accumulates the taint of an argument ----
    //
    // The configuration can switch off the STRING BUILDER's accumulation, and
    // only that. The other accumulators -- a list, a map, a writer -- are
    // switched on by the same rule but are not what the switch is about: the
    // builder is the one whose shape produces the bulk of the findings, and
    // the switch exists so the difference it makes is visible.
    boolean builderAccumulation =
        taintCallerStringConcat || !AccumulatorCatalog.isStringBuilderAppend(calleeSig);
    if (builderAccumulation && AccumulatorCatalog.isMutator(calleeSig)) {
      TacOperand receiver = ins.args.get(0);
      if (receiver instanceof TacOperand.TacVar recv) {
        for (int argIdx : AccumulatorCatalog.mutatorArgIndices(ins)) {
          if (argIdx >= ins.args.size()) break;
          if (!(ins.args.get(argIdx) instanceof TacOperand.TacVar arg)) continue;
          // The receiver accumulates what the argument CARRIES. That is the
          // argument's own taint, and -- when the argument is a container --
          // the taint of what the container holds.
          //
          // The second half is not a detail: `list.AddRange(new[] { userInput
          // })` passes an array whose ELEMENT is tainted while the array
          // reference itself never was, so a rule that only asks "is the
          // argument dirty?" sees a clean array and the taint stops there.
          // The receiver receives the argument's CONTENTS, so the contents'
          // taint is what it accumulates.
          //
          // The question is asked with the same function the iterator path
          // asks it with -- "what does this container hand out?" -- so the two
          // paths cannot answer it differently for the same container.
          ArrayTaintTracker.TaintedEntry carried = elementTaintOf(arg, fn, ctx);
          if (carried == null) continue;
          String label = carried.label();
          // WHICH VALUE went in. The container's state keeps a taint LABEL, and a
          // label says nothing about the value -- so a reader of the container
          // could not tell that the value it reads back is the value a guard
          // talks about. The name is what carries that.
          java.util.Set<String> origins =
              accumulatorValueOrigins.computeIfAbsent(
                  recv.name(), k -> new java.util.LinkedHashSet<>());
          java.util.Set<String> argOrigins = accumulatorValueOrigins.get(arg.name());
          if (argOrigins != null && !argOrigins.isEmpty()) {
            // The argument is itself an accumulator: what flows in is one of the
            // values THAT one holds.
            origins.addAll(argOrigins);
          } else {
            origins.add(arg.name());
          }
          // The receiver accumulates. It may already be tainted (from an
          // earlier append); in that case the existing label stays and the
          // new source is recorded as an additional path step, so the
          // reported origin keeps both contributions.
          String existing = labelOf(recv);
          if (existing == null) {
            taintedVars.put(recv, factFor(recv, label));
            List<FlowStep> path = new ArrayList<>();
            List<FlowStep> srcPath = carried.path();
            if (srcPath != null) path.addAll(srcPath);
            path.add(
                new FlowStep(
                    "propagate",
                    "",
                    ins.line,
                    ins.column,
                    calleeSig,
                    calleeSig + " accumulates into " + recv.name()));
            taintPaths.put(recv, java.util.Collections.unmodifiableList(path));
          } else if (!existing.equals(label)) {
            String joinedLabel = joinTaintLabels(existing, label);
            taintedVars.put(recv, factFor(recv, joinedLabel));
            recordLabelDepth(joinedLabel, Math.min(depthOfLabel(existing), depthOfLabel(label)));
          }
          break;
        }
      }
    }

    // ---- direction 2: the result carries the receiver's accumulated taint ----
    //
    // The builder's read is switched off with the builder's accumulation: a
    // builder that does not accumulate has nothing to read back out, so
    // honouring only one half would leave the taint on the result while
    // taking it off the receiver.
    if (AccumulatorCatalog.isAccumulatorRead(calleeSig)) {
      if (!builderAccumulation && AccumulatorCatalog.isStringBuilderAppend(calleeSig)) {
        return;
      }
      if (!(ins.dest instanceof TacOperand.TacVar dv)) return;
      if (taintedVars.containsKey(dv)) return;
      TacOperand receiver = ins.args.get(0);
      if (!(receiver instanceof TacOperand.TacVar recv)) return;
      String label = labelOf(recv);
      if (label == null) return;
      taintedVars.put(dv, factFor(dv, label));
      // The value read back is one of the values that went in -- the container
      // holds them, and the read hands one of them out. Each of them is a
      // may-alias for the result, so the result joins all of them.
      java.util.Set<String> origins = accumulatorValueOrigins.get(recv.name());
      if (origins != null) {
        for (String origin : origins) {
          valueAliases.alias(dv.name(), origin, currentInstructionIndex);
        }
      }
      List<FlowStep> path = new ArrayList<>();
      List<FlowStep> recvPath = taintPaths.get(recv);
      if (recvPath != null) path.addAll(recvPath);
      path.add(
          new FlowStep(
              "propagate",
              "",
              ins.line,
              ins.column,
              calleeSig,
              calleeSig + " reads accumulated state of " + recv.name() + " -> " + dv.name()));
      taintPaths.put(dv, java.util.Collections.unmodifiableList(path));
      int recvHandle = v2TraceHandle.getOrDefault(recv, -1);
      if (recvHandle >= 0) {
        int handle =
            v2Builder.addPropagate(
                TraceNode.Op.SUMMARY_PASS_THROUGH,
                List.of(
                    new OperandRef.CallRef(calleeSig),
                    new OperandRef.Var(recv.name(), 0),
                    new OperandRef.Var(dv.name(), 0)),
                recvHandle,
                calleeSig + " accumulated-state read -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                calleeSig);
        v2TraceHandle.put(dv, handle);
      }
    }
  }

  /**
   * Propagate taint through an ITERATOR: the object that hands out a container's elements one at a
   * time.
   *
   * <p>The enhanced-for loop is lowered to
   *
   * <pre>
   *   it = arr.iterator();
   *   while (it.hasNext()) { s = it.next(); ... }
   * </pre>
   *
   * and the taint of a tainted array element has to cross that indirection. Two directions are
   * modelled:
   *
   * <ul>
   *   <li>{@code iterator()} over an array whose elements are tainted produces an iterator that
   *       yields tainted values;
   *   <li>{@code next()} on such an iterator produces a tainted result.
   * </ul>
   *
   * <p>Both are conservative in the same direction: an iterator over an array with ANY tainted
   * element yields tainted values, because the analysis cannot know which element the iterator
   * reaches first.
   *
   * <p><b>Why the protocol's names are language-specific.</b> The names are the ones the language
   * itself uses: {@code iterator} / {@code next} for Java, C# and Go, {@code __iter__} / {@code
   * __next__} for Python, the computed property name {@code Symbol.iterator} for TypeScript and
   * ArkTS, and {@code GetEnumerator} for C#. The engine recognises all of them, because the
   * alternative -- asking the front end to spell a language's protocol in another language's words
   * -- would put a name in the TAC that no program in that language contains, and a rule that names
   * a real method would never match it.
   *
   * <p><b>Why the element does not need a rule per language.</b> The engine taints what the
   * protocol's ADVANCE call returns, and every language's side car takes the element out of that in
   * a way the engine already understands. Java, Python and Go make the advance call's result the
   * element itself. TypeScript and ArkTS make it the iterator RESULT -- an object whose {@code
   * value} member holds the element -- and the member read hands the receiver's taint to the
   * member, so the element is tainted the same way. So the engine has one rule, and the front ends
   * differ in how they spell it.
   */
  private void propagateIteratorTaint(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null || calleeSig.isEmpty()) return;
    if (ins.args == null || ins.args.isEmpty()) return;
    if (!(ins.dest instanceof TacOperand.TacVar dv)) return;

    // `iterator()` over the array: the new iterator yields the array's element taint.
    if (isIteratorFactory(calleeSig)) {
      if (!(ins.args.get(0) instanceof TacOperand.TacVar source)) return;
      ArrayTaintTracker.TaintedEntry entry = elementTaintOf(source, fn, ctx);
      if (entry == null) return;
      iteratorTaint.put(dv, entry);
      return;
    }

    // `next()` on such an iterator, or the call that takes the element out of it:
    // the result carries the iterator's element taint. Both look the receiver
    // up in the iterator map, so a call that is not on a known iterator -- a
    // `Current` on something else, a `next` on an unrelated object -- is not
    // read as one.
    if (isIteratorNext(calleeSig) || isIteratorCurrent(calleeSig)) {
      if (!(ins.args.get(0) instanceof TacOperand.TacVar recv)) return;
      ArrayTaintTracker.TaintedEntry entry = iteratorTaint.get(recv);
      if (entry == null) return;
      taintedVars.put(dv, factFor(dv, entry.label()));
      List<FlowStep> path = new ArrayList<>();
      if (entry.path() != null) path.addAll(entry.path());
      path.add(
          new FlowStep(
              "propagate",
              "",
              ins.line,
              ins.column,
              calleeSig,
              calleeSig + " yields tainted element -> " + dv.name()));
      taintPaths.put(dv, java.util.Collections.unmodifiableList(path));
      int parentHandle = entry.v2Handle();
      if (parentHandle >= 0) {
        int handle =
            v2Builder.addPropagate(
                TraceNode.Op.SUMMARY_PASS_THROUGH,
                List.of(
                    new OperandRef.CallRef(calleeSig),
                    new OperandRef.Var(recv.name(), 0),
                    new OperandRef.Var(dv.name(), 0)),
                parentHandle,
                calleeSig + " yields tainted element -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                calleeSig);
        v2TraceHandle.put(dv, handle);
      }
    }
  }

  /**
   * Is this call the creation of an iterator over a collection?
   *
   * <p>Recognised by the method name, and the names are the ones the LANGUAGE uses, because IR-P
   * requires a protocol's callee name to be a real method name:
   *
   * <ul>
   *   <li>{@code iterator} for Java, C# and Go;
   *   <li>{@code __iter__} for Python, whose iteration protocol is those two methods by name;
   *   <li>{@code GetEnumerator} for C#, whose enumerator is made by that method;
   *   <li>{@code getIterator} for PHP, whose {@code IteratorAggregate} is made by that method;
   *   <li>the computed property name {@code Symbol.iterator} for TypeScript and ArkTS, which spell
   *       the protocol that way.
   * </ul>
   *
   * <p><b>Why the PHP spelling is here and not only in the front end.</b> IR-P requires a
   * protocol's callee name to be a real method name, so the side car emits the name PHP itself
   * uses: {@code \IteratorAggregate::getIterator/0}. The engine reads the method name out of the
   * key -- see {@link #methodNameOf} -- so the name that reaches this list is {@code getIterator},
   * and a list that knew only {@code iterator} would never match it.
   *
   * <p>The owner is not checked: the enhanced-for loop is the shape that matters, and the IR may or
   * may not have resolved the collection's declaring type.
   */
  protected static boolean isIteratorFactory(String calleeSig) {
    String name = methodNameOf(calleeSig);
    if (name.equals("iterator")
        || name.equals("__iter__")
        || name.equals("GetEnumerator")
        || name.equals("getIterator")) {
      return true;
    }
    // A COMPUTED property name. The side car writes the protocol the way the language spells
    // it, and TypeScript spells the iterator protocol as `Iterator[Symbol.iterator]`: the name
    // inside the brackets is the method.
    return computedPropertyMethodName(calleeSig).equals("iterator");
  }

  /**
   * The method name of a callee whose name is a COMPUTED property, such as {@code
   * Owner[Symbol.iterator]/1}.
   *
   * <p><b>Why this is not {@link #methodNameOf}.</b> That one splits on the last dot, so it reads
   * {@code Iterator[Symbol.iterator]} as the method {@code iterator]} -- with the closing bracket
   * still on it. It is used by the general method-name predicates, where a computed property name
   * has no business being read as a plain name, so it is left alone and the computed form is
   * unpacked here, where the protocol is the only thing that cares.
   *
   * <p><b>Why the shared reader finds the qualified name.</b> The name is cut off the arity with
   * the same rule every other reader uses -- the LAST slash -- and the reader that owns that rule
   * owns it for a reason: a module path that holds slashes of its own must not be mistaken for the
   * arity. A reader that cut the slash here would have to repeat that rule, and a second copy of a
   * rule is a rule that can drift.
   *
   * @param calleeSig the callee key
   * @return the method name inside the brackets, or an empty string when the name is not computed
   */
  private static String computedPropertyMethodName(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return "";
    io.github.maijunsec.plumb.tac.ir.CalleeKeyParts parts =
        io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null) return "";
    String qualified = parts.qualified();
    if (!qualified.endsWith("]")) return "";
    int open = qualified.lastIndexOf('[');
    if (open < 0) return "";
    String inner = qualified.substring(open + 1, qualified.length() - 1);
    int dot = inner.lastIndexOf('.');
    return dot < 0 ? inner : inner.substring(dot + 1);
  }

  /**
   * Is this call the {@code next()} that advances an iterator?
   *
   * <p>The same two spellings as the factory: {@code next} and Python's {@code __next__}.
   *
   * <p><b>Why PHP needs no third spelling.</b> PHP's {@code Iterator} advances through a method
   * called {@code next}, and the engine reads that name out of the key {@code \Iterator::next/0} --
   * see {@link #methodNameOf} -- so the name that reaches this list is the {@code next} that was
   * already here.
   *
   * <p><b>Why C#'s {@code MoveNext} is not one of them.</b> C#'s enumerator does not return the
   * element from the call that advances it: {@code MoveNext} says whether there IS an element, and
   * {@code Current} hands it out. Tainting the boolean would taint nothing that the program uses.
   */
  private static boolean isIteratorNext(String calleeSig) {
    String name = methodNameOf(calleeSig);
    return name.equals("next") || name.equals("__next__");
  }

  /**
   * Is this call the one that takes the element out of an iterator?
   *
   * <p>C#'s enumerator keeps the element behind a property, so the call that hands it out is the
   * property's getter, {@code get_Current}. PHP's {@code Iterator} hands the element out of a plain
   * method, {@code current}, and PHP writes it in lower case.
   *
   * <p><b>Why the comparison ignores case.</b> PHP's method names are case-insensitive BY THE
   * LANGUAGE'S OWN RULE: {@code $it->current()} and {@code $it->Current()} are the SAME method. A
   * case-sensitive comparison therefore misses half of PHP's own spelling of the protocol, and that
   * miss is a false NEGATIVE: the element comes out of the iterator clean, and a value that arrived
   * from outside the program never reaches the sink. It is the reason the general method-name
   * helpers already ignore case (see {@link #isMethodNamed}) -- a difference in the spelling of a
   * name is a naming CONVENTION, not a different operation.
   *
   * <p><b>Why the looser comparison is safe for the languages that were already here.</b> The name
   * is checked together with the RECEIVER: the call only carries the iterator's taint when the
   * receiver IS a known iterator, so a method that happens to be called {@code Current} on
   * something else is not read as one. The only names the looser comparison adds are other
   * spellings of the operation that was already recognised -- {@code current}, {@code CURRENT},
   * {@code get_current} -- and every one of them is still gated on the receiver being a known
   * iterator.
   */
  private static boolean isIteratorCurrent(String calleeSig) {
    String name = methodNameOf(calleeSig);
    return name.equalsIgnoreCase("get_Current") || name.equalsIgnoreCase("Current");
  }

  /**
   * The taint of the values a container hands out.
   *
   * <p><b>Why the question is asked of the CONTAINER and not of one element.</b> An iterator yields
   * whatever is inside the container, one element at a time, and the analysis cannot know which one
   * it reaches first. So the answer is the taint of the container's contents, and it is
   * conservative in one direction: a container with ANY tainted content yields tainted values.
   *
   * <p><b>Where the contents live depends on the language.</b> In a language whose subscripts are
   * array positions, the per-element tracker holds them, and that is where the answer comes from.
   * In a language whose subscripts name entries of a namespace, the entries live in the keyed store
   * instead, and the answer is read from the container's entries with the store's own "every key"
   * wildcard.
   *
   * <p><b>Why the container's own taint is an answer too.</b> A container that is itself tainted
   * got its contents from outside the program, so everything the iterator hands out came from
   * outside as well. That is the only evidence there is when the entries were never written
   * individually -- a list read out of a request, say.
   *
   * @param source the container the iterator walks
   * @return the tainted entry the iterator yields, or {@code null}
   */
  private ArrayTaintTracker.TaintedEntry elementTaintOf(
      TacOperand.TacVar source, TacFunction fn, AnalysisContext ctx) {
    if (usesKeyedContainers(ctx)) {
      ArrayTaintTracker.TaintedEntry stored = keyedElementTaintOf(fn, source, ctx);
      if (stored != null) return stored;
      String containerLabel = labelOf(source);
      if (containerLabel != null) {
        return new ArrayTaintTracker.TaintedEntry(containerLabel, taintPaths.get(source), -1);
      }
      return null;
    }
    ArrayTaintTracker.TaintedEntry stored = arrayTaintTracker.elementTaintOf(source);
    if (stored != null) return stored;
    // The container's OWN taint is an answer here too, and it is the answer that
    // carries a collection WRITE.
    //
    // A collection is filled by a CALL -- `list.add(x)`, `list.Add(x)` -- and
    // not by an array store, so the per-element tracker never hears about it.
    // What hears about it is the accumulator rule: a mutator taints its
    // RECEIVER, because the value has entered the receiver's state. So the
    // receiver's taint IS the container's contents' taint, and an iterator over
    // that container hands out that taint.
    //
    // Without this, a language whose subscripts are array positions -- C#,
    // Java, Go, Kotlin, Scala -- loses the element at exactly this point: the
    // collection holds a tainted value, the loop over it produces a clean
    // variable, and the sink never fires. The language whose subscripts name
    // entries of a namespace has always had this answer (the branch above),
    // which is why the same program in TypeScript reported and the same program
    // in C# did not.
    String containerLabel = labelOf(source);
    if (containerLabel != null) {
      return new ArrayTaintTracker.TaintedEntry(containerLabel, taintPaths.get(source), -1);
    }
    return null;
  }

  /**
   * The taint of a keyed container's entries.
   *
   * <p><b>Why the wildcard.</b> The question is not "what is at this key" but "does the container
   * hold anything tainted" -- an iterator hands out the container's contents and not one named
   * entry of it. The store already has a selector that says exactly that: {@link
   * TacAccessPath.MapKeySet} names every entry of a namespace, and a path ending in it sees a write
   * made under any key.
   *
   * <p><b>Why the precise root comes first and the variable root only as a fallback.</b> This
   * mirrors what {@link #readKeyedEntry} does for a single entry: the precise root names the OBJECT
   * the receiver holds, and it is the answer that keeps two containers apart. The variable root
   * names the HANDLE, and it survives a reassignment, so using it when the object IS known would
   * report a stale answer as a fresh one.
   */
  private ArrayTaintTracker.TaintedEntry keyedElementTaintOf(
      TacFunction fn, TacOperand.TacVar source, AnalysisContext ctx) {
    // "every key": the iterator hands out whatever is in the container, not one
    // named entry of it. The store's own wildcard is the selector that says so.
    TacAccessPath.Selector everyKey = new TacAccessPath.MapKeySet();
    List<TacAccessPath> precise = keyedPrecisePaths(fn, source, ctx, everyKey);
    if (!precise.isEmpty()) {
      for (TacAccessPath path : precise) {
        AccessPathTaintStore.Entry entry = accessPathTaintStore.read(path);
        if (entry != null && mayConsumeFieldTaintFrom(entry.writerFunction(), fn)) {
          return new ArrayTaintTracker.TaintedEntry(entry.label(), entry.path(), -1);
        }
      }
      // The object is known and its entries are clean.
      return null;
    }
    for (TacAccessPath path : keyedVariablePaths(fn, ctx, source, everyKey)) {
      AccessPathTaintStore.Entry entry = accessPathTaintStore.read(path);
      if (entry != null && mayConsumeFieldTaintFrom(entry.writerFunction(), fn)) {
        return new ArrayTaintTracker.TaintedEntry(entry.label(), entry.path(), -1);
      }
    }
    return null;
  }

  /**
   * The method name of a callee signature in {@code owner.method/arity} form.
   *
   * <p><b>Why a backslash counts as a separator.</b> PHP qualifies a name with its namespace, and a
   * global function is written with a leading backslash: {@code system} arrives as {@code
   * \system/1} and a namespaced one as {@code App\Support\sanitize/1}. Neither has a dot, so a
   * dot-only split would name the whole thing -- {@code \trim} -- and the method-name lists would
   * never match a PHP call.
   *
   * <p><b>Why a double colon counts as a separator too.</b> A PHP METHOD is written {@code
   * owner::member}, and the side car emits it that way: a static call arrives as {@code
   * \PDO::query/1} and an instance one as {@code \ArrayObject::getIterator/0}. Without the double
   * colon the WHOLE qualified name would be read as the method's name, so no method-name list would
   * ever match a PHP method call.
   *
   * <p><b>Why the RIGHTMOST separator is the one that counts.</b> A key can carry several: {@code
   * App\Support\sanitize/1} is a namespaced global function, and an owner, a scope and a member can
   * all appear at once. The method's name is what stands after the last of them.
   *
   * <p><b>Why a double colon only separates when a name follows it.</b> Scala spells its collection
   * operators {@code owner.::}, and there the double colon IS the method's name -- with nothing
   * behind it. A key that ends in a double colon therefore has no member behind the separator, and
   * the dot before it is the one that separates. The shared reader says exactly that, so this
   * method hands it the three separators and takes the answer.
   *
   * <p><b>Why this reader and the semantics table's reader DELIBERATELY disagree.</b> They ask
   * DIFFERENT questions, and on PHP the answers have to differ. This one asks "is this a method
   * named {@code trim}?", and the answer is about the last segment of the key whatever qualified
   * it. The semantics table asks "is this the GLOBAL FUNCTION {@code trim}?", and the answer is
   * about the WHOLE qualified name: {@code \PDO::trim/1} is a method that happens to be called
   * trim, and a method must not inherit the semantics of the global function with the same name. So
   * the table's reader does not split on the double colon -- {@code \PDO::trim/1} stays UNKNOWN
   * there -- while this reader calls it {@code trim}.
   */
  static String methodNameOf(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return "";
    // The three separators this reader cuts at: the dot, PHP's backslash and PHP's double
    // colon. The shared reader answers the same question for the readers that ask it, so
    // the cut lives in one place.
    return CalleeKeyNormalizer.methodNameOf(calleeSig, ".", "\\", "::");
  }

  /**
   * Companion to {@link #propagateStringPassthroughs(TacInstruction)}: when the callee was a known
   * taint-passthrough string method, record a {@link StringOp} on the per-function accumulator so
   * the function's {@link FunctionSummary} exposes the passthrough to the caller.
   *
   * <p>The recording is conservative: we only record when the source operand is currently in {@link
   * #taintedVars} AND the source's taint label starts with {@code "param:"} (meaning the source is
   * a function parameter that hasn't been overwritten). The {@code sourceParamIndex} we record is
   * the param's 0-based index (resolved via {@link TacFunction#params()}); for non-param sources we
   * record {@code sourceParamIndex = -1} so the caller-side applier can distinguish "we know the
   * source is a param" from "we don't know the source".
   *
   * <p>For the {@code append} / {@code concat} family both the receiver (args[0]) and the appended
   * value (args[1]) may carry taint; we record a {@code StringOp} for each (in args order) so the
   * two-pass analyzer sees the full passthrough sequence.
   */
  private void recordStringPassthroughsForSummary(TacInstruction ins, TacFunction fn) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null) return;
    // Mirror the recognition logic in
    // propagateStringPassthroughs. We
    // intentionally duplicate the prefix
    // checks here rather than refactor
    // the existing method to expose a
    // predicate, because the inline
    // passthrough does additional work
    // (path construction, label
    // composition) that this method
    // doesn't need.
    boolean isSplit = calleeSig.startsWith("java.lang.String.split/");
    boolean isSub = calleeSig.startsWith("java.lang.String.substring/");
    boolean isTrim =
        calleeSig.startsWith("java.lang.String.trim/")
            || calleeSig.startsWith("java.lang.String.strip/")
            || calleeSig.startsWith("java.lang.String.stripLeading/")
            || calleeSig.startsWith("java.lang.String.stripTrailing/");
    boolean isCase =
        calleeSig.startsWith("java.lang.String.toLowerCase/")
            || calleeSig.startsWith("java.lang.String.toUpperCase/")
            || calleeSig.startsWith("java.lang.String.replace/")
            || calleeSig.startsWith("java.lang.String.replaceAll/")
            || calleeSig.startsWith("java.lang.String.replaceFirst/");
    boolean isValueOf =
        calleeSig.startsWith("java.lang.String.valueOf/")
            || calleeSig.startsWith("java.lang.Integer.toString/")
            || calleeSig.startsWith("java.lang.Long.toString/")
            || calleeSig.startsWith("java.lang.Boolean.toString/")
            || calleeSig.startsWith("java.lang.Object.toString/")
            || calleeSig.startsWith("java.lang.String.concat/");
    // The builder's append. This is the SAME rule as the one that decides
    // whether a call mutates a builder's state, and it has to be: a rule that
    // recognises the builder in one place and not the other would taint the
    // receiver's state but not the call's result, which is exactly the
    // half-way chain that loses the taint.
    boolean isAppend = AccumulatorCatalog.isStringBuilderAppend(calleeSig);
    // StringTokenizer / Scanner / regex
    // matchers all surface tainted substrings
    // out of a tainted haystack. Juliet CWE89
    // __getQueryString_Servlet_execute parses
    // "id=foo" out of the query string with
    // StringTokenizer.nextToken() : without
    // this passthrough, the call to
    // Statement.execute() never sees the
    // upstream taint.
    boolean isTokenizer =
        calleeSig.startsWith("java.util.StringTokenizer.nextToken/")
            || calleeSig.startsWith("java.util.Scanner.next/")
            || calleeSig.startsWith("java.util.Scanner.nextLine/")
            || calleeSig.startsWith("java.util.regex.Pattern.split/")
            || calleeSig.startsWith("java.util.regex.Matcher.group/");
    // String formatting and joining.
    //
    // `String.format("%s", tainted)` and `String.join(",", taintedParts)` both
    // return a String derived from their arguments. They were missing from the
    // catalogue, so the taint was dropped at the call: the analysis reported a
    // clean program for code that formats user input into a command.
    //
    // `String.format` takes the format string FIRST, so the tainted argument is
    // not necessarily the first one -- the argument selection below looks at
    // every value argument for a tainted one.
    boolean isFormatter =
        calleeSig.startsWith("java.lang.String.format/")
            || calleeSig.startsWith("java.lang.String.join/")
            || calleeSig.startsWith("java.lang.String.formatted/");
    // Throwable message passthrough : mirror
    // propagateStringPassthroughs so cross-function
    // summaries record the e.getMessage() flow.
    // See propagateStringPassthroughs for the
    // Juliet CWE209 / CWE81 motivation.
    boolean isThrowableMsg =
        calleeSig.startsWith("java.lang.Throwable.getMessage/")
            || calleeSig.startsWith("java.lang.Throwable.getLocalizedMessage/")
            || calleeSig.startsWith("java.lang.Throwable.toString/")
            || calleeSig.startsWith("java.lang.Throwable.getCause/")
            || calleeSig.startsWith("java.lang.Exception.getMessage/")
            || calleeSig.startsWith("java.lang.Exception.getLocalizedMessage/")
            || calleeSig.startsWith("java.lang.Exception.toString/")
            || calleeSig.startsWith("java.lang.Exception.getCause/")
            || calleeSig.startsWith("java.lang.RuntimeException.getMessage/")
            || calleeSig.startsWith("java.lang.RuntimeException.getLocalizedMessage/")
            || calleeSig.startsWith("java.lang.RuntimeException.toString/")
            || calleeSig.startsWith("java.lang.RuntimeException.getCause/")
            || calleeSig.startsWith("java.lang.Error.getMessage/")
            || calleeSig.startsWith("java.lang.Error.toString/")
            || calleeSig.startsWith("java.io.IOException.getMessage/")
            || calleeSig.startsWith("java.io.IOException.toString/")
            || calleeSig.startsWith("java.sql.SQLException.getMessage/")
            || calleeSig.startsWith("java.sql.SQLException.toString/");
    // mirror the new char[] / byte[] passthroughs
    // (String.toCharArray, String.getBytes, SecretKey.getEncoded,
    // PasswordAuthentication.getPassword, Object.clone) so cross-fn
    // summaries record the flow. See propagateStringPassthroughs
    // for the Juliet CWE-319 motivation.
    boolean isCharBytePassthrough =
        calleeSig.startsWith("java.lang.String.toCharArray/")
            || calleeSig.startsWith("java.lang.String.getBytes/")
            || calleeSig.startsWith("javax.crypto.SecretKey.getEncoded/")
            || calleeSig.startsWith("java.net.PasswordAuthentication.getPassword/")
            || calleeSig.startsWith("java.lang.Object.clone/");
    if (!(isSplit
        || isSub
        || isTrim
        || isCase
        || isValueOf
        || isAppend
        || isTokenizer
        || isFormatter
        || isThrowableMsg
        || isCharBytePassthrough)) {
      return;
    }
    // Extract the bare method name from
    // the FQN-mangled calleeSig. The
    // method name is the last dot-segment,
    // stripped of the trailing "/N" arity.
    // Examples:
    //   "java.lang.String.toLowerCase/1" -> "toLowerCase"
    //   "java.lang.StringBuilder.append/1" -> "append"
    String methodName = extractMethodName(calleeSig);
    if (methodName == null) return;
    // For append / concat both args[0] and
    // args[1] may carry taint. Record a
    // StringOp for each, in args order.
    if (isAppend || calleeSig.startsWith("java.lang.String.concat/")) {
      recordStringOpForArg(ins, fn, 0, methodName);
      recordStringOpForArg(ins, fn, 1, methodName);
    } else {
      for (int argIdx : passthroughArgIndices(ins)) {
        recordStringOpForArg(ins, fn, argIdx, methodName);
      }
    }
  }

  /**
   * Helper: record a {@link StringOp} for the {@code argIdx}-th argument of {@code ins} when that
   * arg is currently tainted and its taint label points to a function parameter. No-op for
   * non-TacVar args, non-tainted args, or taint labels that don't start with {@code "param:"}.
   */
  private void recordStringOpForArg(
      TacInstruction ins, TacFunction fn, int argIdx, String methodName) {
    if (argIdx < 0 || argIdx >= ins.args.size()) return;
    TacOperand arg = ins.args.get(argIdx);
    if (!(arg instanceof TacOperand.TacVar av)) return;
    if (!taintedVars.containsKey(av)) return;
    String label = labelOf(av);
    if (label == null || !label.startsWith("param:")) return;
    // Resolve "param:<name>" to the
    // matching parameter index. The label
    // format is set in
    // {@link #initFunction} via
    // {@link #markSource}. A framework-bound
    // parameter appends a qualifier after the
    // name, so parse the name, not the label.
    String paramName = FrameworkEntryPoints.paramNameOf(label);
    if (paramName == null) return;
    int paramIndex = -1;
    List<TacOperand.TacVar> params = fn.params();
    for (int i = 0; i < params.size(); i++) {
      if (params.get(i).name().equals(paramName)) {
        paramIndex = i;
        break;
      }
    }
    // paramIndex is -1 when the label's
    // param name doesn't match any
    // current param. This shouldn't
    // happen in practice (initFunction
    // sets the label from the param
    // itself) but we defensively skip
    // such cases. A "non-param" StringOp
    // variant could be added later if
    // needed.
    if (paramIndex < 0) return;
    stringOps.add(new StringOp(methodName));
  }

  /**
   * Helper: extract the bare method name from a TAC {@code calleeSig}. Handles FQN, short-class,
   * and bare forms. The TAC IR has three callee-sig formats in the wild:
   *
   * <ul>
   *   <li>{@code java.lang.String.toLowerCase/1} : {@code "toLowerCase"}
   *   <li>{@code String.toLowerCase/1} : {@code "toLowerCase"}
   *   <li>{@code toLowerCase/1} : {@code "toLowerCase"}
   *   <li>{@code java.lang.String#toLowerCase/1} (Jimple form) : {@code "toLowerCase"}
   * </ul>
   *
   * Returns {@code null} when the calleeSig is null, empty, or has an unrecognised shape.
   */
  static String extractMethodName(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return null;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null) return null;
    // The Jimple form spells the owner with a '#' ("G#use", "demo.G#use"), and there the
    // method is the text after the '#' rather than after the last dot.
    String qualified = parts.qualified();
    int hash = qualified.lastIndexOf('#');
    if (hash > qualified.lastIndexOf('.')) {
      return qualified.substring(hash + 1);
    }
    return parts.method();
  }

  /**
   * Handle a {@code FIELDSTORE} instruction ({@code y.f = x}) by recording a {@link FieldOp} on the
   * per-function accumulator when the stored value's taint label points to a function parameter.
   * The {@code FieldTaintTracker} will consume these entries to propagate taint from the matching
   * caller arg to subsequent {@code FIELDLOAD}s.
   *
   * <p>The receiver can be any non-empty {@link TacOperand.TacVar} name (not just {@code "this"}).
   * The {@code FieldTaintTracker} uses the {@code (receiver, field)} pair as the key. Earlier
   * versions were hard-coded to {@code "this"} only.
   *
   * <p>The receiver is treated as {@code this} when {@code lhs1.name()} is exactly {@code "this"}
   * (the straightforward "this.f" case) or any other TacVar name (the cross-instance case, e.g.
   * {@code h.data = d}).
   */
  private void recordFieldOpForStore(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.fieldName == null || ins.fieldName.isEmpty()) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar recv)) return;
    // Resolve the receiver through the
    // class-ref map (handles the chained
    // {@code t = this.H; t.f = x}
    // static-field IR pattern).
    String recvName = resolveReceiverName(recv);
    // Accept any non-empty receiver
    // name. The earlier strict
    // {@code "this".equals(recv.name())}
    // guard silently dropped
    // cross-instance writes (e.g.
    // {@code h.data = d} in a helper
    // class). The recvName was already
    // set above via resolveReceiverName
    // (which handles the
    // {@code this.<ClassName>.f}
    // chained static-field IR pattern).
    if (recvName == null || recvName.isEmpty()) return;
    // The stored value is `ins.dest`
    // (per TacInstruction semantics:
    // `lhs1.fieldName = dest`).
    if (!(ins.dest instanceof TacOperand.TacVar valueVar)) {
      // A CONSTANT write: `this.f = "literal"`. The value carries no taint, and a clean
      // write must clear the field's prior state -- last-write-wins.
      //
      // This case used to return without touching the field, so the field kept the taint of
      // the write that came before it: `this.f = tainted; this.f = "literal"; read(this.f)`
      // reported a finding on a field that holds a literal. The write is recorded as a clean
      // write, so a later read in this function knows the field was overwritten rather than
      // never written -- and does not fall back on the class-level answer, which belongs to
      // a different function's write.
      recordCleanFieldWrite(ins, fn, recv, recvName, ctx);
      // The SUMMARY has to carry the clean write too. Without it the caller has no way to
      // learn that the field was overwritten with a literal: an absent entry is not a clean
      // one, and the caller would fall back on the class-level answer -- which names the
      // CLASS, not the object -- and report a taint that this write removed.
      fieldOps.add(FieldOp.fromCleanSource(ins.fieldName));
      return;
    }
    // Find the source param index for
    // the field write. The value may
    // be a direct param reference (e.g.
    // {@code this.data = d;} where d is
    // a param), in which case the param
    // index is the source regardless of
    // taint. The earlier early-return
    // when the value was not tainted
    // silently dropped the FieldOp for
    // void-setter patterns (e.g.
    // {@code setData(d) { this.data = d; }}),
    // breaking the cross-fn fold for
    // the FN_DEEP test case.
    int paramIndex = -1;
    List<TacOperand.TacVar> params = fn.params();
    for (int i = 0; i < params.size(); i++) {
      if (params.get(i).name().equals(valueVar.name())) {
        paramIndex = i;
        break;
      }
    }
    // If the value isn't a direct
    // param reference AND not tainted,
    // we have nothing to model : the
    // field write is from a local
    // computation, constant, or other
    // non-param source with no taint
    // signal. Skip.
    if (paramIndex < 0
        && !taintedVars.containsKey(valueVar)
        // const-source path — a
        // const MOVE emits a v2 source
        // node (recorded in v2TraceHandle)
        // even though the dest is not
        // tainted. We still want to
        // record the FIELDSTORE so a
        // subsequent FIELDLOAD can
        // attach the const source as
        // the FIELDLOAD's v2 parent.
        && !v2TraceHandle.containsKey(valueVar)) {
      return;
    }
    // const-source field-write — the value
    // is a constant literal (e.g. `this.Level =
    // Level.WARNING` in Juliet CWE89 logger
    // scaffolding). The dest isn't tainted, but
    // propagateMOVE emitted a v2 MARK_SOURCE node
    // with a const operand. We record this into
    // the per-function FieldTaintTracker so a
    // subsequent FIELDLOAD can recover the
    // const handle via TrackedTaint.v2Handle()
    // and attach a real parent. Cross-TU
    // propagation is suppressed (const-source
    // doesn't cross function boundaries — that
    // would be FP noise for sibling getters).
    if (paramIndex < 0
        && !taintedVars.containsKey(valueVar)
        && v2TraceHandle.containsKey(valueVar)) {
      int srcV2Handle = v2TraceHandle.get(valueVar);
      fieldTaintTracker.recordWrite(
          recvName, ins.fieldName, "const-source", List.of(), srcV2Handle);
      return;
    }
    // If the value is a direct param
    // reference (paramIndex >= 0), we
    // record a FieldOp regardless of
    // taint state. The cross-fn fold
    // will use this FieldOp to seed
    // the caller's `this.f` tracker
    // when the caller passes a tainted
    // arg.
    if (paramIndex < 0) {
      // Not a direct param. Check
      // taint for the local-source
      // case. Also accept input-source
      // taint (e.g. `h.data = u` where
      // u came from `req.getParameter`
      // with label "input:..."). The
      // earlier strict
      // `!label.startsWith("param:")`
      // guard dropped these
      // field-write records, which
      // is the bug that the
      // CROSS_INSTANCE_SQL test
      // exercises. For input-source
      // taint, there's no param to
      // fold to, so we use
      // fromLocalSource; but the
      // standalone tracker still
      // records the (recv, field)
      // taint state so subsequent
      // FIELDLOADs in the SAME
      // function can restore it.
      String label = labelOf(valueVar);
      if (label == null) {
        return;
      }
      if (label.startsWith("param:")) {
        // The tainted source is a
        // param (BINOP result, etc.).
        // Find that param's index. A
        // framework-bound parameter
        // appends a qualifier after the
        // name, so parse the name.
        String paramName = FrameworkEntryPoints.paramNameOf(label);
        for (int i = 0; paramName != null && i < params.size(); i++) {
          if (params.get(i).name().equals(paramName)) {
            paramIndex = i;
            break;
          }
        }
        if (paramIndex < 0) {
          // Tainted but param name
          // not found : model as a
          // non-param source.
          fieldOps.add(FieldOp.fromLocalSource(ins.fieldName));
          fieldTaintTracker.clearField(recvName, ins.fieldName);
          return;
        }
      }
      // Input-source taint (or any
      // other non-"param:" taint
      // label). Record a non-param
      // FieldOp for the summary; the
      // standalone tracker (below)
      // will record the actual taint
      // state for the (recv, field)
      // pair.
      if (paramIndex < 0) {
        fieldOps.add(FieldOp.fromLocalSource(ins.fieldName));
        // Don't return : fall
        // through to the tracker
        // write below so the
        // FIELDLOAD in the same
        // function can restore
        // taint.
      }
    }
    // Record the FieldOp with the
    // resolved param index (if
    // paramIndex >= 0; otherwise
    // the non-param FieldOp was
    // already added above).
    if (paramIndex >= 0) {
      fieldOps.add(FieldOp.fromParam(ins.fieldName, paramIndex));
    }
    // Also write the field taint
    // state into the per-function
    // FieldTaintTracker so subsequent
    // FIELDLOADs of (recv, f) can
    // restore it. If the param is
    // currently tainted (standalone
    // analysis path: caller passed a
    // tainted arg, param is tainted),
    // record the taint state. If the
    // param is not currently tainted
    // (standalone analysis path: no
    // source, param is clean), the
    // field is "potentially tainted"
    // : we don't record it now, but
    // the cross-fn fold will seed it
    // from the caller's arg taint.
    String fldLabel = null;
    List<FlowStep> fldPath = null;
    if (taintedVars.containsKey(valueVar)) {
      fldLabel = labelOf(valueVar);
      fldPath = taintPaths.get(valueVar);
      // follow-up: pass the v2 handle of the
      // source we're recording so a subsequent
      // FIELDLOAD can attach a real parent. The
      // handle is recovered from the v2 trace map;
      // if absent (the source predates dual-write
      // or came from a non-tracked path), the
      // overload defaults to -1 and the loader
      // falls back to the orphan-SOURCE shape.
      int srcV2Handle = v2TraceHandle.getOrDefault(valueVar, -1);
      // The write also records WHICH VALUE went in, so that a reader of the field can tell that
      // the value it reads back is that value -- and therefore that a guard on it still constrains
      // it. The label alone says only "tainted", not "this taint".
      fieldTaintTracker.recordWrite(
          recvName, ins.fieldName, fldLabel, fldPath, srcV2Handle, valueVar.name());
      // The same write, recorded by LOCATION. The coarse tracker above keys the field by the
      // receiver's NAME, so two objects reached through the same name share one slot; the
      // access-path store keys it by the object's identity, so they do not.
      recordAccessPathFieldWrite(ins, fn, recv, fldLabel, fldPath, ctx);
      // The class-level key. A field write on {@code this} (or on a class
      // reference) is visible to every read of that field on the same class,
      // including reads in OTHER functions -- a record's accessor, for
      // instance, reads the backing field that the canonical constructor
      // wrote.
      //
      // This has to happen here, in the TAINTED branch. The alternative --
      // writing it from the clean branch -- records a null label, because the
      // clean branch has no label to record, so the class-level map stayed
      // empty and the cross-function field read found nothing. A record whose
      // component holds attacker-controlled data therefore reported a clean
      // program when the component was read back through the accessor.
      //
      // The over-approximation is deliberate and bounded: only {@code this}
      // (one instance per enclosing class) and class references write the
      // class-level key, so an ordinary local's field write still cannot
      // pollute a sibling instance's field.
      String thisRecvTypeName = "this".equals(recvName) ? classNameOfType(recv.type()) : null;
      if (isLikelyClassName(recvName) || thisRecvTypeName != null) {
        // The key names the CLASS the field belongs to. It is built by classFieldKey, the
        // one place that does it, so the write and the read that has to see it cannot
        // disagree about which class the field is on.
        String key = classFieldKey(recv.type(), recvName, ins.fieldName);
        if (key != null) {
          crossFnClassFieldTaint.put(key, fldLabel);
          crossFnClassFieldSource.put(
              key,
              new FieldSource(
                  fn.signature(),
                  "this".equals(recvName) ? FieldSource.KIND_ALIASED : FieldSource.KIND_STATIC,
                  FieldWriteOrder.identityOf(fn)));
        }
        // The same write, recorded by LOCATION.
        //
        // The class-level key above is "ClassName.fieldName" -- it names the CLASS, not the
        // object. Two instances of one class therefore share it, and a helper that reads the
        // field of the instance it was given sees the taint of every instance. Recording the
        // write under the receiver's OBJECT identity is what separates them.
        recordAccessPathFieldWrite(ins, fn, recv, fldLabel, fldPath, ctx);
        // enqueue every previously-observed
        // reader of this (class, field) for
        // re-analysis. Their first walk ran when
        // crossFnClassFieldTaint was empty, so the
        // dest of their FIELDLOAD was never tainted.
        // Re-analysing after this write gives them
        // a populated map and the FIELDLOAD restores
        // the taint.
        for (TacFunction reader : readersOf(key)) {
          if (reader == fn) continue; // self is
          // already up
          // to date
          requestRerun(reader);
        }
      }
    } else {
      boolean isParamSeeded = fldLabel != null && fldLabel.startsWith("param:");
      // A CLEAN write. There is no label to record at the class level, so
      // nothing is written there: the class-level write happens in the
      // TAINTED branch above, where a real label exists. (The clean branch
      // used to write a null label here, which left the class-level map
      // holding nulls and never contributed anything.)
      //
      // The class-reference branch is kept for the synthetic
      // `t = this.ClassName; t.f = x` static-field IR pattern, which
      // resolves through classRefVars to a class name rather than to
      // "this".
      String thisRecvTypeName = "this".equals(recvName) ? classNameOfType(recv.type()) : null;
      if (!isParamSeeded && isLikelyClassName(recvName) && thisRecvTypeName == null) {
        String key = classFieldKey(recv.type(), recvName, ins.fieldName);
        if (key != null) {
          crossFnClassFieldTaint.remove(key);
          crossFnClassFieldSource.remove(key);
        }
      }
      // T2: per-class aliasing
      // write (recvTypeName + field)
      // is INTENTIONALLY OMITTED for
      // non-"this" TacVar receivers
      // (e.g. "h" / "h1" / "h2"). The
      // per-function FieldTaintTracker
      // (above) and the cross-function
      // fieldOps fold (via
      // applyCalleeFieldOp) handle
      // instance field taint
      // per-instance correctly.
      // Writing the class-type key
      // for every instance field
      // would over-approximate: a
      // tainted write to h1.data
      // would falsely taint any other
      // Helper.data read in a sibling
      // function. The class-level
      // entry is kept for the rare
      // case where the receiver is a
      // class name (synthetic
      // classRefVars form) or is the
      // literal "this", which are
      // already handled by the
      // isLikelyClassName branch
      // above (and the new
      // "this" branch).
    }
    // / fix: the original source
    // had a `} else {` here which made the
    // if/else chain invalid (orphan second
    // `else`). The clearField cleanup below is
    // actually part of the outer
    // `if (paramIndex < 0)` else body, not a
    // separate if/else pair. Restructured to
    // be plain sequential code: when the value
    // is a direct param reference but the param
    // is not currently tainted, clear any prior
    // taint for the (recv, f) pair. This used
    // to be inside an `else` of the outer
    // if (paramIndex < 0) check; we keep the
    // same semantics here without the orphan
    // else syntax.
    //
    // The cleanup is scoped to the CLEAN-write case only. When the stored value
    // IS tainted, the branch above already recorded that taint in the tracker
    // via {@code recordWrite}; clearing the (recv, field) pair here would erase
    // the write that was just recorded and silently drop the taint for every
    // later FIELDLOAD of the same field. A clean write must clear the prior
    // state (last-write-wins); a tainted write must keep it.
    if (!taintedVars.containsKey(valueVar)) {
      fieldTaintTracker.clearField(recvName, ins.fieldName);
      // The class-level entry for this receiver, removed under the same key the write
      // used. One key, one place: the tracker never holds a second spelling of the
      // same field that a clean write would leave behind.
      String classKey = classFieldKey(recv.type(), recvName, ins.fieldName);
      if (classKey != null) {
        crossFnClassFieldTaint.remove(classKey);
        crossFnClassFieldSource.remove(classKey);
      }
    }
  }

  /**
   * Where a clean write happened, as the index of the instruction that made it.
   *
   * @param ctx the analysis context
   * @return the index, or {@code -1} when it is unknown
   */
  private static int cleanWriteIndex(AnalysisContext ctx) {
    return ctx == null ? -1 : ctx.currentInstructionIndex();
  }

  /**
   * Whether the class-level write to a field happened AFTER the clean write this function made.
   *
   * <p><b>Why the question exists.</b> A field holds one value, and the value it holds is the one
   * the LAST write put there. When one function writes the field cleanly and another function
   * writes it with a tainted value, the field's value depends on the order of the two writes -- and
   * the class-level tracker says only WHO wrote it.
   *
   * <p><b>How the order is established.</b> From the reader's own instructions: a function that
   * calls the writer after the clean write runs the writer after the clean write, so the writer's
   * write is the newer one. The call site has to come before the read as well -- a write that
   * happens after the read cannot be the value the read sees.
   *
   * <p><b>What it does not do.</b> It does not guess. When the reader does not call the writer
   * between the two points, there is no evidence of an order, and the answer is "not newer": the
   * clean write keeps its shadow, exactly as before.
   *
   * @param fn the function that reads the field
   * @param source the class-level entry, which names the function that wrote the field
   * @param recvName the receiver's name, as the tracker keys it
   * @param ins the FIELDLOAD instruction
   * @param ctx the analysis context
   * @return true when the class-level write is provably the newer one
   */
  private boolean classLevelWriteIsNewer(
      TacFunction fn,
      FieldSource source,
      String recvName,
      TacInstruction ins,
      AnalysisContext ctx) {
    if (source == null || fn == null || ins == null) return false;
    FieldWriteOrder.Identity writer = source.writer();
    if (writer == null || !writer.isKnown()) return false;
    int cleanWrite = fieldTaintTracker.cleanWritePosition(recvName, ins.fieldName);
    if (cleanWrite < 0) return false;
    int read = cleanWriteIndex(ctx);
    if (read < 0) return false;
    return FieldWriteOrder.callSiteBetween(fn, writer, cleanWrite, read) >= 0;
  }

  /**
   * Record a write to a field whose value carries no taint.
   *
   * <p><b>What it does.</b> Three things, and the third is the one that matters:
   *
   * <ol>
   *   <li>the field's per-function taint state is cleared -- the write overwrote it;
   *   <li>the location-sensitive store's entry for the field is cleared -- same reason, at the
   *       receiver's object rather than at the coarse (receiver, field) key;
   *   <li>a CLEAN WRITE IS RECORDED, so a later read in this function can tell "this field was
   *       overwritten with a clean value" from "this field was never written here".
   * </ol>
   *
   * <p><b>Why the third one is needed.</b> A field read consults three answers, in order: the
   * location-sensitive one, the coarse per-function one, and the class-level one. The class-level
   * answer names the CLASS, not the object, so it carries whatever any function wrote to that
   * field. When this function has just overwritten the field with a clean value, the class-level
   * answer is stale for this object -- and a read that fell through to it would report a taint that
   * this function's own write removed.
   *
   * <p><b>What it does not do.</b> It does not touch the class-level state itself. That state is
   * program-wide, and another function's write may be the one that matters there; removing it here
   * would delete a taint that is still live for a different object. The clean write is recorded per
   * function, and the read consults it.
   *
   * @param ins the FIELDSTORE instruction
   * @param fn the function being analysed
   * @param recv the receiver
   * @param recvName the resolved receiver name
   * @param ctx the analysis context
   */
  /**
   * The identity of {@code fn}: the key the points-to solver files its per-function state under.
   *
   * <p>The bare signature does not name a method on its own -- two classes may declare a method
   * with the same name and the same parameters -- so the declaring class is part of the key.
   */
  private static String identityOf(TacFunction fn) {
    return io.github.maijunsec.plumb.dfa.points.PointsToSolver.identityOf(fn);
  }

  private void recordCleanFieldWrite(
      TacInstruction ins,
      TacFunction fn,
      TacOperand.TacVar recv,
      String recvName,
      AnalysisContext ctx) {
    if (ins.fieldName == null || ins.fieldName.isEmpty()) return;
    fieldTaintTracker.recordCleanWrite(recvName, ins.fieldName, cleanWriteIndex(ctx));
    fieldTaintTracker.clearField(recvName, ins.fieldName);
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver =
        ctx == null ? null : ctx.pointsToSolver();
    if (solver == null) return;
    List<io.github.maijunsec.plumb.tac.ir.TacAccessPath> paths;
    try {
      paths = AccessPathBuilder.fieldPaths(solver, identityOf(fn), recv, ins.fieldName, fn, ins);
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return;
    }
    for (io.github.maijunsec.plumb.tac.ir.TacAccessPath path : paths) {
      accessPathTaintStore.clear(path);
    }
  }

  /**
   * Apply a clean field write that a CALLEE performed, to the caller's own state.
   *
   * <p><b>Why this exists.</b> A field read consults three answers, in order: the
   * location-sensitive one, the coarse per-function one, and the class-level one. The class-level
   * answer names the CLASS, not the object, so it carries whatever ANY function wrote to that
   * field. When the callee overwrites the field with a literal, the class-level answer is stale for
   * the caller's object -- and a read that fell through to it would report a taint that the
   * callee's own write removed.
   *
   * <p>Before this, the callee's clean write was simply absent from its summary, and an absent
   * entry is not a clean one: the caller could not tell "overwritten with a literal" from "never
   * written", so it consulted the class-level answer and reported.
   *
   * <p><b>What it does not do.</b> It does not touch the class-level state itself. That state is
   * program-wide, and another function's write may be the one that matters there; removing it here
   * would delete a taint that is still live for a different object. The clean write is recorded per
   * function, and the read consults it.
   *
   * @param fieldName the field the callee overwrote
   * @param recvName the receiver in the caller (e.g. {@code "this"})
   * @param recv the receiver as an operand, or {@code null} when the IR dropped it
   * @param fn the calling function
   * @param ctx the analysis context
   */
  private void applyCleanCalleeFieldWrite(
      String fieldName, String recvName, TacOperand recv, TacFunction fn, AnalysisContext ctx) {
    if (fieldName == null || fieldName.isEmpty()) return;
    if (recvName == null || recvName.isEmpty()) return;
    // The position of this write is the position of the CALL: the callee cleaned the field
    // while the caller was making that call.
    fieldTaintTracker.recordCleanWrite(recvName, fieldName, cleanWriteIndex(ctx));
    fieldTaintTracker.clearField(recvName, fieldName);
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver =
        ctx == null ? null : ctx.pointsToSolver();
    if (solver == null || recv == null || fn == null) return;
    List<io.github.maijunsec.plumb.tac.ir.TacAccessPath> paths;
    try {
      paths = AccessPathBuilder.fieldPaths(solver, identityOf(fn), recv, fieldName, fn, null);
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return;
    }
    for (io.github.maijunsec.plumb.tac.ir.TacAccessPath path : paths) {
      accessPathTaintStore.clear(path);
    }
  }

  /**
   * Detect a "class reference" FIELDLOAD and record the dest TacVar as a reference to the named
   * class. The IR builder encodes static field access (e.g. {@code Helper.config}) as a chained
   * field access:
   *
   * <pre>
   *   t_t1 = this.Helper   // FIELDLOAD lhs1=this field=Helper
   * </pre>
   *
   * where the class name {@code Helper} is treated as a field of the outer class. The {@link
   * #resolveReceiverName} helper uses this map to route the subsequent {@code t_t1.config = u}
   * FIELDSTORE to the {@code ("Helper", "config")} tracker key instead of {@code ("t_t1",
   * "config")}.
   *
   * <p><b>Heuristic</b>: a FIELDLOAD is a class reference when
   *
   * <ol>
   *   <li>{@code lhs1.name() == "this"} : the field is on the implicit self, which is how the IR
   *       builder encodes class-name accesses from within an instance method of the outer class.
   *   <li>{@code fieldName} is non-empty and starts with an uppercase letter : Java class names
   *       start with uppercase by convention (instance fields start with lowercase).
   * </ol>
   *
   * The heuristic is conservative: a false positive (recording a class ref for what is actually a
   * regular field) is harmless because the regular {@code ("this", field)} tracker key is not used
   * when {@code classRefVars} has a mapping for the dest TacVar. The FIELDLOAD records a class-ref
   * entry, and the FIELDSTORE/FIELDLOAD uses {@link #resolveReceiverName} to look up the class
   * name. The {@code ("this", field)} key is NOT recorded for class-ref field names (to avoid
   * false-positive taint on the next FIELDLOAD of the same name).
   */
  private void recordClassRef(TacInstruction ins) {
    if (ins.fieldName == null || ins.fieldName.isEmpty()) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar lhs1)) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!"this".equals(lhs1.name())) return;
    if (!isLikelyClassName(ins.fieldName)) return;
    classRefVars.put(dest, ins.fieldName);
  }

  /**
   * Is this string likely a Java class name? Heuristic: starts with an uppercase letter. Used to
   * distinguish class-name field accesses (encoded as {@code this.<ClassName>} FIELDLOAD) from
   * regular instance field accesses.
   */
  private static boolean isLikelyClassName(String s) {
    // Delegate to
    // {@link FieldOpClassifier#isLikelyClassName}
    // (the canonical home for this
    // heuristic). The
    // TaintedCheckerBase copy is
    // kept as a private static
    // for back-compat with any
    // out-of-tree caller; all
    // in-tree calls go through
    // the FieldOpClassifier.
    return FieldOpClassifier.isLikelyClassName(s);
  }

  /**
   * Resolve a TacVar to its effective "receiver" name for the {@code (receiver, field)} tracker. If
   * the TacVar was loaded from {@code this.<ClassName>}, return the class name; otherwise return
   * the TacVar's own name. This is how {@code Helper.config} static field access (encoded as {@code
   * t_t1 = this.Helper; t_t1.config = ...}) gets routed to the {@code ("Helper", "config")} tracker
   * key.
   */
  private String resolveReceiverName(TacOperand.TacVar tv) {
    if (tv == null) return null;
    String n = tv.name();
    if (n == null) return null;
    String className = classRefVars.get(tv);
    if (className != null) return className;
    return n;
  }

  /**
   * Mark a FIELDLOAD that reads a framework-bound field of a request bean as a taint SOURCE.
   *
   * <p>The container-binding shape is:
   *
   * <pre>
   *   public class Parameters {
   *     &#64;RestQuery("customer")
   *     public String customer;
   *   }
   *
   *   public void search(&#64;RestBeanParam Parameters params) {
   *     repository.findByCustomer(params.customer);
   *   }
   * </pre>
   *
   * <p>Three facts have to line up, and each comes from a different place:
   *
   * <ol>
   *   <li>the RECEIVER is a parameter of this function carrying a CONTAINER annotation -- that
   *       comes from {@link TacFunction#paramAnnotations()};
   *   <li>the receiver's TYPE names the bean class -- that comes from the {@code FIELDLOAD}'s scope
   *       operand;
   *   <li>the FIELD carries a binding annotation -- that comes from the merged program's class
   *       field-annotation table, because the bean class is declared in another compilation unit
   *       and produced no function of its own.
   * </ol>
   *
   * <p>When all three line up, the field load becomes a source labelled {@code
   * "param:params.customer@quarkus-rest:RestQuery"} -- the same label shape the parameter-level
   * model uses, with the qualified field expression as the name.
   *
   * <p><b>Nothing is suppressed here.</b> When the facts do not line up, this method does nothing
   * and the ordinary parameter treatment applies. The container parameter is still a parameter, so
   * the value stays tainted either way; all this adds is a precise statement of WHERE it entered.
   */
  private void markContainerBoundFieldSource(
      TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.fieldName == null || ins.fieldName.isEmpty()) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar recv)) return;
    if (!(ins.dest instanceof TacOperand.TacVar dv)) return;
    if (ctx == null) return;

    // (1) The receiver must be a parameter carrying a container annotation.
    String containerAnnotation = FrameworkFieldBindings.containerAnnotationFor(fn, recv.name());
    if (containerAnnotation == null) return;

    // (2) The receiver's type names the bean class.
    String beanType = FrameworkFieldBindings.beanTypeOf(recv);
    if (beanType == null) return;

    // (3) The field must carry a binding annotation.
    String label =
        FrameworkFieldBindings.sourceLabelFor(ctx.program(), recv.name(), beanType, ins.fieldName);
    if (label == null) return;

    // The carrier parameter keeps its carrier label: the report should be
    // able to say "this bean came from the request" as well as "this field
    // did". The FIELD's label wins on the dest, because the field is the
    // value that actually entered the program.
    markSource(dv, label, ins, fn.signature(), label);
  }

  /**
   * Record a field write in the access-path store, keyed by the receiver's OBJECT identity.
   *
   * <p>The coarse {@link FieldTaintTracker} keys a field by the receiver's variable NAME, so two
   * objects reached through the same name share one slot. This records the same taint under the
   * location the receiver actually reaches.
   *
   * <p>When the points-to solver cannot say which object the receiver holds, there is no path and
   * nothing is recorded here. The coarse tracker still holds the write, so the query still has an
   * answer -- just the coarse one. That direction is deliberate: a coarse key can over-report,
   * while a missing path would under-report.
   */
  private void recordAccessPathFieldWrite(
      TacInstruction ins,
      TacFunction fn,
      TacOperand.TacVar recv,
      String label,
      List<FlowStep> flowPath,
      AnalysisContext ctx) {
    if (ins == null || fn == null || recv == null || label == null) return;
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver =
        ctx == null ? null : ctx.pointsToSolver();
    if (solver == null) return;
    List<io.github.maijunsec.plumb.tac.ir.TacAccessPath> paths;
    try {
      paths = AccessPathBuilder.fieldPaths(solver, identityOf(fn), recv, ins.fieldName, fn, ins);
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return;
    }
    for (io.github.maijunsec.plumb.tac.ir.TacAccessPath path : paths) {
      accessPathTaintStore.record(path, label, flowPath, fn == null ? null : fn.signature());
    }
  }

  /**
   * Whether the engine knows WHICH OBJECT a receiver holds.
   *
   * <p>This is the question that decides between two different answers to a field read:
   *
   * <ul>
   *   <li>The object is unknown -> the read has no location, so the coarse, class-level answer is
   *       the best one available. It may name another instance's taint, but it is the only answer
   *       there is.
   *   <li>The object is known -> the read has a location, and that location's answer is the right
   *       one. A class-level answer would name a DIFFERENT object's taint.
   * </ul>
   *
   * <p>The distinction is the difference between over-reporting and under-reporting, and it is why
   * the location-sensitive store is consulted first.
   */
  private boolean receiverObjectIsKnown(
      TacInstruction ins, TacFunction fn, TacOperand.TacVar recv, AnalysisContext ctx) {
    if (ins == null || fn == null || recv == null || ctx == null) return false;
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver = ctx.pointsToSolver();
    if (solver == null) return false;
    try {
      return !solver.pointsToAcrossContexts(identityOf(fn), recv).isEmpty();
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return false;
    }
  }

  /**
   * Read a field's taint from the access-path store, keyed by the receiver's OBJECT identity.
   *
   * <p>This is the LOCATION-SENSITIVE answer. It is consulted before the coarse tracker, because
   * when the engine knows which object the receiver holds, the location is the more precise answer
   * -- and the coarse one may name a different object entirely.
   *
   * @return the taint found at the receiver's location, or {@code null} when the store does not
   *     know it (which includes the case where the receiver's object is not known at all)
   */
  private AccessPathTaintStore.Entry readAccessPathField(
      TacInstruction ins, TacFunction fn, TacOperand.TacVar recv, AnalysisContext ctx) {
    if (ins == null || fn == null || recv == null) return null;
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver =
        ctx == null ? null : ctx.pointsToSolver();
    if (solver == null) return null;
    List<io.github.maijunsec.plumb.tac.ir.TacAccessPath> paths;
    try {
      paths = AccessPathBuilder.fieldPaths(solver, identityOf(fn), recv, ins.fieldName, fn, ins);
    } catch (RuntimeException e) {
      return null;
    }
    for (io.github.maijunsec.plumb.tac.ir.TacAccessPath path : paths) {
      AccessPathTaintStore.Entry entry = accessPathTaintStore.read(path);
      if (entry != null && mayConsumeFieldTaintFrom(entry.writerFunction(), fn)) {
        return entry;
      }
    }
    return null;
  }

  /**
   * Companion to {@link #recordFieldOpForStore}: for a {@code FIELDLOAD} ({@code dest = x.f}),
   * restore the field's taint state from the per-function {@link FieldTaintTracker}. Called AFTER
   * the standard {@link #propagateMOVE} for the same insn, so the MOVE has already done its
   * data-flow propagation (the dest is already marked tainted if the SOURCE was tainted; we now
   * handle the separate case where the FIELD itself has tracked taint).
   *
   * <p>The receiver can be any non-empty {@link TacOperand.TacVar} name (not just {@code "this"}).
   * Cross-instance loads like {@code dest = h.data} are now supported. Static-field loads are
   * handled by the class-ref map.
   *
   * <p>The standard MOVE path still applies (via the receiver being itself a TacVar that might have
   * been tainted from a prior operation).
   */
  private void restoreFieldTaintOnLoad(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.fieldName == null || ins.fieldName.isEmpty()) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar recv)) return;
    // Accept any non-empty receiver
    // name. Resolve via the class-ref
    // map to handle
    // {@code t = this.H; ...;
    // t.f} chained static-field
    // reads.
    String recvName = resolveReceiverName(recv);
    if (recvName == null || recvName.isEmpty()) return;
    if (!(ins.dest instanceof TacOperand.TacVar dv)) return;
    // P1.5: fidelity mark for the
    // synthetic {@code this.<Class>} form. The IR
    // encodes a class-identity load (e.g. before a
    // chained {@code t.STATIC_FINAL_FIVE} read) as
    // {@code FIELDLOAD lhs1=this fieldName=Class}.
    // Semantically this is "bind the class identity
    // of <Class> into a temp" — NOT a static field
    // declaration (so we cannot emit a STATIC_FIELD_DECL
    // parent; that would be wrong). The previous shape
    // emitted a generic orphan {@code FIELDLOAD}
    // SOURCE with note {@code ".Class -> t_t"}, which
    // is technically valid but indistinguishable from a
    // normal instance-field load. Tagging it as
    // {@code MARK_SOURCE} with an explicit
    // "class identity bind" note lets trace consumers
    // tell the two apart. The dest temp's v2 handle is
    // set so any subsequent chained {@code t.f} FIELDLOAD
    // (which already routes via classRefVars + the
    // isLikelyClassName branch above) still attaches
    // its true STATIC_FIELD_DECL parent. Phase 2
    // can later upgrade this node to attach the real
    // class body as a parent once cross-TU class-index
    // hits the Juliet testcasesupport subset.
    if ("this".equals(recv.name()) && isLikelyClassName(ins.fieldName)) {
      int handle =
          v2Builder.addSource(
              TraceNode.Op.MARK_SOURCE,
              List.of(
                  new OperandRef.Var("this", 0),
                  new OperandRef.Var(ins.fieldName, 0),
                  new OperandRef.Var(dv.name(), 0)),
              "class identity bind: " + ins.fieldName,
              "",
              ins.line,
              ins.column,
              fn.signature());
      v2TraceHandle.put(dv, handle);
      return;
    }
    // if the receiver is a class reference
    // (Juliet `Level.WARNING`, `IO.logger` style),
    // try the static-field resolver before
    // falling through to the orphan-SOURCE shape.
    // The resolver catches the
    // `public static final Foo = literal`
    // subset. Method-call initialisers
    // (Juliet's `static final Logger logger =
    // Logger.getLogger(...)`) still fall
    // through to the orphan path with a
    // structured "static-field init not
    // resolved" note ( Phase 2 candidate).
    if (isLikelyClassName(recvName)) {
      int staticDeclHandle = tryResolveStaticFieldDecl(recvName, ins.fieldName, ins, fn, ctx);
      if (staticDeclHandle >= 0) {
        int handle =
            v2Builder.addPropagate(
                TraceNode.Op.FIELDLOAD,
                List.of(
                    new OperandRef.StaticFieldRef(recvName, ins.fieldName, true),
                    new OperandRef.Var(dv.name(), 0)),
                List.of(staticDeclHandle),
                "FIELDLOAD " + recvName + "." + ins.fieldName + " -> " + dv.name(),
                "",
                ins.line,
                ins.column,
                fn.signature());
        v2TraceHandle.put(dv, handle);
        return;
      }
      // No const-static match. Fall
      // through to the existing
      // orphan path below; the
      // static-field nature is
      // recorded in the node's
      // note via the StaticFieldRef
      // operand ( Phase 2 will
      // upgrade to a real parent
      // once init-path resolution
      // is in place).
    }
    // The location-sensitive answer FIRST. When the engine knows which object the receiver
    // holds, the field lives at a known location, and the coarse tracker's answer may name a
    // different object entirely -- the coarse key is the receiver's variable NAME, so two objects
    // reached through the same name share one slot.
    AccessPathTaintStore.Entry located = readAccessPathField(ins, fn, recv, ctx);
    if (located != null) {
      taintedVars.put(dv, factFor(dv, located.label()));
      if (!located.path().isEmpty()) {
        taintPaths.put(dv, located.path());
      }
      return;
    }
    // The receiver's object is KNOWN and the location is clean. The class-level answer must not
    // be used here: it names the CLASS, not the object, so it carries the taint of every instance
    // of that class. Reading it would report a finding on an object that was never written.
    //
    // This is the whole point of the location-sensitive answer, and it is also why the answer
    // below is a fallback rather than a refinement.
    if (receiverObjectIsKnown(ins, fn, recv, ctx)) {
      return;
    }
    FieldTaintTracker.TrackedTaint tracked = fieldTaintTracker.readField(recvName, ins.fieldName);
    if (tracked == null) {
      // The field was overwritten with a clean value in THIS function, so the field holds no
      // taint here. The class-level answer below belongs to the CLASS -- it carries whatever
      // any function wrote to that field -- and for this object it is stale: this function's
      // own write removed it. Answering "clean" here is the last-write-wins rule applied to
      // the object the receiver actually holds.
      //
      // The clean write wins UNLESS the other write came later: the field holds the value
      // the LAST write put there, and two writes in two functions have to be ordered to say
      // which one that is. See classLevelWriteIsNewer.
      boolean cleanWrite = fieldTaintTracker.isCleanWrite(recvName, ins.fieldName);
      // Unified cross-function
      // class-field read.
      String recvTypeName = classNameOfType(recv.type());
      String foundKey = null;
      String foundLabel = null;
      FieldSource foundSource = null;
      // The class-level entry for this field, under the key the write used. The read
      // consults ONE key: the tracker holds one spelling per (class, field), so a read
      // that looked under a second spelling would find a stale entry that the clean
      // write already removed.
      String classKey = classFieldKey(recv.type(), recvName, ins.fieldName);
      if (classKey != null) {
        // register this function as a reader of the key so a later cross-TU FIELDSTORE
        // can request re-analysis. The registration happens even when a clean write
        // shadows the answer: the shadow is a claim about the ORDER of two writes, and
        // the other write may not have happened yet.
        recordFieldReader(classKey, fn);
        String label = crossFnClassFieldTaint.get(classKey);
        if (label != null) {
          FieldSource source = crossFnClassFieldSource.get(classKey);
          // The cross-fn tracker is a program-wide view, so an entry may have been written by
          // another function. Reading it is a cross-function hop, which a context depth of zero
          // does not allow.
          if (mayConsumeFieldTaintFrom(source == null ? null : source.functionSig(), fn)
              && (!cleanWrite || classLevelWriteIsNewer(fn, source, recvName, ins, ctx))) {
            foundKey = classKey;
            foundLabel = label;
            foundSource = source;
          }
        }
      }
      if (foundLabel == null && cleanWrite) {
        // The clean write is the last write to this field before the read: the field holds a
        // value that carries no taint, and there is nothing to restore.
        return;
      }
      if (foundLabel != null) {
        taintedVars.put(dv, factFor(dv, foundLabel));
        String sourceFn = foundSource == null ? null : foundSource.functionSig();
        String kind = foundSource == null ? "?" : foundSource.kind();
        String stepKind =
            FieldSource.KIND_STATIC.equals(kind) ? "GLOBAL_STATIC_READ " : "ALIASED_INSTANCE_READ ";
        String stepSuffix =
            FieldSource.KIND_STATIC.equals(kind) ? "" : " (declared as " + recvTypeName + ")";
        List<FlowStep> newPath = new ArrayList<>();
        newPath.add(
            new FlowStep(
                "propagate",
                "",
                ins.line,
                ins.column,
                fn.signature(),
                stepKind
                    + (foundKey == null ? recvName + "." + ins.fieldName : foundKey)
                    + stepSuffix
                    + " (set by "
                    + (sourceFn == null ? "?" : sourceFn)
                    + ") -> "
                    + dv.name()));
        taintPaths.put(dv, java.util.Collections.unmodifiableList(newPath));
      }
      // The v2 FIELDLOAD node. The cross-function field taint says WHICH
      // function wrote the field, but it cannot say which trace node
      // represents that write: the node lives in the writer's trace, and
      // this trace does not contain it. So the load is a trust boundary of
      // its own -- the orphan-SOURCE shape. The reader in the SAME function
      // gets the connected shape from the per-function FieldTaintTracker,
      // whose handle belongs to this builder.
      int handle =
          v2Builder.addSource(
              TraceNode.Op.FIELDLOAD,
              List.of(
                  new OperandRef.FieldRef(
                      resolveReceiverName((TacOperand.TacVar) ins.lhs1), ins.fieldName),
                  new OperandRef.Var(dv.name(), 0)),
              (ins.lhs1 == null ? "?" : "") + "." + ins.fieldName + " -> " + dv.name(),
              "",
              ins.line,
              ins.column,
              fn.signature());
      v2TraceHandle.put(dv, handle);
      return;
    }
    // Restore taint: copy the tracked
    // path, append a "field-load" step
    // recording this load site.
    taintedVars.put(dv, factFor(dv, tracked.label()));
    // The value read back is the value that was written: the field holds one
    // value, and the guard on that value still constrains it. So the load's
    // destination joins the writer's value -- the same relation a copy makes.
    if (tracked.valueOrigin() != null) {
      valueAliases.alias(dv.name(), tracked.valueOrigin(), currentInstructionIndex);
    }
    List<FlowStep> newPath = new ArrayList<>();
    newPath.addAll(tracked.path());
    newPath.add(
        new FlowStep(
            "propagate",
            "",
            ins.line,
            ins.column,
            fn.signature(),
            "FIELDLOAD " + recvName + "." + ins.fieldName + " -> " + dv.name()));
    taintPaths.put(dv, java.util.Collections.unmodifiableList(newPath));
    // follow-up: dual-write v2 FIELDLOAD
    // node. If the writer recorded a v2 handle
    // ( site 8 / cross-fn field folds thread
    // it through recordWrite/seedCrossFnClassFieldTaintFromFold),
    // attach that handle as the parent of this
    // PROPAGATE so the DAG stays connected to the
    // original SOURCE. Otherwise (legacy / pre-
    // dual-write writer), fall back to the orphan-
    // SOURCE shape from (a fresh trust
    // boundary).
    int recoveredHandle = tracked.v2Handle();
    int handle;
    if (recoveredHandle >= 0) {
      handle =
          v2Builder.addPropagate(
              TraceNode.Op.FIELDLOAD,
              List.of(
                  new OperandRef.FieldRef(recvName, ins.fieldName),
                  new OperandRef.Var(dv.name(), 0)),
              List.of(recoveredHandle),
              "FIELDLOAD " + recvName + "." + ins.fieldName + " -> " + dv.name(),
              "",
              ins.line,
              ins.column,
              fn.signature());
    } else {
      // Orphan: no recovered source — trust
      // boundary ( first-cut shape).
      handle =
          v2Builder.addSource(
              TraceNode.Op.FIELDLOAD,
              List.of(
                  new OperandRef.FieldRef(recvName, ins.fieldName),
                  new OperandRef.Var(dv.name(), 0)),
              "FIELDLOAD " + recvName + "." + ins.fieldName + " -> " + dv.name(),
              "",
              ins.line,
              ins.column,
              fn.signature());
    }
    v2TraceHandle.put(dv, handle);
  }

  // ---------- T1: per-element array taint ----------

  /**
   * Record a write {@code arr[index] = value}. Called from the {@code ARRAYSTORE} branch in {@link
   * #checkInstruction}. If the value is currently tainted OR the index is tainted, the tracker
   * records a (per-element or {@link ArrayTaintTracker#ANY}, respectively) entry.
   *
   * <p>No-op when the value is clean AND the index is clean : clean writes to clean indices do not
   * register as taint, but they DO clear any prior tainted write to the same (arr, index) pair
   * (last-write-wins).
   */

  /**
   * look up {@code className.fieldName} in the {@link
   * io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver} carried by {@code
   * ctx.staticFields()}. If a literal initializer is recorded, emit a fresh {@link
   * TraceNode.Op#STATIC_FIELD_DECL} v2 SOURCE node and return its handle so {@link
   * #restoreFieldTaintOnLoad} can attach it as the parent of the FIELDLOAD's PROPAGATE. Returns
   * {@code -1} when the resolver is absent, the field is unknown, or the field's initializer is not
   * a literal (e.g. a method call -- the Juliet {@code static final Logger logger =
   * Logger.getLogger(...)} pattern). Phase 2 of will add init-path resolution so method-call
   * initializers also resolve.
   */
  private int tryResolveStaticFieldDecl(
      String className, String fieldName, TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ctx == null) return -1;
    io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver resolver = ctx.staticFields();
    if (resolver == null) return -1;
    io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver.LiteralValue lit =
        resolver.lookup(className, fieldName);
    if (lit == null) return -1;
    OperandRef valueOperand = literalValueToOperand(lit);
    return v2Builder.addSource(
        TraceNode.Op.STATIC_FIELD_DECL,
        List.of(new OperandRef.StaticFieldRef(className, fieldName, true), valueOperand),
        "static field declaration " + className + "." + fieldName + " = " + lit,
        "",
        ins.line,
        ins.column,
        fn.signature());
  }

  /**
   * turn a {@link io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver.LiteralValue} into a
   * typed {@link OperandRef} so the STATIC_FIELD_DECL node carries the actual value (mirrors the
   * {@code renderConst} helper in {@code propagateMOVE}).
   */
  private static OperandRef literalValueToOperand(
      io.github.maijunsec.plumb.dfa.resolve.StaticFieldResolver.LiteralValue lit) {
    return switch (lit.kind) {
      case INT, LONG -> new OperandRef.ConstInt(((Number) lit.value).longValue());
      case DOUBLE -> new OperandRef.ConstFloat(((Number) lit.value).doubleValue());
      case BOOLEAN -> new OperandRef.ConstStr(lit.value.toString());
      case STRING -> new OperandRef.ConstStr((String) lit.value);
    };
  }

  /**
   * Whether a container that holds a tainted value is itself tainted, in this language.
   *
   * <p><b>Why the answer is per-language.</b> The container is the thing a sink receives when the
   * program hands over a whole collection rather than one of its elements: a template engine handed
   * the values to render, a logger handed a context. In PHP that shape is the framework's own: a
   * Blade template is rendered with an array of values, and the array is the ONLY argument the
   * template engine reads, so the taint has to be on the array or the template renders a clean
   * page.
   *
   * <p>Elsewhere the same marking is a net loss, and it was measured rather than assumed. Against
   * BenchProctor's Python suites the marking added four true positives and five false positives on
   * one suite: a list handed to {@code subprocess.run} is a list of ARGUMENTS, not a context, and a
   * tainted argument in it does not make the command itself attacker-chosen. The engine tracks the
   * taint per element everywhere, so the per-element reading is still there; what the marking adds
   * is the whole-container reading, and it is only the whole-container reading that a template
   * engine needs.
   *
   * <p><b>Why it must not be used to prove a location is clean.</b> A language this answer says
   * "no" for still tracks the taint on the element, and a read of that element still sees it.
   *
   * @param fn the function being analysed
   * @return true when a tainted value stored into a container taints the container
   */
  private static boolean containerCarriesItsTaint(TacFunction fn) {
    return fn != null && fn.sourceLanguage() == SourceLanguage.PHP;
  }

  /**
   * Mark the container of a store as tainted, when the value stored into it is tainted.
   *
   * <p><b>Why the container carries the taint too.</b> A container that holds something the
   * attacker controls is not a clean container: whatever the program does with the container as a
   * whole -- hand it to a template engine, serialise it, log it -- can carry that value out. The
   * engine already tracks the taint PER ELEMENT, so a read of the element sees it; what it did not
   * do is put the taint on the container, and a sink that takes the container never reads an
   * element.
   *
   * <p><b>Why the container carries the bound too.</b> The container's tainted part IS the value
   * that was stored into it, so the bound on that value is the bound on the container's tainted
   * part. Dropping it would lose the proof that the program checked the value before it crossed: a
   * guard on the element says nothing about the container as a whole, and a container that carries
   * an UNCHECKED element next to a checked one is unbounded -- which is what the merge below
   * produces, because a part with no bound makes the union unbounded.
   *
   * <p><b>Why it is the conservative direction.</b> A false NEGATIVE here is a vulnerability the
   * scanner cannot see, because the taint stops at the write and the sink sees a clean container. A
   * false POSITIVE is a report on a container that happened to hold one tainted element among clean
   * ones -- which is still a container an attacker influenced.
   *
   * @param ins the store instruction
   */
  private void markContainerTaintedByStore(TacInstruction ins) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar container)) return;
    if (!(ins.dest instanceof TacOperand.TacVar value)) return;
    TaintFact valueFact = taintedVars.get(value);
    if (valueFact == null) return;
    String label = labelOf(value);
    // A container that holds a NUMBER holds no payload: the text of a number is not the client's
    // text. The fact is kept rather than dropped -- a number is still the attacker's number, so a
    // sink that asks about numbers still sees it.
    TaintFact incoming =
        TaintDomain.NumericTaint.INSTANCE.equals(valueFact.domain())
            ? TaintFact.of(label, TaintDomain.NumericTaint.INSTANCE)
            : factFor(container, label).withRestriction(valueFact.restriction());
    TaintFact existing = taintedVars.get(container);
    if (existing != null) {
      // A container that holds a number AND a string carries a payload, so the kinds join: the
      // string is not lost because the number was stored first.
      TaintFact joined = TaintFact.joined(existing.label(), existing, incoming);
      if (!joined.equals(existing)) {
        taintedVars.put(container, joined);
      }
      return;
    }
    taintedVars.put(container, incoming);
    List<FlowStep> path = new ArrayList<>();
    List<FlowStep> srcPath = taintPaths.get(value);
    if (srcPath != null) path.addAll(srcPath);
    path.add(
        new FlowStep(
            "propagate",
            "",
            ins.line,
            ins.column,
            "",
            "tainted value stored into the container " + container.name()));
    taintPaths.put(container, java.util.Collections.unmodifiableList(path));
    int parentHandle = v2TraceHandle.getOrDefault(value, -1);
    if (parentHandle >= 0) {
      int handle =
          v2Builder.addPropagate(
              TraceNode.Op.MOVE,
              List.of(new OperandRef.Var(value.name(), 0), new OperandRef.Var(container.name(), 0)),
              parentHandle,
              "store into " + container.name(),
              "",
              ins.line,
              ins.column,
              "");
      v2TraceHandle.put(container, handle);
    }
  }

  private void recordArrayStore(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    // A container that HOLDS a tainted value is itself tainted.
    //
    // The element taint is recorded below (per-element, or per-entry in a
    // language with keyed containers), so a later read of THAT element sees
    // it. But a sink that receives the WHOLE container never reads an
    // element: a template engine handed an array of values to render, a
    // query handed a row, a logger handed a context. For those the taint
    // has to be on the container itself, or the taint stops at the write
    // and the sink is handed a clean container.
    if (containerCarriesItsTaint(fn)) {
      markContainerTaintedByStore(ins);
    }
    if (usesKeyedContainers(ctx)) {
      recordKeyedStore(ins, fn, ctx);
      return;
    }
    if (!(ins.lhs1 instanceof TacOperand.TacVar arr)) return;
    if (ins.dest == null) return;
    // Is the stored value (ins.dest) currently tainted?
    String valueLabel = null;
    List<FlowStep> valuePath = null;
    if (ins.dest instanceof TacOperand.TacVar dv && taintedVars.containsKey(dv)) {
      valueLabel = labelOf(dv);
      valuePath = taintPaths.get(dv);
    }
    // Is the index (ins.lhs2) currently tainted?
    boolean indexTainted = false;
    if (ins.lhs2 instanceof TacOperand.TacVar iv && taintedVars.containsKey(iv)) {
      indexTainted = true;
    }
    if (valueLabel == null) {
      // Clean write: erase any prior taint at this
      // (arr, index) so subsequent reads see no
      // taint. Mirrors the field-tracker's
      // clear-on-clean-write behaviour.
      arrayTaintTracker.recordStore(arr, ins.lhs2, null, null, false);
      return;
    }
    // follow-up: pass the v2 handle of the
    // value's source so a subsequent ARRAYLOAD
    // can attach a real parent. dv is the
    // value-bearing var (ins.dest); if the
    // dual-write chain recorded it, v2TraceHandle
    // will have its handle.
    int valueV2Handle = -1;
    if (ins.dest instanceof TacOperand.TacVar dv2) {
      valueV2Handle = v2TraceHandle.getOrDefault(dv2, -1);
    }
    arrayTaintTracker.recordStore(
        arr, ins.lhs2, valueLabel, valuePath, indexTainted, valueV2Handle);
  }

  /**
   * Restore per-element taint on an {@code ARRAYLOAD}. Called from the {@code ARRAYLOAD} branch in
   * {@link #checkInstruction} AFTER the standard {@link #propagateMOVE} so the dest already has the
   * (whole-array) taint if any. If the per-element tracker has a more specific entry, that
   * overrides.
   *
   * <p>The override logic: if the per-element tracker has a {@link ArrayTaintTracker#ANY} entry, OR
   * a specific (arr, index) entry, replace the dest's taint label + path with the tracker's. This
   * is what makes {@code a[0] = tainted; x = a[0]} flow correctly even when {@code a} itself is not
   * directly tainted.
   *
   * <p><b>In a language with keyed containers, the tracker consulted here is the keyed one.</b>
   * There, a subscript names an entry of a namespace rather than a position in an array, and the
   * entry's identity is the pair (object, key). The keyed answer is read first, and when the engine
   * knows which object the receiver holds, that answer is the whole answer: the variable-keyed
   * fallback survives a reassignment, so using it here would report a stale taint as a fresh one.
   */
  private void restoreArrayTaintOnLoad(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar arr)) return;
    if (!(ins.dest instanceof TacOperand.TacVar dv)) return;
    ArrayTaintTracker.TaintedEntry tracked = null;
    if (usesKeyedContainers(ctx)) {
      AccessPathTaintStore.Entry located = readKeyedEntry(ins, fn, arr, ctx);
      if (located != null) {
        tracked = new ArrayTaintTracker.TaintedEntry(located.label(), located.path(), -1);
      } else if (keyedReceiverObjectIsKnown(ins, fn, arr, ctx)) {
        // The receiver's object is KNOWN and the entry is clean. The variable-keyed answer
        // must not be used here: it names whatever the variable held, which may be a
        // different object entirely.
        return;
      }
    }
    if (tracked == null) {
      tracked = arrayTaintTracker.readLoad(arr, ins.lhs2);
    }
    if (tracked == null) return;
    // Build a path that ends at the load site.
    List<FlowStep> newPath = new ArrayList<>();
    if (tracked.path() != null) newPath.addAll(tracked.path());
    newPath.add(
        new FlowStep(
            "propagate",
            "",
            ins.line,
            ins.column,
            // Function signature is unavailable
            // here (no `fn` argument). Use the
            // function entry from the caller's
            // analysis context if needed; for now
            // empty signature is acceptable since
            // the FlowStep is rendered with the
            // "propagate" kind which doesn't require
            // a per-function line.
            "",
            "ARRAYLOAD "
                + arr.name()
                + "["
                + (ins.lhs2 == null
                    ? "?"
                    : (ins.lhs2 instanceof TacOperand.TacVar tv ? tv.name() : ins.lhs2.toString()))
                + "] -> "
                + dv.name()));
    taintedVars.put(dv, factFor(dv, tracked.label()));
    taintPaths.put(dv, java.util.Collections.unmodifiableList(newPath));
    // follow-up: dual-write v2 ARRAYLOAD
    // node. If the writer recorded a v2 handle
    // (recordArrayStore threads it through
    // arrayTaintTracker.recordStore's v2Handle
    // param), attach that handle as the parent of
    // this PROPAGATE so the DAG stays connected.
    // Otherwise (legacy / pre-dual-write writer),
    // fall back to the orphan-SOURCE shape from
    // (a fresh trust boundary).
    int recoveredHandle = tracked.v2Handle();
    int arrHandle;
    if (recoveredHandle >= 0) {
      arrHandle =
          v2Builder.addPropagate(
              TraceNode.Op.ARRAYLOAD,
              List.of(new OperandRef.Var(arr.name(), 0), new OperandRef.Var(dv.name(), 0)),
              List.of(recoveredHandle),
              "ARRAYLOAD "
                  + arr.name()
                  + "["
                  + (ins.lhs2 == null
                      ? "?"
                      : (ins.lhs2 instanceof TacOperand.TacVar tv
                          ? tv.name()
                          : ins.lhs2.toString()))
                  + "] -> "
                  + dv.name(),
              "",
              ins.line,
              ins.column,
              "");
    } else {
      // Orphan: no recovered source — trust
      // boundary ( first-cut shape).
      arrHandle =
          v2Builder.addSource(
              TraceNode.Op.ARRAYLOAD,
              List.of(new OperandRef.Var(arr.name(), 0), new OperandRef.Var(dv.name(), 0)),
              "ARRAYLOAD "
                  + arr.name()
                  + "["
                  + (ins.lhs2 == null
                      ? "?"
                      : (ins.lhs2 instanceof TacOperand.TacVar tv
                          ? tv.name()
                          : ins.lhs2.toString()))
                  + "] -> "
                  + dv.name(),
              "",
              ins.line,
              ins.column,
              "");
    }
    v2TraceHandle.put(dv, arrHandle);
  }

  /**
   * Whether the function being analysed addresses containers through keyed namespaces.
   *
   * <p>See {@link SourceLanguage#hasKeyedContainers()} for what the question is about, and why the
   * languages already supported answer it differently.
   */
  private static boolean usesKeyedContainers(AnalysisContext ctx) {
    return languageFor(ctx).hasKeyedContainers();
  }

  /**
   * Whether the engine knows WHICH OBJECT a receiver holds.
   *
   * <p>The keyed twin of {@link #receiverObjectIsKnown}. The answer decides between the
   * object-identity answer and the variable-keyed fallback, and it is the difference between
   * reporting a fresh taint and reporting a stale one.
   */
  private boolean keyedReceiverObjectIsKnown(
      TacInstruction ins, TacFunction fn, TacOperand.TacVar recv, AnalysisContext ctx) {
    if (ins == null || fn == null || recv == null || ctx == null) return false;
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver = ctx.pointsToSolver();
    if (solver == null) return false;
    try {
      return !solver.pointsToAcrossContexts(identityOf(fn), recv).isEmpty();
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return false;
    }
  }

  /**
   * Record a write into a keyed namespace.
   *
   * <p><b>What is written where.</b> The write is recorded under the receiver's OBJECT identity
   * when the engine knows it -- that is the answer that keeps two objects apart -- and under the
   * receiver's VARIABLE as well, so that a later read which cannot resolve the object either still
   * finds it.
   *
   * <p><b>Why the shape of the key matters.</b> A key the analysis can resolve names one entry, so
   * the write lands on that entry and on no other. A key it cannot resolve may have landed on ANY
   * entry, so the write covers the whole namespace: after {@code obj[k] = tainted}, every entry of
   * {@code obj} may carry the taint, and every read of {@code obj} has to see it.
   *
   * <p><b>Why a clean write records nothing.</b> The store is shared by every function the engine
   * analyses, so erasing here could erase a write made in another function. The same reasoning
   * keeps the field path store from erasing either.
   */
  private void recordKeyedStore(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins == null || fn == null || ins.dest == null) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar recv)) return;
    String valueLabel = null;
    List<FlowStep> valuePath = null;
    if (ins.dest instanceof TacOperand.TacVar dv && taintedVars.containsKey(dv)) {
      valueLabel = labelOf(dv);
      valuePath = taintPaths.get(dv);
    }
    if (valueLabel == null) return;
    TacAccessPath.Selector selector = keyedWriteSelector(ins);
    for (TacAccessPath path : keyedPrecisePaths(fn, recv, ctx, selector)) {
      accessPathTaintStore.record(path, valueLabel, valuePath, fn == null ? null : fn.signature());
      requestRerunOfKeyedEntryReaders(path, fn);
    }
    for (TacAccessPath path : keyedVariablePaths(fn, ctx, recv, selector)) {
      accessPathTaintStore.record(path, valueLabel, valuePath, fn == null ? null : fn.signature());
      requestRerunOfKeyedEntryReaders(path, fn);
    }
  }

  /**
   * Ask every function that has read a keyed location to be analysed again.
   *
   * <p>The write may have landed after the reader's own analysis, in which case the reader saw a
   * clean location and moved on. Re-analysing it after the write gives it the taint it missed.
   *
   * @param path the location that was written
   * @param fn the function that made the write -- it is up to date already
   */
  private static void requestRerunOfKeyedEntryReaders(TacAccessPath path, TacFunction fn) {
    for (TacFunction reader : keyedEntryReadersOf(path)) {
      if (reader.equals(fn)) continue; // the writer is already up to date
      requestRerun(reader);
    }
  }

  /**
   * The taint at a keyed entry.
   *
   * <p><b>Two roots, and the asymmetry between them.</b> The precise root is the receiver's OBJECT
   * identity, and it is what keeps two objects apart. The variable root is the receiver's NAME, and
   * it is what the engine has when it cannot say which object the receiver holds. A read consults
   * the precise root when there is one, and the variable root ONLY when there is not: the variable
   * root survives a reassignment, so falling back to it for a receiver the engine CAN resolve would
   * report a stale answer as a fresh one.
   */
  private AccessPathTaintStore.Entry readKeyedEntry(
      TacInstruction ins, TacFunction fn, TacOperand.TacVar recv, AnalysisContext ctx) {
    if (ins == null || fn == null || recv == null) return null;
    TacAccessPath.Selector selector = keyedReadSelector(ins);
    List<TacAccessPath> precise = keyedPrecisePaths(fn, recv, ctx, selector);
    if (!precise.isEmpty()) {
      for (TacAccessPath path : precise) {
        AccessPathTaintStore.Entry entry = accessPathTaintStore.read(path);
        if (entry != null && mayConsumeFieldTaintFrom(entry.writerFunction(), fn)) {
          return entry;
        }
      }
      // The object is known and the entry is clean. The write may still come, so the reader is
      // registered for a re-analysis.
      for (TacAccessPath path : precise) {
        recordKeyedEntryReader(path, fn);
      }
      return null;
    }
    List<TacAccessPath> variable = keyedVariablePaths(fn, ctx, recv, selector);
    for (TacAccessPath path : variable) {
      AccessPathTaintStore.Entry entry = accessPathTaintStore.read(path);
      if (entry != null && mayConsumeFieldTaintFrom(entry.writerFunction(), fn)) {
        return entry;
      }
    }
    // Nothing there yet. A write that lands later must reach this reader, so it is registered.
    for (TacAccessPath path : variable) {
      recordKeyedEntryReader(path, fn);
    }
    return null;
  }

  /**
   * Register a function as a reader of a keyed location.
   *
   * <p>The registration is what lets a LATER write ask for this function to be analysed again.
   * Without it the write lands in the store after the read has already been decided, and the taint
   * is lost.
   *
   * @param path the location the function read
   * @param fn the function that read it
   */
  private static void recordKeyedEntryReader(TacAccessPath path, TacFunction fn) {
    if (path == null || fn == null) return;
    keyedEntryReaders
        .computeIfAbsent(path.root(), k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
        .add(fn);
  }

  /**
   * The functions that have read a keyed location and found nothing there.
   *
   * @param path the location that was written
   * @return the readers of that location, never null
   */
  private static Set<TacFunction> keyedEntryReadersOf(TacAccessPath path) {
    if (path == null) return java.util.Set.of();
    Set<TacFunction> readers = keyedEntryReaders.get(path.root());
    return readers == null ? java.util.Set.of() : readers;
  }

  /**
   * The paths of a keyed entry, one per object the receiver may hold.
   *
   * @return the paths, or an empty list when the engine cannot say which object the receiver holds
   */
  private List<TacAccessPath> keyedPrecisePaths(
      TacFunction fn,
      TacOperand.TacVar recv,
      AnalysisContext ctx,
      TacAccessPath.Selector selector) {
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver =
        ctx == null ? null : ctx.pointsToSolver();
    if (solver == null) return List.of();
    try {
      return AccessPathBuilder.mapPaths(solver, identityOf(fn), recv, selector);
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return List.of();
    }
  }

  /**
   * The path of a keyed entry, rooted at the receiver's VARIABLE.
   *
   * <p>This is the coarse answer: it says which handle was written, not which object. It is the
   * answer when the engine cannot resolve the object, and it is the answer a read falls back to
   * only in that case.
   *
   * <p>The root names the FILE the variable lives in as well as the variable, because the store
   * holding these roots is program-wide and a variable name alone does not name a location: two
   * files of one directory both have a {@code t_t8}, and they are different variables. Without the
   * scope the write one file makes is read back by the other.
   */
  private static List<TacAccessPath> keyedVariablePaths(
      TacFunction fn,
      AnalysisContext ctx,
      TacOperand.TacVar recv,
      TacAccessPath.Selector selector) {
    if (recv == null || selector == null) return List.of();
    return List.of(
        TacAccessPath.root(
                AccessPathBuilder.variableRoot(
                    coarseScope(fn, ctx), recv.name(), implicitReceiverClass(recv)))
            .with(selector));
  }

  /**
   * The class a receiver of a property access is an instance of.
   *
   * <p><b>Why the receiver of a method is special.</b> The receiver of a method is the SAME
   * SPELLING in every class that declares one: {@code this} in TypeScript, JavaScript and PHP,
   * {@code self} in Python. A location keyed by that spelling alone therefore gives two classes'
   * same-named properties one slot, and the taint one class holds reaches the other -- so a program
   * that writes an environment value into one class's property and logs ANOTHER class's property
   * reports a finding on a value that is a constant. The class is what tells the two apart, and the
   * front ends state it: the receiver carries the class it is an instance of.
   *
   * <p><b>Why only the implicit receiver.</b> A plain local is not the receiver of a method, and
   * two functions may bind the same name to different things -- so the class of a local is not an
   * identity the engine may assume. The implicit receiver is one thing in one class, by
   * construction.
   *
   * <p><b>Why the class SPLITS slots rather than merging them.</b> Two classes are two slots, and
   * two instances of ONE class stay one slot. That is the coarseness the name-keyed root already
   * had, kept: over-reporting is the conservative direction, and the engine still cannot tell two
   * instances of one class apart.
   *
   * @param recv the receiver of the access
   * @return the class name, or {@code null} when the receiver names none
   */
  private static String implicitReceiverClass(TacOperand.TacVar recv) {
    if (recv == null) return null;
    String name = recv.name();
    if (name == null) return null;
    if (!"this".equals(name)
        && !"self".equals(name)
        && !"cls".equals(name)
        && !"$this".equals(name)) {
      return null;
    }
    TacType type = recv.type();
    if (type == null || type.kind() != TacType.Kind.CLASS) return null;
    // A VALUE type is not a class the engine can look up: `java.lang.String` is the type of a
    // string, not the identity of an object.
    if (FieldOpClassifier.isLikelyUserArgType(type)) return null;
    String className = FieldOpClassifier.classNameOfType(type);
    return className == null || className.isEmpty() ? null : className;
  }

  /**
   * The scope of a coarse root: the FILE the variable lives in.
   *
   * <p>A source belongs to the file that read it, so the file is the boundary a location may not
   * cross. Two functions of ONE file may still be talking about the same object -- that is the
   * file's own business -- while two files are two programs as far as a source is concerned.
   *
   * <p>When the file is not known, the function's own merged-program key is the scope instead. That
   * is STRICTER than the file, so a file whose functions cannot be told apart is kept apart rather
   * than merged: a scope that cannot be established may not be assumed.
   *
   * @param fn the function being analysed
   * @param ctx the analysis context
   * @return the scope the coarse root is filed under
   */
  private static String coarseScope(TacFunction fn, AnalysisContext ctx) {
    if (fn == null) return "";
    String path = ctx == null ? null : ctx.sourcePathForSignature(fn.signature());
    if (path != null && !path.isEmpty()) return path;
    return io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(fn);
  }

  /**
   * The selector naming the entry a READ reaches.
   *
   * <p>A key the analysis can resolve names one entry. A key it cannot resolve stands for every
   * key, because the entry the read reaches is not known.
   */
  private static TacAccessPath.Selector keyedReadSelector(TacInstruction ins) {
    return AccessPathBuilder.keySelector(ins == null ? null : ins.lhs2);
  }

  /**
   * The selector naming the entry a WRITE reaches.
   *
   * <p>The difference from a read is the tainted key. When the key itself carries taint, the
   * analysis does not know which entry was written -- and it knows the key came from outside -- so
   * the write covers the whole namespace.
   */
  private TacAccessPath.Selector keyedWriteSelector(TacInstruction ins) {
    if (ins != null && ins.lhs2 instanceof TacOperand.TacVar kv && taintedVars.containsKey(kv)) {
      return new TacAccessPath.MapKeySet();
    }
    return AccessPathBuilder.keySelector(ins == null ? null : ins.lhs2);
  }

  /**
   * Helper: extract the class name from a {@link TacType}. Returns {@code null} for non-class types
   * (primitives, arrays, UNKNOWN). Used to key the per-class instance-field tracker.
   */
  private static String classNameOfType(TacType t) {
    // Delegate to
    // {@link FieldOpClassifier#classNameOfType}.
    return FieldOpClassifier.classNameOfType(t);
  }

  /**
   * Helper extracted from {@link #checkSinkAtCall}: process a single (callee, family) pair. Each
   * family whose rule matches gets its own path-condition check and finding emission, so a single
   * {@code Logger#info(email)} call fires both CWE-200 (sensitive family) and CWE-359 (PII family)
   * when both rules apply.
   */
  /**
   * Sink dispatch for NEW instructions (constructors). Unlike CALL, the args list is the raw
   * constructor argument list (no receiver prepended), so the +1 receiver offset used by
   * checkSinkForFamily for instance CALLs is wrong here : the first Java arg of a ctor IS the first
   * TAC arg. Otherwise the family lookup / taint propagation / finding emission are identical to
   * the CALL path.
   */
  private void checkSinkAtNew(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null) return;
    List<SinkFamily> families =
        ctx.config().sinkFamilies().lookupAll(calleeSig, fn.sourceLanguage());
    if (families.isEmpty()) return;
    for (SinkFamily family : families) {
      if (!rule.matchesSinkFamily(family.name())) continue;
      checkSinkForCtor(ins, fn, ctx, family, calleeSig);
    }
  }

  private void checkSinkForCtor(
      TacInstruction ins,
      TacFunction fn,
      AnalysisContext ctx,
      SinkFamily family,
      String calleeSig) {
    // arg index is now per-pattern from
    // the SinkFamily. The legacy
    // sinkArgumentIndex() override on the
    // checker is honoured as a fallback for
    // checkers that haven't migrated yet.
    //
    // Every candidate position is checked -- a constructor can be a sink because
    // more than one of its arguments carries the taint.
    int[] javaArgIndexes = patternArgIndexes(family, calleeSig, ins, fn.sourceLanguage());
    // NEW args are the raw ctor arg list
    // (no receiver), so the Java arg index
    // maps 1:1 to the TAC arg index. No
    // +1 receiver offset.
    for (int javaArgIdx :
        SinkFamily.resolveUserArgIndexes(javaArgIndexes, ins.args.size(), false)) {
      if (javaArgIdx == SinkFamily.RECEIVER_ARG_INDEX) continue;
      // The NEW args ARE the constructor argument list, so there is no receiver
      // slot to skip: the declared position resolves straight onto the slots.
      checkSinkForCtorAtArg(ins, fn, ctx, family, calleeSig, javaArgIdx);
    }
  }

  /**
   * The per-argument work of a constructor sink check.
   *
   * <p>Split out of {@link #checkSinkForCtor} so it can run once per candidate argument position.
   */
  private void checkSinkForCtorAtArg(
      TacInstruction ins,
      TacFunction fn,
      AnalysisContext ctx,
      SinkFamily family,
      String calleeSig,
      int javaArgIdx) {
    int argIdx = javaArgIdx;
    if (argIdx < 0 || argIdx >= ins.args.size()) return;
    TacOperand arg = ins.args.get(argIdx);
    if (!(arg instanceof TacOperand.TacVar av)) return;
    if (!taintedVars.containsKey(av)) return;
    // The same type gate the CALL path applies: the constructor's argument is a value of the
    // same kind, so the same question is asked of it.
    if (isIncompatibleWithExpectedType(family, fn, ctx, av)) {
      return;
    }
    // The same domain gate the CALL path applies: a constructor's argument is a value of the
    // same kind, so a tainted number reaching a string sink is the same non-match.
    if (isDomainMismatch(av)) {
      return;
    }
    // The same question the CALL path asks, asked here too: a constructor is a sink like any
    // other call, so a value that a guard already neutralized does not reach it either.
    //
    // Without this the constructor path reported findings the CALL path had suppressed: the
    // engine proved the value was safe (an allow-list of literal hosts, a bound on the
    // characters, a value confined to a literal) and the constructor reported it anyway.
    if (isNeutralizedAtTheSink(av, family, family.breakoutFor(calleeSig, fn.sourceLanguage()))) {
      LOG.debug(
          "suppressing constructor finding -- the value leaves no room for a {} attack",
          family.name());
      return;
    }
    // The same reachability question the CALL path asks, asked here too: a constructor is a
    // sink like any other call, and a source whose guards contradict each other does not
    // reach it either.
    if (isPathSuppressed(av, family, ins, ctx)) {
      return;
    }
    // Build a simple source-to-sink path for
    // the finding's flow-step list. The
    // taint path may be empty (e.g. input
    // source seeding on a fresh local) so
    // we still emit a sink step.
    List<FlowStep> argPath = taintPaths.get(av);
    List<FlowStep> fullPath;
    if (argPath == null) {
      fullPath = new ArrayList<>();
    } else {
      fullPath = new ArrayList<>(argPath);
    }
    fullPath.add(
        new FlowStep(
            "sink", "", ins.line, ins.column, calleeSig, calleeSig + " (" + family.name() + ")"));
    String msg = findingMessage(ins, family, arg);
    // same caller-origin preference as the CALL sink path (see resolveUpstreamOrigin).
    String ctorOrigin = resolveUpstreamOrigin(labelOf(av), fn, ctx);
    String ctorSourceLabel = ctorOrigin != null ? ctorOrigin : labelOf(av);
    Finding finding =
        Finding.dfa(
            rule.ruleId(),
            rule.ruleId(),
            msg,
            rule.severity(),
            rule.cwe(),
            "",
            ins.line,
            ins.column,
            "taint: " + ctorSourceLabel + " -> " + family.cweOrNull(),
            java.util.Collections.unmodifiableList(fullPath));
    // eager dual-write — build the v2 Trace
    // from the in-memory v2Builder instead of
    // upgrading the v1 path. The v2 trace has
    // specific op enums (MOVE / INPUT_READLINE /
    // SINK_SQL / ...) instead of UNKNOWN+Free.
    // v1 dataflowSteps is still byte-identical (the
    // fullPath above), so v1 consumers see no change.
    int avHandle = v2TraceHandle.getOrDefault(av, -1);
    Trace v2Trace;
    if (avHandle >= 0) {
      int sinkHandle =
          v2Builder.addSink(
              TraceNode.Op.SINK_SQL, // approximate
              List.of(new OperandRef.CallRef(calleeSig)),
              List.of(avHandle),
              calleeSig + " (" + family.name() + ")",
              "",
              ins.line,
              ins.column,
              calleeSig);
      // The trace of a finding is ITS path: the sink it reached and the nodes it was reached
      // through. Handing the builder the sinks of the whole function would put the other
      // findings' paths into this finding's trace.
      v2Trace = v2Builder.build(List.of(sinkHandle), Trace.CompressionLevel.FULL);
    } else {
      // Fallback: source handle not found
      // (e.g. v2 handle map was reset by
      // initFunction but the source
      // variable still has a taintedVars
      // entry from a prior function — rare
      // but possible). Use the lazy
      // upgrade from v1.
      v2Trace = Trace.fromFlowSteps(fullPath);
    }
    ctx.reporter().reportWithTrace(finding, v2Trace);
  }

  /**
   * Whether a value is PROVABLY not the type this sink family needs.
   *
   * <p>A family that declares no type asks nothing, so every value is reported as before. A family
   * that declares one is asked only about the types the analysis actually knows: an unknown type
   * proves nothing, and a value that may hold a compatible type keeps its finding.
   *
   * @param family the sink family
   * @param fn the function being analysed
   * @param value the value reaching the sink
   * @return whether the finding cannot apply to this value
   */
  private boolean isIncompatibleWithExpectedType(
      SinkFamily family, TacFunction fn, AnalysisContext ctx, TacOperand.TacVar value) {
    TacType expected = expectedTypeOf(family);
    if (expected == null) {
      return false;
    }
    // The scan is done here, and not when the function starts, because most functions never
    // reach a sink that asks about a type, and the scan is a pass over the instructions.
    typeEnv.resolve(fn, calleeReturnTypes(ctx));
    return typeEnv.typesOf(value).isDefinitelyIncompatibleWith(expected);
  }

  /**
   * The index of the program's callees, built the first time it is needed.
   *
   * <p>The index is a property of the program, so it survives the function boundary that clears the
   * rest of the per-function state. It is rebuilt when the program changes, which is what a checker
   * that outlives one scan needs.
   *
   * @param ctx the analysis context
   * @return the index
   */
  private CalleeReturnTypes calleeReturnTypes(AnalysisContext ctx) {
    io.github.maijunsec.plumb.tac.ir.TacProgram program = ctx == null ? null : ctx.program();
    if (calleeReturnTypes == null || calleeReturnTypesProgram != program) {
      calleeReturnTypesProgram = program;
      calleeReturnTypes = CalleeReturnTypes.of(program);
    }
    return calleeReturnTypes;
  }

  /**
   * The type a sink family needs its argument to have, when the catalogue declares one.
   *
   * <p>Null means the family says nothing about the type of the value it claims, and every value is
   * reported as before.
   *
   * @param family the family
   * @return the expected type, or null
   */
  private static TacType expectedTypeOf(SinkFamily family) {
    if (family == null) {
      return null;
    }
    return TypeCompatibility.expectedType(family.expectsType());
  }

  /**
   * Whether the tainted value's KIND rules out this rule.
   *
   * <p>The taint fact carries the kind of the value (a string, a number) and the rule declares the
   * kind it consumes. Comparing the two is a real question: a tainted NUMBER that reaches a SQL
   * sink is not SQL injection.
   *
   * <p>Two rules of the gate keep it on the conservative side, so that it can only ever remove a
   * finding the engine can PROVE is wrong:
   *
   * <ul>
   *   <li>Only a rule that consumes the kind of the VALUE is asked at all. A rule that consumes a
   *       handle is asking whether the RECEIVER is null or already closed, and the kind of the
   *       value the handle carries says nothing about that.
   *   <li>An unknown kind never suppresses. A value whose type was not known carries {@link
   *       TaintDomain.MixedTaint}, which flows into every sink.
   * </ul>
   *
   * @param value the tainted value reaching the sink
   * @return true when the value's kind provably cannot reach this rule
   */
  private boolean isDomainMismatch(TacOperand.TacVar value) {
    TaintDomain ruleDomain = rule.domain();
    if (ruleDomain == null || !ruleDomain.asksAboutValueKind()) {
      return false;
    }
    TaintFact fact = taintedVars.get(value);
    if (fact == null) {
      return false;
    }
    TaintDomain valueDomain = fact.domain();
    return valueDomain != null && !valueDomain.flowsInto(ruleDomain);
  }

  /**
   * Whether this family's attack can still be expressed with the value that reached the sink.
   *
   * <p>Two kinds of guard are answered here, and they are answered differently.
   *
   * <p><b>A guard that names the whole values.</b> An anchored alternation of plain literals admits
   * those literals and nothing else, so the value that reached the sink is one of the PROGRAM'S OWN
   * words: the caller does not choose it, and there is no payload in it whatever the sink is. That
   * is a fact about the value rather than about one family's attack, so it removes the finding for
   * every family -- and it is asked before the family, because a family that is not in the table
   * below is not suppressed on characters.
   *
   * <p><b>A guard that names only the characters.</b> The question is then asked of the CHARACTERS:
   * the value is still the client's and still reaches the sink, but an attack that needs a
   * character the allowlist excludes cannot be written down. Two things have to be true. The family
   * has to be one whose attack this engine knows the shape of -- the table says which character it
   * needs, and a family that is not in the table is never suppressed on characters. And the value's
   * bound has to exclude EVERY one of those characters: a bound that admits even one of them leaves
   * the attack open, and a finding that is lost on a probability is a finding that is lost.
   *
   * <p><b>Which characters the attack needs is asked of the SINK, not only of the family.</b> A
   * family groups many sinks, and they do not all receive the value in the same context: the XSS
   * family holds the HTML response builders AND the JSON, CSV and socket writers, and a CSV cell is
   * opened by a different character than an HTML page is. So the catalogue names the context on the
   * ENTRY -- the entry that knows what the sink receives -- and that entry decides. An entry that
   * names no context falls back to the family's own table below, and a family that is in no table
   * keeps its finding.
   *
   * <p><b>A family that is not in the table asks the CONTEXT instead.</b> A SQL statement accepts
   * an alphanumeric payload when the tainted value IS the statement's text, so a character bound
   * proves nothing there. The same value inside a quoted literal is a different case: it can only
   * change the statement by leaving the literal, and leaving it needs the quote. So when the value
   * sits inside a literal, the characters the attack needs are that quote -- and a bound that
   * excludes it removes the attack. The same value inside a literal whose quote the program doubled
   * cannot leave it at all, whatever its characters are.
   *
   * <p><b>And the context answers only for a family that receives quoted text.</b> A shell's double
   * quotes still expand {@code $(...)} and backticks, so there the quote is not what the attack
   * needs; a header attack needs CR and LF, and a redirect target is not quoted at all. So the
   * context is asked only of the families {@link #CONFINING_QUOTES_BY_FAMILY} names, and a family
   * that is not named there keeps its finding.
   *
   * @param value the tainted value reaching the sink
   * @param family the sink family
   * @param breakout the CONTEXT the sink receives the value in, when the catalogue names one for
   *     this callee; {@code null} when it names none
   * @return true when the attack cannot be expressed
   */
  private boolean isNeutralizedAtTheSink(
      TacOperand.TacVar value, SinkFamily family, BreakoutContext breakout) {
    if (family == null || value == null) return false;
    // The bound holds on the path the guard let through. The path it REJECTED is the one where the
    // value is still whatever the client sent -- and a sink there is the very finding the guard
    // was written to prevent, so it keeps it.
    if (validationGuards.isRejectBlock(currentBlockId)) return false;
    TaintFact fact = taintedVars.get(value);
    if (fact == null) return false;
    // The DESTINATION of the request is not the caller's to choose: the program checked the HOST
    // of this URL against an allow-list of literal hosts before using it. The value the sink
    // receives is not the value the allow-list named, so the proof is held against the source
    // they both come from.
    if (asksAboutDestination(family)) {
      String source = sourceKeyOf(fact.label());
      if (source != null && hostAllowlistedSources.contains(source)) {
        return true;
      }
    }
    CharsetRestriction restriction = fact.restriction();
    // The guard named the whole values: the tainted part is one of the program's own literals, so
    // there is nothing the caller put in it for any attack to use.
    if (restriction != null && restriction.isEnumerated()) return true;
    // A family whose question is "WAS THE VALUE VALIDATED before it crossed?" reads the bound
    // the other way round: for that family the bound IS the validation, so a bounded value did
    // not cross unvalidated.
    if (asksAboutValidation(family)) {
      return restriction != null;
    }
    Set<Character> needed =
        breakout != null ? breakout.characters() : BREAKOUT_CHARACTERS_BY_FAMILY.get(family.name());
    if (needed != null && !needed.isEmpty()) {
      // The family names the characters its attack needs, and they are the same whatever the
      // context is.
      if (restriction == null) return false;
      // Some contexts speak only about a value that is a PIECE of the text the program built. The
      // shell is the case: a piece of a command line can only add words to the command the program
      // named, so a bound that excludes the metacharacters closes the attack -- but a value that IS
      // the whole command line names the command, and no character bound says anything about that.
      if (breakout != null
          && breakout.needsTheFragmentQuestion()
          && !literalContexts.isFragmentOfConstantText(value)) {
        return false;
      }
      for (char c : needed) {
        if (!restriction.excludes(c)) return false;
      }
      return true;
    }
    // The family names no characters of its own. What the attack needs is decided by where the
    // tainted part sits in the text the sink receives -- but only a sink that receives QUOTED
    // TEXT has such a place, and only a family the table names has one the engine can read.
    Set<Character> confining = CONFINING_QUOTES_BY_FAMILY.get(family.name());
    if (confining == null) return false;
    LiteralContext context = literalContexts.contextOf(value);
    Character quote = context.quote();
    if (quote == null || !confining.contains(quote)) return false;
    // The quote in the value is inert: the program doubled it, so the value cannot end the
    // literal it is in and the shape of the statement cannot be changed.
    if (context.escapes(quote)) return true;
    // The value can only leave the literal by carrying the quote, and nothing proves it does
    // not.
    if (restriction == null) return false;
    if (!restriction.excludes(quote)) return false;
    // A dialect whose escape character is the backslash lets a backslash before the quote
    // escape it, so a value that may carry a backslash is not confined either.
    return restriction.excludes('\\');
  }

  /**
   * Whether this family's finding is about a value that crossed a boundary WITHOUT being validated.
   *
   * <p><b>Why a family can ask a different question.</b> For most families the question is "can the
   * attack still be expressed with these characters?", and the bound answers it: the characters the
   * attack needs are excluded, so the attack cannot be written down. A family that watches a TRUST
   * BOUNDARY asks something else: the finding is not "this payload gets through" but "this value
   * crossed from untrusted to trusted without anything checking it". For such a family a bound IS
   * the check -- an allowlist that admits only certain characters is a validation, and a value that
   * passed one did not cross unvalidated.
   *
   * <p>The default is {@code false}: a family that does not say otherwise keeps the ordinary
   * question, so nothing changes for the families that are not about validation.
   *
   * @param family the sink family
   * @return true when the family's question is about validation
   */
  protected boolean asksAboutValidation(SinkFamily family) {
    return false;
  }

  /**
   * Whether this family's finding is about WHERE a request goes.
   *
   * <p><b>Why a family can ask a different question.</b> Most families ask "can the attack still be
   * expressed with this value", and a character bound answers it. A family that watches the
   * DESTINATION of an outbound request asks something else: the finding is not "this payload gets
   * through" but "the server reaches wherever the caller said". For such a family the proof that
   * the destination is not the caller's to choose is the one that matters, and that proof is a
   * different kind of thing from a character bound.
   *
   * <p>The default is {@code false}: a family that does not say otherwise keeps the ordinary
   * question, so nothing changes for the families that are not about a destination.
   *
   * @param family the sink family
   * @return true when the family's question is about the destination of a request
   */
  protected boolean asksAboutDestination(SinkFamily family) {
    return false;
  }

  /**
   * The taint SOURCE a label names, with the engine's own bookkeeping prefixes removed.
   *
   * <p>The engine writes labels like {@code "arg-passthrough:param:customer"} and {@code
   * "rcv-passthrough:arg-passthrough:param:customer"} as a value travels. Those prefixes say HOW
   * the value reached this point, not WHERE it came from, so two values that came from the same
   * place carry different strings and a comparison on the raw label would miss the connection.
   *
   * @param label the label
   * @return the source it names, or null when the label names none
   */
  private static String sourceKeyOf(String label) {
    if (label == null) return null;
    String s = label.trim();
    while (true) {
      int colon = s.indexOf(':');
      if (colon < 0) break;
      String prefix = s.substring(0, colon);
      if (!"arg-passthrough".equals(prefix)
          && !"rcv-passthrough".equals(prefix)
          && !"callee".equals(prefix)) {
        break;
      }
      String next = s.substring(colon + 1).trim();
      if (next.isEmpty() || next.equals(s)) break;
      s = next;
    }
    return s.isEmpty() ? null : s;
  }

  /**
   * The owners whose accessor methods read the HOST out of a URL.
   *
   * <p>Matched by SIMPLE NAME, because the IR keeps the short form when the symbol solver could not
   * resolve the receiver's type.
   */
  private static final java.util.Set<String> HOST_ACCESSOR_OWNERS = java.util.Set.of("URI", "URL");

  /** The accessor methods that read a URL's host. */
  private static final java.util.Set<String> HOST_ACCESSOR_NAMES =
      java.util.Set.of("getHost", "getHostName", "getAuthority");

  /**
   * The attributes that name a URL's host.
   *
   * <p>Python's parsed URL answers {@code hostname}, and the script languages' own URL object
   * answers both {@code hostname} and {@code host}. The engine reads the attribute the program
   * wrote, so it reads both spellings.
   */
  private static final java.util.Set<String> HOST_ATTRIBUTE_NAMES =
      java.util.Set.of("hostname", "host");

  /**
   * The module functions that parse a URL into an object the program can read a host out of.
   *
   * <p>Matched by the FULL qualified name, because these are Python's own standard library: a
   * program that defines its own {@code urlparse} is a different function, and the engine must not
   * read it as the standard library's.
   */
  private static final java.util.Set<String> URL_PARSER_NAMES =
      java.util.Set.of("urllib.parse.urlparse", "urllib.parse.urlsplit");

  /**
   * The owners whose constructor parses a URL into an object.
   *
   * <p>Matched by SIMPLE NAME, because the IR keeps the short form when the symbol solver could not
   * resolve the receiver's type.
   */
  private static final java.util.Set<String> URL_CONSTRUCTOR_OWNERS = java.util.Set.of("URL");

  /** The constructors that parse a URL. */
  private static final java.util.Set<String> URL_CONSTRUCTOR_NAMES = java.util.Set.of("<init>");

  /**
   * Whether a call reads the host out of a URL.
   *
   * @param calleeSig the callee's signature; may be null
   * @return true when the call is a host accessor
   */
  private static boolean isHostAccessor(String calleeSig) {
    if (calleeSig == null) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null || !parts.hasArity() || parts.qualified().isEmpty()) return false;
    if (!parts.hasOwner()) return false;
    String owner = parts.owner();
    int ownerDot = owner.lastIndexOf('.');
    String simpleOwner = ownerDot >= 0 ? owner.substring(ownerDot + 1) : owner;
    if (!HOST_ACCESSOR_OWNERS.contains(simpleOwner)) return false;
    return HOST_ACCESSOR_NAMES.contains(parts.method());
  }

  /**
   * Record that a call produced the HOST of a tainted URL.
   *
   * <p>The host is part of the URL, so it carries the URL's taint; the engine records WHICH SOURCE
   * it came from, because that is what tells a later guard that this value is the host of the URL
   * the sink is about.
   *
   * @param ins the instruction
   */
  private void recordHostExtraction(TacInstruction ins) {
    if (ins == null) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (isHostAccessor(ins.calleeSig)) {
      // A Java-style accessor: the URL is the receiver of the call.
      if (ins.args == null || ins.args.isEmpty()) return;
      if (!(ins.args.get(0) instanceof TacOperand.TacVar receiver)) return;
      TaintFact fact = taintedVars.get(receiver);
      if (fact == null) return;
      String source = sourceKeyOf(fact.label());
      if (source == null) return;
      hostSourceLabels.computeIfAbsent(dest, k -> new java.util.LinkedHashSet<>()).add(source);
      return;
    }
    // PHP's own URL parser: `parse_url($data, PHP_URL_HOST)` -- the component the program asks
    // for is the LAST argument, and the host is what the call returns. There is no parsed object
    // to read an attribute out of: the parser hands the component back directly.
    if (isPhpUrlParser(ins.calleeSig)) {
      if (ins.args == null || ins.args.size() < 2) return;
      TacOperand component = ins.args.get(ins.args.size() - 1);
      if (!isPhpHostComponent(component)) return;
      TacOperand url = ins.args.get(ins.args.size() - 2);
      if (!(url instanceof TacOperand.TacVar urlVar)) return;
      TaintFact fact = taintedVars.get(urlVar);
      if (fact == null) return;
      String source = sourceKeyOf(fact.label());
      if (source == null) return;
      hostSourceLabels.computeIfAbsent(dest, k -> new java.util.LinkedHashSet<>()).add(source);
      return;
    }
    // A host read out of a PARSED URL: `parsed.hostname` in the script languages, which the
    // front ends lower as an ARRAYLOAD whose key is the attribute name.
    if (ins.kind == TacInstruction.Kind.ARRAYLOAD || ins.kind == TacInstruction.Kind.FIELDLOAD) {
      String attribute = hostAttributeOf(ins);
      if (attribute == null) return;
      if (!(ins.lhs1 instanceof TacOperand.TacVar receiver)) return;
      java.util.Set<String> sources = urlSourceLabels.get(receiver);
      if (sources == null || sources.isEmpty()) return;
      hostSourceLabels.computeIfAbsent(dest, k -> new java.util.LinkedHashSet<>()).addAll(sources);
    }
  }

  /**
   * The attribute a load reads, when that attribute names a URL's host.
   *
   * <p>The script languages lower an attribute read as an ARRAYLOAD whose key is the attribute's
   * NAME, so the key is a string constant; the other front ends lower it as a FIELDLOAD whose field
   * name says the same thing.
   *
   * @param ins the instruction
   * @return the attribute's name, or null when the load does not read a host
   */
  private static String hostAttributeOf(TacInstruction ins) {
    String name = null;
    if (ins.kind == TacInstruction.Kind.FIELDLOAD) {
      name = ins.fieldName;
    } else if (ins.lhs2 instanceof TacOperand.Const key
        && key.kind() == TacOperand.Const.Kind.STRING
        && key.value() instanceof String text) {
      name = text;
    }
    if (name == null) return null;
    return HOST_ATTRIBUTE_NAMES.contains(name) ? name : null;
  }

  /**
   * Record that a call PARSED a tainted URL into an object.
   *
   * <p>This is the first of the two links that connect a guard to the value the sink receives. The
   * program parses the URL it was given, and the object it gets back is the parsed form of that
   * URL: the host it will read out of it is the host of the URL the sink consumes.
   *
   * <p>The two shapes the script languages use are a module-level function -- Python's {@code
   * urllib.parse.urlparse} -- and a constructor -- the script languages' {@code new URL(...)}. The
   * difference is where the URL sits in the argument list: the module function keeps a slot for the
   * module, and a constructor does not.
   *
   * @param ins the instruction
   */
  private void recordUrlParsing(TacInstruction ins) {
    if (ins == null || !(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (ins.args == null) return;
    TacOperand url = null;
    if (ins.kind == TacInstruction.Kind.NEW) {
      if (!isUrlConstructor(ins.calleeSig)) return;
      if (ins.args.isEmpty()) return;
      url = ins.args.get(0);
    } else if (ins.kind == TacInstruction.Kind.CALL) {
      if (!isUrlParser(ins.calleeSig)) return;
      // The module occupies the first slot, so the URL is the second one.
      if (ins.args.size() < 2) return;
      url = ins.args.get(1);
    } else {
      return;
    }
    if (!(url instanceof TacOperand.TacVar urlVar)) return;
    TaintFact fact = taintedVars.get(urlVar);
    if (fact == null) return;
    String source = sourceKeyOf(fact.label());
    if (source == null) return;
    urlSourceLabels.computeIfAbsent(dest, k -> new java.util.LinkedHashSet<>()).add(source);
  }

  /**
   * PHP's own URL parser.
   *
   * <p>Matched by the FULL qualified name, because PHP writes a global function with a leading
   * backslash: {@code \parse_url}. A program that defines its own {@code parse_url} is a different
   * function, and the engine must not read it as the standard library's.
   */
  private static final java.util.Set<String> PHP_URL_PARSER_NAMES =
      java.util.Set.of("parse_url", "\\parse_url");

  /** The URL component that names the host. */
  private static final String PHP_URL_HOST_COMPONENT = "PHP_URL_HOST";

  /**
   * Whether a call parses a URL the way PHP's own standard library does.
   *
   * @param calleeSig the callee's signature; may be null
   * @return true when the call parses a URL
   */
  private static boolean isPhpUrlParser(String calleeSig) {
    if (calleeSig == null) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null || !parts.hasArity() || parts.qualified().isEmpty()) return false;
    return PHP_URL_PARSER_NAMES.contains(parts.qualified());
  }

  /**
   * Whether an operand names the HOST component of a URL.
   *
   * <p>PHP writes the component as a constant, and the side car does not model constant values, so
   * the operand is a variable whose NAME is the constant's name.
   *
   * @param op the operand
   * @return true when the operand names the host component
   */
  private static boolean isPhpHostComponent(TacOperand op) {
    String name = null;
    if (op instanceof TacOperand.TacVar v) {
      name = v.name();
    } else if (op instanceof TacOperand.Const c
        && c.kind() == TacOperand.Const.Kind.STRING
        && c.value() instanceof String text) {
      name = text;
    }
    return PHP_URL_HOST_COMPONENT.equals(name);
  }

  /**
   * Whether a call parses a URL the way Python's own standard library does.
   *
   * @param calleeSig the callee's signature; may be null
   * @return true when the call parses a URL
   */
  private static boolean isUrlParser(String calleeSig) {
    if (calleeSig == null) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null || !parts.hasArity() || parts.qualified().isEmpty()) return false;
    return URL_PARSER_NAMES.contains(parts.qualified());
  }

  /**
   * Whether a construction parses a URL the way the script languages' own URL class does.
   *
   * @param calleeSig the callee's signature; may be null
   * @return true when the construction parses a URL
   */
  private static boolean isUrlConstructor(String calleeSig) {
    if (calleeSig == null) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null || !parts.hasArity() || parts.qualified().isEmpty()) return false;
    if (!parts.hasOwner()) return false;
    String owner = parts.owner();
    int ownerDot = owner.lastIndexOf('.');
    String simpleOwner = ownerDot >= 0 ? owner.substring(ownerDot + 1) : owner;
    if (!URL_CONSTRUCTOR_OWNERS.contains(simpleOwner)) return false;
    return URL_CONSTRUCTOR_NAMES.contains(parts.method());
  }

  /**
   * Carry a value's "this is the host of a URL" property to the variable it is copied into.
   *
   * <p>A copy of a host is still that host: {@code String parsedHost = parsed.getHost();} names the
   * same value under a second name, and a guard that validates the second name is validating the
   * first.
   *
   * @param source the variable the value was copied from
   * @param dest the variable the value was copied into
   */
  private void carryHostExtraction(TacOperand.TacVar source, TacOperand.TacVar dest) {
    java.util.Set<String> sources = hostSourceLabels.get(source);
    if (sources == null || sources.isEmpty()) return;
    hostSourceLabels.computeIfAbsent(dest, k -> new java.util.LinkedHashSet<>()).addAll(sources);
  }

  /**
   * Carry a value's "this is a parsed URL" property to the variable it is copied into.
   *
   * <p>A copy of a parsed URL is that URL: {@code parsed = urlparse(data)} names the parsed form of
   * {@code data} under a second name, and the host read out of it is the host of the same URL.
   *
   * @param source the variable the value was copied from
   * @param dest the variable the value was copied into
   */
  private void carryUrlParsing(TacOperand.TacVar source, TacOperand.TacVar dest) {
    java.util.Set<String> sources = urlSourceLabels.get(source);
    if (sources == null || sources.isEmpty()) return;
    urlSourceLabels.computeIfAbsent(dest, k -> new java.util.LinkedHashSet<>()).addAll(sources);
  }

  /**
   * The bound on the characters an operand's tainted part may contain.
   *
   * @param operand the operand
   * @return the bound, or null when there is none
   */
  private CharsetRestriction restrictionOf(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar v)) return null;
    TaintFact fact = taintedVars.get(v);
    return fact == null ? null : fact.restriction();
  }

  /**
   * The bound a copy of a value carries.
   *
   * <p>A copy carries it: the copy holds the same characters. A cast to a STRING carries it too:
   * the text of the value is what the guard bounded, and the text is what a string sink receives.
   * So does a string RENDERING: Python's {@code str(x)} is the text of {@code x}, and the guard
   * idiom tests exactly that text.
   *
   * <p>Everything else drops it -- a field, an array element, an arithmetic result and a number's
   * text are not the value's own characters, and a bound that travelled with them would claim a
   * restriction nobody proved.
   *
   * @param ins the instruction that produced the copy
   * @param fact the fact of the value that was copied
   * @return the bound, or null when there is none
   */
  private static CharsetRestriction carriedRestriction(TacInstruction ins, TaintFact fact) {
    if (fact == null || fact.restriction() == null || ins == null) return null;
    return switch (ins.kind) {
      case MOVE -> fact.restriction();
      case UNARYOP -> isCastToString(ins) ? fact.restriction() : null;
      case CALL -> isStringRendering(ins) ? fact.restriction() : null;
      default -> null;
    };
  }

  /**
   * Whether an instruction renders its argument as text.
   *
   * <p>Python's {@code str(x)} is the text of {@code x}. The guard idiom tests the text -- {@code
   * re.fullmatch("^(asc|desc)$", str(data))} -- so a bound about the text belongs to the value
   * whose text it is.
   *
   * <p>Only the spellings the front ends emit are read: Python's {@code str} and {@code
   * builtins.str}, and the script languages' {@code String}. A rendering spelled some other way is
   * not read, so a bound is not claimed for it.
   *
   * @param ins the instruction; may be {@code null}
   * @return true when the instruction renders its argument as text
   */
  private static boolean isStringRendering(TacInstruction ins) {
    if (ins == null) return false;
    return RegexGuardTracker.isStringRendering(ins.calleeSig);
  }

  /**
   * What the data flow knows about the type of each value in this function.
   *
   * @return the type environment
   */
  public TypeEnv typeEnv() {
    return typeEnv;
  }

  private void checkSinkForFamily(
      TacInstruction ins,
      TacFunction fn,
      AnalysisContext ctx,
      SinkFamily family,
      String calleeSig) {
    checkSinkForFamily(ins, fn, ctx, family, calleeSig, true);
  }

  /**
   * The per-family work of a sink check.
   *
   * @param ins the sink instruction
   * @param fn the enclosing function
   * @param ctx the analysis context
   * @param family the sink family
   * @param calleeSig the callee signature
   * @param recordObservation whether the sink is recorded in the function summary
   */
  private void checkSinkForFamily(
      TacInstruction ins,
      TacFunction fn,
      AnalysisContext ctx,
      SinkFamily family,
      String calleeSig,
      boolean recordObservation) {
    // per-pattern arg index from SinkFamily
    // (yaml-configurable). Falls back to the
    // legacy sinkArgumentIndex() override for
    // checkers that haven't migrated.
    //
    // A sink symbol can carry the taint at MORE THAN ONE argument position, so every
    // candidate position is checked -- not just the first match. Spring's
    // JdbcTemplate.queryForList is the motivating case: the SQL is at index 0 in one
    // overload and the varargs at index 1 in another, and a single index forces a
    // choice that is decided by list order rather than by the semantics.
    int[] javaArgIndexes = patternArgIndexes(family, calleeSig, ins, fn.sourceLanguage());
    if (javaArgIndexes.length == 0) return;
    // The TAC CALL builder prepends the receiver to ins.args, so for instance
    // methods the Java arg index N maps to TAC
    // arg index N+1.
    //
    // The +1 is universal because EVERY call keeps a slot at args[0] --
    // NOT because every sink names an instance method. An instance call
    // puts the receiver there; a STATIC call has no receiver to put
    // there, so the front end writes a constant naming the type in its
    // place (the Java translator's type placeholder, the Go side car's
    // package slot, PHP's namespace, the TypeScript side car's owner
    // module). Either way the first USER argument is args[1], so the
    // offset is the same for both kinds of call.
    //
    // The catalogue already names static sinks -- Go's fmt.Printf and
    // fmt.Sprintf, TypeScript's util.format, PHP's sprintf -- and they
    // are matched with this same offset, so a static sink needs no
    // special case here. (The engine once carried a comment saying the
    // catalogue targeted instance methods only, and that a static sink
    // would need a checker to override the offset. That was wrong in
    // both halves: the static entries were already in the catalogue, and
    // the offset they need is the one used here.)
    //
    // RECEIVER_ARG_INDEX (-2) selects the receiver itself, which in
    // the TAC encoding is args[0] with NO offset. This is what makes
    // zero-argument sinks like ObjectInputStream#readObject reachable:
    // they have no user argument at all, and the untrusted data is the
    // stream. Before this, such a pattern fell back to defaultArgIndex (0)
    // and indexed past the end of the argument list, so the CWE-502 rule
    // was registered but structurally unreachable.
    for (int javaArgIdx : SinkFamily.resolveUserArgIndexes(javaArgIndexes, ins.args.size(), true)) {
      boolean receiverTainted = javaArgIdx == SinkFamily.RECEIVER_ARG_INDEX;
      // The declared positions are resolved against the call's OWN argument list: the
      // LAST_ARG sentinel names the last user argument, the ALL_ARGS sentinel names
      // every one of them, and the receiver slot is not a user argument.
      int userArgIdx = javaArgIdx;
      if (!receiverTainted && userArgIdx < 0) continue;
      int argIdx = receiverTainted ? 0 : userArgIdx + 1;
      if (argIdx < 0 || argIdx >= ins.args.size()) continue;
      checkSinkAtArg(
          ins, fn, ctx, family, calleeSig, userArgIdx, argIdx, receiverTainted, recordObservation);
    }
  }

  /**
   * The per-argument work of a sink check: is THIS argument tainted, and does that make a finding?
   *
   * <p>Split out of {@link #checkSinkForFamily} so the caller can run it once per candidate
   * argument position. Every early {@code return} in the body means "this argument is not a
   * finding" -- it must not stop the other positions from being checked.
   */
  private void checkSinkAtArg(
      TacInstruction ins,
      TacFunction fn,
      AnalysisContext ctx,
      SinkFamily family,
      String calleeSig,
      int javaArgIdx,
      int argIdx,
      boolean receiverTainted) {
    checkSinkAtArg(ins, fn, ctx, family, calleeSig, javaArgIdx, argIdx, receiverTainted, true);
  }

  /**
   * The per-argument work of a sink check.
   *
   * @param ins the sink instruction
   * @param fn the enclosing function
   * @param ctx the analysis context
   * @param family the sink family
   * @param calleeSig the callee signature
   * @param javaArgIdx the user-visible argument index
   * @param argIdx the TAC argument index
   * @param receiverTainted whether the tainted value is the receiver
   * @param recordObservation whether the sink is recorded in the function summary
   */
  private void checkSinkAtArg(
      TacInstruction ins,
      TacFunction fn,
      AnalysisContext ctx,
      SinkFamily family,
      String calleeSig,
      int javaArgIdx,
      int argIdx,
      boolean receiverTainted,
      boolean recordObservation) {
    TacOperand arg = ins.args.get(argIdx);
    // Record the observation with the
    // user-arg index (javaArgIdx), NOT the
    // TAC arg index (argIdx). The summary's
    // paramOpsAt(i) convention is the
    // user-arg index (i = 0 = first user
    // arg), so the Sink observation must
    // use the same convention. The earlier
    // code used argIdx (with the +1 offset),
    // which made the Sink observation's
    // argIndex one past the param range for
    // a 1-param function : summarizeFunction
    // silently dropped the Sink op in that
    // case.
    //
    // for a receiver-tainted sink the receiver is not a parameter at
    // all, so there is no param index to record. Recording -1 would make
    // summarizeFunction's `so.argIndex < params.size()` guard true for a
    // 0-param function and attribute the sink to param 0 wrongly, so we
    // skip the observation entirely. The finding is still emitted; only the
    // summary-side cross-function hint is omitted, which is correct because
    // a receiver sink has no argument to propagate.
    if (!receiverTainted && recordObservation) {
      sinkObservations.add(new SinkObservation(family, javaArgIdx));
    }
    if (!(arg instanceof TacOperand.TacVar av)) return;
    if (!taintedVars.containsKey(av)) {
      // An ARRAY whose ELEMENTS are tainted carries the same untrusted data as a tainted
      // scalar: the sink receives attacker-controlled content either way.
      //
      //     exec(new String[] {userInput});
      //
      // The array itself is not tainted -- no taint ever reached the array reference -- but its
      // element is, and the element is what the sink consumes. Without this the analysis reported
      // a clean program for a call that hands user input to a sink inside an array literal.
      ArrayTaintTracker.TaintedEntry elementTaint = arrayTaintTracker.elementTaintOf(av);
      if (elementTaint == null) return;
      reportSinkWithTaint(ins, fn, ctx, family, calleeSig, av, elementTaint.label());
      return;
    }
    // THE TYPE GATE. A value that is PROVABLY not the type the sink needs cannot be this
    // vulnerability: `os.system(42)` raises a TypeError, it does not run a command. The gate
    // fires only when EVERY type the value may hold is incompatible with the expected one,
    // because a finding that is suppressed on a probability is a finding that is lost.
    //
    // The sink OBSERVATION above is kept either way: the observation is what the function
    // summary folds, and a caller that passes a string to this function must still see the sink.
    //
    // The RECEIVER is not asked: a family's type is about the argument it claims, and the
    // receiver is the object the method is called on.
    if (!receiverTainted && isIncompatibleWithExpectedType(family, fn, ctx, av)) {
      return;
    }
    // A deserialization stream that carries a JEP-290 filter which can
    // reject is not a finding: the filter is the shipped mitigation, and
    // the bytes are the same either way -- it is the STREAM that decides.
    //
    // The check is on the RECEIVER, because the filter is installed on the
    // stream.  And it is only applied to the deserialization family: a
    // filter on an ObjectInputStream says nothing about any other sink.
    if (isDeserializationFamily(family) && deserializationFilters.restricts(av)) {
      LOG.debug(
          "suppressing deserialization finding -- the stream {} has a filter that can reject",
          av.name());
      return;
    }
    // this parameter is tainted here only because of the entry-boundary seed, and only
    // because of it when its own name is the recorded source. If every resolved call site
    // proved the value clean, that taint is not real and the finding is a false positive.
    //
    // Deliberately narrow, for two reasons. It requires the source label to BE the parameter's
    // own name, so a taint that travelled ("param:x -> concat -> param:y") keeps its distinct
    // head and still reports. And it requires positive proof of cleanliness at every call site,
    // because the absence of a taint label is not proof: a variable only gains a label once
    // something tainted reaches it, so an unlabelled variable is usually "unanalysed", not "safe".
    if (fn != null) {
      int r1109ParamIdx = fn.params().indexOf(av);
      // Compare the PARAM NAME, not the whole label: a framework-bound parameter carries a
      // qualifier after the name ("param:customer@spring-mvc:RequestParam"), and the
      // suppression must still apply to it. The suppression proves the VALUE is clean at
      // every call site; that proof does not depend on how the source is named.
      String avLabel = labelOf(av);
      String avParamName = FrameworkEntryPoints.paramNameOf(avLabel);
      if (r1109ParamIdx >= 0
          && ctx.isParamAlwaysClean(fn, r1109ParamIdx)
          && avParamName != null
          && avParamName.equals(av.name())) {
        LOG.debug(
            "suppressing sink finding -- {}{} is tainted only by the entry seed and every"
                + " call site proves it clean",
            fn.signature(),
            r1109ParamIdx);
        return;
      }
    }
    // Domain check: the fact says what KIND of value the tainted thing is, and the rule says
    // what KIND it consumes. A tainted NUMBER that reaches a SQL sink is not SQL injection, and
    // the engine can prove it.
    //
    // This used to compare the rule's domain with ITSELF, which could not fail: the fact did
    // not carry a domain, so there was nothing to compare against. Now the fact carries one.
    //
    // The gate is asked only when the rule consumes the kind of the VALUE. A rule that consumes
    // a handle is asking about the receiver, not about what the handle carries, so it never
    // loses a finding to this. And an unknown kind never suppresses: a value whose type was
    // not known carries MixedTaint, which flows into every sink.
    if (isDomainMismatch(av)) {
      LOG.debug(
          "suppressing sink finding -- a tainted {} value cannot reach a {} sink",
          taintedVars.get(av).domain().label(),
          rule.domain().label());
      return;
    }
    // A template that renders every value escaped cannot carry an HTML injection, however
    // tainted the value is.
    //
    // The template is the PROGRAM's own text -- a literal -- and it is the only thing that says
    // how the value will be rendered: the same tainted value is safe in a template that escapes
    // it and dangerous in one that does not. So when the catalogue says this sink renders a
    // template, and the template is a literal that escapes everything, the finding goes away.
    //
    // The check is narrow on purpose: a template the engine does not recognise, a template that
    // is not a literal, and a sink the catalogue does not name as a template sink all keep
    // their finding.
    if (templateEscapesEverything(ins, fn, family, calleeSig)) {
      LOG.debug("suppressing sink finding -- the template renders every value escaped");
      return;
    }
    // An XML parser that is told NOT to expand entities cannot be made to read a file: the
    // entity the attacker declares stays text, and nothing is fetched to replace it.
    //
    // The parser's options are the program's own words about what it will resolve, and the
    // engine reads them off the call: the options object is a map the program built out of
    // constants, and the option that matters is the one that says the entities stay entities.
    if ("xxe.sinks".equals(family.name()) && validationGuards.parsesWithoutExpandingEntities(ins)) {
      LOG.debug("suppressing sink finding -- the parser is told not to expand entities");
      return;
    }
    // The attack has to be EXPRESSIBLE to be a finding, and it is expressible only if the
    // tainted value can still change what the sink consumes. Two things can stop it: the
    // characters the attack needs are excluded, and the value cannot leave the literal it
    // sits in.
    if (isNeutralizedAtTheSink(av, family, family.breakoutFor(calleeSig, fn.sourceLanguage()))) {
      LOG.debug(
          "suppressing sink finding -- the value leaves no room for a {} attack", family.name());
      return;
    }
    // Path-condition verification.
    // If a solver bridge is configured and
    // the subclass has a non-null
    // path-condition string for this
    // sink, ask the bridge whether the
    // path is satisfiable. UNSAT means
    // the source-to-sink path can't
    // actually be taken (e.g. the source
    // value is provably guarded by a
    // check that rejects it before the
    // sink call), so we suppress the
    // finding to eliminate the false
    // positive. SAT / UNKNOWN are treated
    // as "could be reachable" : emit
    // normally.
    if (isPathSuppressed(av, family, ins, ctx)) {
      // The path is provably
      // unreachable : suppress
      // the finding.
      return;
    }
    // Build the structured source-to-sink trace.
    // The path of the sink arg is the source-to-here
    // path; we append a final "sink" step recording
    // the call site (line / column / callee / family).
    List<FlowStep> argPath = taintPaths.get(av);
    List<FlowStep> fullPath;
    if (argPath == null) {
      fullPath = new ArrayList<>();
    } else {
      fullPath = new ArrayList<>(argPath);
    }
    fullPath.add(
        new FlowStep(
            "sink", "", ins.line, ins.column, calleeSig, calleeSig + " (" + family.name() + ")"));
    // Emit the Z3 path condition (if any) as a
    // "z3-fact" FlowStep. The AI dedup agent's
    // get_dataflow_trace_with_facts tool reads these
    // and the FP reducer uses them to reason about
    // whether the path is reachable. We always emit
    // (even when pathConditionForSink returns null)
    // because composePathCondition is a no-op when
    // the subclass didn't override. The role "z3-fact"
    // is recognised by GetDataflowTraceWithFactsTool
    // and rendered as "Z3 path condition: ...".
    if (solverBridge != null && pathVerificationEnabled()) {
      String local = pathConditionForSink(av, family, ins, ctx);
      String composed = composePathCondition(local);
      if (!composed.isEmpty()) {
        fullPath.add(new FlowStep("z3-fact", "", -1, -1, "", "Z3 path condition: " + composed));
      }
    }
    // Emit the finding.
    String msg = findingMessage(ins, family, arg);
    // prefer the caller's real taint origin over this function's own entry-boundary
    // `param:<name>` label, so a finding inside a sink method names where the value actually
    // came from. See resolveUpstreamOrigin for why this can only be resolved here.
    String origin = resolveUpstreamOrigin(labelOf(av), fn, ctx);
    String sourceLabel = origin != null ? origin : labelOf(av);
    Finding finding =
        Finding.dfa(
            rule.ruleId(),
            rule.ruleId(),
            msg,
            rule.severity(),
            rule.cwe(),
            "", // filePath filled in by reporter / post-processor
            ins.line,
            ins.column,
            "taint: " + sourceLabel + " -> " + family.cweOrNull(),
            java.util.Collections.unmodifiableList(fullPath));
    // eager dual-write — build the v2 trace
    // from the in-memory v2Builder instead of
    // upgrading the v1 path. The v2 trace has
    // specific op enums (MOVE / INPUT_READLINE /
    // SINK_SQL / ...) instead of UNKNOWN+Free.
    // v1 dataflowSteps is still byte-identical (the
    // fullPath above), so v1 consumers see no change.
    int avHandle = v2TraceHandle.getOrDefault(av, -1);
    Trace v2Trace;
    if (avHandle >= 0) {
      int sinkHandle =
          v2Builder.addSink(
              TraceNode.Op.SINK_SQL,
              List.of(new OperandRef.CallRef(calleeSig)),
              List.of(avHandle),
              calleeSig + " (" + family.name() + ")",
              "",
              ins.line,
              ins.column,
              calleeSig);
      // The trace of a finding is ITS path (see the constructor-sink path above).
      v2Trace = v2Builder.build(List.of(sinkHandle), Trace.CompressionLevel.FULL);
    } else {
      // Fallback: source handle not found.
      v2Trace = Trace.fromFlowSteps(fullPath);
    }
    ctx.reporter().reportWithTrace(finding, v2Trace);
  }

  /**
   * Report a sink finding for an argument whose taint comes from a source OTHER than the argument
   * variable itself -- currently: an array whose ELEMENTS are tainted.
   *
   * <p>The argument variable is not in {@link #taintedVars}, so the ordinary path cannot be used.
   * The taint label is supplied instead.
   *
   * @param ins the sink call
   * @param fn the enclosing function
   * @param ctx the analysis context
   * @param family the sink family
   * @param calleeSig the callee signature
   * @param av the argument variable
   * @param label the taint label to report
   */
  private void reportSinkWithTaint(
      TacInstruction ins,
      TacFunction fn,
      AnalysisContext ctx,
      SinkFamily family,
      String calleeSig,
      TacOperand.TacVar av,
      String label) {
    List<FlowStep> fullPath = new ArrayList<>();
    fullPath.add(
        new FlowStep(
            "sink", "", ins.line, ins.column, calleeSig, calleeSig + " (" + family.name() + ")"));
    String msg = findingMessage(ins, family, av);
    String origin = resolveUpstreamOrigin(label, fn, ctx);
    String sourceLabel = origin != null ? origin : label;
    Finding finding =
        Finding.dfa(
            rule.ruleId(),
            rule.ruleId(),
            msg,
            rule.severity(),
            rule.cwe(),
            "", // filePath filled in by reporter / post-processor
            ins.line,
            ins.column,
            "taint: " + sourceLabel + " -> " + family.cweOrNull(),
            java.util.Collections.unmodifiableList(fullPath));
    // No v2 handle for the array itself, so the v1 path is the trace.
    Trace v2Trace = Trace.fromFlowSteps(fullPath);
    ctx.reporter().reportWithTrace(finding, v2Trace);
  }

  /**
   * Subclass hook: build a path-condition string for the given source operand flowing into the
   * given sink family. Return {@code null} (the default) to skip the bridge verification : every
   * finding fires. Return a non-empty predicate string to ask the configured {@link SolverZ3Bridge}
   * whether the path is satisfiable; UNSAT results suppress the finding.
   *
   * <p>small arithmetic / boolean grammar as {@link
   * io.github.maijunsec.plumb.dfa.solver.LocalSolverBridge}. Typical usage: a subclass that knows
   * its source is guarded by an {@code if (input != null)} check can return {@code "input != null
   * && !input.isEmpty()"} so the bridge can decide whether the null/empty path is actually taken.
   * When in doubt, return {@code null} (emit normally) : the bridge is strictly a false-positive
   * filter, never a false-negative one.
   *
   * <p>THE BASE IMPLEMENTATION DOES NOT RETURN NULL. It builds a condition from the guards the
   * function proved, which is what makes the solver reachable for every rule instead of only for
   * the ones that override this hook. The condition it builds is deliberately narrow -- see {@link
   * #guardPathCondition(AnalysisContext)} -- because a condition that is too strong suppresses real
   * findings.
   */
  protected String pathConditionForSink(
      TacOperand.TacVar arg, SinkFamily family, TacInstruction call, AnalysisContext ctx) {
    return guardPathCondition(arg, ctx);
  }

  /**
   * Is the source-to-sink path for this argument provably unreachable?
   *
   * <p>The single place the path-condition verification happens. Both sink paths go through it: the
   * CALL path ({@link #checkSinkAtCall}) and the constructor path ({@link #checkSinkAtNew}). They
   * are separate code paths because a constructor's arguments are the raw argument list without a
   * receiver, but the question they ask about reachability is the same one.
   *
   * <p>The answer is {@code true} only when the solver proves the condition UNSATISFIABLE. SAT and
   * UNKNOWN both mean "the path could be real", and the finding stands.
   *
   * @param av the tainted argument flowing into the sink
   * @param family the sink family
   * @param ins the sink instruction
   * @param ctx the analysis context
   * @return true when the finding must be suppressed
   */
  private boolean isPathSuppressed(
      TacOperand.TacVar av, SinkFamily family, TacInstruction ins, AnalysisContext ctx) {
    if (!pathVerificationEnabled()) return false;
    // The arithmetic contradiction first, and it does not go through the solver.
    //
    // It is the cheap exact answer for the most common contradiction -- two bounds on the same
    // variable that no value satisfies both -- and it needs no solver at all. But it is NOT the
    // whole question: it compares the guards two at a time, and it ignores a guard that excludes
    // a value (`!=`). So `x >= 5 && x <= 5 && x != 5` is no contradiction for it, while it is one
    // for a solver that reads the conjunction as a whole.
    //
    // That is why the solver is asked too, below, and why it is asked the WHOLE path condition:
    // giving it the contradictory pair alone would hand it the very question the arithmetic check
    // has already answered, and its answer could only ever agree.
    if (sourceHasContradictoryGuards(av, ctx)) {
      return true;
    }
    if (solverBridge == null) return false;
    String pc = pathConditionForSink(av, family, ins, ctx);
    String composed = composePathCondition(pc);
    if (composed.isEmpty()) return false;
    // The SATISFIABILITY question, not the evaluation question: every identifier in the
    // condition is a value the program has not pinned down, so the question is whether some
    // assignment of values satisfies the condition. The two bridges answer it the same way, so
    // the answer does not depend on whether this machine has the native solver.
    SolverZ3Bridge.Result r = solverBridge.checkSatisfiable(composed);
    return r == SolverZ3Bridge.Result.UNSAT;
  }

  /**
   * Do the guards proved about this source contradict each other?
   *
   * <p>Two bounds on the same variable that no value can satisfy both: {@code n > 5} and {@code n <
   * 3}. The source cannot hold such a value, so it cannot reach the sink.
   *
   * <p>Only the SOURCE variable's guards are consulted. A guard on another variable says nothing
   * about whether this source reaches the sink, and including it would make the claim stronger than
   * the question being asked.
   */
  private boolean sourceHasContradictoryGuards(TacOperand.TacVar av, AnalysisContext ctx) {
    if (io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.findContradiction(
            sourceGuardFacts(av, ctx))
        != null) {
      return true;
    }
    // The value may also have arrived through a CALLEE. When EVERY condition the callee
    // published for that release is contradictory, the value cannot have arrived at all --
    // so the tainted value does not reach the sink.
    java.util.List<
            java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>>
        alternatives = importedReturnAlternatives(av, ctx);
    if (alternatives.isEmpty()) return false;
    for (java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
        alt : alternatives) {
      if (alt.isEmpty()) return false;
      if (io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.findContradiction(alt)
          == null) {
        return false;
      }
    }
    return true;
  }

  /**
   * The guards proved about this source variable, in the form the translator needs.
   *
   * <p>ONLY THE SOURCE VARIABLE'S GUARDS ARE COLLECTED, and that restriction is what makes this
   * sound in a flow-insensitive analysis:
   *
   * <ul>
   *   <li>A guard on some other variable says nothing about whether this source can reach the sink,
   *       so including it would make the claim stronger than the question being asked.
   *   <li>Two guards recorded at different points in the function are not both in force at the
   *       sink. Treating them as if they were would produce a condition that is UNSAT for a path
   *       that exists, and suppress a real finding.
   * </ul>
   *
   * <p>The second bullet is why the guards are read AT THE SINK'S POSITION rather than from the
   * function's whole guard set. The tracker keeps an active stack — a guard is pushed on its BRANCH
   * and popped at the end of its block — so the guards in force at an instruction are exactly the
   * ones its path establishes. Reading the function-wide union instead would produce a conjunction
   * over guards that cannot all hold at once.
   */
  private java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
      sourceGuardFacts(TacOperand.TacVar av, AnalysisContext ctx) {
    java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact> out =
        new java.util.ArrayList<>(2);
    if (ctx == null || av == null) return out;
    io.github.maijunsec.plumb.dfa.taint.GuardTracker tracker = ctx.functionGuards();
    if (tracker == null) return out;
    // The guards in force AT THE SINK. When the position is unknown (a checker used
    // standalone, or a pre-pass that did not record positions) there are NO guards: the
    // function-wide union is not a substitute, because guards from different branches are not
    // both in force at the sink.
    java.util.List<io.github.maijunsec.plumb.dfa.taint.GuardTracker.Guard> guards =
        pathScopedGuards(tracker, ctx);
    if (guards == null || guards.isEmpty()) return out;
    // The guards that talk about the VALUE reaching the sink -- not only about the
    // sink argument's own NAME. A copy makes two names one value, and the guard is
    // usually written on one of them while the sink receives the other:
    //
    //     int copy = n;
    //     if (copy > 5 && copy < 3) { sink(n); }
    //
    // The names differ, the value does not. Without this the condition was empty and
    // the solver was never asked anything.
    //
    // The facts are re-spelled with the sink argument's name, because after the
    // merge they are statements about ONE value: two facts about the same value
    // have to carry the same name for the contradiction check to compare them.
    java.util.Set<String> sameValue =
        valueAliases.groupAt(av.name(), ctx.currentInstructionIndex());
    for (io.github.maijunsec.plumb.dfa.taint.GuardTracker.Guard g : guards) {
      if (g == null) continue;
      String guarded = g.boundedVar().name();
      if (!sameValue.contains(guarded)) continue;
      out.add(
          new io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact(
              av.name(), g.op(), g.literalDescription(), g.isArrayLengthBound()));
    }
    return out;
  }

  /**
   * The guards in force at the sink, or {@code null} when the position is not known.
   *
   * <p>{@code null} means "the position is unknown", and the caller reads that as <b>no guards</b>
   * — not as "the function's whole guard set". The two are very different, and the difference is
   * the difference between a sound answer and a wrong one: the guards of a function are recorded on
   * branches, and two of them from different branches are not both in force at the sink. Conjoining
   * them can make a path look unreachable that is perfectly reachable.
   *
   * <p>So when the position is unknown there is no path condition, and the finding stands.
   */
  private java.util.List<io.github.maijunsec.plumb.dfa.taint.GuardTracker.Guard> pathScopedGuards(
      io.github.maijunsec.plumb.dfa.taint.GuardTracker tracker, AnalysisContext ctx) {
    int idx = ctx.currentInstructionIndex();
    if (idx < 0) return null;
    if (!tracker.hasRecordedPositions()) return null;
    return tracker.guardsAt(idx);
  }

  /**
   * The path condition built from the guards proved about the SOURCE variable, or {@code null} when
   * there is nothing to say.
   *
   * <p>The condition is the conjunction of EVERY guard in force at the sink on the source variable
   * — not just a contradictory pair of them.
   *
   * <p>That is the point of the change. The solver is asked "is this path reachable?", and the
   * question it can answer is about the whole condition: a solver reads a conjunction as a whole,
   * so it sees contradictions that no pairwise comparison sees. {@code x >= 5 && x <= 5 && x != 5}
   * is one: no single pair of those guards conflicts, but no value satisfies all three.
   *
   * <p>Handing the solver only the contradictory pair — which is what this used to do — handed it
   * the very question the arithmetic check had already answered, so its answer could only ever
   * agree, and the solver contributed nothing to the decision.
   *
   * <p>The condition is also what the finding shows: it is the path condition that was checked and
   * found satisfiable, which is the fact a reader of the finding needs.
   */
  private String guardPathCondition(TacOperand.TacVar arg, AnalysisContext ctx) {
    String condition =
        io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.conjunction(
            sourceGuardFacts(arg, ctx));
    // The value may also have arrived through a CALLEE, under conditions the callee
    // published. Those conditions are about the same value at an earlier point, so they
    // are CONJOINED with the caller's own: the value is here only if the caller's path
    // holds AND the callee released it.
    String imported = importedReturnCondition(arg, ctx);
    if (condition.isEmpty()) {
      return imported.isEmpty() ? null : imported;
    }
    if (imported.isEmpty()) {
      return condition;
    }
    return "(" + condition + ") && (" + imported + ")";
  }

  /**
   * Set the path-condition verification bridge. Pass {@code null} to disable verification (the
   * default). The bridge is used by {@link #checkSinkAtCall} to filter findings whose
   * source-to-sink path is provably unsatisfiable under the subclass's {@link
   * #pathConditionForSink}.
   */
  public void setSolverBridge(SolverZ3Bridge bridge) {
    this.solverBridge = bridge;
  }

  /**
   * The currently-configured solver bridge ({@code null} if verification is disabled). Exposed for
   * tests.
   */
  public SolverZ3Bridge solverBridge() {
    return solverBridge;
  }

  /**
   * Record the callee's return-value objects on the caller's destination.
   *
   * <p>The operation carries the alloc sites as LABELS ({@code site.type@context}), because an
   * {@code Operation} is a value type and must not embed the solver's internals. The solver's
   * {@code Obj} is reconstructed from the label so the caller records the SAME identities the
   * solver holds -- not a parallel set that happens to look similar.
   *
   * <p>No-op when there is no destination (a void call), no solver (the engine did not solve
   * points-to), or no known object matching the label. The last case is the important one: an
   * unknown label means "the solver may have changed since the summary was built", and the
   * conservative response is to record nothing rather than to guess.
   */
  private void applyReturnPointsTo(
      TacInstruction ins, AnalysisContext ctx, Operation.PointsToPropagate pts) {
    if (ins == null || ctx == null || pts == null) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver = ctx.pointsToSolver();
    if (solver == null) return;
    io.github.maijunsec.plumb.tac.ir.TacFunction fn = ctx.currentFunction();
    if (fn == null) return;
    java.util.Set<String> labels = pts.allocSites();
    if (labels == null || labels.isEmpty()) return;
    // The solver holds the authoritative object identities. A label that names
    // no known object is stale, and a stale label must not be recorded as a
    // fresh allocation.
    java.util.Set<io.github.maijunsec.plumb.dfa.points.AbstractObject.Obj> objects =
        new java.util.LinkedHashSet<>();
    for (io.github.maijunsec.plumb.dfa.points.AbstractObject.Obj o : solver.allObjects()) {
      if (o != null && labels.contains(o.label())) {
        objects.add(o);
      }
    }
    if (objects.isEmpty()) return;
    try {
      solver.addPointsTo(identityOf(fn), dest, objects);
    } catch (RuntimeException e) {
      // A points-to update that fails costs the refinement, not the analysis.
    }
  }

  /**
   * For a CALL whose callee has a {@link FunctionSummary} in the cache, check whether any of the
   * callee's parameters carry a {@link Operation.TaintPropagate}; if so, mark the corresponding
   * caller-side argument as tainted (and propagate forward from there via the usual MOVE / BINOP
   * rules).
   */
  /**
   * Heuristic check: is this type a "user-arg value type" that we should NOT treat as a class
   * receiver? The IR builder encodes {@code String u} as {@code
   * TacType.ofClass("java.lang.String")} (Kind.CLASS), not as {@code TacType.STRING} (Kind.STRING).
   * The same is true for primitive wrappers (Integer, Long, Boolean, etc.) : they all become CLASS
   * TacVars with the {@code java.lang.X} FQN. Without this guard, the receiver-detection heuristic
   * at the call site (see {@code propagateTaintFromCalleeSummary}) would misclassify {@code u} as a
   * cross-instance receiver for {@code this.setData(u)} calls (where the IR builder emits {@code
   * args=[u]} without a leading {@code this}). An earlier draft missed this; the current guard
   * restores the "default to this" behavior for same-class calls where the user arg happens to be a
   * value-typed TacVar.
   */
  private static boolean isLikelyUserArgType(TacType t) {
    // Delegate to
    // {@link FieldOpClassifier#isLikelyUserArgType}
    // (the canonical home for this
    // package-prefix heuristic).
    return FieldOpClassifier.isLikelyUserArgType(t);
  }

  /**
   * The call string identifying the call site this instruction represents.
   *
   * <p><b>What it is.</b> The caller's signature and the instruction's index inside the caller,
   * joined by {@code #}. Two calls to the same function from the same caller therefore have two
   * different call strings, and two calls from different callers have two different ones too.
   *
   * <p><b>Why that format.</b> It is the format {@link
   * io.github.maijunsec.plumb.dfa.points.PointsToSolver} already builds for its own contexts. The
   * engine has two context-sensitive mechanisms, and they are easier to reason about when they
   * speak the same vocabulary than when each has its own.
   *
   * <p><b>Why the index comes from the context and not from the call graph.</b> The call graph's
   * {@code CallSite.callerInstructionIndex} is {@code -1} in six of the nine places a call site is
   * constructed -- including every strategy named {@code 1cfa} and {@code 2cfa}, which are the ones
   * a reader would most expect to carry a call site. The instruction index, by contrast, is
   * recorded by the engine before each instruction is analysed, so it is available wherever the
   * analysis actually is.
   *
   * <p><b>Why it can be empty.</b> The index is not known when the instruction is not being walked
   * (a summary-building pass, for instance). An empty call string means "no context", and the
   * lookup then falls back to the context-free summary.
   *
   * @param ctx the analysis context
   * @return the call string, or the empty string when it cannot be determined
   */
  private static String callStringOf(AnalysisContext ctx) {
    if (ctx == null) return io.github.maijunsec.plumb.dfa.summary.SummaryKey.NO_CALL_STRING;
    int index = ctx.currentInstructionIndex();
    if (index < 0) return io.github.maijunsec.plumb.dfa.summary.SummaryKey.NO_CALL_STRING;
    TacFunction caller = ctx.currentFunction();
    if (caller == null) return io.github.maijunsec.plumb.dfa.summary.SummaryKey.NO_CALL_STRING;
    String sig = caller.signature();
    if (sig == null || sig.isEmpty())
      return io.github.maijunsec.plumb.dfa.summary.SummaryKey.NO_CALL_STRING;
    return sig + "#" + index;
  }

  /**
   * The TAC argument index a formal parameter lands on at this call site.
   *
   * <p>The convention is the one the rest of the engine uses: an INSTANCE call keeps the receiver
   * at {@code args[0]}, so user argument {@code i} is at {@code args[i + 1]}; a STATIC call has no
   * receiver object, so user argument {@code i} is at {@code args[i]}. The two-tier fallback tries
   * the instance position first and falls back to the static one.
   *
   * <p>Every consumer of that convention has to agree on it -- the in-direction binding, the
   * call-site projection and the by-reference write-back all read the SAME mapping. If one of them
   * used a different one, a call site's argument would land on one formal in that consumer and on
   * another in the next, and the taint would be attributed to the wrong parameter.
   *
   * @param ins the CALL instruction
   * @param formalIndex the zero-based index of the formal parameter (user arguments only; the
   *     receiver is not one of them)
   * @return the TAC argument index, or -1 when the call passes no such argument
   */
  private static int callArgIndexForFormal(TacInstruction ins, int formalIndex) {
    int instancePosition = formalIndex + 1;
    if (instancePosition < ins.args.size()) {
      return instancePosition;
    }
    if (formalIndex < ins.args.size()) {
      return formalIndex;
    }
    return -1;
  }

  /**
   * Can the call at this instruction NOT complete normally on this path?
   *
   * <p>The callee may publish a PRECONDITION on one of its formal parameters: "this parameter has
   * to satisfy P, or the call throws". The precondition is instantiated on the argument THIS call
   * passes and conjoined with the caller's own guards on that argument -- the two are about the
   * same variable, at the same point, so they can contradict each other. When they do, the solver
   * says UNSAT, and the answer is: the callee throws here, so the call never returns.
   *
   * <p><b>Why the answer matters.</b> A call that never returns does not assign its destination,
   * and does not write into the caller's variables. So nothing the callee returns can reach the
   * caller's sink, and a taint that would have travelled through this call does not travel through
   * it. That is the ONLY cross-function contradiction the taint path can use: a guard the callee
   * holds on its own variables, or on its return value, is about a variable the caller knows
   * nothing about, at a point the caller's own guards do not describe.
   *
   * <p><b>Why the caller's guards must be path-scoped.</b> The function-wide union is a statement
   * about no path at all: {@code n > 5} from one branch and {@code n < 3} from another can both
   * hold, just not at the same time. Conjoining that union with the precondition would make the
   * conjunction UNSAT for a path that exists, and suppress a real finding.
   *
   * @param ins the CALL instruction
   * @param ctx the analysis context
   * @param calleeSummary the callee's CONTEXT-FREE summary
   * @return true when the callee provably throws at this call
   */
  private boolean callCannotCompleteNormally(
      TacInstruction ins, AnalysisContext ctx, FunctionSummary calleeSummary) {
    if (solverBridge == null || ins == null || ins.args == null || ctx == null) return false;
    if (calleeSummary == null) return false;
    if (!pathVerificationEnabled()) return false;
    for (Map.Entry<Integer, Set<Operation>> entry : calleeSummary.paramOps().entrySet()) {
      int formal = entry.getKey();
      int callArgIdx = callArgIndexForFormal(ins, formal);
      if (callArgIdx < 0 || callArgIdx >= ins.args.size()) continue;
      if (!(ins.args.get(callArgIdx) instanceof TacOperand.TacVar av)) continue;
      // The alternatives: several preconditions for one formal are the requirements of
      // several same-signature variants, and the call completes normally when ANY of them does.
      List<String> alternatives = new ArrayList<>();
      List<List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>>
          alternativeFacts = new ArrayList<>();
      for (Operation op : entry.getValue()) {
        if (op instanceof Operation.SolverZ3Precondition pre) {
          String instantiated = instantiateOn(pre, av.name());
          if (instantiated != null && !instantiated.isEmpty()) {
            alternatives.add(instantiated);
            alternativeFacts.add(instantiateFacts(pre, av.name()));
          }
        }
      }
      if (alternatives.isEmpty()) continue;
      // The caller's own guards on the argument, at this call. Null means the position is
      // unknown, and then no reasoning is possible.
      List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact> facts =
          pathScopedGuardFacts(av, ctx);
      if (facts == null || facts.isEmpty()) continue;
      String callerCondition =
          io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.conjunction(facts);
      if (callerCondition.isEmpty()) continue;
      // The solver, and the arithmetic, are both asked. Either one deciding that the
      // conjunction is unsatisfiable is enough to conclude that the callee throws here.
      //
      // Both questions are SATISFIABILITY questions -- every identifier in them stands for a
      // value the program has not pinned down -- so they are asked as such, through
      // checkSatisfiable. The arithmetic is the portable one: a contradiction between two bounds
      // on the SAME variable is a statement about arithmetic, and interval arithmetic decides it
      // exactly. The solver now decides the same shapes exactly as well, so the answer does not
      // depend on whether this machine has the native library.
      String alternativesCondition = "(" + String.join(") || (", alternatives) + ")";
      // The alternatives must be satisfiable on their own. A vacuous disjunction would make
      // EVERY call look like a throwing call, which would be a false suppression.
      boolean alternativesSatisfiable = true;
      for (String alternative : alternatives) {
        if (solverBridge.checkSatisfiable("(" + alternative + ")") == SolverZ3Bridge.Result.UNSAT) {
          alternativesSatisfiable = false;
          break;
        }
      }
      if (!alternativesSatisfiable) continue;
      String composed = "(" + alternativesCondition + ") && (" + callerCondition + ")";
      if (solverBridge.checkSatisfiable(composed) == SolverZ3Bridge.Result.UNSAT) {
        return true;
      }
      for (List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
          alternative : alternativeFacts) {
        List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact> together =
            new ArrayList<>(facts);
        together.addAll(alternative);
        if (io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.findContradiction(
                together)
            != null) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * The precondition's structured requirements, with the callee's formal parameter name replaced by
   * the caller's variable name.
   */
  private static List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
      instantiateFacts(Operation.SolverZ3Precondition pre, String actualName) {
    List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact> out =
        new ArrayList<>();
    if (pre == null || actualName == null || actualName.isEmpty()) return out;
    for (io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact f :
        pre.requirements()) {
      if (f == null) continue;
      out.add(
          new io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact(
              actualName, f.operator(), f.literal(), f.arrayLengthBound()));
    }
    return out;
  }

  /**
   * The precondition with the callee's formal parameter name replaced by the caller's variable
   * name, so that the two sides of the conjunction are about the same variable.
   *
   * @param pre the callee's precondition
   * @param actualName the caller's variable name for the argument
   * @return the instantiated predicate, or {@code null} when it cannot be instantiated
   */
  private static String instantiateOn(Operation.SolverZ3Precondition pre, String actualName) {
    if (pre == null || actualName == null || actualName.isEmpty()) return null;
    String predicate = pre.predicate();
    if (predicate == null || predicate.isEmpty()) return null;
    Set<String> vars = pre.pathVars();
    if (vars == null || vars.size() != 1) {
      // The caller does not know which callee variable the predicate is about, so it cannot
      // substitute. Refusing is the conservative answer.
      return null;
    }
    String formalName = vars.iterator().next();
    if (formalName == null || formalName.isEmpty()) return null;
    if (formalName.equals(actualName)) return predicate;
    // Whole-word replacement: the name must not be substituted inside a longer identifier.
    String pattern =
        "(?<![A-Za-z0-9_])" + java.util.regex.Pattern.quote(formalName) + "(?![A-Za-z0-9_])";
    return predicate.replaceAll(pattern, java.util.regex.Matcher.quoteReplacement(actualName));
  }

  /**
   * The guards in force at the current instruction, about one variable, or {@code null} when the
   * position is not known.
   *
   * <p>The difference from {@link #sourceGuardFacts} matters here: that one falls back to the
   * function-wide union when the position is unknown, which is the safe answer for a question about
   * "can this source reach this sink". It is NOT the safe answer for a question about whether the
   * CALLER's own guards contradict the callee's precondition, because there a contradiction would
   * suppress a finding.
   */
  private List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
      pathScopedGuardFacts(TacOperand.TacVar av, AnalysisContext ctx) {
    if (ctx == null || av == null) return null;
    io.github.maijunsec.plumb.dfa.taint.GuardTracker tracker = ctx.functionGuards();
    if (tracker == null) return null;
    List<io.github.maijunsec.plumb.dfa.taint.GuardTracker.Guard> guards =
        pathScopedGuards(tracker, ctx);
    if (guards == null) return null;
    List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact> out =
        new ArrayList<>(2);
    for (io.github.maijunsec.plumb.dfa.taint.GuardTracker.Guard g : guards) {
      if (g == null) continue;
      if (!g.boundedVar().name().equals(av.name())) continue;
      out.add(
          new io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact(
              g.boundedVar().name(), g.op(), g.literalDescription(), g.isArrayLengthBound()));
    }
    return out;
  }

  /**
   * Project a callee's summary through this call site's binding.
   *
   * <p>The binding is computed from the call site's own tainted arguments: each tainted user
   * argument is bound to the formal parameter it lands on, following the same two-tier offset
   * convention the rest of this method uses (an instance call keeps the receiver at {@code
   * args[0]}, so user argument 0 is at {@code args[1]}; a static call has no receiver, so user
   * argument 0 is at {@code args[0]}).
   *
   * <p>When there is no binding to apply -- no tainted argument at this call site, or no call
   * string -- the context-free summary is returned unchanged. That is the sound answer: it is the
   * union over every call site, so nothing can be lost by keeping it.
   *
   * @param ins the CALL instruction
   * @param ctx the analysis context
   * @param summaryKey the key the callee's summary was found under, for the projection cache
   * @param calleeSummary the context-free summary, as resolved by the caller
   * @return the projected summary
   */
  private FunctionSummary projectForCallSite(
      TacInstruction ins, AnalysisContext ctx, String summaryKey, FunctionSummary calleeSummary) {
    if (ins == null || ctx == null || calleeSummary == null) return calleeSummary;
    if (calleeSummary.isTrivial() && !calleeSummary.hasBody() && !calleeSummary.claimsBody()) {
      return calleeSummary;
    }
    String callString = callStringOf(ctx);
    if (callString.isEmpty()) return calleeSummary;
    // The call site's own tainted arguments, and the formal each binds to.
    //
    // The offset convention is the same one the parameter-binding loop below
    // uses: an INSTANCE call keeps the receiver at args[0], so user argument i
    // is at args[i+1]; a STATIC call has no receiver, so user argument i is at
    // args[i]. The two-tier fallback tries the instance position first and
    // falls back to the static one.
    //
    // The formal index is the USER-argument index, which is the index space
    // the summary's paramOps and returnTaintCauses use: the summary is built
    // from fn.params(), and fn.params() holds the USER parameters.
    java.util.Map<Integer, Integer> binding = new java.util.LinkedHashMap<>();
    int maxParams = Math.max(0, ins.args.size() - 1);
    for (int i = 0; i < maxParams; i++) {
      int callArgIdx = callArgIndexForFormal(ins, i);
      if (callArgIdx < 0) break;
      if (!(ins.args.get(callArgIdx) instanceof TacOperand.TacVar av)) continue;
      if (!taintedVars.containsKey(av)) continue;
      binding.put(i, i);
    }
    io.github.maijunsec.plumb.dfa.summary.CallSiteBinding site =
        binding.isEmpty()
            ? io.github.maijunsec.plumb.dfa.summary.CallSiteBinding.NONE
            : io.github.maijunsec.plumb.dfa.summary.CallSiteBinding.of(binding);
    // The projection for THIS call site, if it was already computed.
    //
    // The call string identifies the call site, and the projection is a pure
    // function of (the callee's summary, the call site's binding), so the
    // second visit to the same call site gets the same answer. The cache
    // exists so that a callee reached from MANY call sites does not have its
    // summary re-projected once per site.
    // The projection is cached under the key the summary was FOUND under, not under the spelling
    // the call site used. Two classes that each declare a method of the same name reach DIFFERENT
    // summaries through the same spelling, and a projection cached under the spelling would mix
    // them. Keying it by the resolved key also lets the cache drop a projection when the summary
    // it was derived from is replaced.
    String projectionKey = summaryKey == null ? "" : summaryKey;
    FunctionSummary cached = ctx.summaryCache().getInContext(projectionKey, callString);
    if (cached != null && (!cached.isTrivial() || cached.hasBody() || cached.claimsBody())) {
      return cached;
    }
    FunctionSummary projected = calleeSummary.projectThrough(site);
    ctx.summaryCache().putInContext(projectionKey, callString, projected);
    return projected;
  }

  /**
   * Keep the conditions under which the callee released a tainted value, with the variable that
   * received it.
   *
   * <p>The facts are re-spelled with the RECEIVER's name: after the merge they are statements about
   * ONE value, and two statements about the same value have to carry the same name for the
   * contradiction check to compare them.
   *
   * <p>Only this rule's own facts are read. The engine merges every checker's summary for a
   * function into one, and two rules track different sources, so another rule's unreachable return
   * says nothing about this rule's taint.
   *
   * @param dest the variable that received the value
   * @param ops the operations the callee published for the value in question
   */
  private void recordImportedReturnConditions(
      TacOperand.TacVar dest, java.util.Collection<Operation> ops) {
    if (dest == null || ops == null || ops.isEmpty()) return;
    for (Operation op : ops) {
      if (!(op instanceof Operation.ReturnGuardFacts f)) continue;
      if (!f.ruleId().equals(rule.ruleId())) continue;
      java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
          renamed = new ArrayList<>();
      for (io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact g : f.facts()) {
        if (g == null) continue;
        renamed.add(
            new io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact(
                dest.name(), g.operator(), g.literal(), g.arrayLengthBound()));
      }
      importedReturnConditions.computeIfAbsent(dest.name(), k -> new ArrayList<>()).add(renamed);
    }
  }

  /**
   * The conditions under which the value at the sink may have arrived from a CALLEE.
   *
   * <p>They are found by ALIAS GROUP, exactly like the caller's own guards: the value that reaches
   * the sink is usually a temporary built from the one that arrived, and the conditions are about
   * the VALUE, not about the name.
   *
   * @param av the sink's argument
   * @param ctx the analysis context
   * @return the alternatives, each a list of facts; never null
   */
  private java.util.List<
          java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>>
      importedReturnAlternatives(TacOperand.TacVar av, AnalysisContext ctx) {
    java.util.List<
            java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>>
        out = new ArrayList<>();
    if (av == null || importedReturnConditions.isEmpty()) return out;
    int at = ctx == null ? -1 : ctx.currentInstructionIndex();
    java.util.Set<String> sameValue = valueAliases.groupAt(av.name(), at);
    for (Map.Entry<
            String,
            java.util.List<
                java.util.List<
                    io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>>>
        e : importedReturnConditions.entrySet()) {
      if (!sameValue.contains(e.getKey())) continue;
      for (java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
          alt : e.getValue()) {
        java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
            renamed = new ArrayList<>();
        for (io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact g : alt) {
          if (g == null) continue;
          renamed.add(
              new io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact(
                  av.name(), g.operator(), g.literal(), g.arrayLengthBound()));
        }
        out.add(renamed);
      }
    }
    return out;
  }

  /**
   * The path condition the CALLEE's release conditions add to the caller's own.
   *
   * <p>The alternatives are a DISJUNCTION: the callee released the value under one of them, so the
   * value can be here when ANY of them holds. An alternative with no facts means the release was
   * unconditional, and then the imported condition constrains nothing.
   *
   * @param av the sink's argument
   * @param ctx the analysis context
   * @return the condition, or the empty string when there is none
   */
  private String importedReturnCondition(TacOperand.TacVar av, AnalysisContext ctx) {
    java.util.List<
            java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>>
        alternatives = importedReturnAlternatives(av, ctx);
    if (alternatives.isEmpty()) return "";
    java.util.List<String> terms = new ArrayList<>();
    for (java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
        alt : alternatives) {
      if (alt.isEmpty()) {
        // An unconditional release: the value can always be here, so the imported
        // condition says nothing.
        return "";
      }
      String c = io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.conjunction(alt);
      if (!c.isEmpty()) terms.add(c);
    }
    if (terms.isEmpty()) return "";
    // Each term is parenthesised on its own, and the terms are joined with a plain
    // "||".  A term is itself a conjunction ("(a) && (b)"), so joining the RAW terms
    // with ") || (" leaves the parentheses unbalanced -- the solver then cannot parse
    // the predicate, answers "satisfiable" (the conservative answer), and every
    // finding the path condition was there to suppress comes back.
    java.util.List<String> wrapped = new ArrayList<>();
    for (String term : terms) {
      wrapped.add("(" + term + ")");
    }
    if (wrapped.size() == 1) return wrapped.get(0);
    return "(" + String.join(" || ", wrapped) + ")";
  }

  /**
   * Can the callee's tainted return value actually leave the callee?
   *
   * <p>The callee publishes one {@link Operation.ReturnGuardFacts} per tainted return site: the
   * condition under which that site hands the taint back. The sites are ALTERNATIVES, so the taint
   * arrives when ANY of them can happen.
   *
   * <p>The conditions are asked about ALONE. They name the callee's variables, at the callee's
   * exit; conjoining them with the caller's own path condition would be a statement about two
   * different variables at two different points, and an UNSAT answer to that would be a coincidence
   * of names rather than a fact about the program.
   *
   * <p>Only this rule's OWN facts are read. The engine merges every checker's summary for a
   * function into one, and two rules track different sources, so another rule's unreachable return
   * says nothing about this rule's taint.
   *
   * <p>No published condition means the callee said nothing about reachability, and the old
   * behaviour stands: the taint arrives.
   *
   * @param ops the operations the callee published for the value in question
   * @return true when the tainted return value can reach the caller
   */
  private boolean taintCanLeave(java.util.Collection<Operation> ops) {
    if (ops == null || ops.isEmpty()) return true;
    java.util.List<Operation.ReturnGuardFacts> sites = new ArrayList<>();
    for (Operation op : ops) {
      if (op instanceof Operation.ReturnGuardFacts f && f.ruleId().equals(rule.ruleId())) {
        sites.add(f);
      }
    }
    if (sites.isEmpty()) return true;
    for (Operation.ReturnGuardFacts site : sites) {
      // An empty fact list means "this return happens unconditionally", so the taint
      // arrives. A site with facts arrives when its condition can hold.
      if (site.facts().isEmpty()) return true;
      if (conditionsCanHold(site.facts())) return true;
    }
    return false;
  }

  /**
   * Can the given conditions hold at the same time?
   *
   * <p>The arithmetic contradiction check comes first: it is exact for the shape that matters most
   * (two bounds on one variable that no value satisfies) and it needs no solver. The solver is
   * asked about the WHOLE conjunction, because a conjunction can contradict in ways no pair does.
   *
   * @param facts the conditions
   * @return true when they can hold together
   */
  private boolean conditionsCanHold(
      java.util.List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>
          facts) {
    if (facts == null || facts.isEmpty()) return true;
    if (io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.findContradiction(facts)
        != null) {
      return false;
    }
    if (solverBridge == null) return true;
    String condition =
        io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.conjunction(facts);
    if (condition.isEmpty()) return true;
    return solverBridge.checkSatisfiable(condition) != SolverZ3Bridge.Result.UNSAT;
  }

  /**
   * Let the callee's SUMMARY decide the taint at a call the front end could not model.
   *
   * <p>A script front end lowers a file with the declarations of THAT file only, so a call to a
   * function declared in another file arrives as {@link TacInstruction.Kind#UNINTERPRETED}: the
   * engine is told "there is a call here" and not "what it does". The global store knows the whole
   * project, so the callee's summary is here when the callee is one of this project's own functions
   * -- and the summary is the truth about the call, where the conservative treatment (assume the
   * callee hands its arguments' taint on) is only a guess.
   *
   * <p>The guess overstates the call in one direction and understates it in the other. It
   * overstates it for a callee that does not pass its argument on: the caller's value is called
   * tainted when the callee threw it away, and the sink downstream reports a vulnerability that is
   * not there. It understates it for a callee that produces a tainted value of its own -- from a
   * source inside it -- where the caller's argument says nothing about the result, so the taint
   * never crosses the call at all.
   *
   * <p>A third-party call has no summary here, and keeps the conservative treatment: the engine
   * cannot see inside it, and a hole in the analysis is not a clean result.
   *
   * @param ins the instruction
   * @param ctx the analysis context
   * @return true when a summary of this project's own function was found and applied, so the call
   *     site's taint was decided by that summary rather than by the conservative treatment
   */
  private boolean foldBlackBoxCalleeSummary(TacInstruction ins, AnalysisContext ctx) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null || calleeSig.isEmpty()) return false;
    // The cross-function folding depth. At zero the analysis stays inside one function, and a
    // callee's facts never reach its callers.
    if (contextDepth <= 0) return false;
    CalleeSummaryKeys.Resolution resolution =
        CalleeSummaryKeys.lookup(
            ctx.summaryCache(),
            calleeSig,
            ctx.currentClass(),
            ctx.classHierarchy(),
            ctx.classEdges());
    FunctionSummary summary = resolution.summary();
    if (summary == null) return false;
    // A summary that carries no facts and does not even claim a body says nothing about the
    // callee, so it must not silence the conservative treatment.
    if (summary.isTrivial() && !summary.hasBody() && !summary.claimsBody()) return false;
    propagateTaintFromCalleeSummary(ins, ctx);
    return true;
  }

  /**
   * The classes the receiver of this call may be at run time.
   *
   * <p><b>Why the runtime type decides the dispatch.</b> A call names the receiver's STATIC type,
   * but the body that runs is the one the OBJECT's class declares. The points-to solver says which
   * object the receiver holds, and an object's class is fixed by the allocation that made it, so
   * the solver's answer names the class whose method runs.
   *
   * <p><b>Why the receiver is found by its type.</b> An instance call keeps the receiver at {@code
   * args[0]}; a static call has no receiver and puts the first user argument there. The two are
   * told apart by the type of that argument: it is the receiver when its declared type is the class
   * the callee signature names, or a subclass of it. A static call's first argument is a value of
   * the callee's own parameter type, which is a different class.
   *
   * <p>The answer has three shapes: null means "this call has no receiver", an empty set means "the
   * runtime type is not known", and the caller then has to treat every subclass of the static type
   * as a possible target. A non-empty set names the classes the receiver may be.
   *
   * @param ins the CALL instruction
   * @param ctx the analysis context
   * @param calleeSig the callee signature as the IR spells it
   * @return the runtime classes; null when the call has no receiver, empty when the runtime type is
   *     unknown
   */
  private Set<String> runtimeClassesOfReceiver(
      TacInstruction ins, AnalysisContext ctx, String calleeSig) {
    // A null answer means the call has no receiver: a static method is not overridden, so
    // nothing dispatches on it.
    if (ins == null || ctx == null) return null;
    if (ins.args == null || ins.args.isEmpty()) return null;
    if (!(ins.args.get(0) instanceof TacOperand.TacVar recv)) return null;
    String owner = CalleeSummaryKeys.ownerClassOf(calleeSig);
    if (owner == null) return null;
    int arity = CalleeSummaryKeys.declaredArityOf(calleeSig);
    if (arity >= 0 && ins.args.size() != arity + 1) return null;
    if (!receiverHoldsCalleeClass(recv, owner, ctx.classHierarchy(), ctx.classEdges())) return null;
    TacFunction fn = ctx.currentFunction();
    if (fn == null) return Set.of();
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver = ctx.pointsToSolver();
    if (solver == null) return Set.of();
    try {
      Set<io.github.maijunsec.plumb.dfa.points.AbstractObject.Obj> objects =
          solver.pointsToAcrossContexts(identityOf(fn), recv);
      if (objects.isEmpty()) return Set.of();
      Set<String> out = new LinkedHashSet<>();
      for (io.github.maijunsec.plumb.dfa.points.AbstractObject.Obj object : objects) {
        if (object == null) continue;
        String type = object.type();
        if (type == null || type.isEmpty()) continue;
        out.add(type);
      }
      return out;
    } catch (RuntimeException e) {
      // A points-to query that fails costs the refinement, not the analysis.
      return Set.of();
    }
  }

  /**
   * Whether the receiver's declared type is the class the callee names, or a subclass of it.
   *
   * <p>The signature may name the class that DECLARES the method while the receiver holds an
   * instance of a subclass of it, so the hierarchy is walked upwards from the receiver's own class:
   * the receiver is the receiver when the callee's class is somewhere on that chain.
   *
   * @param recv the receiver operand
   * @param owner the class the callee signature names
   * @param classToParent the class hierarchy, keyed by SHORT class name; may be empty
   * @param classEdges every supertype of every class, keyed by the child; may be empty
   * @return true when the receiver may be an instance of the callee's class
   */
  private static boolean receiverHoldsCalleeClass(
      TacOperand.TacVar recv,
      String owner,
      Map<String, String> classToParent,
      Map<String, List<String>> classEdges) {
    if (recv == null || owner == null || owner.isEmpty()) return false;
    TacType type = recv.type();
    if (type == null || type.kind() != TacType.Kind.CLASS) return false;
    String recvSimple = CalleeSummaryKeys.simpleName(type.displayName());
    String ownerSimple = CalleeSummaryKeys.simpleName(owner);
    if (recvSimple == null || ownerSimple == null) return false;
    if (recvSimple.equals(ownerSimple)) return true;
    // The hierarchy is a GRAPH: a class that extends a class AND implements an interface has two
    // supertypes, and the interface is one of them. The walk asks under both.
    Set<String> seen = new LinkedHashSet<>();
    java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
    queue.add(recvSimple);
    seen.add(recvSimple);
    for (int depth = 0; depth < MAX_HIERARCHY_WALK && !queue.isEmpty(); ++depth) {
      String current = queue.poll();
      for (String parent : CalleeSummaryKeys.supertypesOf(current, classToParent, classEdges)) {
        String parentSimple = CalleeSummaryKeys.simpleName(parent);
        if (parentSimple == null || parentSimple.isEmpty()) continue;
        if (parentSimple.equals(ownerSimple)) return true;
        if (seen.add(parentSimple)) queue.add(parentSimple);
      }
    }
    return false;
  }

  private void propagateTaintFromCalleeSummary(TacInstruction ins, AnalysisContext ctx) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null) return;
    // A declared sanitizer's result is CLEAN by declaration.
    //
    // The short-circuit earlier in this instruction's handling cleared the dest. Without this,
    // the callee's own summary would put the taint straight back: the summary says "this method
    // propagates its parameter's taint to its return value", which is true of the callee's body
    // and irrelevant here -- the project has declared that the value which comes out is clean.
    //
    // The built-in sanitizers never hit this, because they are standard-library methods with no
    // summary of their own. A project's own sanitizer always has one, so this is where a
    // declared sanitizer would otherwise be defeated.
    if (isSanitizer(calleeSig, ctx)) return;
    // The cross-function folding depth. At zero the analysis stays inside one function: a
    // callee's facts never reach its callers, and every finding is about an intra-procedural
    // flow. That is the setting the report's claims can be checked against.
    if (contextDepth <= 0) return;
    // The class the callee belongs to is PART of the key the summary is looked up under.
    //
    // A call that names no class names the CALLER's own class -- that is what an unqualified
    // call means -- and the caller knows that class. So the lookup asks under the caller's class
    // first, and reaches the bare key (which every class declaring a method of that name shares)
    // only when the specific key is absent.
    //
    // The order is the whole point. Two classes that each declare a method of the same name
    // write that method under the bare key as well, and whichever of them was written first owns
    // it. Asking under the bare key first therefore hands one class another class's facts: the
    // taint that reaches the sink is the other method's taint, and the finding is attributed to
    // a file that never contained it.
    String callerEnc = ctx.currentClass();
    // The lookup is the VIRTUAL one: a call names the receiver's static type, and the object may be
    // a subclass whose override is the body that actually runs. The summary that answers the call
    // is therefore the union of the static type's summary and the summaries of the classes that
    // inherit from it and declare the same method.
    // WHICH classes may run the call is the points-to solver's answer: a receiver that holds an
    // object allocated as a Middle runs Middle's implementation, not a grandchild's. When the
    // runtime type is unknown, every subclass of the static type may run the call, and the lookup
    // falls back to the hierarchy.
    Set<String> receiverTypes = runtimeClassesOfReceiver(ins, ctx, calleeSig);
    CalleeSummaryKeys.Resolution resolution =
        CalleeSummaryKeys.lookupVirtual(
            ctx.summaryCache(),
            calleeSig,
            callerEnc,
            ctx.classHierarchy(),
            ctx.classChildren(),
            receiverTypes,
            ctx.classEdges());
    FunctionSummary calleeSummary = resolution.summary();
    // How far the taint has to travel to reach THIS function.
    //
    // The context depth is a BUDGET of interprocedural hops: the analysed function may follow a
    // taint back through at most this many call edges. The callee's summary says what the
    // taint it hands over costs the caller: 0 when the taint is the caller's own value coming
    // back through a formal, and the number of edges the taint has already crossed otherwise.
    // A callee whose taint is further away than the budget reaches is not folded at all: the
    // taint it would hand over is out of budget, and folding it would make the setting mean
    // nothing.
    //
    // The limit is applied to the CONTEXT-FREE summary, which is where the depth was measured.
    int calleeCost = calleeSummary.foldDepth();
    if (calleeCost > contextDepth) {
      recordContextDepthTruncation(ctx, calleeSig, calleeCost);
      return;
    }
    // Can this call complete normally on this path?
    //
    // The callee may publish a PRECONDITION: "formal i has to satisfy P, or the call throws".
    // The precondition is instantiated on the argument THIS call passes, and conjoined with the
    // caller's own guards on that argument. When the two contradict, the callee throws here, so
    // the call never returns: nothing the callee returns reaches the caller's sink, and nothing
    // the callee writes into the caller's variables happens either.
    //
    // The CONTEXT-FREE summary is the right source for the precondition, not the projected one.
    // The projection keeps a parameter's operations only when this call site feeds that
    // parameter with taint -- but a precondition is about whether the call completes at all,
    // which does not depend on the taint. It is also a property of the CALLEE, so the union
    // over the same-signature variants is the right reading: the call completes normally when
    // ANY of the variants completes normally.
    if (callCannotCompleteNormally(ins, ctx, calleeSummary)) {
      return;
    }
    // The context-sensitive projection.
    //
    // The summary above is the CALLEE's context-free statement about itself: "this function
    // propagates its parameters' taint to its return value". Whether that fires at THIS call
    // site depends on what the caller passed here. A helper called with a tainted argument into
    // formal 0 propagates; the same helper called with a clean argument into formal 0 does not.
    //
    // With one shared summary, both call sites see the union, so the clean call inherits the
    // tainted one's taint. The projection separates them by keeping only the formal parameters
    // that THIS call site feeds with taint.
    //
    // The lookup is deliberately ordered so it can only ever REMOVE taint that provably could
    // not reach the sink:
    //   1. the call site's own projection, if one was recorded;
    //   2. otherwise the context-free summary (the union over all call sites).
    calleeSummary = projectForCallSite(ins, ctx, resolution.key(), calleeSummary);
    if (calleeSummary == null
        || (calleeSummary.isTrivial() && !calleeSummary.hasBody() && !calleeSummary.claimsBody())) {
      // for JDK getter-style methods with no
      // plumb-side summary. The classic
      // Juliet CWE89 pattern
      //   Cookie[] cookies = request.getCookies();
      //   data = cookies[0].getValue();
      // emits three CALLs : getCookies() (an
      // input source : marks cookies tainted),
      // ARRAYLOAD (propagates cookies taint
      // to the array element), and
      // getValue/0 (no summary, has no
      // entry in InputSourcePatterns). Without
      // this fallback the dest of getValue()
      // is CLEAN and the downstream SQL
      // injection sink never sees the taint.
      //
      // config gate: the passthrough is
      // ONLY allowed for callee signatures
      // that match a configured pattern in
      // receiver-passthrough.yaml. Without
      // this gate the fallback would mark ANY
      // JDK method returning data from a
      // tainted receiver as tainted, producing
      // FP on POJO getters, util-class
      // factories, Optional wrappers, etc.
      // Configuration makes the passthrough
      // opt-in and reviewable.
      //
      // Conservative within the gated set:
      // only fires when the receiver (args[0]
      // for instance methods) is directly
      // tainted in the current function. We
      // do NOT chase field/array chains here
      // (the per-function tracker above does
      // that for the hasBody case).
      // Skipping this for args.size() == 0
      // (static-like calls with no args).
      if (ins.dest instanceof TacOperand.TacVar rcvDest
          && !taintedVars.containsKey(rcvDest)
          && !ins.args.isEmpty()
          && ins.args.get(0) instanceof TacOperand.TacVar rcv
          && taintedVars.containsKey(rcv)
          && ctx.config().isReceiverPassthroughEligible(calleeSig, ctx.language())) {
        String rcvLabel = labelOf(rcv);
        taintedVars.put(rcvDest, factFor(rcvDest, "rcv-passthrough:" + rcvLabel));
        List<FlowStep> rcvFold = new java.util.ArrayList<>();
        List<FlowStep> rcvSrcPath = taintPaths.get(rcv);
        if (rcvSrcPath != null) rcvFold.addAll(rcvSrcPath);
        rcvFold.add(
            new FlowStep(
                "receiver-passthrough",
                "",
                ins.line,
                ins.column,
                calleeSig,
                "receiver-tainted dest inherits: " + rcvLabel));
        taintPaths.put(rcvDest, java.util.Collections.unmodifiableList(rcvFold));
        // dual-write v2 SUMMARY_FOLD
        // node. Op=SUMMARY_TAINT_PROPAGATE
        // (the summary that says "this
        // receiver-tainted method
        // auto-propagates taint to its
        // return value"). We look up the
        // source's v2 handle and chain a
        // new SUMMARY_FOLD node off it.
        if (ins.dest instanceof TacOperand.TacVar rcvDest2 && taintedVars.containsKey(rcvDest2)) {
          int rcvHandle = v2TraceHandle.getOrDefault(rcv, -1);
          if (rcvHandle >= 0) {
            int handle =
                v2Builder.addSummaryFold(
                    TraceNode.Op.SUMMARY_TAINT_PROPAGATE,
                    calleeSig,
                    0, // param 0 = receiver
                    List.of(new OperandRef.Var(rcvDest2.name(), 0)),
                    rcvHandle,
                    "receiver-tainted dest inherits: " + rcvLabel,
                    "",
                    ins.line,
                    ins.column,
                    calleeSig);
            v2TraceHandle.put(rcvDest2, handle);
          }
        }
      }
      // The ARGUMENT → RESULT shape.
      //
      // Some methods build their result from an ARGUMENT rather than from the
      // receiver: `Path.resolve(String)` returns a path built from the argument,
      // and `String.valueOf(Object)` returns the argument's text. The engine has
      // no summary for such a callee, so without a rule the result is clean and
      // the taint stops at the call -- and a finding downstream of it goes
      // missing.
      //
      // The rule is config-gated for the same reason the receiver one is: applied
      // unconditionally, every method would pass its argument's taint on and every
      // result would be tainted. The table says WHICH method and WHICH argument,
      // so the inference is reviewable.
      if (ins.dest instanceof TacOperand.TacVar argDest
          && !taintedVars.containsKey(argDest)
          && !ins.args.isEmpty()) {
        List<Integer> argPositions =
            ctx.config()
                .argumentPassthrough()
                .tacArgIndexesFor(calleeSig, ins.args, ctx.language());
        for (Integer position : argPositions) {
          if (position == null || position < 0 || position >= ins.args.size()) continue;
          if (!(ins.args.get(position) instanceof TacOperand.TacVar av)) continue;
          String argLabel = labelOf(av);
          List<FlowStep> argSrcPath = taintPaths.get(av);
          int argHandle = v2TraceHandle.getOrDefault(av, -1);
          String inheritedBy = "argument";
          if (argLabel == null) {
            // The argument may be a VARARGS CONTAINER.
            //
            // A Java front end lowers `String.format("%s", x)` into an ARRAY:
            // the taint is in the array's ELEMENT, not in the array itself, so
            // the array variable is clean and the rule finds nothing to carry.
            // The rule names the argument, and the callee receives the array's
            // ELEMENTS -- so the question is the one the iterator asks ("what
            // does this container yield?"), and the same function answers it.
            // Asking the question twice, with two answers, is how a taint
            // stops at a call and a finding goes missing.
            ArrayTaintTracker.TaintedEntry carried = elementTaintOf(av, ctx.currentFunction(), ctx);
            if (carried == null) continue;
            argLabel = carried.label();
            argSrcPath = carried.path();
            argHandle = carried.v2Handle();
            inheritedBy = "argument element";
          }
          // A RENDERING carries the bound about the text: the text of the argument is what the
          // guard bounded, and the text is what the rendering produces. A call that BUILDS from
          // its argument may add characters of its own -- a path builder adds a separator, a
          // formatter adds the format -- so it carries no bound, and saying otherwise would
          // claim a bound the result does not have.
          CharsetRestriction carriedBound = isStringRendering(ins) ? restrictionOf(av) : null;
          // The KIND of what arrives is the KIND of the argument. The destination's own type is
          // the answer for everything else, but a value that IS a number keeps being one: a
          // number's text is not the client's text, so a rendering of a number must not turn it
          // back into a string that could carry a payload.
          TaintFact argFact = taintedVars.get(av);
          TaintDomain sourceDomain = argFact == null ? null : argFact.domain();
          taintedVars.put(
              argDest,
              factFor(argDest, "arg-passthrough:" + argLabel, sourceDomain, ins, carriedBound));
          List<FlowStep> argFold = new java.util.ArrayList<>();
          if (argSrcPath != null) argFold.addAll(argSrcPath);
          argFold.add(
              new FlowStep(
                  "argument-passthrough",
                  "",
                  ins.line,
                  ins.column,
                  calleeSig,
                  inheritedBy + "-tainted dest inherits: " + argLabel));
          taintPaths.put(argDest, java.util.Collections.unmodifiableList(argFold));
          // dual-write v2 SUMMARY_FOLD node, the same shape the receiver
          // passthrough writes.
          if (argHandle >= 0) {
            int handle =
                v2Builder.addSummaryFold(
                    TraceNode.Op.SUMMARY_TAINT_PROPAGATE,
                    calleeSig,
                    position == 0 ? 0 : position - 1,
                    List.of(new OperandRef.Var(argDest.name(), 0)),
                    argHandle,
                    inheritedBy + "-tainted dest inherits: " + argLabel,
                    "",
                    ins.line,
                    ins.column,
                    calleeSig);
            v2TraceHandle.put(argDest, handle);
          }
          break;
        }
      }
      return;
    }
    // For each user-arg index i
    // with a TaintPropagate, check the
    // call's arg i. The user-arg index
    // is the param index; the call's
    // matching TAC arg is at i + 1
    // (instance method convention :
    // args[0] is the receiver, args[1+]
    // are the user args). The new loop is
    // bounds-checked on the callee's
    // param count (a static method
    // with N params has N user args;
    // we use N as the bound to be safe
    // for both instance and static).
    int maxParams = Math.max(0, ins.args.size() - 1);
    for (int i = 0; i < maxParams; i++) {
      int callArgIdx = callArgIndexForFormal(ins, i);
      if (callArgIdx < 0) {
        break;
      }
      TacOperand arg = ins.args.get(callArgIdx);
      if (!(arg instanceof TacOperand.TacVar av)) continue;
      Operation.TaintPropagate taintOp =
          calleeSummary.paramOpsAt(i).stream()
              .filter(op -> op instanceof Operation.TaintPropagate)
              .map(op -> (Operation.TaintPropagate) op)
              .findFirst()
              .orElse(null);
      boolean tainted = taintOp != null;
      if (tainted) {
        // the caller's argument inherits the CALLEE's taint origin, not a
        // synthetic `callee:<sig>` label. The callee seeds its own params as
        // `param:<name>` at the entry boundary, so without this the next hop's
        // finding would name the callee's parameter instead of the real source
        // the value actually came from — which reads identically to "taint never
        // crossed the call boundary". When the origin is null (the callee entered
        // the value as a genuinely fresh source) we keep the old label.
        String origin = taintOriginOf(taintOp.origin());
        taintedVars.put(av, factFor(av, origin != null ? origin : "callee:" + calleeSig));
        // Cross-function summary fold:
        // the caller's arg inherits taint from
        // the callee's summary. Record a
        // "summary-fold" step so the trace
        // shows the user that this taint came
        // from a callee summary, not a direct
        // source. The line/column point at
        // the call site itself.
        List<FlowStep> fold = new ArrayList<>();
        List<FlowStep> prevPath = taintPaths.get(av);
        // when the callee told us where the value came from, carry the
        // caller's existing path so the trace shows the full chain instead of
        // restarting at this call site.
        if (prevPath != null) fold.addAll(prevPath);
        fold.add(
            new FlowStep(
                "summary-fold",
                "",
                ins.line,
                ins.column,
                calleeSig,
                "call " + calleeSig + " arg#" + i + " carries taint through"));
        taintPaths.put(av, java.util.Collections.unmodifiableList(fold));
        // dual-write v2 SUMMARY_FOLD
        // node. The callee summary says
        // "arg i is TaintPropagate" — we
        // mark the caller's arg as a
        // SUMMARY_FOLD with the parent
        // being the callee's tracked source.
        // Without a recovered parent we add
        // a fresh SUMMARY_FOLD root.
        int summaryHandle =
            v2Builder.addSummaryFold(
                TraceNode.Op.SUMMARY_TAINT_PROPAGATE,
                calleeSig,
                i,
                List.of(new OperandRef.Var(av.name(), 0)),
                -1, // orphan parent — the
                // cross-fn summary
                // itself is the source
                "call " + calleeSig + " arg#" + i + " carries taint through",
                "",
                ins.line,
                ins.column,
                calleeSig);
        v2TraceHandle.put(av, summaryHandle);
      }
    }
    // If the call has a dest, propagate from
    // the return value too (any TaintPropagate
    // in returnOps taints the dest).
    if (ins.dest instanceof TacOperand.TacVar destVar) {
      boolean retTainted =
          calleeSummary.returnOps().stream().anyMatch(op -> op instanceof Operation.TaintPropagate);
      // The callee's taint only reaches the caller if the caller's destination is actually
      // handed a tainted value. The callee published the condition under which each of its
      // tainted returns happens; when NONE of them can happen, the taint does not arrive.
      if (retTainted && !taintCanLeave(calleeSummary.returnOps())) {
        retTainted = false;
      }
      // The conditions under which the callee's tainted return values actually leave it.
      // They belong to the VALUE that arrived, so they are kept with the variable that
      // received it -- and the sink reads them by alias group, the same way it reads the
      // caller's own guards.
      recordImportedReturnConditions(destVar, calleeSummary.returnOps());
      if (retTainted) {
        // Enrich the dest's taint
        // path and label with the
        // callee's structural passthrough
        // info. The callee's
        // {@code stringOps} list records
        // the sequence of String methods
        // (e.g. toLowerCase, trim) that
        // the callee applied on the path
        // from its param to its return.
        // When the caller applies the
        // callee's summary, the dest
        // should reflect that chain so
        // reporters can show the full
        // source-to-sink trace
        // (e.g. "callee.toLowerCase().trim()").
        String enrichedLabel =
            enrichTaintLabelWithPassthroughs("callee-ret:" + calleeSig, calleeSummary);
        // The BOUND the destination already carries is kept. The destination may have been given
        // one already -- a string rendering carries the bound about the text of the value it
        // renders, and that bound is a fact about the VALUE, not about this call. Overwriting the
        // fact with one that has no bound throws that fact away, and a guard that proved what the
        // value may contain then stops counting at the call: the taint crosses the rendering and
        // the bound does not, so the finding the bound was written to prevent is reported again.
        CharsetRestriction keptBound = restrictionOf(destVar);
        taintedVars.put(destVar, factFor(destVar, enrichedLabel).withRestriction(keptBound));
        // The taint crossed one more call edge on its way here, so it is now one hop deeper.
        recordLabelDepth(enrichedLabel, calleeCost);
        // Summary-fold for the
        // return value: the dest inherits
        // taint from the callee's returnOps.
        List<FlowStep> fold = new ArrayList<>();
        fold.add(
            new FlowStep(
                "summary-fold",
                "",
                ins.line,
                ins.column,
                calleeSig,
                "call " + calleeSig + " returns taint"));
        // dual-write v2 SUMMARY_FOLD
        // node for the return value. Same
        // orphan-parent treatment as the
        // arg-taint site — the cross-fn
        // summary is the source.
        int summaryHandle =
            v2Builder.addSummaryFold(
                TraceNode.Op.SUMMARY_TAINT_PROPAGATE,
                calleeSig,
                0,
                List.of(new OperandRef.Var(destVar.name(), 0)),
                -1, // orphan parent
                "call " + calleeSig + " returns taint",
                "",
                ins.line,
                ins.column,
                calleeSig);
        v2TraceHandle.put(destVar, summaryHandle);
        // Append one
        // "passthrough-summary-fold"
        // FlowStep per StringOp in the
        // callee's stringOps list, in
        // order. Each step records the
        // structural passthrough method
        // so the trace shows the chain.
        appendPassthroughStepsForSummary(fold, calleeSummary, ins);
        taintPaths.put(destVar, java.util.Collections.unmodifiableList(fold));
      }
    }
    // The results PAST the first.
    //
    // A call that produces several values (Go's `v, err := f()`) binds the ones after the
    // first to variables of their own. The callee's summary says which of ITS results carry
    // taint, and the call site's result list says which variable holds each result -- the two
    // meet here, by index.
    //
    // Without this, the second result was a variable nothing ever wrote, and a variable
    // nothing writes is indistinguishable from a clean one: the taint in a tainted error was
    // lost before the analysis could ask about it, and a sink that consumed that error was
    // never reported.
    java.util.List<TacOperand> callResults = ins.knownResultDests();
    for (int slot = 1; slot < callResults.size(); slot++) {
      if (!(callResults.get(slot) instanceof TacOperand.TacVar resVar)) continue;
      if (taintedVars.containsKey(resVar)) continue;
      boolean resTainted =
          calleeSummary.resultOpsAt(slot).stream()
              .anyMatch(op -> op instanceof Operation.TaintPropagate);
      // The same reachability question as for the first result: the taint in a later
      // result arrives only if one of that result's tainted return sites can happen.
      if (resTainted && !taintCanLeave(calleeSummary.resultOpsAt(slot))) {
        resTainted = false;
      }
      recordImportedReturnConditions(resVar, calleeSummary.resultOpsAt(slot));
      if (!resTainted) continue;
      String resLabel =
          enrichTaintLabelWithPassthroughs("callee-ret:" + calleeSig + "#r" + slot, calleeSummary);
      taintedVars.put(resVar, factFor(resVar, resLabel));
      recordLabelDepth(resLabel, calleeCost);
      List<FlowStep> fold = new ArrayList<>();
      fold.add(
          new FlowStep(
              "summary-fold",
              "",
              ins.line,
              ins.column,
              calleeSig,
              "call " + calleeSig + " result#" + slot + " carries taint"));
      int summaryHandle =
          v2Builder.addSummaryFold(
              TraceNode.Op.SUMMARY_TAINT_PROPAGATE,
              calleeSig,
              slot,
              List.of(new OperandRef.Var(resVar.name(), 0)),
              -1, // orphan parent -- the
              // cross-fn summary
              // itself is the source
              "call " + calleeSig + " result#" + slot + " carries taint",
              "",
              ins.line,
              ins.column,
              calleeSig);
      v2TraceHandle.put(resVar, summaryHandle);
      appendPassthroughStepsForSummary(fold, calleeSummary, ins);
      taintPaths.put(resVar, java.util.Collections.unmodifiableList(fold));
    }
    // The BY-REFERENCE arguments.
    //
    // A by-reference argument (C#'s `out` / `ref`) is written by the callee and read by the
    // caller, so the value that crosses the call boundary travels through the FORMAL rather than
    // through a result. The call site's own list says which argument is by reference and which
    // variable it is written back into; the callee's summary says what the callee wrote into that
    // formal. The two meet here, by index.
    //
    // Without this, the value the callee wrote back was lost at the call boundary: the caller's
    // variable was a variable nothing writes, which is indistinguishable from a clean one, and a
    // sink that consumed it was never reported.
    java.util.List<TacOperand> refOuts = ins.knownRefOutDests();
    if (!refOuts.isEmpty()) {
      for (int formal = 0; formal < maxParams; formal++) {
        int callArgIdx = callArgIndexForFormal(ins, formal);
        if (callArgIdx < 0) {
          break;
        }
        if (callArgIdx >= refOuts.size()) {
          continue;
        }
        if (!(refOuts.get(callArgIdx) instanceof TacOperand.TacVar outVar)) {
          continue;
        }
        if (taintedVars.containsKey(outVar)) {
          continue;
        }
        // The written taint either flowed through one of the callee's formals, or came from the
        // callee's own source. The projection has already dropped the first kind when none of
        // those formals is tainted at THIS call site, so a surviving cause means the write is
        // live here.
        java.util.Set<Integer> causes = calleeSummary.paramWriteCausesAt(formal);
        String outLabel = null;
        if (!causes.isEmpty()) {
          for (Integer cause : causes) {
            int causeArgIdx = callArgIndexForFormal(ins, cause);
            if (causeArgIdx < 0 || causeArgIdx >= ins.args.size()) {
              continue;
            }
            if (!(ins.args.get(causeArgIdx) instanceof TacOperand.TacVar causeVar)) {
              continue;
            }
            String causeLabel = labelOf(causeVar);
            if (causeLabel != null) {
              outLabel = causeLabel;
              break;
            }
          }
        } else {
          Operation.TaintPropagate writeOp =
              calleeSummary.paramWriteOpsAt(formal).stream()
                  .filter(op -> op instanceof Operation.TaintPropagate)
                  .map(op -> (Operation.TaintPropagate) op)
                  .findFirst()
                  .orElse(null);
          if (writeOp != null) {
            String origin = taintOriginOf(writeOp.origin());
            outLabel = origin != null ? origin : "callee:" + calleeSig;
          }
        }
        if (outLabel == null) {
          continue;
        }
        taintedVars.put(outVar, factFor(outVar, outLabel));
        recordLabelDepth(outLabel, calleeCost);
        List<FlowStep> fold = new ArrayList<>();
        fold.add(
            new FlowStep(
                "summary-fold",
                "",
                ins.line,
                ins.column,
                calleeSig,
                "call " + calleeSig + " writes back into arg#" + formal));
        int summaryHandle =
            v2Builder.addSummaryFold(
                TraceNode.Op.SUMMARY_TAINT_PROPAGATE,
                calleeSig,
                formal,
                List.of(new OperandRef.Var(outVar.name(), 0)),
                -1, // orphan parent -- the cross-fn summary itself is the source
                "call " + calleeSig + " writes back into arg#" + formal,
                "",
                ins.line,
                ins.column,
                calleeSig);
        v2TraceHandle.put(outVar, summaryHandle);
        taintPaths.put(outVar, java.util.Collections.unmodifiableList(fold));
      }
    }
    // Conservative caller-arg :
    // dest taint passthrough. The
    // existing summary-fold marks the dest
    // tainted only if the callee's
    // returnOps has a TaintPropagate.
    // This misses the common pattern
    //
    //   String buildQuery(String u) {
    //     return "literal" + u + "literal";
    //   }
    //
    // where the standalone analysis
    // doesn't see u as tainted (so no
    // TaintPropagate on returnOps), but
    // a caller that passes a tainted u
    // should still see taint flow to
    // the dest.
    //
    // Rule: if the dest is a
    // TacVar, the dest is not already
    // tainted, the callee's result MAY
    // depend on its arguments
    // (calleeSummary.mayReturnArgument()
    // == true), and any caller arg is
    // tainted, then mark the dest tainted
    // via that arg's taint label. We walk
    // ALL args (no static/instance
    // offset assumption) because the
    // `args.size() - 1` heuristic is
    // wrong for static methods
    // (where the receiver is missing
    // and args[0] is the first user
    // arg). Walking all args is
    // the simplest correct
    // implementation; it does not
    // over-taint because the gate
    // ensures only functions whose
    // result may depend on their
    // arguments are candidates.
    //
    // The gate asks the METHOD, not the
    // key the summary was found under:
    // the engine's copy under an alias
    // key used to claim a body it did
    // not have, so a method returning a
    // constant was treated as a method
    // that might pass its argument on.
    if (ins.dest instanceof TacOperand.TacVar r40Dest
        && !taintedVars.containsKey(r40Dest)
        && calleeSummary.mayReturnArgument()) {
      for (int i = 0; i < ins.args.size(); i++) {
        TacOperand arg = ins.args.get(i);
        if (!(arg instanceof TacOperand.TacVar av)) continue;
        String argLabel = labelOf(av);
        // If the arg is not
        // directly tainted, check
        // the per-function field
        // tracker for "any field
        // of this receiver is
        // tainted". This handles
        // the getter pattern:
        // caller writes
        // h.data = u, then calls
        // h.getData() : the
        // receiver h is not
        // directly tainted, but
        // h.data is, and the
        // dest of getData()
        // should inherit the
        // taint.
        if (argLabel == null) {
          // Per-instance field
          // check first (the
          // helper-stored-on-the-same-instance
          // case).
          FieldTaintTracker.TrackedTaint fieldTaint =
              fieldTaintTracker.readAnyTaintedFieldFor(av.name());
          if (fieldTaint == null && av.type() != null && av.type().kind() == TacType.Kind.CLASS) {
            // Aliased-instance fallback.
            // The arg is a class-typed
            // TacVar (e.g. {@code h2})
            // and the per-function
            // tracker has no taint
            // for THIS particular
            // instance. The cross-fn
            // static / aliased tracker
            // (crossFnClassFieldTaint)
            // is the program-wide
            // view: if a different
            // instance of the same
            // class (e.g.
            // {@code Helper}) was
            // tainted (a sibling
            // setter call wrote to
            // it), this receiver
            // inherits the taint
            // because the cross-fn
            // tracker treats
            // same-typed receivers
            // as potentially
            // aliased. The key shape
            // is
            // {@code "ClassName.fieldName"}
            // and the class name is
            // the {@code toString}
            // of the receiver's
            // declared type.
            String recvTypeName = classNameOfType(av.type());
            if (recvTypeName != null) {
              // We don't have a
              // per-field
              // discriminator
              // here (the per-instance
              // tracker has it via
              // the {@code "<recv>."}
              // prefix). The cross-fn
              // tracker is keyed by
              // {@code "ClassName.fieldName"}
              // so we need to scan
              // for keys starting with
              // the class name.
              // Walk the global
              // tracker and pick
              // the first
              // matching key. The
              // recordFieldOpForStore
              // read path already
              // do this work; the
              // simplest correct
              // query is to reuse
              // the per-class-name
              // scan we just did
              // via
              // crossFnClassFieldTaint
              // entrySet.
              String prefix = recvTypeName + ".";
              for (var e : crossFnClassFieldTaint.entrySet()) {
                if (e.getKey().startsWith(prefix)) {
                  // The cross-fn tracker is a program-wide view, so an entry may have been
                  // written by another function. Reading it is a cross-function hop, which a
                  // context depth of zero does not allow.
                  FieldSource source = crossFnClassFieldSource.get(e.getKey());
                  if (!mayConsumeFieldTaintFrom(
                      source == null ? null : source.functionSig(), ctx.currentFunction())) {
                    continue;
                  }
                  argLabel = "r53-classchain:" + recvTypeName + "." + e.getValue();
                  break;
                }
              }
            }
          }
          if (fieldTaint != null) {
            argLabel = "r53-fieldchain:" + av.name() + "." + fieldTaint.label();
          }
        }
        if (argLabel == null) continue;
        // Found a tainted caller
        // arg (directly or via
        // field chain). Mark the
        // dest tainted via this
        // arg's label, with a
        // "conservative-summary-fold"
        // step so the trace shows this
        // is a conservative cross-fn
        // passthrough rather
        // than a directly modelled
        // TaintPropagate.
        taintedVars.put(r40Dest, factFor(r40Dest, "r40-passthrough:" + argLabel));
        List<FlowStep> r40Fold = new ArrayList<>();
        r40Fold.add(
            new FlowStep(
                "conservative-summary-fold",
                "",
                ins.line,
                ins.column,
                calleeSig,
                "caller arg #"
                    + i
                    + " tainted, callee result may carry the argument, "
                    + "dest inherits taint via "
                    + "conservative passthrough"));
        // Append one
        // "passthrough-summary-fold"
        // step per StringOp so
        // the trace shows any
        // structural passthroughs
        // the callee applied.
        appendPassthroughStepsForSummary(r40Fold, calleeSummary, ins);
        taintPaths.put(r40Dest, java.util.Collections.unmodifiableList(r40Fold));
        // dual-write v2 SUMMARY_FOLD
        // node with op=SUMMARY_PASS_THROUGH.
        // Orphan parent (-1) — the
        // conservative passthrough is
        // itself a fresh trust boundary.
        int r40Handle =
            v2Builder.addSummaryFold(
                TraceNode.Op.SUMMARY_PASS_THROUGH,
                calleeSig,
                i,
                List.of(new OperandRef.Var(r40Dest.name(), 0)),
                -1,
                "caller arg #"
                    + i
                    + " tainted, callee result may carry the argument, "
                    + "dest inherits taint via "
                    + "conservative passthrough",
                "",
                ins.line,
                ins.column,
                calleeSig);
        v2TraceHandle.put(r40Dest, r40Handle);
        // Only the first tainted arg
        // wins (avoid stacking
        // multiple marks).
        break;
      }
    }
    // The call's own operations: the return value's object identity, and the per-parameter
    // effects the callee had.
    for (Operation op : calleeSummary.returnOps()) {
      if (op instanceof Operation.PointsToPropagate pts) {
        // The callee's return value carries an OBJECT IDENTITY, and the caller's
        // destination inherits it.
        //
        // This is what makes two instances of one class separable. The caller's
        // dest inherits the CALLEE's alloc sites rather than merging with every
        // other allocation of that type -- so a field written on one instance is
        // not read back on another.
        //
        // Without it, the points-to solver's answer never reached the caller's
        // view of the heap, and the Operation existed as a record with a
        // producer that nobody called and a consumer that nobody read.
        applyReturnPointsTo(ins, ctx, pts);
      }
    }
    // The callee's per-parameter effects are consumed above, by the projection loop that
    // re-taints the caller's arguments.
    //
    // What is NOT done here is feeding the callee's own path predicates into the caller's
    // path-condition list. Those predicates are about the CALLEE's variables, at the CALLEE's
    // exit; the caller's path condition is about the caller's source variable, at the caller's
    // sink. Conjoining them is a statement about two different variables at two different
    // points, so it is not a contradiction even when the solver says UNSAT -- it would be a
    // coincidence of names. The one cross-function fact that CAN contradict the caller's own
    // guards is the callee's PRECONDITION, and it is handled at the call site, where the
    // argument and the caller's guards are the same variable.
    // Walk the callee's fieldOps
    // and seed the caller's per-function
    // FieldTaintTracker. For each
    // FieldOp that has a non-negative
    // sourceParamIndex, the matching
    // caller arg (at index
    // sourceParamIndex 1 for instance
    // methods, sourceParamIndex for
    // static methods) carries the taint
    // that should now appear in the
    // caller's <receiver>.f. We use a
    // conservative approximation here:
    // assume the call is an instance
    // method (the common case) and use
    // sourceParamIndex 1. A future
    // enhancement can detect static vs
    // instance via the callee's
    // signature.
    //
    // The receiver is now
    // extracted from the actual CALL's
    // {@code args[0]} (a TacVar), but
    // with a class-type heuristic
    // (see below). For
    // {@code h.setData(arg)}, the
    // receiver is {@code "h"}; for
    // {@code this.setData(arg)} (the
    // earlier default), the receiver is
    // {@code "this"}.
    //
    // Why a heuristic is needed:
    // the IR builder is NOT consistent
    // about prepending the receiver to
    // args for same-class calls. For
    // example, in
    // {@code DeepFlow.bad} calling
    // {@code this.setData(u)} (same
    // class), the IR emits
    // {@code args=[u]} (just the user
    // arg, no receiver). But for a
    // cross-instance call like
    // {@code h.setData(u)} where
    // {@code h} is a different
    // instance, the IR emits
    // {@code args=[h, u]} (with
    // receiver). The disambiguating
    // signal is the TacType of
    // args[0]:
    //   - if args[0] has Kind.CLASS, it
    //     IS the receiver (its name is
    //     the receiver)
    //   - if args[0] has Kind.STRING /
    //     primitive / UNKNOWN, it's
    //     a user arg of a same-class
    //     call where the IR builder
    //     skipped the receiver : fall
    //     back to "this"
    if (!calleeSummary.fieldOps().isEmpty()) {
      String recvName = "this";
      // The receiver as an OPERAND, for the location-sensitive answers. It is null when the
      // IR builder dropped the receiver (a same-class call on the implicit self), and the
      // location-sensitive answers then simply have no path to clear.
      TacOperand recvOperand = null;
      if (ins.args != null
          && !ins.args.isEmpty()
          && ins.args.get(0) instanceof TacOperand.TacVar recvVar) {
        recvOperand = recvVar;
        String n = recvVar.name();
        TacType t = recvVar.type();
        if ("this".equals(n)) {
          // Explicit `this` receiver.
          recvName = "this";
        } else if (t != null
            && t.kind() == TacType.Kind.CLASS
            && n != null
            && !n.isEmpty()
            && !isLikelyUserArgType(t)) {
          // Cross-instance call:
          // args[0] is a class-typed
          // TacVar (the receiver) AND
          // the type is not a likely
          // user-arg value type
          // (java.lang.String,
          // primitive wrappers, etc.).
          // Without the
          // isLikelyUserArgType
          // guard, the IR builder
          // encodes `String u` as
          // `TacType.ofClass("java.lang.String")`
          // (Kind.CLASS), which
          // would otherwise
          // misclassify same-class
          // call sites like
          // `this.setData(u)` (where
          // args[0] = u, the user
          // arg) as a cross-instance
          // call. An earlier draft
          // missed this; the current
          // guard fixes the false
          // positive.
          recvName = n;
        }
        // else: args[0] is a String /
        // primitive / UNKNOWN /
        // empty-name TacVar :
        // likely a user arg of a
        // same-class call. Default
        // to "this".
      }
      for (FieldOp fop : calleeSummary.fieldOps()) {
        int sourceParamIndex = fop.sourceParamIndex();
        if (sourceParamIndex == FieldOp.CLEAN_SOURCE) {
          // The callee overwrote the field with a value that carries no taint. The caller's
          // object holds that clean value now, so the class-level answer -- which names the
          // CLASS, not the object -- is stale for it. The caller records the clean write the
          // same way a local clean write is recorded, and a later read consults it instead of
          // falling back on the class-level answer.
          applyCleanCalleeFieldWrite(
              fop.fieldName(), recvName, recvOperand, ctx.currentFunction(), ctx);
          continue;
        }
        if (sourceParamIndex < 0) continue;
        // Try the conventional
        // {@code sourceParamIndex + 1}
        // offset (instance method,
        // receiver at args[0]). If
        // that's out of bounds (the
        // IR builder may not prepend
        // the receiver for same-class
        // calls), fall back to
        // {@code sourceParamIndex}
        // directly (static method
        // convention, no receiver).
        int callArgIndex = -1;
        if (sourceParamIndex + 1 < ins.args.size()) {
          callArgIndex = sourceParamIndex + 1;
        } else if (sourceParamIndex < ins.args.size()) {
          callArgIndex = sourceParamIndex;
        }
        if (callArgIndex < 0) continue;
        // Pass the receiver's TacType
        // so the fold can seed the
        // declared-class-type entry of the
        // cross-fn tracker (used by sibling
        // getters on a different instance of
        // the same class). Falls back to
        // null when the receiver is the
        // implicit {@code this} (no args[0]
        // TacVar : the IR builder dropped
        // the receiver for same-class
        // calls).
        TacType recvTacType =
            (ins.args != null
                    && !ins.args.isEmpty()
                    && ins.args.get(0) instanceof TacOperand.TacVar recvVar2)
                ? recvVar2.type()
                : null;
        fieldTaintTracker.applyCalleeFieldOp(
            fop,
            callArgIndex,
            calleeSig,
            ins.args,
            taintedVars,
            taintPaths,
            // follow-up: thread
            // the v2 handle map so
            // the fold can record a
            // real source handle for
            // subsequent FIELDLOADs.
            v2TraceHandle,
            ins.line,
            ins.column,
            recvName,
            recvTacType);
        // The same fold, recorded by LOCATION.
        //
        // The coarse fold above writes the field's taint under the CALLER's receiver name. Inside
        // the callee, the receiver of a field read is the PARAMETER -- the same name for every
        // call -- so two callers passing two different objects land in one slot, and the tainted
        // one taints the clean one.
        //
        // Recording the same taint under the caller's OBJECT identity fixes that: the callee
        // resolves its parameter to an object and reads the path, so it sees only the taint that
        // was written on the object it actually received.
        recordAccessPathFoldWrite(fop, ins, ctx.currentFunction(), calleeSig, callArgIndex, ctx);
      }
    }
  }

  /**
   * Record a cross-function field write under the caller's OBJECT identity.
   *
   * <p>The fold's receiver is the argument the caller passed. When the points-to solver knows which
   * object that argument holds, the field's location is known, and the taint belongs to that
   * location rather than to the receiver's name.
   *
   * <p>When the solver does not know the object, nothing is recorded here and the coarse fold's
   * answer stands.
   */
  private void recordAccessPathFoldWrite(
      io.github.maijunsec.plumb.dfa.summary.FieldOp fop,
      TacInstruction ins,
      TacFunction fn,
      String calleeSig,
      int callArgIndex,
      AnalysisContext ctx) {
    if (fop == null || ins == null || fn == null || ctx == null) return;
    if (fop.fieldName() == null || fop.fieldName().isEmpty()) return;
    if (callArgIndex < 0 || callArgIndex >= ins.args.size()) return;
    if (!(ins.args.get(callArgIndex) instanceof TacOperand.TacVar arg)) return;
    String label = labelOf(arg);
    if (label == null) return;
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver = ctx.pointsToSolver();
    if (solver == null) return;
    List<io.github.maijunsec.plumb.tac.ir.TacAccessPath> paths;
    try {
      paths = AccessPathBuilder.fieldPaths(solver, identityOf(fn), arg, fop.fieldName(), fn, ins);
    } catch (RuntimeException e) {
      return;
    }
    if (paths.isEmpty()) return;
    List<FlowStep> flowPath = taintPaths.get(arg);
    for (io.github.maijunsec.plumb.tac.ir.TacAccessPath path : paths) {
      accessPathTaintStore.record(path, label, flowPath, fn == null ? null : fn.signature());
    }
  }

  /**
   * Legacy subclass hook: which argument of a sink call carries the tainted value.
   *
   * <p><b></b> moved arg-index selection into {@code sink-families.yaml} ({@code arg_index} per
   * pattern, {@code default_arg_index} per family). This hook is now vestigial and, in practice,
   * <b>unreachable for every shipped checker</b> — see the reachability note on {@link
   * #patternArgIndex}.
   *
   * <p>Do not rely on overriding this. To change which argument is inspected, set {@code arg_index}
   * on the pattern in {@code sink-families.yaml}.
   */
  protected int sinkArgumentIndex(SinkFamily family, TacInstruction call) {
    return DEFAULT_SINK_ARG_INDEX;
  }

  /**
   * resolve the effective user-arg index for the callee signature. Looks up the matching pattern's
   * {@code arg_index} (with the family's {@code default_arg_index} as a fallback) and only consults
   * the legacy {@link #sinkArgumentIndex} override when the family returns a non-positive index
   * (i.e. neither family nor pattern has a configured value).
   *
   * <p><b>Reachability of the legacy hook (audited ).</b> This method is only reached after a
   * family has already matched the callee, but {@link SinkFamily#argIndexFor} returns {@code -1}
   * <i>only</i> when no pattern matches. So whenever a family is present, {@code fromFamily} is
   * either the pattern's explicit index or the family's default — and {@code ConfigLoader} defaults
   * {@code default_arg_index} to {@code 0}, never {@code -1}. Hence {@link #sinkArgumentIndex} is
   * unreachable for every shipped family. {@code R1100SinkArgIndexPrecedenceTest} proves this
   * exhaustively over every pattern in the yaml: each resolves to {@code >= 0} or to the receiver
   * sentinel, never to {@code -1}.
   *
   * <p>Note that the overrides are therefore <i>not</i> a source of disagreement with the yaml —
   * several happen to agree ({@code XssInjectionChecker} returns 1, which is exactly what {@code
   * xss.sinks} declares for the sink it cares about). They must not be mistaken for live
   * configuration; edit the yaml instead.
   */
  private int patternArgIndex(SinkFamily family, String calleeSig, TacInstruction call) {
    int fromFamily = family.argIndexFor(calleeSig);
    // `fromFamily >= 0` alone silently discarded the receiver sentinel
    // (-2): it is negative, so it fell through to the checker's
    // sinkArgumentIndex() override, which returned the family default 0 — and
    // for a zero-argument sink like ObjectInputStream#readObject() that indexes
    // past the end of an empty argument list. The whole feature was inert.
    // Accept the sentinel explicitly.
    if (fromFamily >= 0
        || fromFamily == SinkFamily.RECEIVER_ARG_INDEX
        || fromFamily == SinkFamily.LAST_ARG_INDEX
        || fromFamily == SinkFamily.ALL_USER_ARGS_ARG_INDEX) {
      return fromFamily;
    }
    // Family doesn't know about this callee, OR
    // the matching pattern's arg_index is unset.
    // Fall back to the checker override.
    return sinkArgumentIndex(family, call);
  }

  /**
   * The language-aware counterpart of {@link #patternArgIndex(SinkFamily, String, TacInstruction)}.
   *
   * <p>A family may declare a per-language pattern, and that pattern may carry its own arg index.
   * Resolving the index against the language-neutral pattern list would pick the wrong one.
   *
   * @param family the matched family
   * @param calleeSig the callee signature
   * @param call the call instruction
   * @param language the analysed language
   * @return the effective user-arg index
   */
  private int patternArgIndex(
      SinkFamily family, String calleeSig, TacInstruction call, SourceLanguage language) {
    int fromFamily = family.argIndexFor(calleeSig, language);
    if (fromFamily >= 0
        || fromFamily == SinkFamily.RECEIVER_ARG_INDEX
        || fromFamily == SinkFamily.LAST_ARG_INDEX
        || fromFamily == SinkFamily.ALL_USER_ARGS_ARG_INDEX) {
      return fromFamily;
    }
    return sinkArgumentIndex(family, call);
  }

  /**
   * EVERY argument position that can carry the taint for this call site.
   *
   * <p>This is the multi-position counterpart of {@link #patternArgIndex}. A sink symbol can have
   * the taint at more than one argument position -- Spring's {@code JdbcTemplate.queryForList} has
   * the SQL at index 0 in one overload and the varargs at index 1 in another -- so the family
   * reports every position its patterns name, and each one is checked.
   *
   * <p>The fallback to the checker's legacy {@link #sinkArgumentIndex} override applies only when
   * the family names NO position at all. The receiver sentinel ({@code -2}) is a position in its
   * own right and is returned as-is.
   *
   * @param family the matched sink family
   * @param calleeSig the callee signature
   * @param call the call instruction
   * @param language the analysed language
   * @return the candidate positions; never empty
   */
  private int[] patternArgIndexes(
      SinkFamily family, String calleeSig, TacInstruction call, SourceLanguage language) {
    int[] fromFamily = family.argIndexesFor(calleeSig, language);
    if (fromFamily.length > 0) return fromFamily;
    // The family does not name a position for this callee: fall back to the
    // checker's legacy override, exactly as the single-index path did.
    return new int[] {sinkArgumentIndex(family, call)};
  }

  /**
   * Build an enriched taint label that includes the callee's structural passthrough chain. The base
   * label is the conventional {@code "callee-ret:<sig>"} form. When the callee's {@link
   * FunctionSummary} has a non-empty {@code stringOps} list, the chain is appended as {@code
   * "callee-ret:<sig>[<m1>,<m2>,...]"} so reporters can render the full source-to-sink path
   * including the helper's transformations.
   *
   * <p>Examples:
   *
   * <ul>
   *   <li>Callee has empty stringOps :
   *   <li>Callee has {@code [StringOp("toLowerCase"), StringOp("trim")]} : {@code
   *       "callee-ret:Helper#m[toLowerCase,trim]"}.
   *   <li>Callee has only {@code [StringOp("valueOf")]} : {@code "callee-ret:Helper#m[valueOf]"}.
   * </ul>
   *
   * <p>The label is purely a human-readable marker; consumers can parse the bracketed chain if they
   * care, but the structural information is also available in the dest's taint path (see {@link
   * #appendPassthroughStepsForSummary}).
   */
  static String enrichTaintLabelWithPassthroughs(String baseLabel, FunctionSummary calleeSummary) {
    if (calleeSummary == null) return baseLabel;
    java.util.List<StringOp> ops = calleeSummary.stringOps();
    if (ops == null || ops.isEmpty()) return baseLabel;
    StringBuilder sb = new StringBuilder(baseLabel);
    sb.append('[');
    for (int i = 0; i < ops.size(); i++) {
      if (i > 0) sb.append(',');
      sb.append(ops.get(i).methodName());
    }
    sb.append(']');
    return sb.toString();
  }

  /**
   * Append one {@code "passthrough-summary-fold"} {@link FlowStep} per {@link StringOp} in the
   * callee's {@code stringOps} list, in order. The steps are appended AFTER the existing {@code
   * "summary-fold"} return-value step so the trace reads as:
   *
   * <pre>
   *   ... : summary-fold: call X returns taint
   *       : passthrough-summary-fold: X.toLowerCase()
   *       : passthrough-summary-fold: X.trim()
   *       : ...
   * </pre>
   *
   * Empty {@code stringOps} is a no-op.
   *
   * <p>The method name in the step's {@code expr} field uses the bare form (e.g. {@code
   * "callee.toLowerCase()"}) so reporters can render it directly without further FQN-stripping.
   */
  static void appendPassthroughStepsForSummary(
      List<FlowStep> fold, FunctionSummary calleeSummary, TacInstruction ins) {
    if (calleeSummary == null) return;
    java.util.List<StringOp> ops = calleeSummary.stringOps();
    if (ops == null || ops.isEmpty()) return;
    for (StringOp sop : ops) {
      fold.add(
          new FlowStep(
              "passthrough-summary-fold",
              "",
              ins.line,
              ins.column,
              calleeSummary.signature(),
              "callee." + sop.methodName() + "()"));
    }
  }

  /**
   * Subclass hook: the human-readable finding message. Default mentions the sink family, CWE, and
   * the tainted arg.
   */
  protected String findingMessage(TacInstruction ins, SinkFamily family, TacOperand arg) {
    String cwePart = family.cweOrNull() == null ? "" : " (" + family.cweOrNull() + ")";
    return "Tainted value flows to "
        + family.name()
        + cwePart
        + " at "
        + (arg instanceof TacOperand.TacVar v ? v.name() : "<const>")
        + " via "
        + (ins.calleeSig == null ? "<call>" : ins.calleeSig);
  }

  /**
   * Subclass hook: should this fact qualify as a taint source for this rule? Default accepts any
   * fact whose kind is the rule's source kind. Subclasses can further filter on the fact's value
   * (e.g. only {@code "bu-0001-http-request"} sources for the SSRF rule).
   */
  protected boolean isSourceFact(Fact f) {
    if (f == null || f.kind() == null) return false;
    return f.kind().name().equals(rule.sourceKindName());
  }

  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
    FunctionSummary.Builder b = new FunctionSummary.Builder(fn.signature());
    // 1. For each tainted param, record a
    //    TaintPropagate op so callers see the
    //    taint.
    //
    //    also carry the param's taint
    //    label as the op's `origin`. The entry
    //    boundary seeds every param as
    //    `param:<name>` (beginFunction), but
    //    when the caller re-tainted the
    //    argument the label has already been
    //    rewritten to the real upstream source
    //    by propagateTaintFromCalleeSummary.
    //    Recording that label lets the next hop
    //    name the true origin instead of
    //    collapsing the chain to this function's
    //    own parameter name.
    List<TacOperand.TacVar> params = fn.params();
    for (int i = 0; i < params.size(); i++) {
      TacOperand.TacVar p = params.get(i);
      if (taintedVars.containsKey(p)) {
        b.recordParamOp(
            i,
            new Operation.TaintPropagate(
                "param:" + p.name() + " in " + fn.signature(), 1.0, taintOriginOf(labelOf(p))));
      }
    }
    // 1b. : For each tainted passed-out
    //    value (recorded by the RETURN case
    //    in checkInstruction), record a
    //    TaintPropagate op on the returnOps
    //    so callers see "this function
    //    returns tainted data" and the
    //    cross-function summary-fold path
    //    taints the call's dest. Without
    //    this, a `helper(s) -> s` style
    //    passthrough would silently lose
    //    taint.
    //
    //    The results PAST the first get their
    //    own entry (the summary's resultOps),
    //    keyed by the result's index. The
    //    caller binds each of its result
    //    variables to the matching index, so
    //    "this function returns tainted data AS
    //    ITS SECOND RESULT" is a statement the
    //    caller can act on -- and it is the
    //    difference between a tainted error
    //    and a clean one at the call site.
    for (PassedOut po : passedOutTaint) {
      TacOperand.TacVar ret = po.value();
      if (!taintedVars.containsKey(ret)) {
        continue;
      }
      int slot = po.resultIndex();
      String retLabel = labelOf(ret);
      // Which formal does this return taint flow THROUGH? The return value
      // is usually the parameter itself, or something derived from it, and
      // the parameter's taint label is the same label the returned value
      // carries. Recording the cause lets a caller narrow the return taint
      // to the call sites that actually feed that parameter with taint --
      // without it, a helper called once with a tainted argument and once
      // with a clean one would taint BOTH call results.
      int cause = -1;
      if (retLabel != null) {
        for (int i = 0; i < params.size(); i++) {
          TacOperand.TacVar p = params.get(i);
          String paramLabel = labelOf(p);
          if (paramLabel != null && paramLabel.equals(retLabel)) {
            cause = i;
            break;
          }
        }
      }
      // How far the taint has to travel to reach the CALLER.
      //
      // The two cases are not the same distance apart, and counting them the same way is how a
      // budget turns into a false negative:
      //
      //   - the taint is a FORMAL's taint: it is the caller's own value, and it does not cross
      //     the call boundary at all. The caller pays nothing for it, at any depth.
      //   - the taint is the CALLEE's own: it came from a source inside the callee, so it
      //     crosses the call edge on its way out, and the caller pays one more hop than the
      //     callee already paid.
      int callerCost = cause >= 0 ? 0 : depthOfLabel(retLabel) + 1;
      if (slot == 0) {
        b.recordReturnOp(
            new Operation.TaintPropagate("return:" + ret.name() + " in " + fn.signature(), 1.0));
        if (cause >= 0) {
          b.recordReturnTaintCause(cause);
        }
        b.recordFoldDepth(callerCost);
      } else {
        b.recordResultOp(
            slot,
            new Operation.TaintPropagate(
                "result" + slot + ":" + ret.name() + " in " + fn.signature(), 1.0));
        if (cause >= 0) {
          b.recordResultTaintCause(slot, cause);
        }
        b.recordFoldDepth(callerCost);
      }
    }
    // 1b'. The condition under which each tainted return ACTUALLY happens.
    //
    //     The return taint above says "this function returns tainted data". That is a
    //     statement about the function, not about a path: a function whose only tainted
    //     return sits behind a condition no value satisfies returns a CLEAN value on every
    //     path that exists. The caller cannot see the body, so the condition has to travel
    //     with the taint -- one operation per tainted return site, because the sites are
    //     ALTERNATIVES (the taint arrives when ANY of them can happen).
    //
    //     The rule id rides along: the engine merges every checker's summary for a function
    //     into one, and each rule tracks its own sources, so a condition published for one
    //     rule's taint must not silence another rule's finding.
    for (ReturnGuardSite site : returnGuardSites) {
      Operation.ReturnGuardFacts facts =
          new Operation.ReturnGuardFacts(rule.ruleId(), site.facts());
      if (site.slot() == 0) {
        b.recordReturnOp(facts);
      } else {
        b.recordResultOp(site.slot(), facts);
      }
    }
    // 1c. The taint this function writes INTO a formal parameter.
    //
    //     A by-reference argument (C#'s `out` / `ref`) is written by the callee
    //     and read by the caller, so the value that crosses the call boundary
    //     travels through the FORMAL rather than through a result. Nothing else
    //     in this summary says that, so a caller that passed an `out` variable
    //     had no way to learn that the callee wrote tainted data into it: the
    //     variable stayed a variable nothing writes, and a sink that consumed
    //     it was never reported.
    //
    //     Which formal the written taint flows through is the same question
    //     `returnTaintCauses` answers for the return value, and it is answered
    //     the same way: by matching the written value's label against the
    //     formals' own labels. A write whose taint came from no formal (the
    //     callee read a source of its own) has no cause, and it fires at every
    //     call site -- which is the "nothing to narrow it by" case.
    for (ParamWrite pw : paramWrites) {
      int target = pw.formalIndex();
      if (target < 0 || target >= params.size()) {
        continue;
      }
      String writtenLabel = pw.label();
      int cause = -1;
      // The formal that is being WRITTEN is not searched here. Once the write has happened, that
      // formal carries the label of what was written into it, so a match against it says nothing
      // about where the taint came from -- it says only that a label was copied there. Searching
      // it would turn every write of the callee's own taint into "the taint flows through this
      // formal", and the call site would then drop it unless it happened to feed that formal with
      // taint of its own -- which is exactly the case where the write-back is NOT the taint's
      // origin.
      for (int i = 0; i < params.size(); i++) {
        if (i == target) {
          continue;
        }
        String paramLabel = labelOf(params.get(i));
        if (paramLabel != null && paramLabel.equals(writtenLabel)) {
          cause = i;
          break;
        }
      }
      if (cause < 0) {
        // The formal's own contribution, asked with the label it carried BEFORE the write. A
        // `ref` parameter whose value the callee derived from what it was given carries its own
        // taint back to the caller, so the taint flows through THIS formal and the write-back
        // fires exactly where that formal is tainted.
        String before = pw.targetLabelBefore();
        if (before != null && before.equals(writtenLabel)) {
          cause = target;
        }
      }
      if (cause >= 0) {
        b.recordParamWriteCause(target, cause);
        // The written taint is a formal's taint: it is the caller's own value, and it does not
        // cross the call boundary. The caller pays nothing for it, at any depth.
        b.recordFoldDepth(0);
      } else {
        b.recordParamWriteOp(
            target,
            new Operation.TaintPropagate(
                "out:" + params.get(target).name() + " in " + fn.signature(),
                1.0,
                taintOriginOf(writtenLabel)));
        // The written taint is the callee's own, so it crosses the call edge on its way out.
        b.recordFoldDepth(depthOfLabel(writtenLabel) + 1);
      }
    }
    // 2. For each observed sink call, record
    //    a Sink op on the param at the
    //    sink-arg index so callers can see
    //    "this function has a sql.sinks sink
    //    on its arg i".
    for (SinkObservation so : sinkObservations) {
      if (so.argIndex < params.size()) {
        b.recordParamOp(so.argIndex, new Operation.Sink(so.family.name(), so.argIndex));
      }
    }
    // 2b. Write the per-function
    //     string-passthrough accumulator
    //     into the summary. Each StringOp
    //     is recorded as-is; the
    //     two-pass analyzer walks the
    //     ordered list to re-apply the
    //     passthroughs at the call site.
    for (StringOp sop : stringOps) {
      b.recordStringOp(sop);
    }
    // 2c. Write the per-function
    //     field-write accumulator into
    //     the summary. Each FieldOp is
    //     recorded as-is; the
    //     FieldTaintTracker walks the
    //     list to seed this.f with taint
    //     from the matching caller arg.
    for (FieldOp fop : fieldOps) {
      b.recordFieldOp(fop);
    }
    // 2d. Two separate facts about the body.
    //     The first: the body has at least one non-RETURN
    //     instruction. That is what the engine stores the
    //     summary under, and what the lookup reads to decide
    //     that a summary is worth keeping.
    //     The second: the value the function RETURNS may
    //     carry an input the caller supplied. That is the
    //     fact the conservative caller-arg : dest rule gates
    //     on, and it is NOT the same question. A function
    //     with a body can return something that cannot
    //     carry the argument:
    //
    //       String y = "k";
    //       return y;
    //
    //     The rule's own comment says it does not
    //     over-taint "because the gate ensures only
    //     functions whose result may depend on their
    //     arguments are candidates" -- so the gate has to
    //     answer THAT question. ReturnDependency answers
    //     it by following the returned value back through
    //     the instructions that define it, and it answers
    //     "may" for every shape it does not understand.
    int nonReturnCount = 0;
    for (TacInstruction ins : fn.instructions()) {
      if (ins.kind != TacInstruction.Kind.RETURN) {
        nonReturnCount++;
      }
    }
    if (nonReturnCount > 0) {
      b.markHasBody();
    }
    if (ReturnDependency.mayDependOnArgument(fn)) {
      b.markMayReturnArgument();
    }
    // 3. Subclass-specific additional
    //    ops. Default no-op. Checkers
    //    that maintain extra per-function
    //    state (e.g. GuardTracker for
    //    if-guards) can emit those as
    //    Operation.SolverZ3Predicate
    //    entries on the summary so
    //    callers see them via the
    //    cross-function propagation.
    emitSummaryOps(b, fn);
    // 4. The PRECONDITION this function places on each of its formal parameters: what has to
    //    hold for the call to complete normally.
    //
    //    This is the one cross-function fact the caller can contradict. A guard the callee
    //    holds on its own variables, or on its return value, is about a variable the caller
    //    knows nothing about, at a point in the program the caller's own guards do not
    //    describe -- so conjoining the two can never be a contradiction. A precondition is
    //    about the ARGUMENT, at the CALL, which is exactly where the caller's guards about
    //    that argument also live.
    recordFormalPreconditions(b, fn, ctx);
    FunctionSummary built = b.build();
    return built;
  }

  /**
   * Publish, on the summary, the precondition this function places on each of its formal
   * parameters: the condition that has to hold for the call to complete NORMALLY.
   *
   * <p>A callee that validates its argument says so by throwing:
   *
   * <pre>
   *   static String check(String s, int limit) {
   *     if (limit &lt;= 0) { throw new IllegalArgumentException(); }
   *     return s;
   *   }
   * </pre>
   *
   * <p>The caller cannot see that body, so the callee has to publish what it requires: {@code limit
   * > 0}. The caller then instantiates the precondition on the argument it passes and asks the
   * solver whether that argument can also satisfy the caller's own guards. When the two contradict,
   * the call CANNOT complete normally on this path -- the callee throws -- so nothing the callee
   * returns reaches the caller's sink, and nothing the callee writes into the caller's variables
   * happens either.
   *
   * <p><b>Why only guarded throws count.</b> An unconditional throw says the function never
   * completes normally, which is a different and stronger statement; it is left to the conservative
   * reading. A precondition published here is a NECESSARY condition, so leaving a throw out can
   * only make it weaker, never stronger.
   *
   * <p><b>Why the guards come from the path-scoped set.</b> The guards in force at the throw are
   * the ones that hold on the path that reaches it. The function-wide union would be a statement
   * about no path at all, and a caller that treated it as one would suppress findings on paths that
   * exist.
   *
   * <p><b>Why a function that never returns publishes nothing.</b> Such a function has no path on
   * which the call completes normally, so a precondition about it says nothing the caller did not
   * already have to assume.
   *
   * @param b the summary builder
   * @param fn the function being summarised
   * @param ctx the analysis context, which holds the path-scoped guard facts
   */
  protected static void recordFormalPreconditions(
      FunctionSummary.Builder b, TacFunction fn, AnalysisContext ctx) {
    if (b == null || fn == null || ctx == null) return;
    List<TacOperand.TacVar> params = fn.params();
    if (params == null || params.isEmpty()) return;
    io.github.maijunsec.plumb.dfa.taint.GuardTracker guards = ctx.functionGuards();
    if (guards == null || !guards.hasRecordedPositions()) return;
    // A function that cannot return normally has no precondition to publish.
    boolean hasReturn = false;
    int count = fn.instructionCount();
    for (int i = 0; i < count; i++) {
      TacInstruction ins = fn.instructionAt(i);
      if (ins != null && ins.kind == TacInstruction.Kind.RETURN) {
        hasReturn = true;
        break;
      }
    }
    if (!hasReturn) return;
    // The condition each formal has to satisfy, gathered from the throws that are guarded by a
    // comparison on it. The negation of the guard is the condition: "if limit <= 0 we throw"
    // means "the call completes normally only when limit > 0".
    Map<Integer, List<io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact>>
        requirements = new java.util.LinkedHashMap<>();
    Map<Integer, List<String>> predicates = new java.util.LinkedHashMap<>();
    Map<Integer, String> requiredVar = new java.util.LinkedHashMap<>();
    for (int i = 0; i < count; i++) {
      TacInstruction ins = fn.instructionAt(i);
      if (ins == null || ins.kind != TacInstruction.Kind.THROW) continue;
      List<io.github.maijunsec.plumb.dfa.taint.GuardTracker.Guard> at = guards.guardsAt(i);
      if (at == null || at.isEmpty()) continue;
      for (io.github.maijunsec.plumb.dfa.taint.GuardTracker.Guard g : at) {
        if (g == null || g.op() == null) continue;
        String varName = g.boundedVar().name();
        int formal = formalIndexOf(params, varName);
        if (formal < 0) continue;
        BinaryOperator negated =
            io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.negate(g.op());
        if (negated == null) continue;
        String dsl =
            io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.translate(
                varName, negated, g.literalDescription(), g.isArrayLengthBound());
        if (dsl == null || dsl.isEmpty()) continue;
        List<String> list = predicates.computeIfAbsent(formal, k -> new java.util.ArrayList<>());
        if (list.contains(dsl)) continue;
        list.add(dsl);
        requirements
            .computeIfAbsent(formal, k -> new java.util.ArrayList<>())
            .add(
                new io.github.maijunsec.plumb.dfa.solver.GuardPredicateTranslator.GuardFact(
                    varName, negated, g.literalDescription(), g.isArrayLengthBound()));
        requiredVar.put(formal, varName);
      }
    }
    for (Map.Entry<Integer, List<String>> e : predicates.entrySet()) {
      // ONE operation per formal, holding everything this function requires of it. The summary
      // cache merges same-signature functions by set union, and the caller reads several
      // operations for one formal as ALTERNATIVES (variants of the same signature), so the
      // conjunction has to happen here, where it is known.
      String conjunction = String.join(" && ", e.getValue());
      String varName = requiredVar.get(e.getKey());
      b.recordParamOp(
          e.getKey(),
          new Operation.SolverZ3Precondition(
              conjunction,
              varName == null ? java.util.Set.of() : java.util.Set.of(varName),
              requirements.get(e.getKey())));
    }
  }

  /**
   * The index of the formal parameter with this name, or {@code -1} when the name is not a formal.
   */
  private static int formalIndexOf(List<TacOperand.TacVar> params, String name) {
    if (params == null || name == null) return -1;
    for (int i = 0; i < params.size(); i++) {
      TacOperand.TacVar p = params.get(i);
      if (p != null && name.equals(p.name())) return i;
    }
    return -1;
  }

  /**
   * Subclass hook for emitting additional {@link Operation} entries into the function's summary.
   * The default implementation is a no-op.
   *
   * <p>Checkers that track extra per-function state (e.g. {@link GuardTracker} for if-condition
   * guards, path-sensitivity for resource alloc/free, etc.) can override this to record that state
   * on the summary. Callers will see it via {@link #propagateTaintFromCalleeSummary} (which already
   * handles {@link Operation.SolverZ3Predicate}).
   *
   * <p>Typical usage: an {@code IntOverflowChecker} that tracks {@code if (data &lt; MAX)} guards
   * can emit {@code new Operation.SolverZ3Predicate("data &lt; MAX", Set.of("data"))} on the {@code
   * returnOps} when the guard is active at function exit. The caller will accumulate this predicate
   * and use it in {@link #composePathCondition} to suppress false positives that would otherwise be
   * flagged in the caller.
   *
   * <p>Note: predicates are only valid for the return path. If the function returns inside an
   * if-true block, the active guard is true on return : the predicate is sound. If the function
   * returns outside the block, the caller will see the predicate but it doesn't hold, so the bridge
   * may incorrectly suppress. Subclasses are responsible for being conservative about which
   * predicates to emit.
   */
  protected void emitSummaryOps(FunctionSummary.Builder b, TacFunction fn) {
    // Default: no-op.
  }

  /** Look up the per-checker {@link CheckerConfig} from the engine's registry. */
  @Override
  public CheckerConfig config(AnalysisContext ctx) {
    EngineConfig cfg = ctx.config();
    return cfg.checkers().byName(name()).orElse(null);
  }

  /**
   * Step 7 : default rule prompt auto-generated from the {@link TaintRule} metadata. Individual
   * checkers (e.g. {@code SqlInjectionChecker}) can override this for a more specific, hand-tuned
   * prompt; the default here covers the common case where the rule's source kind + sink family +
   * CWE are enough to let the LLM judge TP / FP / UNKNOWN sensibly.
   */
  @Override
  public String getAiPrompt(io.github.maijunsec.plumb.reporter.Finding finding) {
    TaintRule r = rule;
    return "RULE: "
        + r.ruleId()
        + " ("
        + r.cwe()
        + ", "
        + r.severityLabel()
        + ")\n"
        + "Source kind:   "
        + r.sourceKindName()
        + "\n"
        + "Sink family:   "
        + r.sinkFamilyKey()
        + "\n"
        + "Domain:        "
        + (r.domain() == null ? "?" : r.domain().label())
        + "\n"
        + "This rule fires when a tainted value flows from the\n"
        + "source family into the sink family without a recognised\n"
        + "sanitizer on the path. A finding is TP when the data\n"
        + "really does reach the sink unsanitised. A finding is FP\n"
        + "when the source is trusted (constant / config / vault)\n"
        + "or when there's a sanitizer on the path\n"
        + "(parameterised query, setString / setXxx, allow-list,\n"
        + "documented escape routine, etc.). UNKNOWN when you can't\n"
        + "tell from the source + dataflow trace alone; prefer\n"
        + "UNKNOWN over guessing.";
  }

  /** Convenience for tests: how many vars are currently tainted. */
  public int taintedCount() {
    return taintedVars.size();
  }

  /** Convenience for tests: is the given var tainted right now. */
  public boolean isTainted(TacOperand.TacVar v) {
    return taintedVars.containsKey(v);
  }

  /**
   * Test accessor: the current taint label for the given var, or {@code null} if the var is not
   * currently tainted. Exposed for tests that need to assert on the enriched label format (e.g.
   * {@code "callee-ret:H#m[toLowerCase,trim]"}).
   */
  public String taintedLabelFor(TacOperand.TacVar v) {
    return labelOf(v);
  }

  /**
   * Test accessor: the current source-to-here taint path for the given var, or {@code null} if the
   * var is not currently tainted. The list is the unmodifiable view stored in {@link #taintPaths}.
   * Exposed for tests that need to assert on the passthrough-summary-fold steps.
   */
  public List<FlowStep> taintedPathFor(TacOperand.TacVar v) {
    return taintPaths.get(v);
  }

  /** Convenience for tests: how many sink observations have been recorded. */
  public int sinkObservationCount() {
    return sinkObservations.size();
  }

  /**
   * Static accessor for {@code classNameOfType} so the {@link FieldTaintTracker} helper can derive
   * the receiver's class name without holding a checker instance. Returns {@code null} for
   * non-class types.
   */
  static String classNameOfTypeStatic(TacType t) {
    // The SAME identity the checker itself uses -- see
    // {@link FieldOpClassifier#classNameOfType}. The decorated form
    // ({@link TacType#toString} appends {@code " (non-null)"} to a
    // non-nullable reference) is a dump, not a key: a key built
    // from it would not match the one the same class arrives with
    // on the other path, so a clean write would fail to remove the
    // taint it is meant to remove.
    return FieldOpClassifier.classNameOfType(t);
  }

  /**
   * The class-level (cross-function) key for one field of one receiver: {@code "<class>.<field>"}.
   *
   * <p>Every side of the class-level tracker builds its key HERE: the write, the clean-write clear,
   * the read, and the cross-function fold. That is what makes a write and the read that has to see
   * it agree about which class the field belongs to.
   *
   * <p>And it is the CLASS they have to agree about, not the spelling of it: two classes with the
   * same simple name in different packages are two different classes, and the IR states the class
   * identity as the receiver's type.
   *
   * @param receiverType the receiver's type, or {@code null} when the IR states none
   * @param receiverName the receiver's name, already resolved through the class-reference map
   * @param fieldName the field name
   * @return the key, or {@code null} when the receiver names no class
   */
  static String classFieldKey(TacType receiverType, String receiverName, String fieldName) {
    if (fieldName == null || fieldName.isEmpty()) return null;
    String className = FieldOpClassifier.classIdentity(receiverType, receiverName);
    if (className == null || className.isEmpty()) return null;
    return className + "." + fieldName;
  }

  /**
   * Remove a single entry from the unified cross-function class-field tracker. Used by the fold
   * path to clear stale taint when a caller-side write is provably clean (a literal, or a
   * non-tainted TacVar).
   */
  static void removeCrossFnClassFieldTaint(String className, String fieldName) {
    if (className == null || fieldName == null) return;
    String key = className + "." + fieldName;
    crossFnClassFieldTaint.remove(key);
    crossFnClassFieldSource.remove(key);
  }

  /**
   * Seed the unified cross-function class-field tracker from the cross-fn call fold. Called by
   * {@link FieldTaintTracker#applyCalleeFieldOp} after a successful per-instance write, so a
   * sibling getter on a different instance of the same declared class (aliased case) sees the
   * taint. Static so the field-tracker helper can call it without holding a checker instance.
   *
   * <p>The receiver name is the local caller-side name (e.g. {@code "h"}), not the class name. We
   * write both entry points that {@code recordFieldOpForStore} uses (uppercase class name for
   * static fields, declared class type for aliased fields) so the receiver-aware {@code
   * restoreFieldTaintOnLoad} path can find the taint regardless of which one it consults first.
   */
  static void seedCrossFnClassFieldTaintFromFold(
      String receiverName,
      TacType receiverType,
      String fieldName,
      String label,
      List<FlowStep> path,
      String calleeSig) {
    if (receiverName == null || fieldName == null || label == null) return;
    // Class-name form: receiver IS a
    // class name like {@code "Helper"}.
    if (isLikelyClassName(receiverName)) {
      String key = classFieldKey(receiverType, receiverName, fieldName);
      if (key != null) {
        crossFnClassFieldTaint.put(key, label);
        crossFnClassFieldSource.put(
            key,
            new FieldSource(
                calleeSig == null ? "<fold>" : calleeSig,
                FieldSource.KIND_STATIC,
                FieldWriteOrder.identityOfCallee(calleeSig)));
      }
    }
    // Declared-class-type form. The
    // fold's caller passes the
    // receiver's declared TacType
    // (when available). The
    // unified-design writes the
    // declared-type key from the
    // standalone FIELDSTORE; the cross-fn
    // fold path mirrors that here so
    // sibling getters on a different
    // instance of the same declared
    // class (aliased case) see the
    // taint via the global tracker.
    if (receiverType != null) {
      String key = classFieldKey(receiverType, receiverName, fieldName);
      if (key != null) {
        crossFnClassFieldTaint.put(key, label);
        crossFnClassFieldSource.put(
            key,
            new FieldSource(
                calleeSig == null ? "<fold>" : calleeSig,
                FieldSource.KIND_ALIASED,
                FieldWriteOrder.identityOfCallee(calleeSig)));
      }
    }
  }
}
