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

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The presence a TRUTHINESS guard establishes: {@code if (!x) { ... }}.
 *
 * <h2>Why this is a separate mechanism</h2>
 *
 * <p>The engine already knows that a comparison guard constrains a value: {@code if (v == null)
 * return;} proves {@code v} present for the rest of the function, and {@link GuardTracker} carries
 * that fact. What it did not know was the spelling the script languages actually use for the same
 * check:
 *
 * <pre>
 *   const plan = planQuotas.get(key);
 *   if (!plan) { throw new NotFoundException(...); }
 *   const { quota } = plan;              // &lt;- reported as a null dereference
 * </pre>
 *
 * <p>The side car lowers {@code !plan} to a unary negation and a branch on its result, so the
 * comparison the guard tracker knows about is not there: there is no {@code == null} to read, and
 * the branch's condition is a boolean TEMP rather than the value itself. The value's presence was
 * therefore never established, and every one of those programs was reported.
 *
 * <h2>What the guard proves, and what it does not</h2>
 *
 * <p>{@code !x} is a TRUTHINESS test, not a null test: {@code !x} is also true for {@code 0},
 * {@code ""} and {@code false}. So the branch's TRUE edge proves nothing about presence -- the
 * value may be {@code 0} rather than absent -- and only the FALSE edge is usable: reaching it means
 * {@code x} is truthy, and a truthy value is present.
 *
 * <p>That is the whole of the claim, and it is why the FALSE edge is the one that is read. The
 * branch's true edge would prove "falsy", which is not "absent", and a guard that said otherwise
 * would suppress a real null dereference.
 *
 * <h2>Why the control-flow graph decides it</h2>
 *
 * <p>A guard is only in force where the FALSE edge is the only way in. That is a question about the
 * graph, not about the instruction stream, and the stream cannot answer it:
 *
 * <ul>
 *   <li>the engine walks a function in an ANALYSIS order, not in layout order, so "the instructions
 *       between the branch and the label" is not a region the checker can look at;
 *   <li>the true block may end in a jump, a return or a throw, and only some of those mean "the
 *       false edge is the only way in";
 *   <li>the block after the branch may be reachable from the true edge as well, and then the value
 *       is not established there at all.
 * </ul>
 *
 * <p>So the guard is accepted only when all of the following hold, each of which is checked against
 * the graph the engine itself walks:
 *
 * <ol>
 *   <li>the false successor DOMINATES the block the use is in -- every path to the use passes the
 *       false edge;
 *   <li>the true successor cannot REACH the use's block -- on the true edge the value may still be
 *       absent, so a block the true edge reaches is not covered;
 *   <li>the use's block has no EXCEPTION predecessor -- a block that can be entered by a throw may
 *       be entered before the guard was established;
 *   <li>every way into the false region passes the branch itself;
 *   <li>the value was not WRITTEN between the guard and the use -- a guard proves the value that
 *       was there when it was established, not a later one.
 * </ol>
 *
 * <p>Every condition is a restriction, so a case the graph cannot answer for is simply not covered.
 * That direction is deliberate: an unproven guard costs a finding, while a wrongly proven one hides
 * a real defect.
 */
public final class TruthinessGuards {

  /**
   * A branch whose condition is the negation of a value.
   *
   * @param operand the value the branch tests, with the negations resolved
   * @param trueLabel the label taken when the value is FALSY
   * @param falseLabel the label taken when the value is TRUTHY
   * @param branchIndex the index of the BRANCH instruction
   */
  private record NegationBranch(
      TacOperand.TacVar operand, String trueLabel, String falseLabel, int branchIndex) {}

  /**
   * {@code t = !x}: the temp and the value it negates.
   *
   * <p>Only the temps of this function; the map is cleared per function.
   */
  private final Map<TacOperand.TacVar, TacOperand.TacVar> negatedOperands = new LinkedHashMap<>();

  /** Every branch whose condition was a negation of a value. */
  private final List<NegationBranch> branches = new ArrayList<>();

  /** The graph the facts below were read from; {@code null} when they have to be rebuilt. */
  private TacCfg factsFrom;

  /** Instruction index to block id. */
  private Map<Integer, Integer> blockOfIndex = Map.of();

  /** Label to block id. */
  private Map<String, Integer> blockOfLabel = Map.of();

  /** Block id to the blocks that dominate it. */
  private Map<Integer, Set<Integer>> dominators = Map.of();

  /** Block id to the blocks that can reach it. */
  private Map<Integer, List<Integer>> predecessors = Map.of();

  /** The blocks that can be entered by an exception. */
  private Set<Integer> exceptionEntryBlocks = Set.of();

  /** Variable to the indices of the instructions that write it. */
  private Map<TacOperand.TacVar, List<Integer>> writes = Map.of();

  /** Per-function reset. Called from the checker's {@code initFunction}. */
  public void clear() {
    this.negatedOperands.clear();
    this.branches.clear();
    this.factsFrom = null;
    this.blockOfIndex = Map.of();
    this.blockOfLabel = Map.of();
    this.dominators = Map.of();
    this.predecessors = Map.of();
    this.exceptionEntryBlocks = Set.of();
    this.writes = Map.of();
  }

  /**
   * Feed one instruction into the tracker.
   *
   * <p>Only two kinds matter: the unary negation that produces the branch's condition, and the
   * branch that tests it.
   *
   * @param ins the instruction
   * @param fn the function being analysed
   * @param ctx the analysis context
   */
  public void track(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins == null) return;
    switch (ins.kind) {
      case UNARYOP -> {
        if (ins.unop != UnaryOperator.NOT) return;
        if (ins.dest instanceof TacOperand.TacVar dest
            && ins.lhs1 instanceof TacOperand.TacVar subject) {
          this.negatedOperands.put(dest, subject);
        }
      }
      case BRANCH -> {
        if (!(ins.lhs1 instanceof TacOperand.TacVar condition)) return;
        TacOperand.TacVar operand = resolveOperand(condition);
        if (operand == null) return;
        int index = ctx == null ? -1 : ctx.currentInstructionIndex();
        this.branches.add(new NegationBranch(operand, ins.trueLabel, ins.falseLabel, index));
      }
      default -> {
        /* nothing else carries a truthiness fact */
      }
    }
  }

  /**
   * Is {@code var} proven present at the current instruction?
   *
   * @param var the variable
   * @param fn the function being analysed
   * @param ctx the analysis context
   * @return true when a truthiness guard covers this point
   */
  public boolean isProvenNonNull(TacOperand.TacVar var, TacFunction fn, AnalysisContext ctx) {
    if (var == null) return false;
    Set<TacOperand.TacVar> proven = provenNonNullVars(fn, ctx);
    return proven.contains(var);
  }

  /**
   * The variables a truthiness guard proves present at the current instruction.
   *
   * @param fn the function being analysed
   * @param ctx the analysis context
   * @return the proven variables, possibly empty
   */
  public Set<TacOperand.TacVar> provenNonNullVars(TacFunction fn, AnalysisContext ctx) {
    Set<TacOperand.TacVar> out = new LinkedHashSet<>();
    if (ctx == null || this.branches.isEmpty()) return out;
    ensureFacts(fn, ctx);
    int here = ctx.currentInstructionIndex();
    if (here < 0) return out;
    Integer block = this.blockOfIndex.get(here);
    if (block == null) return out;
    for (NegationBranch branch : this.branches) {
      if (covers(branch, block, here)) out.add(branch.operand());
    }
    return out;
  }

  /**
   * Does this guard cover the block the use is in?
   *
   * @param branch the guard
   * @param here the block the use is in
   * @param hereIndex the index of the use
   * @return true when the guard holds at that point
   */
  private boolean covers(NegationBranch branch, int here, int hereIndex) {
    // The guard has to precede the use.
    if (branch.branchIndex() < 0 || branch.branchIndex() >= hereIndex) return false;
    Integer falseBlock = this.blockOfLabel.get(branch.falseLabel());
    Integer trueBlock = this.blockOfLabel.get(branch.trueLabel());
    if (falseBlock == null || trueBlock == null) return false;
    Integer branchBlock = this.blockOfIndex.get(branch.branchIndex());
    if (branchBlock == null) return false;
    // A guard proves the value that was there when it was established. A write in between makes
    // it prove something else.
    if (writtenBetween(branch.operand(), branch.branchIndex(), hereIndex)) return false;
    // Every path to the use must pass the false edge: the false successor dominates the use.
    if (!dominates(falseBlock, here)) return false;
    // The true edge -- where the value may still be absent -- must not reach the use.
    if (reachable(trueBlock, here)) return false;
    // A block that can be entered by an exception may be entered before the guard was
    // established.
    if (this.exceptionEntryBlocks.contains(here)) return false;
    // Every way into the false region must pass the branch itself.
    for (int p : this.predecessors.getOrDefault(falseBlock, List.of())) {
      if (!dominates(branchBlock, p)) return false;
    }
    return true;
  }

  /**
   * The value a condition tests, with the negations resolved.
   *
   * <p>{@code !x} is one negation, so the branch's false edge proves {@code x} is truthy. An EVEN
   * number of negations ({@code !!x}) tests the falsiness of the value instead, and then the false
   * edge says nothing about it being present -- so that case is not answered here.
   *
   * @param condition the branch's condition
   * @return the value the condition tests, or null when the condition is not a negation
   */
  private TacOperand.TacVar resolveOperand(TacOperand.TacVar condition) {
    TacOperand.TacVar current = condition;
    int negations = 0;
    while (negations < 8) {
      TacOperand.TacVar subject = this.negatedOperands.get(current);
      if (subject == null) break;
      current = subject;
      negations++;
    }
    if (negations == 0) return null;
    if (negations % 2 == 0) return null;
    return current;
  }

  /**
   * Was the variable written between two points?
   *
   * @param var the variable
   * @param from the exclusive lower bound
   * @param to the exclusive upper bound
   * @return true when a write falls in that range
   */
  private boolean writtenBetween(TacOperand.TacVar var, int from, int to) {
    List<Integer> indices = this.writes.get(var);
    if (indices == null) return false;
    for (int i : indices) {
      if (i > from && i < to) return true;
    }
    return false;
  }

  /**
   * Does {@code dominator} dominate {@code block}?
   *
   * @param dominator the candidate dominator
   * @param block the block
   * @return true when every path to the block passes the dominator
   */
  private boolean dominates(int dominator, int block) {
    Set<Integer> set = this.dominators.get(block);
    return set != null && set.contains(dominator);
  }

  /**
   * Can {@code from} reach {@code target}?
   *
   * <p>Exception edges are followed as well: a throw on the true edge is a way into a catch
   * handler, and the value is still absent there.
   *
   * @param from the starting block
   * @param target the block to reach
   * @return true when the target is reachable
   */
  private boolean reachable(int from, int target) {
    if (from == target) return true;
    TacCfg cfg = this.factsFrom;
    if (cfg == null) return false;
    Deque<Integer> queue = new ArrayDeque<>();
    Set<Integer> seen = new HashSet<>();
    queue.add(from);
    seen.add(from);
    while (!queue.isEmpty()) {
      int block = queue.poll();
      for (int next : cfg.succs(block)) {
        if (next == target) return true;
        if (seen.add(next)) queue.add(next);
      }
      for (int next : cfg.exceptionSuccs(block)) {
        if (next == target) return true;
        if (seen.add(next)) queue.add(next);
      }
    }
    return false;
  }

  /**
   * Rebuild the facts of the function, if the graph changed.
   *
   * @param fn the function being analysed
   * @param ctx the analysis context
   */
  private void ensureFacts(TacFunction fn, AnalysisContext ctx) {
    TacCfg cfg = ctx == null ? null : ctx.currentFunctionCfg();
    if (cfg != null && cfg == this.factsFrom) return;
    this.factsFrom = cfg;
    this.blockOfIndex = Map.of();
    this.blockOfLabel = Map.of();
    this.dominators = Map.of();
    this.predecessors = Map.of();
    this.exceptionEntryBlocks = Set.of();
    this.writes = Map.of();
    if (cfg == null || fn == null) return;

    Map<Integer, Integer> indexToBlock = new HashMap<>();
    for (TacBasicBlock block : cfg.blocks()) {
      for (int index : block.indices()) indexToBlock.put(index, block.id());
    }
    this.blockOfIndex = Map.copyOf(indexToBlock);

    List<TacInstruction> instructions = fn.instructions();
    Map<String, Integer> labelToBlock = new HashMap<>();
    for (TacBasicBlock block : cfg.blocks()) {
      for (int index : block.indices()) {
        if (index < 0 || index >= instructions.size()) continue;
        TacInstruction ins = instructions.get(index);
        if (ins.kind != TacInstruction.Kind.LABEL) continue;
        if (ins.label == null || ins.label.isEmpty()) continue;
        labelToBlock.putIfAbsent(ins.label, block.id());
      }
    }
    this.blockOfLabel = Map.copyOf(labelToBlock);

    Map<Integer, List<Integer>> preds = new HashMap<>();
    for (Map.Entry<Integer, List<Integer>> entry : cfg.successors().entrySet()) {
      for (int successor : entry.getValue()) {
        preds.computeIfAbsent(successor, k -> new ArrayList<>()).add(entry.getKey());
      }
    }
    Set<Integer> exceptionEntries = new LinkedHashSet<>();
    for (Map.Entry<Integer, List<Integer>> entry : cfg.exceptionSuccessors().entrySet()) {
      for (int successor : entry.getValue()) {
        preds.computeIfAbsent(successor, k -> new ArrayList<>()).add(entry.getKey());
        exceptionEntries.add(successor);
      }
    }
    Map<Integer, List<Integer>> immutablePredecessors = new LinkedHashMap<>();
    for (Map.Entry<Integer, List<Integer>> entry : preds.entrySet()) {
      immutablePredecessors.put(entry.getKey(), List.copyOf(entry.getValue()));
    }
    this.predecessors = Map.copyOf(immutablePredecessors);
    this.exceptionEntryBlocks = Set.copyOf(exceptionEntries);
    this.dominators = computeDominators(cfg, this.predecessors);

    Map<TacOperand.TacVar, List<Integer>> writeIndices = new HashMap<>();
    for (int index = 0; index < instructions.size(); index++) {
      TacInstruction ins = instructions.get(index);
      if (!(ins.dest instanceof TacOperand.TacVar dest)) continue;
      switch (ins.kind) {
        case MOVE, NEW, NEWARRAY, CALL, UNINTERPRETED ->
            writeIndices.computeIfAbsent(dest, k -> new ArrayList<>()).add(index);
        default -> {
          /* not a write to a variable */
        }
      }
    }
    Map<TacOperand.TacVar, List<Integer>> immutableWrites = new LinkedHashMap<>();
    for (Map.Entry<TacOperand.TacVar, List<Integer>> entry : writeIndices.entrySet()) {
      immutableWrites.put(entry.getKey(), List.copyOf(entry.getValue()));
    }
    this.writes = Map.copyOf(immutableWrites);
  }

  /**
   * The dominators of every block.
   *
   * <p>The classic iterative algorithm: a block is dominated by itself and by everything that
   * dominates all of its predecessors. A block nothing reaches keeps the initial set, which makes
   * the question "does X dominate it" answer "yes" for a block no path reaches -- and a block no
   * path reaches is never executed, so the answer does not matter.
   *
   * <p><b>Predecessors that no path reaches are left out.</b> The script translators emit a jump
   * after a return, and that jump is unreachable -- but it is still a predecessor of the block the
   * jump names. Letting it into the intersection empties the dominator set of that block, and then
   * the branch's false edge no longer dominates the code after the check, which is exactly the
   * block the guard is about. Dead code must not be able to weaken a fact.
   *
   * @param cfg the graph
   * @param predecessors the predecessors of every block
   * @return the dominators of every block
   */
  private static Map<Integer, Set<Integer>> computeDominators(
      TacCfg cfg, Map<Integer, List<Integer>> predecessors) {
    Set<Integer> all = new LinkedHashSet<>();
    for (TacBasicBlock block : cfg.blocks()) all.add(block.id());
    Set<Integer> live = reachableFrom(cfg, cfg.entryId());
    Map<Integer, Set<Integer>> dom = new HashMap<>();
    for (TacBasicBlock block : cfg.blocks()) dom.put(block.id(), new HashSet<>(all));
    int entry = cfg.entryId();
    if (entry >= 0) dom.put(entry, new HashSet<>(Set.of(entry)));
    boolean changed = true;
    int rounds = 0;
    while (changed && rounds < 1000) {
      changed = false;
      rounds++;
      for (TacBasicBlock block : cfg.blocks()) {
        if (block.id() == entry) continue;
        List<Integer> preds = new ArrayList<>();
        for (int p : predecessors.getOrDefault(block.id(), List.of())) {
          if (live.contains(p)) preds.add(p);
        }
        Set<Integer> next;
        if (preds.isEmpty()) {
          next = new HashSet<>(Set.of(block.id()));
        } else {
          next = new HashSet<>(dom.get(preds.get(0)));
          for (int p : preds) {
            Set<Integer> dominatorsOfPredecessor = dom.get(p);
            if (dominatorsOfPredecessor == null) {
              next = new HashSet<>();
              break;
            }
            next.retainAll(dominatorsOfPredecessor);
          }
          next.add(block.id());
        }
        if (!next.equals(dom.get(block.id()))) {
          dom.put(block.id(), next);
          changed = true;
        }
      }
    }
    Map<Integer, Set<Integer>> immutable = new LinkedHashMap<>();
    for (Map.Entry<Integer, Set<Integer>> each : dom.entrySet()) {
      immutable.put(each.getKey(), Set.copyOf(each.getValue()));
    }
    return Map.copyOf(immutable);
  }

  /**
   * The blocks the entry can reach.
   *
   * @param cfg the graph
   * @param entry the entry block
   * @return the reachable block ids
   */
  private static Set<Integer> reachableFrom(TacCfg cfg, int entry) {
    Set<Integer> live = new LinkedHashSet<>();
    if (entry < 0) return live;
    Deque<Integer> queue = new ArrayDeque<>();
    live.add(entry);
    queue.add(entry);
    while (!queue.isEmpty()) {
      int block = queue.poll();
      for (int next : cfg.succs(block)) {
        if (live.add(next)) queue.add(next);
      }
      for (int next : cfg.exceptionSuccs(block)) {
        if (live.add(next)) queue.add(next);
      }
    }
    return live;
  }
}
