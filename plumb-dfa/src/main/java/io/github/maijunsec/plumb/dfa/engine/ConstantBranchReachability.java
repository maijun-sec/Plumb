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

import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The code that a constant branch condition makes unreachable.
 *
 * <h2>Why this exists</h2>
 *
 * <p>A branch whose condition is a literal decides the same way every time: {@code if (false)}
 * always goes to the else arm, {@code if (true)} always to the then arm. The arm that is not taken
 * is dead code. It cannot run, so nothing it says about the values of the program is true.
 *
 * <p><b>What it costs to ignore that.</b> The analysis walks the blocks in reverse post-order, and
 * the order of two sibling blocks is not the order they run in: the block that is walked later can
 * be the block that runs first. So the dead arm of a constant branch is often walked AFTER the live
 * one, and the value the dead arm assigns overwrites the value the live arm assigned:
 *
 * <pre>{@code
 * if (false) { data = 0.0f; } else { data = 2.0f; }
 * int result = (int) (100.0 / data);   // data is 2.0f here -- the division is safe
 * }</pre>
 *
 * <p>The checker saw {@code data} as {@code 0.0f} at the division and reported a divide by zero
 * that cannot happen.
 *
 * <h2>What this answers, and what it does not</h2>
 *
 * <p>The answer is about the effect of the CONSTANT conditions alone. The graph as it is and the
 * graph as it would be without those conditions are compared, and the difference is what the
 * constant conditions removed. Code that was unreachable to begin with -- the statements after a
 * {@code return}, say, which the graph already excludes -- is not part of the answer, and this
 * analysis leaves it alone.
 *
 * <p>Exception edges are followed in both walks. A catch handler runs when the code before it
 * throws, and a graph that forgot those edges would call the handler dead code.
 */
public final class ConstantBranchReachability {

  private ConstantBranchReachability() {}

  /**
   * The instructions that no execution can reach.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @return the indices of the unreachable instructions; empty when there are none
   */
  public static Set<Integer> deadInstructions(TacFunction fn, TacCfg cfg) {
    Set<Integer> dead = new LinkedHashSet<>();
    if (fn == null || cfg == null || cfg.blocks().isEmpty()) return dead;
    Map<String, Integer> labelToBlock = labelToBlock(fn, cfg);
    Set<Integer> withoutConstants = reachable(fn, cfg, labelToBlock, false, Map.of());
    Set<Integer> withConstants = reachable(fn, cfg, labelToBlock, true, Map.of());
    for (Integer blockId : withoutConstants) {
      if (withConstants.contains(blockId)) continue;
      TacBasicBlock block = cfg.block(blockId);
      if (block == null) continue;
      dead.addAll(block.indices());
    }
    return dead;
  }

  /**
   * The blocks an execution can reach.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @param labelToBlock the block each label starts
   * @param pruneConstants whether a branch on a literal drops the arm it cannot take
   * @param dropped the successors a caller drops from a block, on top of the constant conditions
   * @return the ids of the reachable blocks
   */
  static Set<Integer> reachable(
      TacFunction fn,
      TacCfg cfg,
      Map<String, Integer> labelToBlock,
      boolean pruneConstants,
      Map<Integer, Set<Integer>> dropped) {
    Set<Integer> reached = new LinkedHashSet<>();
    int entry = cfg.entryId();
    if (entry < 0) return reached;
    Deque<Integer> queue = new ArrayDeque<>();
    queue.add(entry);
    while (!queue.isEmpty()) {
      int blockId = queue.poll();
      if (!reached.add(blockId)) continue;
      TacBasicBlock block = cfg.block(blockId);
      if (block == null) continue;
      TacInstruction last = fn.instructionAt(block.lastIndex());
      for (int successor :
          successorsOf(fn, cfg, labelToBlock, blockId, last, pruneConstants, dropped)) {
        if (!reached.contains(successor)) queue.add(successor);
      }
      // The exception edges are followed as well: a catch handler runs when the code before it
      // throws, and a walk that forgot those edges would call the handler unreachable.
      for (int successor : cfg.exceptionSuccs(blockId)) {
        if (!reached.contains(successor)) queue.add(successor);
      }
    }
    return reached;
  }

  /**
   * The blocks a block leads to.
   *
   * @param fn the function
   * @param cfg the control-flow graph
   * @param labelToBlock the block each label starts
   * @param blockId the block whose successors are asked for
   * @param last the block's last instruction
   * @param pruneConstants whether a branch on a literal drops the arm it cannot take
   * @param dropped the successors a caller drops from this block, on top of the constant conditions
   * @return the ids of the successor blocks
   */
  static List<Integer> successorsOf(
      TacFunction fn,
      TacCfg cfg,
      Map<String, Integer> labelToBlock,
      int blockId,
      TacInstruction last,
      boolean pruneConstants,
      Map<Integer, Set<Integer>> dropped) {
    List<Integer> successors = cfg.succs(blockId);
    Set<Integer> extraDropped = dropped == null ? null : dropped.get(blockId);
    if (!pruneConstants && (extraDropped == null || extraDropped.isEmpty())) {
      return successors;
    }
    List<Integer> kept = new ArrayList<>(successors.size());
    for (int successor : successors) {
      if (extraDropped != null && extraDropped.contains(successor)) continue;
      kept.add(successor);
    }
    if (!pruneConstants) return kept;
    if (last == null || last.kind != TacInstruction.Kind.BRANCH) return kept;
    Boolean taken = constantCondition(last);
    if (taken == null) return kept;
    Integer trueBlock = last.trueLabel == null ? null : labelToBlock.get(last.trueLabel);
    Integer falseBlock = last.falseLabel == null ? null : labelToBlock.get(last.falseLabel);
    // An arm whose label could not be resolved is not pruned: the graph does not say where it
    // goes, and a block the graph does not reach is a block whose reachability is unknown.
    if (trueBlock == null || falseBlock == null) return kept;
    // Both arms lead to the same block, so there is no arm to drop.
    if (trueBlock.equals(falseBlock)) return kept;
    Integer droppedArm = taken ? falseBlock : trueBlock;
    // A branch can have a constant condition and still be a branch the PROGRAM takes: a front end
    // that models "the code before this threw" as a constant condition puts the catch handler on
    // one of its arms. The handler block says which arm that is -- it carries the catch
    // instruction -- and an arm that leads to one is never dropped.
    if (isExceptionHandler(fn, cfg, droppedArm)) return kept;
    List<Integer> result = new ArrayList<>(kept.size());
    for (int successor : kept) {
      if (successor == droppedArm) continue;
      result.add(successor);
    }
    return result;
  }

  /**
   * The value a branch's condition holds, when the condition is a literal.
   *
   * <p>Only a literal boolean counts. A condition that is a variable is not known, and a condition
   * that is a number is a number: in the languages where a number can be a condition, zero is false
   * and everything else is true -- but in a language whose conditions are booleans the same shape
   * means something else, and the TAC does not say which language it came from.
   *
   * @param ins the branch instruction
   * @return the value the condition holds, or {@code null} when it is not a literal boolean
   */
  private static Boolean constantCondition(TacInstruction ins) {
    if (!(ins.lhs1 instanceof TacOperand.Const c)) return null;
    if (c.kind() != TacOperand.Const.Kind.BOOL) return null;
    if (!(c.value() instanceof Boolean b)) return null;
    return b;
  }

  /**
   * Is this block the handler of an exception?
   *
   * @param fn the function
   * @param cfg the control-flow graph
   * @param blockId the block to look at
   * @return true when the block catches or finalises an exception
   */
  static boolean isExceptionHandler(TacFunction fn, TacCfg cfg, int blockId) {
    TacBasicBlock block = cfg.block(blockId);
    if (block == null) return false;
    for (int index : block.indices()) {
      TacInstruction ins = fn.instructionAt(index);
      if (ins == null) continue;
      if (ins.kind == TacInstruction.Kind.CATCH_HANDLER) return true;
      if (ins.kind == TacInstruction.Kind.FINALLY_ENTER) return true;
    }
    return false;
  }

  /**
   * The block each label starts.
   *
   * <p>The same rule the control-flow graph builder uses: a label belongs to the block that begins
   * with it. A builder that disagreed about this would send a branch to a different block than the
   * one the graph has, and the two answers would not be about the same code.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @return the block id of each label
   */
  static Map<String, Integer> labelToBlock(TacFunction fn, TacCfg cfg) {
    Map<String, Integer> labels = new HashMap<>();
    for (TacBasicBlock block : cfg.blocks()) {
      TacInstruction first = fn.instructionAt(block.firstIndex());
      if (first == null) continue;
      if (first.kind != TacInstruction.Kind.LABEL) continue;
      if (first.label == null) continue;
      labels.put(first.label, block.id());
    }
    return labels;
  }
}
