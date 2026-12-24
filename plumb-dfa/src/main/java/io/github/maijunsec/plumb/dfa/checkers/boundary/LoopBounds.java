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

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The bound a LOOP puts on the variable it counts.
 *
 * <p><b>Why a loop needs its own bound.</b> The counter of a loop is incremented after the access
 * that uses it, and the engine walks every block once, so the values the counter was assigned do
 * not say how far it counted -- they say it started at zero. {@code for (int i = 0; i &lt;
 * items.length; i++)} writes with an index that reaches the end of the array on its last step, and
 * the rule that asks "can this index reach the end?" has to be told what the loop said.
 *
 * <p><b>Why the loop's CONDITION and not a guard.</b> A guard states an upper bound, and an upper
 * bound is not a value the program reaches: {@code int i = 5; if (i &lt; 10) { arr[i] = 1; }} says
 * that the index is at most 9, and the index is 5. Reading the guard as "the index may be 9" would
 * report a program that cannot fail. The loop's condition is different: the counter walks up to the
 * bound, so the bound IS a value the counter takes, and the index the loop writes with can be that
 * value.
 *
 * <p><b>How the condition is found.</b> The loop's TEST is the branch whose two arms lead to
 * different sides: one of them is the loop, the other is the way out. A branch inside the body that
 * chooses between two arms of the body has both arms in the loop, and it is not the test. The
 * comparison that produced the test's condition is the one whose result the test branches on, and
 * it may sit in an EARLIER block than the test -- the front end puts the comparison after the
 * loop's label and the branch after the comparison.
 */
final class LoopBounds {

  /** A loop, the variable it counts, and the bound its condition states. */
  static final class Loop {
    /** The variable the loop counts. */
    private final TacOperand.TacVar counted;

    /** The other side of the loop's comparison -- the bound. */
    private final TacOperand bound;

    /** Whether the comparison holds the counter AT the bound rather than below it. */
    private final boolean inclusive;

    Loop(TacOperand.TacVar counted, TacOperand bound, boolean inclusive) {
      this.counted = counted;
      this.bound = bound;
      this.inclusive = inclusive;
    }

    /** The variable the loop counts. */
    TacOperand.TacVar counted() {
      return counted;
    }

    /** The other side of the loop's comparison. */
    TacOperand bound() {
      return bound;
    }

    /** Whether the comparison holds the counter AT the bound rather than below it. */
    boolean inclusive() {
      return inclusive;
    }
  }

  /** The loops each block sits in. */
  private final Map<Integer, List<Loop>> loopsByBlock = new LinkedHashMap<>();

  /** The block each instruction sits in. */
  private final Map<Integer, Integer> blockOfIndex = new LinkedHashMap<>();

  private LoopBounds() {}

  /**
   * The loops of one function.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @return the loops, and the block each instruction sits in
   */
  static LoopBounds of(TacFunction fn, TacCfg cfg) {
    LoopBounds out = new LoopBounds();
    Map<Integer, Integer> indexToBlock = new LinkedHashMap<>();
    Map<Integer, List<Integer>> predecessors = new LinkedHashMap<>();
    Map<String, Integer> labelToBlock = new LinkedHashMap<>();
    for (TacBasicBlock block : cfg.blocks()) {
      for (int index : block.indices()) {
        indexToBlock.put(index, block.id());
        TacInstruction ins = fn.instructionAt(index);
        // A LABEL carries its own name; a JUMP carries the name it jumps TO.
        if (ins != null && ins.kind == TacInstruction.Kind.LABEL && ins.label != null) {
          labelToBlock.put(ins.label, block.id());
        }
      }
      for (int successor : cfg.succs(block.id())) {
        predecessors.computeIfAbsent(successor, k -> new ArrayList<>()).add(block.id());
      }
      for (int successor : cfg.exceptionSuccs(block.id())) {
        predecessors.computeIfAbsent(successor, k -> new ArrayList<>()).add(block.id());
      }
    }
    out.blockOfIndex.putAll(indexToBlock);

    // A loop is closed by an edge that jumps BACK to one of its own headers, so a function with
    // no backward jump has no loop -- and the dominators, which are the expensive part, are not
    // computed for it.
    if (!hasBackwardJump(fn, cfg, labelToBlock)) {
      return out;
    }

    Map<Integer, Set<Integer>> dominators = computeDominators(cfg, predecessors);
    // A back edge is an edge that jumps to a block that dominates the block it comes from: the
    // edge closes a loop.
    for (Map.Entry<Integer, List<Integer>> entry : predecessors.entrySet()) {
      Integer header = entry.getKey();
      Set<Integer> dominating = dominators.get(header);
      if (dominating == null) {
        continue;
      }
      for (Integer tail : entry.getValue()) {
        if (tail.equals(header) || !dominating.contains(tail)) {
          // The header does not dominate the tail: the edge is not a loop's back edge.
          continue;
        }
        out.addLoop(fn, cfg, predecessors, labelToBlock, header, tail);
      }
    }
    return out;
  }

  /**
   * Whether the function jumps backwards anywhere.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @param labelToBlock the block each label starts
   * @return whether some jump leads to a block that comes earlier
   */
  private static boolean hasBackwardJump(
      TacFunction fn, TacCfg cfg, Map<String, Integer> labelToBlock) {
    Map<Integer, Integer> firstIndex = new LinkedHashMap<>();
    for (TacBasicBlock block : cfg.blocks()) {
      firstIndex.put(block.id(), block.firstIndex());
    }
    for (TacBasicBlock block : cfg.blocks()) {
      TacInstruction last = fn.instructionAt(block.lastIndex());
      if (last == null) {
        continue;
      }
      String target = null;
      if (last.kind == TacInstruction.Kind.JUMP) {
        target = last.label;
      } else if (last.kind == TacInstruction.Kind.BRANCH) {
        target = last.trueLabel;
      }
      if (target == null) {
        continue;
      }
      Integer to = labelToBlock.get(target);
      Integer from = firstIndex.get(block.id());
      Integer toFirst = to == null ? null : firstIndex.get(to);
      if (from != null && toFirst != null && toFirst < from) {
        return true;
      }
    }
    return false;
  }

  /**
   * The blocks that dominate each block.
   *
   * <p>The dominators are the standard ones: the entry dominates itself, and every other block is
   * dominated by itself and by whatever its predecessors agree on. The iteration stops when the
   * sets stop changing.
   *
   * <p>The EXCEPTION edges are edges: a block that throws reaches its handler, and a path that does
   * not throw does not. Leaving them out would make the dominator sets LARGER, and a larger
   * dominator set would call more blocks "headers" than they are -- the unsafe direction.
   *
   * @param cfg the function's control-flow graph
   * @param predecessors the blocks that lead to each block
   * @return the blocks that dominate each block
   */
  private static Map<Integer, Set<Integer>> computeDominators(
      TacCfg cfg, Map<Integer, List<Integer>> predecessors) {
    Set<Integer> all = new LinkedHashSet<>();
    for (TacBasicBlock block : cfg.blocks()) {
      all.add(block.id());
    }
    int entry = cfg.entryId();
    Map<Integer, Set<Integer>> dom = new LinkedHashMap<>();
    for (Integer id : all) {
      dom.put(id, id == entry ? new LinkedHashSet<>(Set.of(id)) : new LinkedHashSet<>(all));
    }
    boolean changed = true;
    while (changed) {
      changed = false;
      for (Integer id : all) {
        if (id == entry) {
          continue;
        }
        List<Integer> preds = predecessors.getOrDefault(id, List.of());
        if (preds.isEmpty()) {
          // A block nothing reaches: it dominates nothing that can be reached, and the top keeps
          // every block out of the loops there -- the conservative direction.
          continue;
        }
        Set<Integer> next = new LinkedHashSet<>(dom.get(preds.get(0)));
        for (int i = 1; i < preds.size(); i++) {
          next.retainAll(dom.get(preds.get(i)));
        }
        next.add(id);
        if (!next.equals(dom.get(id))) {
          dom.put(id, next);
          changed = true;
        }
      }
    }
    return dom;
  }

  /**
   * Read the loop whose back edge goes from the tail to the header, and file it under the blocks it
   * contains.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @param predecessors the blocks that lead to each block
   * @param labelToBlock the block each label starts
   * @param header the loop's header
   * @param tail the block the back edge comes from
   */
  private void addLoop(
      TacFunction fn,
      TacCfg cfg,
      Map<Integer, List<Integer>> predecessors,
      Map<String, Integer> labelToBlock,
      Integer header,
      Integer tail) {
    // The natural loop: the header, and the blocks that reach the tail without going through the
    // header.
    Set<Integer> blocks = new LinkedHashSet<>();
    blocks.add(header);
    Deque<Integer> work = new ArrayDeque<>();
    work.add(tail);
    while (!work.isEmpty()) {
      Integer block = work.poll();
      if (block == null || !blocks.add(block)) {
        continue;
      }
      if (block.equals(header)) {
        continue;
      }
      for (Integer predecessor : predecessors.getOrDefault(block, List.of())) {
        if (!blocks.contains(predecessor)) {
          work.add(predecessor);
        }
      }
    }

    Loop loop = readCondition(fn, cfg, labelToBlock, blocks);
    if (loop == null) {
      return;
    }
    for (Integer block : blocks) {
      loopsByBlock.computeIfAbsent(block, k -> new ArrayList<>()).add(loop);
    }
  }

  /**
   * Read the comparison that is the loop's condition.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @param labelToBlock the block each label starts
   * @param blocks the blocks the loop contains
   * @return the loop, or {@code null} when the loop states no upper bound on a variable
   */
  private Loop readCondition(
      TacFunction fn, TacCfg cfg, Map<String, Integer> labelToBlock, Set<Integer> blocks) {
    // The TEST: the branch whose arms lead to different sides of the loop.
    TacInstruction test = null;
    boolean bodyOnTrueArm = false;
    for (Integer blockId : blocks) {
      TacBasicBlock block = cfg.block(blockId);
      if (block == null) {
        continue;
      }
      for (int index : block.indices()) {
        TacInstruction ins = fn.instructionAt(index);
        if (ins == null || ins.kind != TacInstruction.Kind.BRANCH) {
          continue;
        }
        Integer trueBlock = labelToBlock.get(ins.trueLabel);
        Integer falseBlock = labelToBlock.get(ins.falseLabel);
        if (trueBlock == null || falseBlock == null) {
          continue;
        }
        boolean trueIn = blocks.contains(trueBlock);
        boolean falseIn = blocks.contains(falseBlock);
        if (trueIn == falseIn) {
          // Both arms are on the same side: this branch chooses between two arms of the body,
          // and it is not the loop's test.
          continue;
        }
        test = ins;
        bodyOnTrueArm = trueIn;
        break;
      }
      if (test != null) {
        break;
      }
    }
    if (test == null || !(test.lhs1 instanceof TacOperand.TacVar condition)) {
      return null;
    }

    // The comparison that produced the test's condition. It may sit in an EARLIER block than
    // the test, so the search walks the instructions backwards from it.
    TacInstruction comparison = null;
    for (int index = testIndex(fn, test) - 1; index >= 0; index--) {
      TacInstruction ins = fn.instructionAt(index);
      if (ins == null || ins.kind != TacInstruction.Kind.BINOP) {
        continue;
      }
      if (ins.dest instanceof TacOperand.TacVar dest && dest.name().equals(condition.name())) {
        comparison = ins;
        break;
      }
    }
    if (comparison == null || !(comparison.lhs1 instanceof TacOperand.TacVar counted)) {
      return null;
    }

    BinaryOperator op = comparison.binop;
    if (!bodyOnTrueArm) {
      // The body is the arm the comparison does NOT hold on, so the comparison states the
      // opposite of what holds there.
      op = flip(op);
    }
    return switch (op) {
      case LT -> new Loop(counted, comparison.lhs2, false);
      case LE -> new Loop(counted, comparison.lhs2, true);
      default -> null;
    };
  }

  /**
   * The index of an instruction in its function.
   *
   * @param fn the function
   * @param ins the instruction
   * @return the index, or -1
   */
  private static int testIndex(TacFunction fn, TacInstruction ins) {
    List<TacInstruction> all = fn.instructions();
    for (int i = 0; i < all.size(); i++) {
      if (all.get(i) == ins) {
        return i;
      }
    }
    return -1;
  }

  /**
   * The operator that says the same thing with the sides the other way round.
   *
   * @param op the operator
   * @return the flipped operator
   */
  private static BinaryOperator flip(BinaryOperator op) {
    return switch (op) {
      case LT -> BinaryOperator.GT;
      case LE -> BinaryOperator.GE;
      case GT -> BinaryOperator.LT;
      case GE -> BinaryOperator.LE;
      default -> op;
    };
  }

  /**
   * The loops the instruction sits in.
   *
   * @param instructionIndex the instruction
   * @return the loops, empty when the instruction is in none
   */
  List<Loop> loopsAt(int instructionIndex) {
    Integer block = blockOfIndex.get(instructionIndex);
    if (block == null) {
      return List.of();
    }
    return loopsByBlock.getOrDefault(block, List.of());
  }
}
