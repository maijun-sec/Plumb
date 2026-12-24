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

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The branches a value that is known exactly decides.
 *
 * <h2>Why this exists</h2>
 *
 * <p>A comparison narrows a variable's range: after {@code if (data < 0)} the checker may say that
 * {@code data} is negative. That narrowing is only sound when the comparison may come out either
 * way. When the value is already known -- when the program assigned it and nothing has changed it
 * since -- the comparison decides itself, and the narrowing loses a fact the program had:
 *
 * <pre>{@code
 * data = 2;
 * if (data < 0) {          // 2 is not negative: this arm never runs
 *   byte result = (byte) (data * 2);
 * }
 * }</pre>
 *
 * <p>The checker took the range of {@code data} as {@code [2, 2]}, joined it with the range the
 * comparison allows ({@code [-128, -1]} for a byte), and got {@code [-128, 2]}: a value that is
 * neither. The multiplication then looked like it could go below {@link Byte#MIN_VALUE}, and the
 * rule reported an underflow that cannot happen.
 *
 * <h2>What "known exactly" means here</h2>
 *
 * <p>A variable holds an exact value at a program point when the only write that can reach that
 * point put that value there. This is the reaching-definition analysis: the writes that can reach a
 * point are the ones on the paths into it, and a write kills the ones before it. Two writes that
 * can both reach the point -- one on each arm of a branch, say -- mean the value is not known: the
 * program may hold either.
 *
 * <p>The analysis runs on the graph the constant conditions have already pruned, so a write in an
 * arm that cannot run does not count. That is what makes this work for the shape above: the value
 * is assigned in the arm of an {@code if (false)} that the program never takes.
 *
 * <h2>What this answers</h2>
 *
 * <ul>
 *   <li>the value of a variable at a comparison, when it is known exactly;
 *   <li>the arm of a branch that a known value excludes -- that arm cannot run, so the code in it
 *       says nothing about the values of the program.
 * </ul>
 *
 * <p>The value must fit the type of the variable it is stored in. A constant that does not fit is
 * truncated by the store, so the value the program holds is not the constant that was written, and
 * the constant proves nothing.
 */
public final class ExactValueBranches {

  /**
   * How many times the pruning is repeated.
   *
   * <p>Each round can decide a branch the round before could not: pruning an arm removes the writes
   * in it, and a variable that had two possible values may have one left. The number is small
   * because the rounds shrink the graph each time.
   */
  private static final int MAX_ROUNDS = 4;

  /**
   * The marker for "nothing has written this variable yet".
   *
   * <p>It is not an instruction index, so it cannot collide with one. A path that reaches a program
   * point without writing the variable carries it, and the first write kills it.
   */
  private static final int UNWRITTEN = -1;

  private ExactValueBranches() {}

  /**
   * What a function's known values say about it.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @return the facts; {@link Facts#EMPTY} when there is nothing to say
   */
  public static Facts of(TacFunction fn, TacCfg cfg) {
    return of(fn, cfg, Map.of());
  }

  /**
   * The facts of a function, with the values at the points a caller asks about.
   *
   * <p>The values are read at the comparisons of the function, because that is where a branch is
   * decided. A rule that asks about a value at some OTHER point -- the index of an array access,
   * say -- asks here, and gets the same answer the branch would get: the value the reaching writes
   * agree on.
   *
   * @param fn the function
   * @param cfg the function's control-flow graph
   * @param queries the points where a value is wanted: the instruction index to the variable names
   * @return the facts; {@link Facts#EMPTY} when there is nothing to say
   */
  public static Facts of(TacFunction fn, TacCfg cfg, Map<Integer, Set<String>> queries) {
    if (fn == null || cfg == null || cfg.blocks().isEmpty()) return Facts.EMPTY;
    Map<String, Integer> labelToBlock = ConstantBranchReachability.labelToBlock(fn, cfg);
    Set<Integer> raw = ConstantBranchReachability.reachable(fn, cfg, labelToBlock, false, Map.of());
    Map<Integer, Set<Integer>> dropped = new LinkedHashMap<>();
    Set<Integer> live = ConstantBranchReachability.reachable(fn, cfg, labelToBlock, true, dropped);
    // The graph and the values are read once per round. The values of the last round are the
    // values of the final graph, so reading them again when the loop ends would read the same
    // blocks a second time -- and the reaching-writes analysis behind them is the expensive part.
    Graph graph = new Graph(fn, cfg, labelToBlock, live, dropped);
    Map<Integer, Map<String, Long>> exact = exactValues(fn, graph, queries);
    for (int round = 0; round < MAX_ROUNDS; round++) {
      Map<Integer, Integer> newly = decidedBranches(fn, graph, exact);
      if (newly.isEmpty()) break;
      for (Map.Entry<Integer, Integer> entry : newly.entrySet()) {
        dropped.computeIfAbsent(entry.getKey(), k -> new LinkedHashSet<>()).add(entry.getValue());
      }
      live = ConstantBranchReachability.reachable(fn, cfg, labelToBlock, true, dropped);
      graph = new Graph(fn, cfg, labelToBlock, live, dropped);
      exact = exactValues(fn, graph, queries);
    }
    Set<Integer> dead = new LinkedHashSet<>();
    for (Integer blockId : raw) {
      if (live.contains(blockId)) continue;
      TacBasicBlock block = graph.block(blockId);
      if (block == null) continue;
      dead.addAll(block.indices());
    }
    return new Facts(dead, exact);
  }

  // ─────────── The values ───────────

  /**
   * The values that are known exactly at the comparisons of a function.
   *
   * @param fn the function
   * @param graph the pruned graph the facts are read from
   * @param queries the points where a value is wanted: the instruction index to the variable names
   * @return the comparison index to the values known there
   */
  private static Map<Integer, Map<String, Long>> exactValues(
      TacFunction fn, Graph graph, Map<Integer, Set<String>> queries) {
    Map<Integer, Map<String, Long>> out = new LinkedHashMap<>();
    Map<String, Reaching> reaching = new LinkedHashMap<>();
    Map<String, List<Integer>> asked = new LinkedHashMap<>();
    for (Integer blockId : graph.live) {
      TacBasicBlock block = graph.block(blockId);
      if (block == null) continue;
      for (int index : block.indices()) {
        TacInstruction ins = fn.instructionAt(index);
        if (ins == null || ins.kind != TacInstruction.Kind.BINOP) continue;
        if (!isComparison(ins.binop)) continue;
        String varName = comparedVariable(ins);
        if (varName == null) continue;
        asked.computeIfAbsent(varName, k -> new ArrayList<>()).add(index);
      }
    }
    // The points a caller asked about. The same question is asked there as at a comparison: what
    // do the writes that reach this point agree on?
    if (queries != null) {
      for (Map.Entry<Integer, Set<String>> entry : queries.entrySet()) {
        if (entry.getKey() == null || entry.getValue() == null) continue;
        for (String name : entry.getValue()) {
          if (name == null || name.isEmpty()) continue;
          asked.computeIfAbsent(name, k -> new ArrayList<>()).add(entry.getKey());
        }
      }
    }
    for (Map.Entry<String, List<Integer>> entry : asked.entrySet()) {
      String varName = entry.getKey();
      for (int index : entry.getValue()) {
        int blockId = graph.blockOf(index);
        if (blockId < 0) continue;
        Set<Integer> writes = reachingFor(fn, graph, varName, reaching).reachingAt(index, blockId);
        Long value = agreedValue(fn, graph, writes, reaching, new LinkedHashSet<>());
        if (value == null) continue;
        out.computeIfAbsent(index, k -> new LinkedHashMap<>()).put(varName, value);
      }
    }
    return out;
  }

  /**
   * The value a write puts into a variable, when that value is known.
   *
   * <p>A negative literal does not reach the IR as one: {@code data = -100} arrives as a negation
   * of 100 into a temporary, and the variable is then moved from that temporary. A rule that only
   * read the direct constants would not know the value of a variable holding a negative number --
   * and a negative number is exactly the one whose comparison with a bound decides an arm.
   *
   * <p>The chain is followed through the reaching writes: a temporary that one value can reach
   * holds that value.
   *
   * @param fn the function
   * @param graph the pruned graph the facts are read from
   * @param writeIndex the write
   * @param reaching the reaching writes, computed once per variable
   * @param visiting the writes being read, so a cycle cannot loop forever
   * @return the value, or {@code null} when it is not known
   */
  private static Long constantOfWrite(
      TacFunction fn,
      Graph graph,
      int writeIndex,
      Map<String, Reaching> reaching,
      Set<Integer> visiting) {
    if (!visiting.add(writeIndex)) return null;
    try {
      TacInstruction ins = fn.instructionAt(writeIndex);
      if (ins == null) return null;
      Long value = null;
      if (ins.kind == TacInstruction.Kind.MOVE) {
        value = constantOfOperand(fn, graph, ins.lhs1, writeIndex, reaching, visiting);
      } else if (ins.kind == TacInstruction.Kind.UNARYOP && ins.unop == UnaryOperator.NEG) {
        Long inner = constantOfOperand(fn, graph, ins.lhs1, writeIndex, reaching, visiting);
        if (inner != null) value = -inner;
      }
      if (value == null) return null;
      if (ins.dest instanceof TacOperand.TacVar dest && !fitsType(value, dest.type())) return null;
      return value;
    } finally {
      visiting.remove(writeIndex);
    }
  }

  /**
   * The value an operand holds, when it is known.
   *
   * @param fn the function
   * @param graph the pruned graph the facts are read from
   * @param operand the operand
   * @param atIndex the instruction the operand is read at
   * @param reaching the reaching writes, computed once per variable
   * @param visiting the writes being read, so a cycle cannot loop forever
   * @return the value, or {@code null} when it is not known
   */
  private static Long constantOfOperand(
      TacFunction fn,
      Graph graph,
      TacOperand operand,
      int atIndex,
      Map<String, Reaching> reaching,
      Set<Integer> visiting) {
    if (operand instanceof TacOperand.Const c) return integerValue(c);
    if (!(operand instanceof TacOperand.TacVar src)) return null;
    int blockId = graph.blockOf(atIndex);
    if (blockId < 0) return null;
    Set<Integer> writes = reachingFor(fn, graph, src.name(), reaching).reachingAt(atIndex, blockId);
    return agreedValue(fn, graph, writes, reaching, visiting);
  }

  /**
   * The value the reaching writes agree on, when they agree.
   *
   * <p>A value is known when EVERY path that reaches the point wrote the same constant. That is
   * stronger than "one write reaches the point", and it is what the program means: two branches
   * that both assign {@code data = 2} leave the same value behind whichever way the branch went.
   *
   * <p>The writes that reach a point are the ones that MAY reach it, so a set with a single member
   * says the value is known only when that write is the only one that can get there. A set with
   * several members says the value is known when they all carry the same constant -- and the marker
   * for "this path wrote nothing" makes it unknown, because the path that wrote nothing holds
   * whatever the variable held before.
   *
   * @param fn the function
   * @param graph the pruned graph the analysis runs on
   * @param writes the writes that can reach the point
   * @param reaching the reaching writes, computed once per variable
   * @param visiting the writes being read, so a cycle cannot loop forever
   * @return the value, or {@code null} when it is not known
   */
  private static Long agreedValue(
      TacFunction fn,
      Graph graph,
      Set<Integer> writes,
      Map<String, Reaching> reaching,
      Set<Integer> visiting) {
    if (writes.isEmpty()) return null;
    Long value = null;
    for (int write : writes) {
      // Nothing wrote the variable on one of the paths: the value is not known.
      if (write == UNWRITTEN) return null;
      Long one = constantOfWrite(fn, graph, write, reaching, visiting);
      if (one == null) return null;
      if (value == null) {
        value = one;
      } else if (!value.equals(one)) {
        // The paths disagree: the program may hold either.
        return null;
      }
    }
    return value;
  }

  /** The reaching writes of one variable, computed once. */
  private static Reaching reachingFor(
      TacFunction fn, Graph graph, String varName, Map<String, Reaching> cache) {
    Reaching reaching = cache.get(varName);
    if (reaching == null) {
      reaching = reachingWrites(fn, graph, varName);
      cache.put(varName, reaching);
    }
    return reaching;
  }

  /**
   * Does the value fit the type it is stored in?
   *
   * <p>A store into a narrower type truncates: the value the program holds is not the value that
   * was written. A constant that does not fit therefore proves nothing -- and it must not be used
   * to decide a branch, because the branch may go the other way at run time.
   *
   * @param value the constant that was written
   * @param type the type of the variable it was written to
   * @return true when the program holds exactly this value
   */
  private static boolean fitsType(long value, TacType type) {
    if (type == null) return value >= -128 && value <= 127;
    return switch (type.kind()) {
      case BYTE -> value >= -128 && value <= 127;
      case SHORT -> value >= -32768 && value <= 32767;
      case CHAR -> value >= 0 && value <= 65535;
      case INT -> value >= Integer.MIN_VALUE && value <= Integer.MAX_VALUE;
      case LONG -> true;
      // A floating point type holds the integer it was given, as long as the type can tell that
      // integer from its neighbour. A float tells integers apart up to 2^24, a double up to 2^53.
      case FLOAT -> value >= -16777216L && value <= 16777216L;
      case DOUBLE -> value >= -9007199254740992L && value <= 9007199254740992L;
      // The type was not resolved, so the narrowest reading is the one that is safe in every type.
      default -> value >= -128 && value <= 127;
    };
  }

  /** The integer value of a constant operand, or {@code null} when it is not an integer. */
  private static Long integerValue(TacOperand.Const c) {
    Object v = c.value();
    if (v instanceof Long lv) return lv;
    if (v instanceof Integer iv) return (long) iv;
    if (v instanceof Short sv) return (long) sv;
    if (v instanceof Byte bv) return (long) bv;
    if (v instanceof Character cv) return (long) (int) cv;
    // A script language has no integer type: TypeScript's `number` and JavaScript's numbers are
    // doubles, so the constant the program wrote arrives as one. A double that denotes an integer
    // exactly IS that integer -- 2.0 is 2 -- and one that does not, 2.5, is not a value an index
    // can have at all.
    if (v instanceof Float fv) return exactIntegral(fv.doubleValue());
    if (v instanceof Double dv) return exactIntegral(dv);
    return null;
  }

  /**
   * The value of a floating point constant, when that value is an integer exactly.
   *
   * <p>A floating point literal counts only when it denotes an integer exactly. {@code 2.0} is the
   * value 2; {@code 2.5} is not, and neither is {@code 0.1}. The magnitude bound is 2^53: past that
   * a double cannot represent every integer, so the cast back to long would not be the number that
   * was written.
   *
   * @param d the value
   * @return the integer, or {@code null} when the value is not an integer
   */
  private static Long exactIntegral(double d) {
    if (Double.isNaN(d) || Double.isInfinite(d)) return null;
    if (d != Math.rint(d)) return null;
    if (Math.abs(d) > 9007199254740992.0d) return null;
    return (long) d;
  }

  // ─────────── The writes that reach a point ───────────

  /**
   * The writes to one variable that can reach each point of the function.
   *
   * <p>This is the may-reaching-definitions analysis. A write kills the writes before it on the
   * same path, and the writes that reach a block are the ones that reach its predecessors.
   */
  private static final class Reaching {

    /**
     * The writes that can reach the START of a block.
     *
     * <p>The start of a block is not the same as its end: a block that writes the variable has a
     * different set at its start than at its end, and a question asked inside the block is answered
     * by the set at its start plus the writes that come before the question.
     */
    private final Map<Integer, Set<Integer>> arrivingByBlock;

    /** The writes to the variable in a block, in the order they happen. */
    private final Map<Integer, List<Integer>> writesByBlock;

    /** The blocks whose writes may not run: a handler runs only when the code before it threw. */
    private final Set<Integer> conditionalBlocks;

    Reaching(
        Map<Integer, Set<Integer>> arrivingByBlock,
        Map<Integer, List<Integer>> writesByBlock,
        Set<Integer> conditionalBlocks) {
      this.arrivingByBlock = arrivingByBlock;
      this.writesByBlock = writesByBlock;
      this.conditionalBlocks = conditionalBlocks;
    }

    /**
     * The writes that can reach one instruction.
     *
     * @param index the instruction
     * @param blockId the block the instruction is in
     * @return the indices of the writes that can reach it
     */
    Set<Integer> reachingAt(int index, int blockId) {
      Set<Integer> current = new LinkedHashSet<>(arrivingByBlock.getOrDefault(blockId, Set.of()));
      if (conditionalBlocks.contains(blockId)) {
        // A write in a handler may not run, so it does not kill what arrived: both are reaching.
        for (int write : writesByBlock.getOrDefault(blockId, List.of())) {
          if (write > index) break;
          current.add(write);
        }
        return current;
      }
      for (int write : writesByBlock.getOrDefault(blockId, List.of())) {
        if (write > index) break;
        current.clear();
        current.add(write);
      }
      return current;
    }
  }

  /**
   * The writes to one variable that can reach each point of the function.
   *
   * @param fn the function
   * @param graph the pruned graph the analysis runs on
   * @param varName the variable to follow
   * @return the reaching writes
   */
  private static Reaching reachingWrites(TacFunction fn, Graph graph, String varName) {
    Map<Integer, List<Integer>> writesByBlock = new LinkedHashMap<>();
    // A write inside a handler does not run on every path through the block: the handler runs
    // when the code before it threw. Such a write cannot kill the writes that arrive at the
    // block -- the path that did not throw still carries the value it arrived with.
    Map<Integer, Boolean> conditionalByBlock = new LinkedHashMap<>();
    for (Integer blockId : graph.live) {
      TacBasicBlock block = graph.block(blockId);
      if (block == null) continue;
      List<Integer> writes = new ArrayList<>();
      for (int index : block.indices()) {
        TacInstruction ins = fn.instructionAt(index);
        if (ins == null) continue;
        if (!(ins.dest instanceof TacOperand.TacVar dest)) continue;
        if (!dest.name().equals(varName)) continue;
        writes.add(index);
      }
      if (!writes.isEmpty()) writesByBlock.put(blockId, writes);
      conditionalByBlock.put(
          blockId, ConstantBranchReachability.isExceptionHandler(fn, graph.cfg, blockId));
    }
    Map<Integer, Set<Integer>> arrivingByBlock = new LinkedHashMap<>();
    Map<Integer, Set<Integer>> outByBlock = new LinkedHashMap<>();
    boolean changed = true;
    while (changed) {
      changed = false;
      for (Integer blockId : graph.live) {
        Set<Integer> arriving = new LinkedHashSet<>();
        for (int predecessor : graph.predecessors(blockId)) {
          arriving.addAll(outByBlock.getOrDefault(predecessor, Set.of()));
        }
        if (blockId == graph.entryId()) {
          // The variable enters the function without a value: nothing has written it yet. The
          // marker travels with the writes and is killed by the first one, so a path that never
          // writes the variable keeps it -- and a value that only ONE path writes is not known.
          arriving.add(UNWRITTEN);
        }
        Set<Integer> out = new LinkedHashSet<>(arriving);
        List<Integer> writes = writesByBlock.getOrDefault(blockId, List.of());
        if (!writes.isEmpty()) {
          if (Boolean.TRUE.equals(conditionalByBlock.get(blockId))) {
            // The write may not run, so it cannot kill what arrived: both reach the end of the
            // block, and the value is only known when they agree.
            out.addAll(writes);
          } else {
            // A write kills the writes before it -- and the marker with it.
            out.removeAll(writes);
            out.remove(UNWRITTEN);
            out.add(writes.get(writes.size() - 1));
          }
        }
        if (!sameSet(arrivingByBlock.get(blockId), arriving)) {
          arrivingByBlock.put(blockId, arriving);
          changed = true;
        }
        if (!sameSet(outByBlock.get(blockId), out)) {
          outByBlock.put(blockId, out);
          changed = true;
        }
      }
    }
    Set<Integer> conditionalBlocks = new LinkedHashSet<>();
    for (Map.Entry<Integer, Boolean> entry : conditionalByBlock.entrySet()) {
      if (Boolean.TRUE.equals(entry.getValue())) conditionalBlocks.add(entry.getKey());
    }
    return new Reaching(arrivingByBlock, writesByBlock, conditionalBlocks);
  }

  /** Are the two sets the same? A missing set is the empty one. */
  private static boolean sameSet(Set<Integer> a, Set<Integer> b) {
    Set<Integer> left = a == null ? Set.of() : a;
    Set<Integer> right = b == null ? Set.of() : b;
    return left.equals(right);
  }

  // ─────────── The branches a value decides ───────────

  /**
   * The arm each branch cannot take.
   *
   * @param fn the function
   * @param graph the pruned graph the facts are read from
   * @param exact the values known at the comparisons
   * @return the block id to the successor it cannot reach
   */
  private static Map<Integer, Integer> decidedBranches(
      TacFunction fn, Graph graph, Map<Integer, Map<String, Long>> exact) {
    Map<Integer, Integer> decided = new LinkedHashMap<>();
    for (Integer blockId : graph.live) {
      TacBasicBlock block = graph.block(blockId);
      if (block == null) continue;
      int branchIndex = block.lastIndex();
      TacInstruction branch = fn.instructionAt(branchIndex);
      if (branch == null || branch.kind != TacInstruction.Kind.BRANCH) continue;
      if (!(branch.lhs1 instanceof TacOperand.TacVar condition)) continue;
      int definingIndex = definingWrite(fn, block, branchIndex, condition.name());
      if (definingIndex < 0) continue;
      Boolean outcome = conditionOutcome(fn, block, definingIndex, exact);
      if (outcome == null) continue;
      Integer trueBlock =
          branch.trueLabel == null ? null : graph.labelToBlock.get(branch.trueLabel);
      Integer falseBlock =
          branch.falseLabel == null ? null : graph.labelToBlock.get(branch.falseLabel);
      if (trueBlock == null || falseBlock == null || trueBlock.equals(falseBlock)) continue;
      Integer untaken = outcome ? falseBlock : trueBlock;
      // The handler of an exception runs when the code before it throws. An arm that leads to one
      // is never the arm a value can exclude.
      if (ConstantBranchReachability.isExceptionHandler(fn, graph.cfg, untaken)) continue;
      decided.put(blockId, untaken);
    }
    return decided;
  }

  /**
   * Whether the comparison holds, when the answer is known.
   *
   * <p>Two ways the answer is known. A comparison of two constants holds or does not, at every run:
   * {@code 5 != 5} is false whatever the program does, and the arm it excludes cannot run. And a
   * comparison of a variable whose value is known with a constant holds or does not, because the
   * value is known.
   *
   * @param comparison the comparison
   * @param exact the values known at the comparisons of the function
   * @param comparisonIndex the index of the comparison
   * @return whether the comparison holds, or {@code null} when it is not known
   */
  private static Boolean comparisonOutcome(
      TacInstruction comparison, Map<Integer, Map<String, Long>> exact, int comparisonIndex) {
    // Both sides constant: the comparison decides itself.
    Long left = integerConstant(comparison.lhs1);
    Long right = integerConstant(comparison.lhs2);
    if (left != null && right != null) {
      return holdsBetween(left, comparison.binop, right);
    }
    String varName;
    Long literal;
    BinaryOperator op;
    if (comparison.lhs2 instanceof TacOperand.Const c
        && comparison.lhs1 instanceof TacOperand.TacVar lv) {
      varName = lv.name();
      literal = integerValue(c);
      op = comparison.binop;
    } else if (comparison.lhs1 instanceof TacOperand.Const c
        && comparison.lhs2 instanceof TacOperand.TacVar rv) {
      varName = rv.name();
      literal = integerValue(c);
      op = flip(comparison.binop);
    } else {
      return null;
    }
    if (literal == null) return null;
    Map<String, Long> values = exact.get(comparisonIndex);
    if (values == null) return null;
    Long value = values.get(varName);
    if (value == null) return null;
    return holds(value, op, literal);
  }

  /** The integer value of an operand, when the operand is an integer constant. */
  private static Long integerConstant(TacOperand operand) {
    if (operand instanceof TacOperand.Const c) return integerValue(c);
    return null;
  }

  /**
   * The write that produces a value at a point.
   *
   * <p>The value is a temporary, and the write that produces it is the last write to that temporary
   * before the point that reads it. The write has to be in the same block: a write in an earlier
   * block may not be the one the reader gets, because the temporary may have been written again on
   * a path that does not go through it.
   *
   * @param fn the function
   * @param block the block the reader is in
   * @param beforeIndex the point the read happens at
   * @param name the name the value is written to
   * @return the index of the write, or {@code -1} when there is none
   */
  private static int definingWrite(
      TacFunction fn, TacBasicBlock block, int beforeIndex, String name) {
    int found = -1;
    for (int index : block.indices()) {
      if (index >= beforeIndex) break;
      TacInstruction ins = fn.instructionAt(index);
      if (ins == null) continue;
      if (!(ins.dest instanceof TacOperand.TacVar dest)) continue;
      if (!dest.name().equals(name)) continue;
      found = index;
    }
    return found;
  }

  /**
   * Whether a branch's condition holds, when the answer is known.
   *
   * <p>A condition is a comparison, or a conjunction of comparisons. A conjunction is decided by
   * its parts: {@code a && b} is false when either part is false, and {@code a || b} is true when
   * either part is true. The condition the program writes is one value, so a rule that only reads
   * comparisons leaves a compound condition undecided -- and the arm it excludes keeps running in
   * the analysis, so the code that cannot run is still reported.
   *
   * @param fn the function
   * @param block the block the condition is in
   * @param definingIndex the write that produces the condition
   * @param exact the values known at the comparisons of the function
   * @return whether the condition holds, or {@code null} when it is not known
   */
  private static Boolean conditionOutcome(
      TacFunction fn,
      TacBasicBlock block,
      int definingIndex,
      Map<Integer, Map<String, Long>> exact) {
    TacInstruction def = fn.instructionAt(definingIndex);
    if (def == null || def.kind != TacInstruction.Kind.BINOP) return null;
    if (isComparison(def.binop)) {
      return comparisonOutcome(def, exact, definingIndex);
    }
    if (def.binop != BinaryOperator.LAND && def.binop != BinaryOperator.LOR) return null;
    Boolean left = operandOutcome(fn, block, definingIndex, def.lhs1, exact);
    Boolean right = operandOutcome(fn, block, definingIndex, def.lhs2, exact);
    if (def.binop == BinaryOperator.LAND) {
      if (Boolean.FALSE.equals(left) || Boolean.FALSE.equals(right)) return Boolean.FALSE;
      if (Boolean.TRUE.equals(left) && Boolean.TRUE.equals(right)) return Boolean.TRUE;
      return null;
    }
    if (Boolean.TRUE.equals(left) || Boolean.TRUE.equals(right)) return Boolean.TRUE;
    if (Boolean.FALSE.equals(left) && Boolean.FALSE.equals(right)) return Boolean.FALSE;
    return null;
  }

  /**
   * Whether one operand of a condition holds, when the answer is known.
   *
   * @param fn the function
   * @param block the block the condition is in
   * @param beforeIndex the point the condition is written at
   * @param operand the operand
   * @param exact the values known at the comparisons of the function
   * @return whether the operand holds, or {@code null} when it is not known
   */
  private static Boolean operandOutcome(
      TacFunction fn,
      TacBasicBlock block,
      int beforeIndex,
      TacOperand operand,
      Map<Integer, Map<String, Long>> exact) {
    if (!(operand instanceof TacOperand.TacVar v)) return null;
    int defIndex = definingWrite(fn, block, beforeIndex, v.name());
    if (defIndex < 0) return null;
    return conditionOutcome(fn, block, defIndex, exact);
  }

  /**
   * Is this a comparison whose result is a boolean?
   *
   * <p>Equality counts. A branch on {@code data == 0} decides an arm exactly the way a branch on
   * {@code data < 0} does, and the divide-by-zero rules are written against that shape.
   */
  private static boolean isComparison(BinaryOperator op) {
    if (op == null) return false;
    return switch (op) {
      case LT, LE, GT, GE, EQ, NE -> true;
      default -> false;
    };
  }

  /**
   * The variable a comparison reads, when the other side is a constant.
   *
   * @param ins the comparison
   * @return the name of the variable, or {@code null} when the comparison is not of that shape
   */
  private static String comparedVariable(TacInstruction ins) {
    if (ins.lhs2 instanceof TacOperand.Const && ins.lhs1 instanceof TacOperand.TacVar lv) {
      return lv.name();
    }
    if (ins.lhs1 instanceof TacOperand.Const && ins.lhs2 instanceof TacOperand.TacVar rv) {
      return rv.name();
    }
    return null;
  }

  /** Does the comparison hold for this value? */
  private static boolean holds(long value, BinaryOperator op, long literal) {
    return switch (op) {
      case LT -> value < literal;
      case LE -> value <= literal;
      case GT -> value > literal;
      case GE -> value >= literal;
      case EQ -> value == literal;
      case NE -> value != literal;
      default -> false;
    };
  }

  /**
   * Does the comparison of two constants hold?
   *
   * @param left the left side
   * @param op the comparison
   * @param right the right side
   * @return whether the comparison holds, or {@code null} when the operator is not a comparison
   */
  private static Boolean holdsBetween(long left, BinaryOperator op, long right) {
    return switch (op) {
      case LT -> left < right;
      case LE -> left <= right;
      case GT -> left > right;
      case GE -> left >= right;
      case EQ -> left == right;
      case NE -> left != right;
      default -> null;
    };
  }

  /** The operator that says the same thing with the sides the other way round. */
  private static BinaryOperator flip(BinaryOperator op) {
    return switch (op) {
      case LT -> BinaryOperator.GT;
      case LE -> BinaryOperator.GE;
      case GT -> BinaryOperator.LT;
      case GE -> BinaryOperator.LE;
      default -> op;
    };
  }

  // ─────────── The graph ───────────

  /** The graph the facts are read from: the function's graph with the decided arms pruned. */
  private static final class Graph {

    private final TacFunction fn;
    private final TacCfg cfg;
    private final Map<String, Integer> labelToBlock;
    private final Set<Integer> live;
    private final Map<Integer, Set<Integer>> dropped;
    private final Map<Integer, TacBasicBlock> blocks = new LinkedHashMap<>();
    private final Map<Integer, Integer> blockOfIndex = new LinkedHashMap<>();
    private final Map<Integer, List<Integer>> successors = new LinkedHashMap<>();
    private final Map<Integer, List<Integer>> predecessors = new LinkedHashMap<>();

    Graph(
        TacFunction fn,
        TacCfg cfg,
        Map<String, Integer> labelToBlock,
        Set<Integer> live,
        Map<Integer, Set<Integer>> dropped) {
      this.fn = fn;
      this.cfg = cfg;
      this.labelToBlock = labelToBlock;
      this.live = live;
      this.dropped = dropped;
      for (TacBasicBlock block : cfg.blocks()) {
        blocks.put(block.id(), block);
        for (int index : block.indices()) {
          blockOfIndex.put(index, block.id());
        }
      }
      for (Integer blockId : live) {
        TacBasicBlock block = blocks.get(blockId);
        if (block == null) continue;
        List<Integer> out = new ArrayList<>();
        TacInstruction last = fn.instructionAt(block.lastIndex());
        for (int successor :
            ConstantBranchReachability.successorsOf(
                fn, cfg, labelToBlock, blockId, last, true, dropped)) {
          if (live.contains(successor)) out.add(successor);
        }
        for (int successor : cfg.exceptionSuccs(blockId)) {
          if (live.contains(successor) && !out.contains(successor)) out.add(successor);
        }
        successors.put(blockId, out);
      }
      for (Map.Entry<Integer, List<Integer>> entry : successors.entrySet()) {
        for (int successor : entry.getValue()) {
          predecessors.computeIfAbsent(successor, k -> new ArrayList<>()).add(entry.getKey());
        }
      }
    }

    TacBasicBlock block(int blockId) {
      return blocks.get(blockId);
    }

    /** The block an instruction is in, or {@code -1} when the graph does not say. */
    int blockOf(int index) {
      Integer blockId = blockOfIndex.get(index);
      return blockId == null ? -1 : blockId;
    }

    /** The blocks a block leads to. */
    List<Integer> successors(int blockId) {
      return successors.getOrDefault(blockId, List.of());
    }

    /** The blocks that lead to a block. */
    List<Integer> predecessors(int blockId) {
      return predecessors.getOrDefault(blockId, List.of());
    }

    /** The block the function starts at. */
    int entryId() {
      return cfg.entryId();
    }
  }

  // ─────────── The facts ───────────

  /** What a function's known values say about it. */
  public static final class Facts {

    /** The facts of a function that says nothing. */
    public static final Facts EMPTY = new Facts(Set.of(), Map.of());

    private final Set<Integer> deadInstructions;
    private final Map<Integer, Map<String, Long>> exactValues;

    Facts(Set<Integer> deadInstructions, Map<Integer, Map<String, Long>> exactValues) {
      this.deadInstructions = deadInstructions;
      this.exactValues = exactValues;
    }

    /**
     * The instructions that no execution can reach.
     *
     * @return the indices of the unreachable instructions
     */
    public Set<Integer> deadInstructions() {
      return deadInstructions;
    }

    /**
     * The value a variable holds at an instruction, when that value is known exactly.
     *
     * @param instructionIndex the instruction
     * @param varName the variable
     * @return the value, or {@code null} when it is not known
     */
    public Long exactValueAt(int instructionIndex, String varName) {
      Map<String, Long> values = exactValues.get(instructionIndex);
      if (values == null) return null;
      return values.get(varName);
    }
  }
}
