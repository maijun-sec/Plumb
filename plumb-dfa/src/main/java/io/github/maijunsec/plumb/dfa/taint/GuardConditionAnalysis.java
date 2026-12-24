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

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacCfgBuilder;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The value of a branch condition that several assignments had to merge.
 *
 * <h2>Why the guard tracker needs this</h2>
 *
 * <p>A guard is a branch whose condition says something about a value. The tracker reads the
 * condition, and when the condition is a plain boolean expression built from match results it can
 * say what the branch proves. But a condition is very often NOT such an expression: it is a
 * variable several assignments wrote to, and the branch tests whatever that variable happens to
 * hold on the path that arrives.
 *
 * <p>Python writes such a condition all the time. The idiom that validates a URL's host reads:
 *
 * <pre>
 *   if parsed.scheme not in ("http", "https") or re.search(r"[\x00-\x20\\]", data) \
 *           or not re.fullmatch("^(api\.prod\.internal|cdn\.pycdn\.io)$", parsed.hostname or ''):
 *       return jsonify({'error': 'forbidden host'}), 403
 * </pre>
 *
 * <p>The sidecar lowers the {@code or} chain into a merge: the first operand is tested and
 * short-circuits to the merge point, and the rest are evaluated unconditionally, so the value the
 * branch finally tests is one of several assignments' values. The condition the tracker would have
 * to read is therefore not the negated match but a variable that holds it.
 *
 * <h2>What this reads</h2>
 *
 * <p>The analysis is a forward dataflow over the function's control-flow graph. It tracks, for
 * every variable, three things:
 *
 * <ul>
 *   <li>whether the value's TRUTH is known at this point -- TRUE, FALSE, or not known;
 *   <li>which match results hold when the value is TRUE;
 *   <li>which match results hold when the value is FALSE.
 * </ul>
 *
 * <p>A branch contributes the one fact it knows: on its TRUE edge the tested value is TRUE, and on
 * its FALSE edge it is FALSE. A copy contributes the value it copies, so a variable that was
 * assigned from the tested value is TRUE on the TRUE edge too -- which is what makes the short
 * circuit of the {@code or} chain visible.
 *
 * <h2>Why the merge is an INTERSECTION</h2>
 *
 * <p>At a join the value may come from several paths, and a fact only counts when it holds on EVERY
 * one of them. So the join keeps the facts all the paths agree on and drops the rest. A path that
 * is known to be TRUE cannot contribute to a claim about the value being FALSE, and a path that is
 * known to be FALSE cannot contribute to a claim about the value being TRUE: those paths say the
 * opposite, and the claim would be vacuous there rather than established.
 *
 * <p>That is what makes the proof sound. The claim the tracker wants is "on the path that reaches
 * the sink, the host matched the allow-list", and the analysis answers it only when EVERY path that
 * can reach the sink with the condition FALSE also had the match hold.
 *
 * <h2>What it does NOT claim</h2>
 *
 * <p>The analysis is a MUST analysis: it keeps a fact only when every path agrees. It never adds a
 * fact the program did not state, and it never removes one. A guard may only ever REMOVE a finding,
 * so an analysis that establishes nothing leaves the finding exactly where it was.
 */
final class GuardConditionAnalysis {

  /**
   * A match result the analysis knows about.
   *
   * @param subject the value the pattern was tested against
   * @param restriction the characters the pattern admits
   * @param held whether the MATCH held; false means the negated match held instead
   */
  record MatchFact(TacOperand.TacVar subject, CharsetRestriction restriction, boolean held) {}

  /**
   * What is known about one variable at one program point.
   *
   * @param vid the definition the variable currently holds; two variables with the same vid hold
   *     one value, which is what lets a branch's constraint reach a copy of what it tests
   * @param truth TRUE or FALSE when the value's truth is known here; null when it is not
   * @param whenTrue the match results that hold when the value is TRUE
   * @param whenFalse the match results that hold when the value is FALSE
   */
  private record VarState(
      int vid, Boolean truth, List<MatchFact> whenTrue, List<MatchFact> whenFalse) {}

  /** The function being analysed. */
  private final TacFunction fn;

  /** The graph the analysis walks. */
  private final TacCfg cfg;

  /** The blocks that feed a block, keyed by block id. */
  private final Map<Integer, List<Integer>> predecessors = new LinkedHashMap<>();

  /**
   * The blocks that feed a block by THROWING, keyed by block id.
   *
   * <p>A throw leaves the try region at the point of the throw, not at the end of the block, so the
   * state the throwing path arrives with is not the one the block ends with. The analysis cannot
   * say which point the throw came from, so it says nothing about that path -- which is the
   * conservative answer, and the only one that keeps a proof from being claimed on a path the
   * program never took.
   */
  private final Map<Integer, List<Integer>> throwingPredecessors = new LinkedHashMap<>();

  /** The block each label starts, keyed by the label. */
  private final Map<String, Integer> labelToBlock = new LinkedHashMap<>();

  /** The match each guard call performed, keyed by the temporary that holds its result. */
  private final Map<String, RegexGuardTracker.Match> matchByResult = new LinkedHashMap<>();

  /** The value a string cast was taken of, keyed by the temporary the cast produced. */
  private final Map<String, TacOperand.TacVar> castSource = new LinkedHashMap<>();

  /** The value a string rendering was taken of, keyed by the temporary the rendering produced. */
  private final Map<String, TacOperand.TacVar> renderedSource = new LinkedHashMap<>();

  /** The state at the entry of every block that was computed, keyed by block id. */
  private final Map<Integer, Map<String, VarState>> inStates = new LinkedHashMap<>();

  /** The state at the exit of every block that was computed, keyed by block id. */
  private final Map<Integer, Map<String, VarState>> outStates = new LinkedHashMap<>();

  /** The id given to a value that no longer has one definition behind it. */
  private int nextMergedVid = -1;

  /**
   * The id given to each set of definitions that has been merged, keyed by that set.
   *
   * <p><b>Why the id has to be a function of WHAT was merged.</b> A merged value has no single
   * definition behind it, so the analysis gives it an id of its own. If that id were handed out
   * afresh on every visit, the same merge would look different each time the walk came back to it
   * -- and a function with a LOOP comes back to it for ever. The walk would then never reach a
   * fixed point, and it would give up with nothing established: the guard in the function would be
   * as if it were not there.
   *
   * <p>So the id is remembered per set of definitions. The same set always gets the same id, and a
   * different set gets a different one -- which is what keeps two different merges apart.
   */
  private final Map<List<Integer>, Integer> mergedVids = new LinkedHashMap<>();

  /**
   * Analyse one function.
   *
   * @param fn the function
   */
  GuardConditionAnalysis(TacFunction fn) {
    this.fn = fn;
    this.cfg = TacCfgBuilder.build(fn);
    for (TacBasicBlock block : cfg.blocks()) {
      TacInstruction first = fn.instructionAt(block.firstIndex());
      if (first != null && first.kind == TacInstruction.Kind.LABEL && first.label != null) {
        labelToBlock.put(first.label, block.id());
      }
    }
    for (Map.Entry<Integer, List<Integer>> e : cfg.successors().entrySet()) {
      for (int s : e.getValue()) {
        predecessors.computeIfAbsent(s, k -> new ArrayList<>()).add(e.getKey());
      }
    }
    for (Map.Entry<Integer, List<Integer>> e : cfg.exceptionSuccessors().entrySet()) {
      for (int s : e.getValue()) {
        throwingPredecessors.computeIfAbsent(s, k -> new ArrayList<>()).add(e.getKey());
      }
    }
    scanFunction();
    compute();
  }

  /**
   * Read the whole function before the dataflow starts.
   *
   * <p>The dataflow walks the graph, not the instruction stream, so it needs to know about every
   * guard call in the function -- including the ones the tracker has not reached yet. The scan
   * finds them, and it finds the renderings and casts that say which value a bound is really about.
   */
  private void scanFunction() {
    for (TacInstruction ins : fn.instructions()) {
      if (ins == null) continue;
      switch (ins.kind) {
        case CALL, UNINTERPRETED -> {
          TacOperand.TacVar source = RegexGuardTracker.renderingSource(ins);
          if (source != null && ins.dest instanceof TacOperand.TacVar dest) {
            renderedSource.put(dest.name(), source);
          }
          RegexGuardTracker.Match match = RegexGuardTracker.guardMatchOf(ins);
          if (match != null && ins.dest instanceof TacOperand.TacVar dest) {
            matchByResult.put(dest.name(), match);
          }
        }
        case UNARYOP -> {
          if (ins.unop == UnaryOperator.CAST
              && RegexGuardTracker.isCastToString(ins)
              && ins.lhs1 instanceof TacOperand.TacVar source
              && ins.dest instanceof TacOperand.TacVar dest) {
            castSource.put(dest.name(), source);
          }
        }
        default -> {
          // nothing to read here
        }
      }
    }
  }

  /**
   * The match results that hold when a branch's condition is FALSE at that branch.
   *
   * @param branch the branch
   * @param condition the variable the branch tests
   * @return the match results that hold; empty when the analysis establishes none
   */
  List<MatchFact> factsWhenFalse(TacInstruction branch, TacOperand.TacVar condition) {
    return facts(branch, condition, false);
  }

  /**
   * The match results that hold when a branch's condition is TRUE at that branch.
   *
   * @param branch the branch
   * @param condition the variable the branch tests
   * @return the match results that hold; empty when the analysis establishes none
   */
  List<MatchFact> factsWhenTrue(TacInstruction branch, TacOperand.TacVar condition) {
    return facts(branch, condition, true);
  }

  /**
   * The match results that hold when the branch's condition takes one truth value.
   *
   * @param branch the branch
   * @param condition the variable the branch tests
   * @param whenTrue whether the condition is TRUE on the edge in question
   * @return the match results that hold; empty when the analysis establishes none
   */
  private List<MatchFact> facts(
      TacInstruction branch, TacOperand.TacVar condition, boolean whenTrue) {
    if (branch == null || condition == null) return List.of();
    Map<String, VarState> state = stateAt(branch);
    if (state == null) return List.of();
    VarState value = state.get(condition.name());
    if (value == null) return List.of();
    List<MatchFact> found = whenTrue ? value.whenTrue() : value.whenFalse();
    List<MatchFact> out = new ArrayList<>();
    for (MatchFact fact : found) {
      TacOperand.TacVar subject =
          RegexGuardTracker.underlying(fact.subject(), castSource, renderedSource);
      if (subject == null) continue;
      out.add(new MatchFact(subject, fact.restriction(), fact.held()));
    }
    return out;
  }

  /**
   * The state at a branch.
   *
   * <p>A branch is normally the LAST instruction of its block, and then the state at the block's
   * entry is the state at the branch. The instructions up to the branch are replayed anyway, so the
   * answer does not depend on where the block ends.
   *
   * @param branch the branch
   * @return the state the branch reads, or null when the branch is not in the graph
   */
  private Map<String, VarState> stateAt(TacInstruction branch) {
    Integer blockId = blockOf(branch);
    if (blockId == null) return null;
    Map<String, VarState> in = inStates.get(blockId);
    if (in == null) return null;
    Map<String, VarState> state = new LinkedHashMap<>(in);
    TacBasicBlock block = cfg.block(blockId);
    if (block == null) return state;
    for (int index : block.indices()) {
      TacInstruction ins = fn.instructionAt(index);
      if (ins == null) continue;
      apply(state, ins, index);
      if (ins == branch) break;
    }
    return state;
  }

  /**
   * The block a branch is in.
   *
   * @param branch the branch
   * @return the block id, or null when the branch is not in the graph
   */
  private Integer blockOf(TacInstruction branch) {
    for (TacBasicBlock block : cfg.blocks()) {
      for (int index : block.indices()) {
        if (fn.instructionAt(index) == branch) return block.id();
      }
    }
    return null;
  }

  /**
   * Run the dataflow until it stops changing.
   *
   * <p>The states only ever SHRINK as more of the graph becomes known, so the walk ends. The bound
   * is a safety net: a function whose graph has a shape the walk cannot settle on produces no facts
   * at all, which leaves the finding exactly where it was.
   */
  private void compute() {
    Deque<Integer> work = new ArrayDeque<>();
    Set<Integer> queued = new LinkedHashSet<>();
    int budget = Math.max(16, cfg.blocks().size() * 8);
    for (TacBasicBlock block : cfg.blocks()) {
      inStates.put(block.id(), new LinkedHashMap<>());
      outStates.put(block.id(), new LinkedHashMap<>());
    }
    int entry = cfg.entryId();
    work.add(entry);
    queued.add(entry);
    int steps = 0;
    while (!work.isEmpty() && steps < budget) {
      steps++;
      int blockId = work.poll();
      queued.remove(blockId);
      Map<String, VarState> in = inStates.get(blockId);
      Map<String, VarState> out = transfer(blockId, in);
      outStates.put(blockId, out);
      for (int next : cfg.succs(blockId)) {
        List<Map<String, VarState>> incoming = new ArrayList<>();
        for (int pred : predecessorsOf(next)) {
          Map<String, VarState> predOut = outStates.get(pred);
          // A predecessor the walk has not reached yet says nothing: a fact that only one path
          // establishes is not a fact, and a path that is not known at all establishes none.
          incoming.add(predOut == null ? Map.of() : propagate(predOut, pred, next));
        }
        // A path that arrives by THROWING says nothing either: it left the try region at a point
        // the analysis cannot name, so nothing is known about what it held.
        for (int pred : throwingPredecessorsOf(next)) {
          incoming.add(Map.of());
        }
        Map<String, VarState> merged = merge(incoming);
        Map<String, VarState> old = inStates.get(next);
        if (old == null || !sameState(old, merged)) {
          inStates.put(next, merged);
          if (queued.add(next)) work.add(next);
        }
      }
    }
    if (steps >= budget) {
      // The walk did not settle, so nothing is established.
      for (Integer id : inStates.keySet()) {
        inStates.put(id, new LinkedHashMap<>());
      }
    }
  }

  /**
   * The predecessors of a block.
   *
   * @param blockId the block
   * @return the blocks that feed it
   */
  private List<Integer> predecessorsOf(int blockId) {
    List<Integer> preds = predecessors.get(blockId);
    return preds == null ? List.of() : preds;
  }

  /**
   * The predecessors that reach a block by throwing.
   *
   * @param blockId the block
   * @return the blocks that can reach it by throwing
   */
  private List<Integer> throwingPredecessorsOf(int blockId) {
    List<Integer> preds = throwingPredecessors.get(blockId);
    return preds == null ? List.of() : preds;
  }

  /**
   * The state at the exit of a block, given the state at its entry.
   *
   * @param blockId the block
   * @param in the state at the entry
   * @return the state at the exit
   */
  private Map<String, VarState> transfer(int blockId, Map<String, VarState> in) {
    Map<String, VarState> state = new LinkedHashMap<>(in);
    TacBasicBlock block = cfg.block(blockId);
    if (block == null) return state;
    for (int index : block.indices()) {
      TacInstruction ins = fn.instructionAt(index);
      if (ins == null) continue;
      apply(state, ins, index);
    }
    return state;
  }

  /**
   * Apply one instruction to the state.
   *
   * @param state the state, changed in place
   * @param ins the instruction
   * @param index the instruction's index, which names the definition it produces
   */
  private void apply(Map<String, VarState> state, TacInstruction ins, int index) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    String name = dest.name();
    switch (ins.kind) {
      case MOVE -> {
        // A copy holds the value that was copied, so it holds everything that was known about
        // it -- including the identity that lets a later branch constrain it.
        if (ins.lhs1 instanceof TacOperand.TacVar src) {
          VarState copied = state.get(src.name());
          state.put(name, copied == null ? unknown(index) : copied);
        } else {
          state.put(name, unknown(index));
        }
      }
      case BINOP -> state.put(name, binary(ins, state, index));
      case UNARYOP -> state.put(name, unary(ins, state, index));
      case CALL, UNINTERPRETED -> {
        RegexGuardTracker.Match match = matchByResult.get(name);
        state.put(
            name,
            match == null
                ? unknown(index)
                : new VarState(
                    index,
                    null,
                    List.of(new MatchFact(match.subject(), match.restriction(), true)),
                    List.of(new MatchFact(match.subject(), match.restriction(), false))));
      }
      default -> state.put(name, unknown(index));
    }
  }

  /**
   * The state a boolean combine produces.
   *
   * <p>A conjunction is TRUE only when both sides are, and FALSE when either side is; a disjunction
   * is the other way round. What the result's truth IMPLIES differs too: a conjunction that is TRUE
   * says both sides are TRUE, and a disjunction that is FALSE says both sides are FALSE. The other
   * direction says nothing -- a conjunction that is FALSE leaves open which side failed -- so no
   * fact is kept there.
   *
   * @param ins the instruction
   * @param state the state before the instruction
   * @param index the instruction's index
   * @return the state the instruction produces
   */
  private VarState binary(TacInstruction ins, Map<String, VarState> state, int index) {
    if (ins.binop != BinaryOperator.LAND && ins.binop != BinaryOperator.LOR) {
      return unknown(index);
    }
    if (!(ins.lhs1 instanceof TacOperand.TacVar left)
        || !(ins.lhs2 instanceof TacOperand.TacVar right)) {
      return unknown(index);
    }
    VarState l = state.get(left.name());
    VarState r = state.get(right.name());
    if (l == null || r == null) return unknown(index);
    if (ins.binop == BinaryOperator.LAND) {
      Boolean truth = andTruth(l.truth(), r.truth());
      List<MatchFact> whenTrue = new ArrayList<>(l.whenTrue());
      for (MatchFact fact : r.whenTrue()) {
        if (!whenTrue.contains(fact)) whenTrue.add(fact);
      }
      return new VarState(index, truth, whenTrue, List.of());
    }
    Boolean truth = orTruth(l.truth(), r.truth());
    List<MatchFact> whenFalse = intersect(l.whenFalse(), r.whenFalse());
    return new VarState(index, truth, List.of(), whenFalse);
  }

  /**
   * The state a negation produces.
   *
   * <p>A negation swaps the two sides: what held when the operand was TRUE holds when the negation
   * is FALSE.
   *
   * @param ins the instruction
   * @param state the state before the instruction
   * @param index the instruction's index
   * @return the state the instruction produces
   */
  private VarState unary(TacInstruction ins, Map<String, VarState> state, int index) {
    if (ins.unop != UnaryOperator.NOT || !(ins.lhs1 instanceof TacOperand.TacVar src)) {
      return unknown(index);
    }
    VarState operand = state.get(src.name());
    if (operand == null) return unknown(index);
    Boolean truth = operand.truth() == null ? null : !operand.truth();
    return new VarState(index, truth, operand.whenFalse(), operand.whenTrue());
  }

  /**
   * The state of a value nothing is known about.
   *
   * @param index the instruction's index, which names the definition
   * @return the state
   */
  private static VarState unknown(int index) {
    return new VarState(index, null, List.of(), List.of());
  }

  /**
   * The truth a conjunction takes.
   *
   * @param left the left side's truth
   * @param right the right side's truth
   * @return TRUE, FALSE, or null when the truth is not known
   */
  private static Boolean andTruth(Boolean left, Boolean right) {
    if (Boolean.TRUE.equals(left) && Boolean.TRUE.equals(right)) return Boolean.TRUE;
    if (Boolean.FALSE.equals(left) || Boolean.FALSE.equals(right)) return Boolean.FALSE;
    return null;
  }

  /**
   * The truth a disjunction takes.
   *
   * @param left the left side's truth
   * @param right the right side's truth
   * @return TRUE, FALSE, or null when the truth is not known
   */
  private static Boolean orTruth(Boolean left, Boolean right) {
    if (Boolean.FALSE.equals(left) && Boolean.FALSE.equals(right)) return Boolean.FALSE;
    if (Boolean.TRUE.equals(left) || Boolean.TRUE.equals(right)) return Boolean.TRUE;
    return null;
  }

  /**
   * The facts every path agrees on.
   *
   * @param a the first path's facts
   * @param b the second path's facts
   * @return the facts both hold
   */
  private static List<MatchFact> intersect(List<MatchFact> a, List<MatchFact> b) {
    List<MatchFact> out = new ArrayList<>();
    for (MatchFact fact : a) {
      if (b.contains(fact)) out.add(fact);
    }
    return out;
  }

  /**
   * The state a join produces.
   *
   * <p>A fact survives only when EVERY path holds it. A path whose value is known to be TRUE cannot
   * say anything about the value being FALSE, and a path whose value is known to be FALSE cannot
   * say anything about the value being TRUE -- on those paths the claim is vacuous rather than
   * established, so they do not restrict it and do not support it either.
   *
   * @param incoming the states the paths arrive with
   * @return the merged state
   */
  private Map<String, VarState> merge(List<Map<String, VarState>> incoming) {
    Map<String, VarState> merged = new LinkedHashMap<>();
    Set<String> names = new LinkedHashSet<>();
    for (Map<String, VarState> state : incoming) names.addAll(state.keySet());
    for (String name : names) {
      List<VarState> states = new ArrayList<>();
      boolean missing = false;
      for (Map<String, VarState> state : incoming) {
        VarState s = state.get(name);
        if (s == null) missing = true;
        else states.add(s);
      }
      if (states.isEmpty()) continue;
      Boolean truth = null;
      boolean truthKnown = true;
      for (VarState s : states) {
        if (s.truth() == null) truthKnown = false;
        else if (truth == null) truth = s.truth();
        else if (!truth.equals(s.truth())) truthKnown = false;
      }
      if (!truthKnown || missing) truth = null;
      List<MatchFact> whenTrue = null;
      List<MatchFact> whenFalse = null;
      for (VarState s : states) {
        if (!Boolean.FALSE.equals(s.truth())) {
          whenTrue = whenTrue == null ? s.whenTrue() : intersect(whenTrue, s.whenTrue());
        }
        if (!Boolean.TRUE.equals(s.truth())) {
          whenFalse = whenFalse == null ? s.whenFalse() : intersect(whenFalse, s.whenFalse());
        }
      }
      // A path that does not even hold the variable says nothing about it, so no fact survives
      // the join. That is the difference between "the value is known here" and "the value is
      // whatever this path happened to produce".
      if (missing) {
        whenTrue = List.of();
        whenFalse = List.of();
      }
      int vid = states.get(0).vid();
      boolean oneDefinition = true;
      List<Integer> mergedFrom = new ArrayList<>();
      for (VarState s : states) {
        mergedFrom.add(s.vid());
        if (s.vid() != vid) oneDefinition = false;
      }
      if (!oneDefinition) {
        mergedFrom.sort(null);
        Integer given = mergedVids.get(mergedFrom);
        if (given == null) {
          given = nextMergedVid--;
          mergedVids.put(List.copyOf(mergedFrom), given);
        }
        vid = given;
      }
      merged.put(
          name,
          new VarState(
              vid,
              truth,
              whenTrue == null ? List.of() : whenTrue,
              whenFalse == null ? List.of() : whenFalse));
    }
    return merged;
  }

  /**
   * The state one path hands to the next.
   *
   * <p>A branch constrains the value it tests: on the TRUE edge the value is TRUE, and on the FALSE
   * edge it is FALSE. The constraint reaches every copy of that value, because a copy holds the
   * same value.
   *
   * @param out the state at the exit of the predecessor
   * @param from the predecessor's block
   * @param to the successor's block
   * @return the state the path arrives with
   */
  private Map<String, VarState> propagate(Map<String, VarState> out, int from, int to) {
    Map<String, VarState> next = new LinkedHashMap<>(out);
    TacInstruction last = lastInstructionOf(from);
    if (last == null || last.kind != TacInstruction.Kind.BRANCH) return next;
    if (!(last.lhs1 instanceof TacOperand.TacVar condition)) return next;
    Boolean truth = null;
    Integer trueBlock = last.trueLabel == null ? null : labelToBlock.get(last.trueLabel);
    Integer falseBlock = last.falseLabel == null ? null : labelToBlock.get(last.falseLabel);
    if (trueBlock != null && trueBlock == to) truth = Boolean.TRUE;
    else if (falseBlock != null && falseBlock == to) truth = Boolean.FALSE;
    // Both edges leading to the same block is a condition the program cannot act on, and the two
    // edges disagree about the value. Nothing is known about it here.
    if (trueBlock != null && falseBlock != null && trueBlock.equals(falseBlock)) return next;
    if (truth == null) return next;
    constrain(next, condition.name(), truth);
    return next;
  }

  /**
   * Say that a value's truth is known.
   *
   * <p>Every copy of the value is constrained with it: a copy holds the same value, so it is TRUE
   * when the value is TRUE. A copy that was made under the opposite truth cannot exist -- the path
   * would be contradictory -- and then the analysis says nothing about that path rather than
   * picking a side.
   *
   * @param state the state, changed in place
   * @param name the variable whose value is constrained
   * @param truth the truth the value has
   */
  private void constrain(Map<String, VarState> state, String name, Boolean truth) {
    VarState target = state.get(name);
    if (target == null) return;
    List<String> holders = new ArrayList<>();
    for (Map.Entry<String, VarState> e : state.entrySet()) {
      if (e.getValue().vid() == target.vid()) holders.add(e.getKey());
    }
    for (String holder : holders) {
      VarState s = state.get(holder);
      if (s.truth() != null && !s.truth().equals(truth)) {
        state.put(holder, new VarState(s.vid(), null, List.of(), List.of()));
      } else {
        state.put(holder, new VarState(s.vid(), truth, s.whenTrue(), s.whenFalse()));
      }
    }
  }

  /**
   * The last instruction of a block.
   *
   * @param blockId the block
   * @return the instruction, or null when the block is empty
   */
  private TacInstruction lastInstructionOf(int blockId) {
    TacBasicBlock block = cfg.block(blockId);
    if (block == null || block.isEmpty()) return null;
    return fn.instructionAt(block.lastIndex());
  }

  /**
   * Whether two states say the same thing.
   *
   * @param a the first state
   * @param b the second state
   * @return true when they are the same
   */
  private static boolean sameState(Map<String, VarState> a, Map<String, VarState> b) {
    if (a.size() != b.size()) return false;
    for (Map.Entry<String, VarState> e : a.entrySet()) {
      VarState other = b.get(e.getKey());
      if (other == null) return false;
      if (!e.getValue().equals(other)) return false;
    }
    return true;
  }
}
