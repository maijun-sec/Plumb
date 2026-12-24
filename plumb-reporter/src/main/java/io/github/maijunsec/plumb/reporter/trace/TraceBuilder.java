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
/*
 * TraceBuilder -- the single construction entry
 * point for v2 structured traces.
 *
 * <p>Checkers (and {@code TaintedCheckerBase}) call
 * {@code addSource} / {@code addPropagate} / {@code
 * addSink} / etc. on a per-function or per-finding
 * builder. The builder assigns sequential {@code id}s,
 * wires up the parent / child edges, and produces a
 * fully-realised {@link Trace} on {@link #build}.</p>
 *
 * <p>Why a builder rather than {@code new TraceNode(...)}:
 * the v1 free-for-all ({@code new FlowStep(...)} at
 * arbitrary call sites) is the exact thing that made the
 * 91-checker codebase inconsistent -- some checkers have
 * full traces, some have a single violation step, most
 * have nothing. A builder is the single chokepoint that
 * (a) guarantees id uniqueness, (b) maintains the
 * parent / child edges automatically, and (c) makes the
 * compression step a one-line {@link
 * #summarizeChain(int, int, String)} call rather than
 * ad-hoc post-processing.</p>
 *
 * <h2>Usage</h2>
 *
 * <pre>{@code
 *   TraceBuilder tb = new TraceBuilder();
 *   int src = tb.addSource(
 *       Op.INPUT_GETPARAMETER,
 *       List.of(OperandRef.CallRef("request.getParameter(\"id\")")),
 *       "Foo.java", 1, 5, "Foo#bad()");
 *   int mv = tb.addPropagate(
 *       Op.MOVE,
 *       List.of(OperandRef.Var("id", 1), OperandRef.Var("data", 1)),
 *       List.of(src),
 *       "Foo.java", 2, 9, "Foo#bad()");
 *   int sink = tb.addSink(
 *       Op.SINK_SQL,
 *       List.of(OperandRef.CallRef("Statement.executeQuery(data)")),
 *       List.of(mv),
 *       "Foo.java", 4, 9, "Foo#bad()");
 *   int viol = tb.addViolation(
 *       Op.SINK_SQL_INJECTION,
 *       "tainted data flows to executeQuery",
 *       "Foo.java", 4, 9, "Foo#bad()",
 *       List.of(sink));
 *   Trace trace = tb.build(List.of(viol), Trace.CompressionLevel.SUMMARIZED);
 * }</pre>
 */
package io.github.maijunsec.plumb.reporter.trace;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public final class TraceBuilder {

  private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(TraceBuilder.class);

  /**
   * The parent ids every builder in this process had to drop because they named a node in another
   * trace. See {@link #parentsThisBuilderIssued(List)}.
   */
  private static final java.util.concurrent.atomic.AtomicInteger droppedForeignParentsTotal =
      new java.util.concurrent.atomic.AtomicInteger(0);

  private final List<TraceNode> nodes = new ArrayList<>();
  private int nextId = 0;

  /**
   * The children of every node, maintained as the nodes are added.
   *
   * <p>The edges are a map from a parent to its children, and the children are distinct: a node
   * that names the same parent twice has ONE edge to it, not two.
   *
   * <p>The map lives here rather than in the nodes because the nodes are shared by every trace this
   * builder produces. An edge written into a shared node would be wired again for the next finding,
   * and every earlier finding's trace would grow a second copy of it.
   */
  private final java.util.Map<Integer, java.util.Set<Integer>> childrenByParent =
      new java.util.LinkedHashMap<>();

  /**
   * How many of the builder's SOURCE nodes carry a typed constant operand.
   *
   * <p>The count is over the WHOLE builder (the function), not over the path a trace keeps: it is
   * the "this function is full of {@code data = ""} initialisers" signal, and a trace that is cut
   * down to its path would otherwise lose it.
   */
  private int contextConstSourceCount = 0;

  /**
   * How many of the builder's SOURCE nodes have no parent -- the trust-boundary markers whose
   * source handle the engine could not recover.
   *
   * <p>Counted over the whole builder, for the same reason as {@link #contextConstSourceCount}.
   */
  private int contextOrphanSourceCount = 0;

  /** How many parent ids this builder had to drop. See {@link #parentsThisBuilderIssued(List)}. */
  private int droppedForeignParents = 0;

  /**
   * Allocate a new id; package-private so {@link Trace} can iterate nodes in id order without
   * leaking the builder's internal counter.
   */
  int nextId() {
    return nextId;
  }

  // ---- node creation ----

  /**
   * Append a {@link TraceNode.Role#SOURCE} node and return its id. {@code operands} typically
   * carries the input-source call (a {@link OperandRef.CallRef}) or the parameter reference (a
   * {@link OperandRef.ParamRef}). The {@code note} is a human-readable one-liner
   * ("request.getParameter" or "param:0:user.id") used by the legacy {@code FlowStep.expr} compat
   * view.
   */
  public int addSource(
      TraceNode.Op op,
      List<OperandRef> operands,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.SOURCE, op, operands, note, filePath, line, column, functionSig, List.of());
  }

  /**
   * Append a {@link TraceNode.Role#PROPAGATE} node and return its id. {@code parents} is the list
   * of immediate data-flow predecessors; pass an empty list for a root propagation (rare -- usually
   * only SOURCE nodes have no parents).
   */
  public int addPropagate(
      TraceNode.Op op,
      List<OperandRef> operands,
      List<Integer> parents,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.PROPAGATE, op, operands, note, filePath, line, column, functionSig, parents);
  }

  /**
   * Convenience overload for single-parent propagation -- the common case (MOVE, FIELDLOAD,
   * ARRAYLOAD, CALL passthrough).
   */
  public int addPropagate(
      TraceNode.Op op,
      List<OperandRef> operands,
      int parentId,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.PROPAGATE,
        op,
        operands,
        note,
        filePath,
        line,
        column,
        functionSig,
        List.of(parentId));
  }

  /**
   * Append a {@link TraceNode.Role#SANITIZER} node. Used to mark a TP → FP pivot (e.g. {@code
   * PreparedStatement.setString} on the path). AI dedup consumers treat SANITIZER nodes as strong
   * evidence for "the data was parameterised, the finding is likely FP".
   */
  public int addSanitizer(
      TraceNode.Op op,
      List<OperandRef> operands,
      int parentId,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.SANITIZER,
        op,
        operands,
        note,
        filePath,
        line,
        column,
        functionSig,
        List.of(parentId));
  }

  /**
   * Append a {@link TraceNode.Role#SUMMARY_FOLD} node recording a cross-function summary op being
   * applied (e.g. {@code Operation.PersistsParam(0)} from {@code UserService.save} into the
   * caller's dest). {@code calleeSig} / {@code paramIndex} are encoded in the {@link
   * OperandRef.CallRef} and a free {@link OperandRef.Free} ("param:0") so consumers do not need to
   * regex the note.
   */
  public int addSummaryFold(
      TraceNode.Op op,
      String calleeSig,
      int paramIndex,
      List<OperandRef> extraOperands,
      int parentId,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    List<OperandRef> operands = new ArrayList<>(3);
    operands.add(new OperandRef.CallRef(calleeSig));
    if (paramIndex >= 0) {
      operands.add(new OperandRef.Free("param:" + paramIndex));
    }
    if (extraOperands != null) {
      operands.addAll(extraOperands);
    }
    return addNode(
        TraceNode.Role.SUMMARY_FOLD,
        op,
        operands,
        note,
        filePath,
        line,
        column,
        functionSig,
        List.of(parentId));
  }

  /**
   * Append a {@link TraceNode.Role#SINK} node recording where the taint reaches a sensitive API.
   * The {@code op} is one of the {@code SINK_*} enum constants.
   */
  public int addSink(
      TraceNode.Op op,
      List<OperandRef> operands,
      List<Integer> parents,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.SINK, op, operands, note, filePath, line, column, functionSig, parents);
  }

  /** Convenience single-parent sink. */
  public int addSink(
      TraceNode.Op op,
      List<OperandRef> operands,
      int parentId,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.SINK,
        op,
        operands,
        note,
        filePath,
        line,
        column,
        functionSig,
        List.of(parentId));
  }

  /**
   * Append a {@link TraceNode.Role#ALIAS} node. The underlying {@code op} should be the propagation
   * op (MOVE / BINOP) the alias is realised by. Two or more {@code parents} identify the data-flow
   * paths that converge here.
   */
  public int addAlias(
      TraceNode.Op op,
      List<OperandRef> operands,
      List<Integer> parents,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.ALIAS, op, operands, note, filePath, line, column, functionSig, parents);
  }

  /**
   * Append a {@link TraceNode.Role#GUARD} node. Path guards (range checks, null checks, instanceof
   * checks) are recorded as GUARD-role nodes so consumers can see "this path was guarded before the
   * sink" without re-parsing the source.
   */
  public int addGuard(
      TraceNode.Op op,
      List<OperandRef> operands,
      int parentId,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.GUARD,
        op,
        operands,
        note,
        filePath,
        line,
        column,
        functionSig,
        List.of(parentId));
  }

  /**
   * Append a {@link TraceNode.Role#VIOLATION} node -- the single-step structural-finding point
   * (e.g. use-after-free, resource-leak). Pass an empty {@code parents} for a root violation, or
   * the observation that triggered the finding (e.g. the close call site for a UAF).
   */
  public int addViolation(
      TraceNode.Op op,
      List<OperandRef> operands,
      List<Integer> parents,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addNode(
        TraceNode.Role.VIOLATION, op, operands, note, filePath, line, column, functionSig, parents);
  }

  /**
   * Single-parent convenience for {@link #addViolation(TraceNode.Op, List, List, String, String,
   * int, int, String)}.
   */
  public int addViolation(
      TraceNode.Op op,
      List<OperandRef> operands,
      int parentId,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig) {
    return addViolation(op, operands, List.of(parentId), note, filePath, line, column, functionSig);
  }

  // ---- compression ----

  /**
   * Mark nodes {@code [fromId..toId]} (inclusive on both ends) as part of a single compressed
   * segment represented by a fresh {@link TraceNode.Role#SUMMARIZER} node. The new node's {@code
   * note} carries the human-readable chain description; its {@code pruneTargetId} points to {@code
   * fromId} (the first node in the chain) so {@link Trace.CompressionLevel#FULL} can expand the
   * chain when requested.
   *
   * <p>This is a no-op when {@code fromId > toId} or when the range contains no nodes (the helper
   * asserts the bounds against the current node list).
   *
   * @return the id of the new SUMMARIZER node, or {@code -1} if the range was empty / invalid.
   */
  public int summarizeChain(int fromId, int toId, String note) {
    if (fromId < 0 || toId >= nodes.size() || fromId > toId) {
      return -1;
    }
    int summaryId =
        addNode(
            TraceNode.Role.SUMMARIZER,
            TraceNode.Op.COMPRESSED_CHAIN,
            List.of(),
            note == null ? "" : note,
            /* filePath */ nodes.get(fromId).filePath(),
            /* line */ nodes.get(fromId).line(),
            /* column */ nodes.get(fromId).column(),
            nodes.get(fromId).functionSig(),
            List.of(/* first node in chain as parent */ fromId));
    // Mark each node in the chain as pruned.
    for (int i = fromId; i <= toId; i++) {
      TraceNode n = nodes.get(i);
      n.setPruneTargetIdInternal(summaryId);
    }
    return summaryId;
  }

  // ---- materialisation ----

  /**
   * Build a {@link Trace} rooted at {@code sinkOrViolationIds}. Each id must currently be a {@code
   * SINK}-role or {@code VIOLATION}-role node. The trace walks back from each via {@link
   * TraceNode#parentIds()} to find the {@code SOURCE}-role root. The compression level controls how
   * many intermediate nodes are kept in the flattened {@code List<FlowStep>} view ({@link
   * Trace#toFlowSteps()}).
   *
   * <p><b>The trace is the path to the sinks, not the whole builder.</b> The builder accumulates
   * the whole function, so its node list holds every step of every finding of that function. A
   * trace that carried all of it would make each finding carry the other findings' paths: measured
   * on one PHP file, a finding's trace held 3,749 nodes of which FOUR were on its own path, and the
   * structured trace was 93% of the whole report.
   *
   * <p>So the trace keeps the sinks and their ANCESTORS -- the nodes the sinks were reached through
   * -- and nothing else. A node that is not on the path to a sink says nothing about this finding:
   * it is another value's history.
   *
   * <p>The edges belong to the trace as well: every trace gets its own copy of the nodes it keeps,
   * so building another trace cannot change this one.
   *
   * @param sinkOrViolationIds the sinks (or violations) the trace ends at
   * @param level how much detail the flattened view keeps
   * @return the trace
   */
  public Trace build(List<Integer> sinkOrViolationIds, Trace.CompressionLevel level) {
    Objects.requireNonNull(sinkOrViolationIds, "sinkOrViolationIds");
    Objects.requireNonNull(level, "level");
    // The path a finding took: its sinks and the nodes they were reached through.
    //
    // The closure is computed over the PARENT edges (a node is kept because a sink was reached
    // through it), and the CHILD edges of the kept nodes are then restricted to the kept ones --
    // a child that is not on the path is another finding's step.
    java.util.Set<Integer> kept = new java.util.LinkedHashSet<>();
    java.util.ArrayDeque<Integer> pending = new java.util.ArrayDeque<>();
    for (int sinkId : sinkOrViolationIds) {
      if (sinkId >= 0 && sinkId < nodes.size()) {
        pending.push(sinkId);
      }
    }
    while (!pending.isEmpty()) {
      int id = pending.pop();
      if (!kept.add(id)) continue;
      for (int parentId : nodes.get(id).parentIds()) {
        if (parentId >= 0 && parentId < nodes.size()) {
          pending.push(parentId);
        }
      }
    }
    // The trace's own copies of the kept nodes. The node list stays in id order, and the ids are
    // the builder's ids: the caller named the sinks by those ids, so the trace has to answer to
    // them.
    java.util.List<TraceNode> keptNodes = new java.util.ArrayList<>(kept.size());
    for (int i = 0; i < nodes.size(); i++) {
      if (!kept.contains(i)) continue;
      TraceNode n = nodes.get(i);
      java.util.List<Integer> keptChildren = new java.util.ArrayList<>();
      for (int child : childrenByParent.getOrDefault(i, java.util.Set.of())) {
        if (kept.contains(child)) {
          keptChildren.add(child);
        }
      }
      // A summarizer that is not part of this trace cannot represent a node of it: the link would
      // point at a node the consumer cannot see.
      int pruneTarget = n.pruneTargetId();
      if (pruneTarget >= 0 && !kept.contains(pruneTarget)) {
        pruneTarget = -1;
      }
      keptNodes.add(n.copyWithEdges(keptChildren, pruneTarget));
    }
    // The "root" of the trace is the SOURCE-role node
    // reachable from any of the sink/violation ids.
    // We pick the one with the longest ancestor chain
    // (deepest source) as the canonical root; this
    // matches the v1 behaviour where the SOURCE was
    // the first FlowStep appended.
    int rootId = findRootId(sinkOrViolationIds, kept);
    java.util.List<Integer> keptSinks = new java.util.ArrayList<>(sinkOrViolationIds.size());
    for (int sinkId : sinkOrViolationIds) {
      if (kept.contains(sinkId)) {
        keptSinks.add(sinkId);
      }
    }
    return new Trace(
        List.copyOf(keptNodes),
        rootId,
        List.copyOf(keptSinks),
        level,
        contextConstSourceCount,
        contextOrphanSourceCount);
  }

  /**
   * The SOURCE node the trace starts at.
   *
   * <p>Only the nodes the trace keeps are considered: a SOURCE that is not on the path belongs to
   * another finding, and naming it as this trace's root would point the consumer at a node the
   * trace does not carry.
   *
   * @param sinkOrViolationIds the sinks the trace ends at
   * @param kept the ids the trace keeps
   * @return the id of the root, or {@code -1} when the trace keeps nothing
   */
  private int findRootId(List<Integer> sinkOrViolationIds, java.util.Set<Integer> kept) {
    int bestRoot = -1;
    int bestDepth = -1;
    for (int sinkId : sinkOrViolationIds) {
      if (!kept.contains(sinkId)) continue;
      int depth = 0;
      int cursor = sinkId;
      // The cursor has to stay inside the node list: a parent id that names
      // a node this builder does not have ends the walk rather than throwing.
      while (cursor >= 0 && cursor < nodes.size() && depth < nodes.size()) {
        TraceNode n = nodes.get(cursor);
        if (n.role() == TraceNode.Role.SOURCE) {
          break;
        }
        if (n.parentIds().isEmpty()) {
          break;
        }
        // Walk the leftmost parent to keep the
        // search deterministic. When a node has
        // multiple parents we have to pick one —
        // we pick the first by construction
        // (TraceBuilder wires them in order).
        cursor = n.parentIds().get(0);
        depth++;
      }
      if (cursor >= 0 && nodes.get(cursor).role() == TraceNode.Role.SOURCE && depth > bestDepth) {
        bestDepth = depth;
        bestRoot = cursor;
      }
    }
    if (bestRoot < 0) {
      // Fallback: the first SOURCE of the path, else the first node of the path.
      for (int i = 0; i < nodes.size(); i++) {
        if (kept.contains(i) && nodes.get(i).role() == TraceNode.Role.SOURCE) {
          return i;
        }
      }
      for (int i = 0; i < nodes.size(); i++) {
        if (kept.contains(i)) {
          return i;
        }
      }
    }
    return bestRoot;
  }

  // ---- internal ----

  private int addNode(
      TraceNode.Role role,
      TraceNode.Op op,
      List<OperandRef> operands,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig,
      List<Integer> parents) {
    int id = nextId++;
    TraceNode.Builder b = new TraceNode.Builder(id);
    b.role = role;
    b.op = op;
    b.operands = operands;
    b.note = note;
    b.filePath = filePath;
    b.line = line;
    b.column = column;
    b.functionSig = functionSig;
    b.parentIds = parentsThisBuilderIssued(parents);
    nodes.add(TraceNode.build(b));
    // The edge is recorded here, on the builder, and NOT written into the node: the nodes are
    // shared by every trace this builder produces, and an edge written into them would be wired
    // again for the next finding -- so every earlier finding's trace would grow a second copy of
    // it.
    //
    // The "-1" sentinel means "no parent / orphan root" (a cross-function summary fold added
    // without a recovered source handle). The node stands alone in the DAG and is rendered as a
    // trust boundary of its own, so there is no edge to record.
    for (int parentId : b.parentIds) {
      if (parentId < 0) {
        continue;
      }
      childrenByParent.computeIfAbsent(parentId, k -> new java.util.LinkedHashSet<>()).add(id);
    }
    // The function-level counts are kept here so that a trace cut down to its path still carries
    // them: the AI summarizer reports them as the "const initialisers" and "trust boundaries"
    // signals, and both describe the function the finding is in.
    if (role == TraceNode.Role.SOURCE) {
      if (b.parentIds.isEmpty()) {
        contextOrphanSourceCount++;
      }
      if (TraceNode.hasTypedConstOperand(operands)) {
        contextConstSourceCount++;
      }
    }
    return id;
  }

  /**
   * The parent ids this builder can honour.
   *
   * <p>A node id names a node in the builder that issued it. A builder hands out ids 0, 1, 2, ...
   * and keeps them for its own lifetime, so an id that is not below the current node count belongs
   * to another trace. That happens whenever a fact crosses a function boundary: the writer of a
   * cross-function field taint records the id of the node it created, and the reader -- a different
   * function, possibly a different thread -- cannot use that id as a parent, because the node it
   * names is not part of the trace being built.
   *
   * <p>Such an id is dropped and the node stands alone: the consumer renders it as a trust boundary
   * of its own. That is the shape the "-1 means no parent" sentinel produces, and it is the honest
   * one -- the trace does not contain the node the id names, so it cannot claim a flow from it.
   *
   * <p>The "-1" sentinel is kept as it is: it means "no parent", and the build step skips it.
   */
  private List<Integer> parentsThisBuilderIssued(List<Integer> parents) {
    if (parents == null || parents.isEmpty()) {
      return List.of();
    }
    List<Integer> kept = new ArrayList<>(parents.size());
    for (Integer p : parents) {
      if (p == null) {
        continue;
      }
      if (p == -1) {
        kept.add(p);
        continue;
      }
      if (p >= 0 && p < nodes.size()) {
        kept.add(p);
        continue;
      }
      droppedForeignParents++;
      droppedForeignParentsTotal.incrementAndGet();
      LOG.debug(
          "Dropped a parent id that names no node in this trace: node {} wanted parent {}",
          new Object[] {Integer.valueOf(nextId - 1), p});
    }
    return kept.isEmpty() ? List.of() : List.copyOf(kept);
  }

  /** How many parent ids this builder had to drop because they named a node it never created. */
  public int droppedForeignParents() {
    return droppedForeignParents;
  }

  /** How many parent ids every builder in this process had to drop. */
  public static int droppedForeignParentsTotal() {
    return droppedForeignParentsTotal.get();
  }

  /**
   * Reset the process-wide counter.
   *
   * <p>The counter is monotonic on purpose: a scan that drops an edge should say so, and the engine
   * reports the difference between the value at the start of a run and the value at the end, so a
   * process that runs several analyses reports each of them on its own.
   */
  public static void resetDroppedForeignParentsTotal() {
    droppedForeignParentsTotal.set(0);
  }

  /**
   * Package-private entry point used by {@link Trace#fromFlowSteps(List)} to construct a
   * v1-imported node. Mirrors {@link #addNode} but is callable from outside the {@code
   * TraceBuilder} class. Not part of the public API -- v2 checkers should use the {@code addSource}
   * / {@code addPropagate} / etc. helpers above, which wire parent / child edges consistently.
   */
  int addNodeForCompat(
      TraceNode.Role role,
      TraceNode.Op op,
      List<OperandRef> operands,
      String note,
      String filePath,
      int line,
      int column,
      String functionSig,
      List<Integer> parents) {
    return addNode(role, op, operands, note, filePath, line, column, functionSig, parents);
  }
}
