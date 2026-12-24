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
package io.github.maijunsec.plumb.reporter.trace;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A finding's trace is the path that finding took.
 *
 * <p><b>What was broken.</b> The builder that holds the structured trace is shared by every finding
 * of a function, so it accumulates the whole function. The trace it produced carried every node of
 * that accumulation, not the path to the finding's own sink, and the edges were wired into the
 * shared nodes -- so each finding wired them again, and every earlier finding's trace grew a second
 * copy of them.
 *
 * <p><b>What that cost.</b> Measured on one PHP file: a finding's trace held 3,749 nodes of which
 * FOUR were on its own path, the child lists of the nodes listed the same child once per finding of
 * the function, and the structured trace was 93% of the whole report (50 MB of 54 MB).
 *
 * <p><b>What the trace is now.</b> The sinks it ends at and the nodes they were reached through,
 * with its own edges. A node's id is a handle the builder handed out -- it is not the node's
 * position in the trace's list, so a consumer has to look a node up BY ID.
 */
@DisplayName("Trace: a finding's trace is its own path")
class R1115TraceCarriesOnlyItsOwnPathTest {

  /** The id of the sink of the SQL chain (the chain is built first, so it holds the low ids). */
  private static final int SQL_SINK = 2;

  /** The id of the sink of the log chain (the chain is built second). */
  private static final int LOG_SINK = 5;

  /**
   * A builder with two independent chains: one ends at a SQL sink, the other at a log sink.
   *
   * @param builder the builder to add to
   */
  private static void twoChains(TraceBuilder builder) {
    int sourceA =
        builder.addSource(
            TraceNode.Op.MARK_SOURCE,
            List.of(new OperandRef.CallRef("readLine/0")),
            "input readLine",
            "A.java",
            5,
            12,
            "A#bad()");
    int moveA =
        builder.addPropagate(
            TraceNode.Op.MOVE,
            List.of(new OperandRef.Var("data", 0)),
            sourceA,
            "MOVE data",
            "A.java",
            5,
            12,
            "A#bad()");
    builder.addSink(
        TraceNode.Op.SINK_SQL,
        List.of(new OperandRef.CallRef("execute/1")),
        moveA,
        "execute/1 (sql)",
        "A.java",
        6,
        25,
        "A#bad()");

    int sourceB =
        builder.addSource(
            TraceNode.Op.MARK_SOURCE,
            List.of(new OperandRef.CallRef("readLine/0")),
            "input readLine",
            "B.java",
            9,
            12,
            "B#bad()");
    int moveB =
        builder.addPropagate(
            TraceNode.Op.MOVE,
            List.of(new OperandRef.Var("other", 0)),
            sourceB,
            "MOVE other",
            "B.java",
            9,
            12,
            "B#bad()");
    builder.addSink(
        TraceNode.Op.SINK_LOG,
        List.of(new OperandRef.CallRef("info/1")),
        moveB,
        "info/1 (log)",
        "B.java",
        10,
        25,
        "B#bad()");
  }

  @Test
  @DisplayName("the trace holds the path to its sink and not the other findings' paths")
  void theTraceHoldsThePathToItsSinkAndNotTheOtherFindingsPaths() {
    TraceBuilder builder = new TraceBuilder();
    twoChains(builder);

    Trace sqlTrace = builder.build(List.of(SQL_SINK), Trace.CompressionLevel.FULL);

    assertThat(sqlTrace.nodes())
        .as("the chain that reaches the SQL sink, and nothing else")
        .extracting(TraceNode::id)
        .containsExactly(0, 1, 2);
    assertThat(sqlTrace.sinkOrViolationIds()).containsExactly(SQL_SINK);
    assertThat(sqlTrace.rootId()).as("the trace starts at the source of its own path").isEqualTo(0);
  }

  @Test
  @DisplayName("a trace of a later finding does not carry the earlier finding's path")
  void aTraceOfALaterFindingDoesNotCarryTheEarlierFindingsPath() {
    TraceBuilder builder = new TraceBuilder();
    twoChains(builder);

    Trace logTrace = builder.build(List.of(LOG_SINK), Trace.CompressionLevel.FULL);

    assertThat(logTrace.nodes())
        .as("the log chain only; the SQL chain is another finding's path")
        .extracting(TraceNode::id)
        .containsExactly(3, 4, 5);
    assertThat(logTrace.rootId()).as("the root is the source of the log chain").isEqualTo(3);
    assertThat(logTrace.nodes().get(0).role())
        .as("the first node of the list is the source the root names")
        .isEqualTo(TraceNode.Role.SOURCE);
  }

  @Test
  @DisplayName("a second trace does not change the first one")
  void aSecondTraceDoesNotChangeTheFirstOne() {
    TraceBuilder builder = new TraceBuilder();
    twoChains(builder);

    Trace first = builder.build(List.of(SQL_SINK), Trace.CompressionLevel.FULL);
    List<List<Integer>> childrenBefore = childrenOf(first);
    Trace second = builder.build(List.of(LOG_SINK), Trace.CompressionLevel.FULL);

    assertThat(childrenOf(first))
        .as("the first trace's edges are its own; building another trace does not wire them again")
        .isEqualTo(childrenBefore);
    assertThat(childrenOf(second)).as("the second trace is the other chain").hasSize(3);
  }

  @Test
  @DisplayName("a child is listed once, however many findings the function has")
  void aChildIsListedOnceHoweverManyFindingsTheFunctionHas() {
    TraceBuilder builder = new TraceBuilder();
    twoChains(builder);

    builder.build(List.of(SQL_SINK), Trace.CompressionLevel.FULL);
    Trace trace = builder.build(List.of(SQL_SINK, LOG_SINK), Trace.CompressionLevel.FULL);

    for (TraceNode node : trace.nodes()) {
      assertThat(node.childIds())
          .as("node %s lists each child once", node.id())
          .doesNotHaveDuplicates();
    }
  }

  @Test
  @DisplayName("the edges of the trace name nodes of the trace")
  void theEdgesOfTheTraceNameNodesOfTheTrace() {
    TraceBuilder builder = new TraceBuilder();
    twoChains(builder);

    Trace trace = builder.build(List.of(LOG_SINK), Trace.CompressionLevel.FULL);

    List<Integer> ids = trace.nodes().stream().map(TraceNode::id).toList();
    for (TraceNode node : trace.nodes()) {
      assertThat(node.childIds())
          .as("the children of node %s are nodes of this trace", node.id())
          .allMatch(ids::contains);
      for (int parentId : node.parentIds()) {
        if (parentId < 0) {
          continue;
        }
        assertThat(ids)
            .as("the parent %s of node %s is a node of this trace", parentId, node.id())
            .contains(parentId);
      }
    }
  }

  @Test
  @DisplayName("the header-only projection finds the root by id")
  void theHeaderOnlyProjectionFindsTheRootById() {
    TraceBuilder builder = new TraceBuilder();
    twoChains(builder);

    // The root of the log chain is the node with id 3, and the trace
    // holds three nodes -- so the root is NOT at position 3. Reading
    // the id as a position would read past the end of the list.
    Trace trace = builder.build(List.of(LOG_SINK), Trace.CompressionLevel.HEADER_ONLY);

    List<io.github.maijunsec.plumb.reporter.FlowStep> steps = trace.toFlowSteps();
    assertThat(steps).hasSize(2);
    assertThat(steps.get(0).role()).isEqualTo("source");
    assertThat(steps.get(1).role()).isEqualTo("sink");
  }

  /**
   * The child ids of every node, for comparison.
   *
   * @param trace the trace to read
   * @return the child ids, node by node
   */
  private static List<List<Integer>> childrenOf(Trace trace) {
    return trace.nodes().stream().map(TraceNode::childIds).toList();
  }
}
