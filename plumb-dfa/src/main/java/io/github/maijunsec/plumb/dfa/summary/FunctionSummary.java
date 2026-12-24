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
package io.github.maijunsec.plumb.dfa.summary;

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The summary of a single {@link TacFunction}.
 *
 * <p>A summary is the answer to the question "what effects does this function have on its
 * parameters and on its return value, that the engine has been able to observe?" The {@link
 * io.github.maijunsec.plumb.dfa.engine.DfaEngine} computes a summary for every function it analyses
 * (in reverse post-order; callees first), and stores it in a {@link FunctionSummaryCache}. When a
 * caller-side checker hits a call site, it queries the cache and projects only the operations it
 * cares about (a TaintChecker looks for {@link Operation.TaintPropagate}, a SqlInjection checker
 * looks for {@link Operation.Sink} with {@code familyKey == "sql.sinks"}, and so on).
 *
 * <h2>What's IN the summary</h2>
 *
 * <ul>
 *   <li>{@code paramOps} -- for each parameter index (0-based, after the receiver if any), the set
 *       of {@link Operation}s the function performs on that parameter's value. A parameter with no
 *       entries was either not used or its effects matched no known pattern (the engine is silent
 *       in that case; absence of an entry is NOT a guarantee of "no effect").
 *   <li>{@code returnOps} -- operations on the function's return value. These tell the caller what
 *       to expect when the return is used in a sink or stored in a field.
 *   <li>{@code calleesReached} -- signatures of all called functions (so the engine can reconstruct
 *       the call graph at summary time, without re-traversing the IR).
 *   <li>{@code hasUnmodelledBehavior} -- true if the function has at least one {@link
 *       Operation.HasUnmodelledBehavior}. Stored as a flag for O(1) consumer queries, rather than
 *       forcing the consumer to walk the per-param sets.
 *   <li>{@code stringOps} -- ordered list of {@link StringOp} passthroughs observed inside this
 *       function (e.g. {@code arg.toLowerCase()}, {@code arg.trim()}). The two-pass analyzer uses
 *       this list to re-apply the passthroughs at the call site so a {@code helper(tainted) →
 *       t.toLowerCase() → return t} chain propagates taint to the caller's dest through the
 *       intermediate local.
 *   <li>{@code fieldOps} -- ordered list of {@link FieldOp} writes observed inside this function
 *       (e.g. {@code this.data = d}). Each {@code FieldOp} carries the parameter index of the
 *       source so the {@code FieldTaintTracker} can propagate taint from the matching caller arg to
 *       the field write.
 * </ul>
 *
 * <h2>What's NOT in the summary</h2>
 *
 * <p>Findings that don't depend on the parameters. A direct finding (a {@code "dead code"} in a
 * function body, an uncaught {@code RuntimeException}, a {@code System.exit(0)} at the top of
 * {@code main}) is reported in the analysis phase and never reaches the summary. The summary is
 * only for param-bound effects that matter at the call site.
 *
 * <h2>Immutability</h2>
 *
 * <p>All instances are immutable. Build them via {@link Builder}; merge two summaries via {@link
 * #merge(FunctionSummary)}. Thread-safe to share across threads once constructed.
 */
public final class FunctionSummary {

  private final String signature;
  private final Map<Integer, Set<Operation>> paramOps;
  private final Set<Operation> returnOps;
  private final Set<String> calleesReached;
  private final boolean hasUnmodelledBehavior;
  // True if the function has at least one non-RETURN instruction
  // in its body. It says the body does something; it does not say
  // what. The conservative caller-arg -> dest rule asks a narrower
  // question -- may the result depend on the argument -- and that is
  // {@link #mayReturnArgument}. For example, for
  //   String buildQuery(String u) {
  //     return "SELECT ... " + u + " ...";
  //   }
  // analyzed standalone, the param `u` is not tainted, so no
  // TaintPropagate is recorded. The fold's existing dest-tainting
  // rule (returnOps contains TaintPropagate) misses this case, and
  // the conservative rule is what covers it.
  private final boolean hasBody;
  // True when the result of this function MAY depend on its arguments.
  //
  // This is the question the conservative caller-arg -> dest rule asks, and it
  // is not the same question as "the body has a non-RETURN instruction". A body
  // whose only instruction is `return x;` has no non-RETURN instruction, yet
  // the argument plainly reaches the result. A body whose only instruction is
  // `return "constant";` also has no non-RETURN instruction, and the argument
  // plainly does NOT reach the result.
  //
  // The engine used to answer this question with the body flag, and the copy it
  // stores under an alias key set that flag to true unconditionally -- so a
  // method that returns a constant was announced as a method that might pass its
  // argument through, and the conservative rule fired on it.
  private final boolean mayReturnArgument;
  // True when this summary is the COPY the engine stores under an ALIAS key.
  //
  // The alias key exists to say "this method is here, and this is its summary".
  // That is an EXISTENCE claim. It is what keeps a call site from falling
  // through to the bare key, which holds whichever class wrote it first -- and
  // that class may be a different method entirely.
  //
  // It says nothing about what the method DOES, so the copy carries the method's
  // own answer to that question in {@link #mayReturnArgument}.
  private final boolean claimsBody;
  // String-passthrough ops and
  // field-write ops observed inside this
  // function. Both are Lists (not Sets)
  // because order matters: the cross-function
  // analyzer re-applies the passthroughs in
  // the order they were observed.
  private final List<StringOp> stringOps;
  private final List<FieldOp> fieldOps;
  // The formal parameters whose taint REACHES the return value.
  //
  // The return side needs this because "this function returns tainted data" is not a statement
  // about the function alone -- it is a statement about the function GIVEN which of its
  // parameters were tainted. A helper that returns its parameter is harmless when the caller
  // passes a clean value and a finding when the caller passes a tainted one, and the summary
  // cannot express that difference without recording WHICH parameter the return taint came
  // through.
  //
  // The set is empty when the return taint did not come from a parameter (the function reads
  // a global, for instance), which is the "fires at every call site" case: nothing can narrow
  // it, so the projection must keep it.
  private final Set<Integer> returnTaintCauses;
  // The operations on each RESULT, for a function that produces more than one.
  //
  // `returnOps` is about THE return value -- the one the caller reads as the call's
  // destination. A call that produces several values (Go's `v, err := f()`) has one
  // destination and several results, and the ones past the first had nowhere to live:
  // the summary could say "this function returns tainted data" but not "this function
  // returns tainted data AS ITS SECOND RESULT". So a caller could not tell a tainted
  // error from a clean one.
  //
  // The key is the result index: 0 is the first result (the one `dest` holds), 1 is the
  // second, and so on. Index 0 is NOT kept here -- the first result's operations are in
  // `returnOps`, and keeping a second copy of them would let the two drift apart.
  private final Map<Integer, Set<Operation>> resultOps;
  // The formal parameters whose taint REACHES each result, for the results past the
  // first. Same question as {@link #returnTaintCauses}, asked per result: the taint in
  // a function's second result may flow through a different formal than the taint in
  // its first.
  private final Map<Integer, Set<Integer>> resultTaintCauses;
  // The taint this function WRITES INTO each formal parameter, and the formals that
  // taint flows through.
  //
  // A by-reference argument (C#'s `out` / `ref`) is written by the callee and read by
  // the caller, so the value that crosses the call boundary travels through the FORMAL,
  // not through a result. Nothing else in this summary can say that: `paramOps` says
  // what the function does with a parameter's value, `resultOps` says what comes back
  // through a result, and neither of them says "this function LEAVES this taint in this
  // parameter".
  //
  // So a caller that passed an `out` variable had no way to learn that the callee
  // wrote tainted data into it: the variable stayed a variable nothing writes, which is
  // indistinguishable from a clean one, and a sink that consumed it was never reported.
  //
  // The key is the formal parameter's index, in the same index space as `paramOps`.
  private final Map<Integer, Set<Operation>> paramWriteOps;
  // The formal parameters whose taint is written into each formal parameter. Same
  // question as {@link #returnTaintCauses}, asked per parameter: the taint written
  // into an `out` parameter may flow through a different formal than the taint in the
  // return value, and a caller cannot narrow the two separately unless the summary says
  // which is which.
  private final Map<Integer, Set<Integer>> paramWriteCauses;
  // How many interprocedural hops the taint this summary hands to its caller has ALREADY
  // crossed by the time it lands in the caller's hands.
  //
  // A summary that says "my return value may be tainted" is only useful to a caller if the
  // caller can say HOW FAR the taint is from the sink it is looking at. When the callee read
  // the source itself, the taint has crossed one edge to reach the caller. When the callee got
  // the taint from its own callee, it has crossed two. The number is the depth of the
  // SHALLOWEST proof, because a summary is a MAY-fact: the caller may use the shallowest proof
  // it was given.
  //
  // A taint that is a FORMAL's taint -- the caller's own value coming back through a parameter
  // -- has crossed NO edge, because it never left the caller's frame. It is recorded as 0, and
  // the caller may use it at any depth.
  //
  // Null means the summary hands out NO taint of its own (no return taint of its own, no result
  // taint of its own, no taint of its own written into a formal). Folding such a summary
  // costs the caller nothing, so the accessor reports 0 for it.
  private final Integer foldDepth;

  private FunctionSummary(
      String signature,
      Map<Integer, Set<Operation>> paramOps,
      Set<Operation> returnOps,
      Set<String> calleesReached,
      boolean hasUnmodelledBehavior,
      boolean hasBody,
      List<StringOp> stringOps,
      List<FieldOp> fieldOps) {
    this(
        signature,
        paramOps,
        returnOps,
        calleesReached,
        hasUnmodelledBehavior,
        hasBody,
        false,
        false,
        stringOps,
        fieldOps,
        Set.of(),
        Map.of(),
        Map.of(),
        Map.of(),
        Map.of(),
        null);
  }

  private FunctionSummary(
      String signature,
      Map<Integer, Set<Operation>> paramOps,
      Set<Operation> returnOps,
      Set<String> calleesReached,
      boolean hasUnmodelledBehavior,
      boolean hasBody,
      boolean mayReturnArgument,
      boolean claimsBody,
      List<StringOp> stringOps,
      List<FieldOp> fieldOps,
      Set<Integer> returnTaintCauses,
      Map<Integer, Set<Operation>> resultOps,
      Map<Integer, Set<Integer>> resultTaintCauses,
      Map<Integer, Set<Operation>> paramWriteOps,
      Map<Integer, Set<Integer>> paramWriteCauses,
      Integer foldDepth) {
    this.signature = signature;
    // Defensive: wrap in unmodifiable views so
    // the builder can hand out the underlying
    // sets during construction without
    // worrying about post-construction
    // mutation.
    Map<Integer, Set<Operation>> unmodParams = new HashMap<>();
    for (Map.Entry<Integer, Set<Operation>> e : paramOps.entrySet()) {
      unmodParams.put(e.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(e.getValue())));
    }
    this.paramOps = Collections.unmodifiableMap(unmodParams);
    this.returnOps = Collections.unmodifiableSet(new LinkedHashSet<>(returnOps));
    this.calleesReached = Collections.unmodifiableSet(new LinkedHashSet<>(calleesReached));
    this.hasUnmodelledBehavior = hasUnmodelledBehavior;
    this.hasBody = hasBody;
    this.mayReturnArgument = mayReturnArgument;
    this.claimsBody = claimsBody;
    // Defensive copies of the new
    // lists. Both are ordered (consumers
    // walk them in order) so ArrayList is
    // the right underlying type. The
    // builder already produces ArrayList
    // instances; we copy to break aliasing.
    this.stringOps = Collections.unmodifiableList(new ArrayList<>(stringOps));
    this.fieldOps = Collections.unmodifiableList(new ArrayList<>(fieldOps));
    this.returnTaintCauses =
        returnTaintCauses == null || returnTaintCauses.isEmpty()
            ? Set.of()
            : Collections.unmodifiableSet(new LinkedHashSet<>(returnTaintCauses));
    Map<Integer, Set<Operation>> unmodResults = new HashMap<>();
    if (resultOps != null) {
      for (Map.Entry<Integer, Set<Operation>> e : resultOps.entrySet()) {
        unmodResults.put(
            e.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(e.getValue())));
      }
    }
    this.resultOps = Collections.unmodifiableMap(unmodResults);
    Map<Integer, Set<Integer>> unmodResultCauses = new HashMap<>();
    if (resultTaintCauses != null) {
      for (Map.Entry<Integer, Set<Integer>> e : resultTaintCauses.entrySet()) {
        unmodResultCauses.put(
            e.getKey(),
            e.getValue() == null || e.getValue().isEmpty()
                ? Set.of()
                : Collections.unmodifiableSet(new LinkedHashSet<>(e.getValue())));
      }
    }
    this.resultTaintCauses = Collections.unmodifiableMap(unmodResultCauses);
    Map<Integer, Set<Operation>> unmodWriteOps = new HashMap<>();
    if (paramWriteOps != null) {
      for (Map.Entry<Integer, Set<Operation>> e : paramWriteOps.entrySet()) {
        unmodWriteOps.put(
            e.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(e.getValue())));
      }
    }
    this.paramWriteOps = Collections.unmodifiableMap(unmodWriteOps);
    Map<Integer, Set<Integer>> unmodWriteCauses = new HashMap<>();
    if (paramWriteCauses != null) {
      for (Map.Entry<Integer, Set<Integer>> e : paramWriteCauses.entrySet()) {
        unmodWriteCauses.put(
            e.getKey(),
            e.getValue() == null || e.getValue().isEmpty()
                ? Set.of()
                : Collections.unmodifiableSet(new LinkedHashSet<>(e.getValue())));
      }
    }
    this.paramWriteCauses = Collections.unmodifiableMap(unmodWriteCauses);
    this.foldDepth = foldDepth;
  }

  /**
   * The empty / trivial summary. Returned when a function has no observable effects, either because
   * the function is a no-op (empty body) or because the engine chose not to record any. The cache
   * always returns this same instance for "no summary available"; a consumer never has to deal with
   * a null summary.
   */
  public static FunctionSummary empty() {
    return EMPTY;
  }

  private static final FunctionSummary EMPTY =
      new FunctionSummary("", Map.of(), Set.of(), Set.of(), false, false, List.of(), List.of());

  /**
   * Builder for {@code FunctionSummary}. Used by checkers during their {@code summarizeFunction}
   * callback. All builder methods are null-safe: passing a null arg index silently no-ops, since
   * "no observation" is a valid contribution to the summary.
   */
  public static final class Builder {
    private final String signature;
    private final Map<Integer, Set<Operation>> paramOps = new HashMap<>();
    private final Set<Operation> returnOps = new LinkedHashSet<>();
    private final Set<String> calleesReached = new LinkedHashSet<>();
    private boolean hasUnmodelledBehavior;
    private boolean hasBody;
    private boolean mayReturnArgument;
    private boolean claimsBody;
    // Per-summary accumulators for string-passthrough ops and
    // field-write ops. Lists (not Sets) because order matters
    // for the two-pass re-application.
    private final List<StringOp> stringOps = new ArrayList<>();
    private final List<FieldOp> fieldOps = new ArrayList<>();
    // The formal parameters whose taint reaches the return value. See the
    // field's comment on the summary for why this cannot be inferred
    // from the returnOps alone.
    private final Set<Integer> returnTaintCauses = new LinkedHashSet<>();
    // The operations on the results past the first, and the formals their taint flows
    // through. See the summary's fields for why the first result's operations live in
    // `returnOps` instead of here.
    private final Map<Integer, Set<Operation>> resultOps = new HashMap<>();
    private final Map<Integer, Set<Integer>> resultTaintCauses = new HashMap<>();
    // The taint written INTO each formal parameter, and the formals it flows through.
    private final Map<Integer, Set<Operation>> paramWriteOps = new HashMap<>();
    private final Map<Integer, Set<Integer>> paramWriteCauses = new HashMap<>();
    // The depth of the shallowest proof of the taint this summary hands to its caller. Null
    // until a checker records one, which means "this summary hands out no taint".
    private Integer foldDepth;

    public Builder(String signature) {
      this.signature = Objects.requireNonNull(signature, "signature");
    }

    /**
     * Record an operation on the given parameter. The {@code paramIndex} is 0-based and refers to
     * the parameter list in {@code TacFunction.params()} (not including {@code this} / the
     * receiver; a static method is straightforward, an instance method has its receiver at position
     * -1 in the engine's view but the user-visible params start at 0).
     */
    public Builder recordParamOp(int paramIndex, Operation op) {
      if (op == null) return this;
      paramOps.computeIfAbsent(paramIndex, k -> new LinkedHashSet<>()).add(op);
      if (op instanceof Operation.HasUnmodelledBehavior) {
        hasUnmodelledBehavior = true;
      }
      return this;
    }

    /** Record an operation on the return value. */
    public Builder recordReturnOp(Operation op) {
      if (op == null) return this;
      returnOps.add(op);
      if (op instanceof Operation.HasUnmodelledBehavior) {
        hasUnmodelledBehavior = true;
      }
      return this;
    }

    /**
     * Record an operation on the result at the given index.
     *
     * <p>Index 0 is the FIRST result -- the one the caller reads as the call's destination -- and
     * its operations belong in {@link #recordReturnOp}. This method is for the results PAST the
     * first: a Go call's error result, the "ok" of a comma-ok assignment.
     *
     * @param resultIndex the zero-based index of the result
     * @param op the operation observed on that result
     * @return this builder
     */
    public Builder recordResultOp(int resultIndex, Operation op) {
      if (op == null || resultIndex <= 0) return this;
      resultOps.computeIfAbsent(resultIndex, k -> new LinkedHashSet<>()).add(op);
      if (op instanceof Operation.HasUnmodelledBehavior) {
        hasUnmodelledBehavior = true;
      }
      return this;
    }

    /**
     * Record that the taint in the result at the given index flows through the given formal
     * parameter.
     *
     * <p>Same question as {@link #recordReturnTaintCause}, asked about a result past the first: the
     * taint in a function's second result may flow through a different formal than the taint in its
     * first, and a caller cannot narrow the two separately unless the summary says which is which.
     *
     * @param resultIndex the zero-based index of the result
     * @param paramIndex the formal parameter the taint flows through
     * @return this builder
     */
    public Builder recordResultTaintCause(int resultIndex, int paramIndex) {
      if (resultIndex <= 0 || paramIndex < 0) return this;
      resultTaintCauses.computeIfAbsent(resultIndex, k -> new LinkedHashSet<>()).add(paramIndex);
      // The taint in that result flows through this formal, so the result depends on an
      // argument.
      this.mayReturnArgument = true;
      return this;
    }

    /**
     * Record that this function called into {@code calleeSig}. Used for call-graph cross-reference
     * and for consumer checkers that need to know which callees were reached.
     */
    public Builder recordCallee(String calleeSig) {
      if (calleeSig != null && !calleeSig.isEmpty()) {
        calleesReached.add(calleeSig);
      }
      return this;
    }

    /**
     * Explicit flag for unmodelled behaviour (e.g. when the engine decides to short- circuit before
     * populating the per-param sets).
     */
    public Builder markUnmodelled() {
      this.hasUnmodelledBehavior = true;
      return this;
    }

    /**
     * Mark the function as having a non-trivial body.
     *
     * <p>This says the body has at least one instruction that is not a return. It is what the
     * engine stores the summary under, and what the lookup reads to decide that a summary is worth
     * keeping.
     *
     * <p><b>It does not say the result may depend on an argument.</b> That is a separate fact, and
     * a body can be non-trivial and still return something that cannot carry the caller's argument
     * ({@code String y = "k"; return y;}). The conservative caller-arg to dest rule asks THAT
     * question, and {@link #markMayReturnArgument()} records its answer.
     */
    public Builder markHasBody() {
      this.hasBody = true;
      return this;
    }

    /**
     * Record that the result of this function may depend on its arguments.
     *
     * <p>This is the fact the conservative caller-arg -> dest rule gates on, and it is a different
     * question from {@link #markHasBody()}: a body whose only instruction is {@code return
     * "constant";} does not pass an argument through, and neither does a body that returns a
     * constant it computed.
     *
     * <p>See {@link ReturnDependency} for how the answer is reached.
     *
     * @return this builder
     */
    public Builder markMayReturnArgument() {
      this.mayReturnArgument = true;
      return this;
    }

    /**
     * Record that this summary is the copy stored under an ALIAS key.
     *
     * <p>See {@link FunctionSummary#claimsBody()} for why the existence of the method is a separate
     * claim from what the method does.
     *
     * @return this builder
     */
    public Builder markClaimsBody() {
      this.claimsBody = true;
      return this;
    }

    /**
     * Record a string-passthrough operation observed inside this function. The {@code op} is
     * appended to the ordered list; duplicate method names are NOT deduplicated (the two-pass
     * analyzer walks the list in order and may need to distinguish {@code arg.toLowerCase().trim()}
     * from {@code arg.trim().toLowerCase()}). A {@code null} op is silently ignored.
     */
    public Builder recordStringOp(StringOp op) {
      if (op != null) {
        stringOps.add(op);
      }
      return this;
    }

    /**
     * Record a field-write operation observed inside this function. The {@code op} is appended to
     * the ordered list. Multiple writes to the same field are NOT deduplicated (different writes
     * may have different sources, and the FieldTaintTracker needs the full list to reconstruct the
     * final state). A {@code null} op is silently ignored.
     */
    public Builder recordFieldOp(FieldOp op) {
      if (op != null) {
        fieldOps.add(op);
      }
      return this;
    }

    /**
     * Record that the return value's taint flows through the given formal parameter.
     *
     * <p>See {@link FunctionSummary#returnTaintCauses()} for why this is needed.
     *
     * @param paramIndex the formal parameter the return taint flows through
     * @return this builder
     */
    public Builder recordReturnTaintCause(int paramIndex) {
      if (paramIndex >= 0) {
        returnTaintCauses.add(paramIndex);
        // The return taint flows through this formal, so the result
        // depends on an argument.
        this.mayReturnArgument = true;
      }
      return this;
    }

    /**
     * Record the taint this function writes INTO the formal parameter at the given index.
     *
     * <p>The write is a fact about the PARAMETER, not about a result: a by-reference argument (C#'s
     * {@code out} / {@code ref}) is written by the callee and read by the caller, so the value that
     * crosses the call boundary travels through the formal.
     *
     * @param paramIndex the formal parameter the taint is written into
     * @param op the operation describing the write
     * @return this builder
     */
    public Builder recordParamWriteOp(int paramIndex, Operation op) {
      if (op == null || paramIndex < 0) return this;
      paramWriteOps.computeIfAbsent(paramIndex, k -> new LinkedHashSet<>()).add(op);
      return this;
    }

    /**
     * Record that the taint written into the formal parameter at {@code targetIndex} flows through
     * the formal parameter at {@code causeIndex}.
     *
     * <p>Same question as {@link #recordReturnTaintCause}, asked about a parameter: the taint
     * written into an {@code out} parameter may flow through a different formal than the taint in
     * the return value, and a caller cannot narrow the two separately unless the summary says which
     * is which.
     *
     * @param targetIndex the formal parameter the taint is written into
     * @param causeIndex the formal parameter the written taint flows through
     * @return this builder
     */
    public Builder recordParamWriteCause(int targetIndex, int causeIndex) {
      if (targetIndex < 0 || causeIndex < 0) return this;
      paramWriteCauses.computeIfAbsent(targetIndex, k -> new LinkedHashSet<>()).add(causeIndex);
      return this;
    }

    /**
     * Record how many interprocedural hops the shallowest proof of the taint this summary hands to
     * its caller costs.
     *
     * <p>The depth is counted from THIS function's frame: 0 means the taint was established inside
     * this function, 1 means it came from a direct callee, and so on. A caller that folds this
     * summary pays one more hop than this number.
     *
     * <p>The shallowest proof wins, because the summary is a may-fact: a caller may use the proof
     * that reached the origin by the shortest route. Recording a deeper number afterwards therefore
     * does not raise the summary's depth.
     *
     * @param depth the number of hops the proof costs
     * @return this builder
     */
    public Builder recordFoldDepth(int depth) {
      if (depth < 0) {
        return this;
      }
      if (foldDepth == null || depth < foldDepth) {
        foldDepth = depth;
      }
      return this;
    }

    public FunctionSummary build() {
      return new FunctionSummary(
          signature,
          paramOps,
          returnOps,
          calleesReached,
          hasUnmodelledBehavior,
          hasBody,
          mayReturnArgument,
          claimsBody,
          stringOps,
          fieldOps,
          returnTaintCauses,
          resultOps,
          resultTaintCauses,
          paramWriteOps,
          paramWriteCauses,
          foldDepth);
    }
  }

  public String signature() {
    return signature;
  }

  /**
   * How many interprocedural hops the taint this summary hands to its caller has already crossed by
   * the time it reaches the caller.
   *
   * <p>A caller that folds this summary pays this many hops, so the engine's configured context
   * depth bounds it: a callee whose taint is already further away than the budget reaches is not
   * folded at all.
   *
   * <p>Zero means the summary hands out the CALLER's own taint (it came back through a formal) or
   * no taint of its own, so folding it costs nothing.
   *
   * @return the fold depth of this summary
   */
  public int foldDepth() {
    return foldDepth == null ? 0 : foldDepth.intValue();
  }

  /**
   * Whether this summary records a fold depth at all.
   *
   * <p>The distinction matters when two summaries are merged: a summary that hands out no taint of
   * its own contributes no depth, while a summary that hands out the caller's own taint contributes
   * zero. Merging them must keep the zero.
   *
   * @return true when a fold depth was recorded
   */
  public boolean hasFoldDepth() {
    return foldDepth != null;
  }

  public Map<Integer, Set<Operation>> paramOps() {
    return paramOps;
  }

  public Set<Operation> returnOps() {
    return returnOps;
  }

  /**
   * The operations on the result at the given index.
   *
   * <p>Index 0 is the FIRST result, and its operations are {@link #returnOps()}. The results past
   * the first are the ones a call that produces several values binds to several variables -- Go's
   * error result, the "ok" of a comma-ok assignment.
   *
   * @param resultIndex the zero-based index of the result
   * @return the operations on that result, or an empty set when there are none
   */
  public Set<Operation> resultOpsAt(int resultIndex) {
    if (resultIndex <= 0) {
      return returnOps;
    }
    Set<Operation> ops = resultOps.get(resultIndex);
    return ops == null ? Set.of() : ops;
  }

  /**
   * The operations describing the taint this function writes INTO the formal parameter at the given
   * index.
   *
   * <p>A by-reference argument (C#'s {@code out} / {@code ref}) is written by the callee and read
   * by the caller, so the value that crosses the call boundary travels through the formal rather
   * than through a result. This is the only place in the summary that says so.
   *
   * @param paramIndex the zero-based index of the formal parameter
   * @return the operations describing the write, or an empty set when there are none
   */
  public Set<Operation> paramWriteOpsAt(int paramIndex) {
    Set<Operation> ops = paramWriteOps.get(paramIndex);
    return ops == null ? Set.of() : ops;
  }

  /**
   * The formal parameters whose taint is written INTO the formal parameter at the given index.
   *
   * <p>An EMPTY set means the written taint did not come from a parameter -- the function read a
   * global, or a source of its own. That is the "fires at every call site" case, and the projection
   * must keep it: there is nothing to narrow it by.
   *
   * @param paramIndex the zero-based index of the formal parameter
   * @return the formal parameter indices the written taint flows through
   */
  public Set<Integer> paramWriteCausesAt(int paramIndex) {
    Set<Integer> causes = paramWriteCauses.get(paramIndex);
    return causes == null ? Set.of() : causes;
  }

  /**
   * The formal parameters whose taint reaches the result at the given index.
   *
   * <p>Empty means the taint did not come from a parameter, so there is nothing to narrow it by and
   * it fires at every call site.
   *
   * @param resultIndex the zero-based index of the result
   * @return the formal parameter indices, or an empty set when there are none
   */
  public Set<Integer> resultTaintCausesAt(int resultIndex) {
    if (resultIndex <= 0) {
      return returnTaintCauses;
    }
    Set<Integer> causes = resultTaintCauses.get(resultIndex);
    return causes == null ? Set.of() : causes;
  }

  public Set<String> calleesReached() {
    return calleesReached;
  }

  public boolean hasUnmodelledBehavior() {
    return hasUnmodelledBehavior;
  }

  /**
   * The ordered list of string-passthrough operations observed inside this function. The list
   * preserves the order in which the operations were recorded (the two-pass analyzer walks it in
   * order to re-apply the passthroughs at the caller). Empty when no passthroughs were observed.
   * Returns an unmodifiable view.
   */
  public List<StringOp> stringOps() {
    return stringOps;
  }

  /**
   * The ordered list of field-write operations observed inside this function. The list preserves
   * the order in which the operations were recorded. Empty when no field writes were observed.
   * Returns an unmodifiable view.
   */
  public List<FieldOp> fieldOps() {
    return fieldOps;
  }

  /**
   * True if this function has at least one non-RETURN instruction in its body.
   *
   * <p>It says the body does something, not what it does. The conservative caller-arg → dest rule
   * asks the narrower question -- may the result depend on the argument -- and that is {@link
   * #mayReturnArgument()}. See {@code TaintedCheckerBase.propagateTaintFromCalleeSummary} for the
   * rule logic.
   */
  public boolean hasBody() {
    return hasBody;
  }

  /**
   * True if the result of this function MAY depend on its arguments.
   *
   * <p>This is the question the conservative caller-arg -> dest rule asks: if the caller passes a
   * tainted argument to such a function, the argument may reach the result. See {@code
   * TaintedCheckerBase.propagateTaintFromCalleeSummary} for the rule.
   *
   * <p>It is not the same question as {@link #hasBody()}. A body whose only instruction is {@code
   * return "constant";} has no body to speak of and passes no argument through; a body whose only
   * instruction is {@code return x;} has no body to speak of either, and passes the argument
   * straight through.
   */
  public boolean mayReturnArgument() {
    return mayReturnArgument;
  }

  /**
   * True if this summary is the copy the engine stores under an ALIAS key.
   *
   * <p>The alias key says "this method is here". A summary that carries no facts is still the right
   * answer to that question, so the lookup accepts it -- and accepts it in preference to the bare
   * key, which holds whichever class happened to write it first.
   */
  public boolean claimsBody() {
    return claimsBody;
  }

  /**
   * True if this summary has no recorded operations, no reached callees, and no unmodelled flag.
   * Such a function does literally nothing the engine can see (typically an empty body, or a
   * function whose every operation was a primitive arithmetic that the engine has no catalogue
   * for).
   */
  public boolean isTrivial() {
    return paramOps.isEmpty()
        && returnOps.isEmpty()
        && stringOps.isEmpty()
        && fieldOps.isEmpty()
        && !hasUnmodelledBehavior
        // The taint written into a formal parameter is a fact too. A function whose only recorded
        // effect is "this writes tainted data into its second parameter" carries something, and
        // calling it trivial would make the lookup prefer another function's summary over it.
        && paramWriteOps.isEmpty()
        && paramWriteCauses.isEmpty();
  }

  /**
   * Whether this summary carries no fact at all.
   *
   * <p>{@link #isTrivial()} asks about the operation lists. This asks about the summary as a whole:
   * a summary that knows it has a body, that its result may depend on an argument, or that it is
   * the copy under an alias key carries a fact even when it records no operation, and {@link
   * #merge(FunctionSummary)} must not drop it.
   *
   * @return true when there is nothing here worth keeping
   */
  private boolean carriesNoFact() {
    return isTrivial()
        && !hasBody
        && !mayReturnArgument
        && !claimsBody
        // The taint written into a formal parameter is a fact too. A summary whose only
        // fact is "this function writes tainted data into its second parameter" would
        // otherwise be dropped by merge(), and the write would be lost.
        && paramWriteOps.isEmpty()
        && paramWriteCauses.isEmpty();
  }

  /**
   * Get the operations recorded against a specific parameter index. Returns an empty set (not null)
   * for out-of-range indices and for parameters with no observations; this lets consumers write
   * {@code summary.paramOpsAt(i).contains(...)} without a null check.
   */
  public Set<Operation> paramOpsAt(int paramIndex) {
    Set<Operation> ops = paramOps.get(paramIndex);
    return ops == null ? Set.of() : ops;
  }

  /**
   * The formal parameters whose taint reaches the return value.
   *
   * <p><b>Why this is separate from {@link #returnOps()}.</b> A {@link Operation.TaintPropagate} on
   * the return side says "this function returns tainted data". That statement is true only RELATIVE
   * to the parameters: the function returns whatever it was given. So the summary has to say WHICH
   * parameter the return taint flows through, or a caller cannot tell whether the fact applies to
   * its call.
   *
   * <p>An EMPTY set means the return taint did not come from a parameter -- the function read a
   * global, say. That is the "fires at every call site" case, and the projection must keep it:
   * there is nothing to narrow it by.
   *
   * @return the formal parameter indices the return taint flows through
   */
  public Set<Integer> returnTaintCauses() {
    return returnTaintCauses;
  }

  /**
   * Project the summary to the operations a specific consumer cares about. The filter receives each
   * {@link Operation} and returns true if it should be kept. The result is a new immutable summary
   * with the same signature but the filtered operation sets. Use this to scope a SQL checker to
   * {@code Sink} with {@code familyKey == "sql.sinks"}.
   */
  public FunctionSummary project(java.util.function.Predicate<Operation> filter) {
    Builder b = new Builder(signature);
    for (Map.Entry<Integer, Set<Operation>> e : paramOps.entrySet()) {
      for (Operation op : e.getValue()) {
        if (filter.test(op)) b.recordParamOp(e.getKey(), op);
      }
    }
    for (Operation op : returnOps) {
      if (filter.test(op)) b.recordReturnOp(op);
    }
    for (Map.Entry<Integer, Set<Operation>> e : resultOps.entrySet()) {
      for (Operation op : e.getValue()) {
        if (filter.test(op)) b.recordResultOp(e.getKey(), op);
      }
    }
    for (Map.Entry<Integer, Set<Integer>> e : resultTaintCauses.entrySet()) {
      for (Integer cause : e.getValue()) {
        b.recordResultTaintCause(e.getKey(), cause);
      }
    }
    // The taint written into a formal parameter is preserved through project(): the Operation
    // filter says which operations a consumer cares about, not which parameters the written taint
    // flows through. Narrowing that would change the summary's meaning.
    for (Map.Entry<Integer, Set<Operation>> e : paramWriteOps.entrySet()) {
      for (Operation op : e.getValue()) {
        if (filter.test(op)) b.recordParamWriteOp(e.getKey(), op);
      }
    }
    for (Map.Entry<Integer, Set<Integer>> e : paramWriteCauses.entrySet()) {
      for (Integer cause : e.getValue()) {
        b.recordParamWriteCause(e.getKey(), cause);
      }
    }
    if (hasUnmodelledBehavior && filter.test(new Operation.HasUnmodelledBehavior("any"))) {
      b.markUnmodelled();
    }
    // hasBody is preserved through
    // project() as-is. It's a body-level
    // signal, not an Operation-level
    // signal, so the Operation filter
    // doesn't apply. Consumers that want
    // to scope the conservative
    // arg → dest passthrough rule to a
    // subset of callers can filter on
    // hasBody themselves.
    if (hasBody) b.markHasBody();
    if (mayReturnArgument) b.markMayReturnArgument();
    if (claimsBody) b.markClaimsBody();
    // stringOps and fieldOps are
    // preserved through project() as-is.
    // They're not Operation subtypes, so
    // the Operation-based filter doesn't
    // apply. Consumers that want to filter
    // these can walk the lists and drop
    // unwanted entries themselves; a future
    // Predicate<Object> overload may be
    // added if demand materialises.
    for (StringOp sop : stringOps) b.recordStringOp(sop);
    for (FieldOp fop : fieldOps) b.recordFieldOp(fop);
    // The return taint's causes are preserved through project(): the
    // Operation filter says which operations a consumer cares about, not
    // which parameters the return taint flows through. Narrowing that
    // would change the summary's meaning.
    for (Integer cause : returnTaintCauses) b.recordReturnTaintCause(cause);
    copyFoldDepthTo(b);
    return b.build();
  }

  /**
   * Carry this summary's fold depth into a copy.
   *
   * <p>A projection drops operations, and the dropped ones might have been the shallowest proof.
   * The copy therefore keeps the ORIGINAL depth rather than recomputing one: that makes the depth
   * limit weaker than it could be, which keeps evidence the limit would otherwise have removed.
   * Losing a finding is worse than following one hop too far.
   */
  private void copyFoldDepthTo(Builder b) {
    if (foldDepth == null) {
      return;
    }
    b.recordFoldDepth(foldDepth.intValue());
  }

  /**
   * A copy of this summary under another signature, with the body flag set.
   *
   * <p>The engine stores one summary under SEVERAL keys -- the function's own signature, the key
   * that names the declaring class, the canonical key -- and every one of them has to carry the
   * SAME facts. A summary that was rebuilt field by field and left a field out is not a copy: the
   * lookup that finds it answers a different question than the lookup that finds the original.
   *
   * <p>The field that matters most is {@link #returnTaintCauses()}: it says which formal parameter
   * the return taint flows through, and {@link #projectThrough(CallSiteBinding)} uses it to decide
   * whether the return taint is reachable at a call site. A copy without it keeps the return taint
   * at EVERY call site, including the ones that pass nothing tainted -- and that is a false
   * positive, not a missed one.
   *
   * <p>The copy does not claim a body. The alias key exists to say "this method IS HERE", which is
   * an existence claim, and it is carried by {@link #claimsBody()}. What the method DOES with its
   * arguments is a separate fact, and the copy keeps the method's own answer to it in {@link
   * #mayReturnArgument()}.
   *
   * @param signature the signature to store the copy under
   * @return the copy
   */
  public FunctionSummary aliasedAs(String signature) {
    Builder b = new Builder(signature);
    for (Map.Entry<Integer, Set<Operation>> entry : paramOps.entrySet()) {
      for (Operation op : entry.getValue()) {
        b.recordParamOp(entry.getKey().intValue(), op);
      }
    }
    for (Operation op : returnOps) {
      b.recordReturnOp(op);
    }
    for (Map.Entry<Integer, Set<Operation>> entry : resultOps.entrySet()) {
      for (Operation op : entry.getValue()) {
        b.recordResultOp(entry.getKey().intValue(), op);
      }
    }
    for (String callee : calleesReached) {
      b.recordCallee(callee);
    }
    if (hasUnmodelledBehavior) {
      b.markUnmodelled();
    }
    // The copy says "this method is here". It does NOT say "this method has a
    // body": whether the method does anything with its arguments is the method's
    // own fact, and the copy carries it in mayReturnArgument. Setting the body
    // flag here instead used to announce a method that returns a constant as a
    // method that might pass an argument through, and the conservative rule
    // fired on it.
    b.markClaimsBody();
    if (mayReturnArgument) b.markMayReturnArgument();
    for (StringOp sop : stringOps) {
      b.recordStringOp(sop);
    }
    for (FieldOp fop : fieldOps) {
      b.recordFieldOp(fop);
    }
    for (Integer cause : returnTaintCauses) {
      b.recordReturnTaintCause(cause.intValue());
    }
    for (Map.Entry<Integer, Set<Integer>> entry : resultTaintCauses.entrySet()) {
      for (Integer cause : entry.getValue()) {
        b.recordResultTaintCause(entry.getKey().intValue(), cause.intValue());
      }
    }
    // The taint written into a formal parameter is a fact of the same kind as the return
    // taint's causes, and the copy has to carry it for the same reason: a copy without it keeps
    // the write at EVERY call site, including the ones that pass nothing tainted.
    for (Map.Entry<Integer, Set<Operation>> entry : paramWriteOps.entrySet()) {
      for (Operation op : entry.getValue()) {
        b.recordParamWriteOp(entry.getKey().intValue(), op);
      }
    }
    for (Map.Entry<Integer, Set<Integer>> entry : paramWriteCauses.entrySet()) {
      for (Integer cause : entry.getValue()) {
        b.recordParamWriteCause(entry.getKey().intValue(), cause.intValue());
      }
    }
    copyFoldDepthTo(b);
    return b.build();
  }

  /**
   * Project the summary through ONE call site's binding: keep only the operations on the formal
   * parameters that the call site actually feeds with taint.
   *
   * <p><b>What this is.</b> The summary says "this function propagates a parameter's taint to its
   * return value". That is a fact about the function. Whether the fact FIRES depends on the call
   * site: if the caller passes a tainted argument into formal 0, the fact fires; if the caller
   * passes a tainted argument into formal 1 and a clean one into formal 0, the formal-0 fact does
   * not fire at THIS call site.
   *
   * <p>With one shared summary, both call sites see the union, and the clean call inherits the
   * tainted one's taint. Projecting through the binding separates them.
   *
   * <p><b>Why the result is a SUBSET.</b> The projection drops operations; it never adds any. So a
   * context-sensitive lookup can find strictly LESS than the context-free one -- which is why the
   * lookup falls back to the context-free summary when no projection exists, and why the
   * context-free summary remains the sound answer.
   *
   * <p><b>Why {@code hasBody} survives.</b> The body flag drives the conservative "the callee has a
   * body, so a tainted argument may reach the return value" rule. That rule is about the ARGUMENT,
   * not about a formal parameter, so the binding does not narrow it. Dropping it would turn the
   * getter/setter shape into a silent miss.
   *
   * <p><b>Why the return operations follow the binding.</b> "This function returns tainted data" is
   * not a fact about the function alone -- it is a fact about the function GIVEN which of its
   * parameters were tainted. The summary records that in {@link #returnTaintCauses()}: the formal
   * parameters the return taint flows through. The return taint therefore survives the projection
   * only when one of those formals is tainted at THIS call site.
   *
   * <p>When {@link #returnTaintCauses()} is EMPTY, the return taint did not come from a parameter
   * (the function read a global, say), so there is nothing to narrow it by and it is kept. That is
   * the "fires at every call site" case.
   *
   * @param binding the call site's binding
   * @return the projected summary
   */
  public FunctionSummary projectThrough(CallSiteBinding binding) {
    if (binding == null) {
      // No binding means no call site to project through. Returning the
      // summary unchanged is the context-free answer, which is the sound
      // one: it is the union over all call sites.
      return this;
    }
    Set<Integer> liveFormals = binding.taintedFormals();
    Builder b = new Builder(signature);
    for (Map.Entry<Integer, Set<Operation>> e : paramOps.entrySet()) {
      if (!liveFormals.contains(e.getKey())) {
        // This formal parameter is not fed with taint at this call site, so
        // nothing can reach the operations recorded against it.
        continue;
      }
      for (Operation op : e.getValue()) {
        b.recordParamOp(e.getKey(), op);
      }
    }
    // The return taint survives only if one of the formals it flows through is
    // tainted here. An empty cause set means the return taint did not come
    // from a parameter, so it fires at every call site and is kept.
    boolean returnTaintSurvives =
        returnTaintCauses.isEmpty()
            || !java.util.Collections.disjoint(returnTaintCauses, liveFormals);
    if (returnTaintSurvives) {
      for (Operation op : returnOps) b.recordReturnOp(op);
      for (Integer cause : returnTaintCauses) b.recordReturnTaintCause(cause);
    }
    // The results PAST the first follow the same rule, each against its own causes: the
    // taint in a function's second result may flow through a different formal than the
    // taint in its first, so the two are narrowed separately.
    for (Map.Entry<Integer, Set<Operation>> e : resultOps.entrySet()) {
      Set<Integer> causes = resultTaintCauses.getOrDefault(e.getKey(), Set.of());
      boolean survives = causes.isEmpty() || !java.util.Collections.disjoint(causes, liveFormals);
      if (!survives) {
        continue;
      }
      for (Operation op : e.getValue()) b.recordResultOp(e.getKey(), op);
      for (Integer cause : causes) b.recordResultTaintCause(e.getKey(), cause);
    }
    // The taint written INTO a formal parameter follows the same rule, each against its own
    // causes: the taint written into an `out` parameter may flow through a different formal than
    // the taint in the return value, so the two are narrowed separately.
    //
    // The targets are the union of the two maps' keys: a write whose taint came from a
    // parameter is recorded as a CAUSE only, and a write whose taint came from the callee's own
    // source is recorded as an OP only. Iterating one map would drop half of them.
    Set<Integer> writeTargets = new java.util.LinkedHashSet<>(paramWriteOps.keySet());
    writeTargets.addAll(paramWriteCauses.keySet());
    for (Integer target : writeTargets) {
      Set<Integer> causes = paramWriteCauses.getOrDefault(target, Set.of());
      boolean survives = causes.isEmpty() || !java.util.Collections.disjoint(causes, liveFormals);
      if (!survives) {
        continue;
      }
      for (Operation op : paramWriteOps.getOrDefault(target, Set.of())) {
        b.recordParamWriteOp(target, op);
      }
      for (Integer cause : causes) b.recordParamWriteCause(target, cause);
    }
    if (hasUnmodelledBehavior) b.markUnmodelled();
    if (hasBody) b.markHasBody();
    if (mayReturnArgument) b.markMayReturnArgument();
    if (claimsBody) b.markClaimsBody();
    for (StringOp sop : stringOps) b.recordStringOp(sop);
    for (FieldOp fop : fieldOps) b.recordFieldOp(fop);
    copyFoldDepthTo(b);
    return b.build();
  }

  /**
   * Combine two summaries of the same function (typically the result of two different paths through
   * the body). Operations are unioned; the {@code hasUnmodelledBehavior} flag is set if either side
   * has it. The {@code signature} of the receiver is kept; the {@code other}'s signature is
   * ignored.
   */
  public FunctionSummary merge(FunctionSummary other) {
    // Trivial-with-body is a meaningful
    // signal (the "callee has a body" gate
    // for the cross-fn fold). If both sides
    // are isTrivial() but the other side has
    // a body (or this side has a body), we
    // still need to propagate the body flag.
    // The earlier short-circuit dropped a
    // trivial-with-body {@code other} against
    // a trivial empty {@code this} (returning
    // {@code this}) which silently erased
    // hasBody from the merged summary —
    // exactly the getter pattern that needs
    // to fire.
    if (other == null) return this;
    // A summary that carries a FACT is never discarded by these short-circuits, however empty its
    // operation lists are. The body flag was one such fact; the "may depend on an argument" fact
    // and the alias copy's existence claim are two more, and dropping them would silently change
    // what the conservative rule does at the call site.
    if (other.carriesNoFact() && this.carriesNoFact()) {
      return this;
    }
    if (this.carriesNoFact()) return other;
    if (other.carriesNoFact()) return this;
    Builder b = new Builder(signature);
    for (Map.Entry<Integer, Set<Operation>> e : paramOps.entrySet()) {
      for (Operation op : e.getValue()) {
        b.recordParamOp(e.getKey(), op);
      }
    }
    for (Map.Entry<Integer, Set<Operation>> e : other.paramOps.entrySet()) {
      for (Operation op : e.getValue()) {
        b.recordParamOp(e.getKey(), op);
      }
    }
    for (Operation op : returnOps) b.recordReturnOp(op);
    for (Operation op : other.returnOps) b.recordReturnOp(op);
    // The results past the first are unioned the same way, per result index.
    for (Map.Entry<Integer, Set<Operation>> e : resultOps.entrySet()) {
      for (Operation op : e.getValue()) {
        b.recordResultOp(e.getKey(), op);
      }
    }
    for (Map.Entry<Integer, Set<Operation>> e : other.resultOps.entrySet()) {
      for (Operation op : e.getValue()) {
        b.recordResultOp(e.getKey(), op);
      }
    }
    for (String c : calleesReached) b.recordCallee(c);
    for (String c : other.calleesReached) b.recordCallee(c);
    // stringOps and fieldOps are unioned
    // in order. The receiver's entries
    // come first (preserving the observed
    // order in the receiver); the other's
    // entries follow. Consumers walk the
    // merged list in order, so this gives
    // a sensible "either-side-observed"
    // sequence.
    for (StringOp sop : stringOps) b.recordStringOp(sop);
    for (StringOp sop : other.stringOps) b.recordStringOp(sop);
    for (FieldOp fop : fieldOps) b.recordFieldOp(fop);
    for (FieldOp fop : other.fieldOps) b.recordFieldOp(fop);
    // The return taint's causes are unioned, like every other fact here.
    for (Integer cause : returnTaintCauses) b.recordReturnTaintCause(cause);
    for (Integer cause : other.returnTaintCauses) b.recordReturnTaintCause(cause);
    for (Map.Entry<Integer, Set<Integer>> e : resultTaintCauses.entrySet()) {
      for (Integer cause : e.getValue()) {
        b.recordResultTaintCause(e.getKey(), cause);
      }
    }
    for (Map.Entry<Integer, Set<Integer>> e : other.resultTaintCauses.entrySet()) {
      for (Integer cause : e.getValue()) {
        b.recordResultTaintCause(e.getKey(), cause);
      }
    }
    // The taint written into a formal parameter is unioned, like every other fact here.
    for (Map.Entry<Integer, Set<Operation>> e : paramWriteOps.entrySet()) {
      for (Operation op : e.getValue()) {
        b.recordParamWriteOp(e.getKey(), op);
      }
    }
    for (Map.Entry<Integer, Set<Operation>> e : other.paramWriteOps.entrySet()) {
      for (Operation op : e.getValue()) {
        b.recordParamWriteOp(e.getKey(), op);
      }
    }
    for (Map.Entry<Integer, Set<Integer>> e : paramWriteCauses.entrySet()) {
      for (Integer cause : e.getValue()) {
        b.recordParamWriteCause(e.getKey(), cause);
      }
    }
    for (Map.Entry<Integer, Set<Integer>> e : other.paramWriteCauses.entrySet()) {
      for (Integer cause : e.getValue()) {
        b.recordParamWriteCause(e.getKey(), cause);
      }
    }
    if (hasUnmodelledBehavior || other.hasUnmodelledBehavior) {
      b.markUnmodelled();
    }
    // hasBody is set if either side
    // observed a non-trivial body. The
    // body-signal is union: if either path
    // saw a body, the merged summary
    // reports a body.
    if (hasBody || other.hasBody) {
      b.markHasBody();
    }
    if (mayReturnArgument || other.mayReturnArgument) {
      b.markMayReturnArgument();
    }
    if (claimsBody || other.claimsBody) {
      b.markClaimsBody();
    }
    // The fold depth is unioned like every other fact: the merged summary hands out the taint of
    // BOTH sides, so the cheapest proof of the merged summary is the cheaper of the two. A side
    // that hands out no taint at all contributes no depth -- it must not make the merged summary
    // look free to fold.
    if (hasFoldDepth() && other.hasFoldDepth()) {
      b.recordFoldDepth(Math.min(foldDepth.intValue(), other.foldDepth.intValue()));
    } else if (hasFoldDepth()) {
      b.recordFoldDepth(foldDepth.intValue());
    } else if (other.hasFoldDepth()) {
      b.recordFoldDepth(other.foldDepth.intValue());
    }
    return b.build();
  }

  @Override
  public String toString() {
    return "FunctionSummary{"
        + signature
        + ", paramOps="
        + paramOps.size()
        + ", returnOps="
        + returnOps.size()
        + ", callees="
        + calleesReached.size()
        + ", stringOps="
        + stringOps.size()
        + ", fieldOps="
        + fieldOps.size()
        + ", unmodelled="
        + hasUnmodelledBehavior
        + '}';
  }
}
