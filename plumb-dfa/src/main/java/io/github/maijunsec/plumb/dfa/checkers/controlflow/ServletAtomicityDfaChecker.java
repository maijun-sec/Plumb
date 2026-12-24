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
package io.github.maijunsec.plumb.dfa.checkers.controlflow;

import io.github.maijunsec.plumb.dfa.config.CheckerConfig;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.trace.OperandRef;
import io.github.maijunsec.plumb.reporter.trace.Trace;
import io.github.maijunsec.plumb.reporter.trace.TraceBuilder;
import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * DFA-based version of the SERVLET_ATOMICITY defect class (CWE-362). Where the AST checker {@code
 * io.github.maijunsec.plumb.style.concurrency.ServletAtomicityCheck} only looks at {@code
 * getAttribute} / {@code setAttribute} pairs within a single method, the DFA version tracks those
 * calls across methods.
 *
 * <p><b>What the DFA version catches that AST misses.</b>
 *
 * <ul>
 *   <li>The {@code getAttribute("k")} is in {@code doGet} and the {@code setAttribute("k", ...)} is
 *       in {@code doPost} -- different methods on the same servlet. The AST version only checks
 *       per-method, so it misses this race entirely.
 * </ul>
 *
 * <p><b>Detection strategy.</b>
 *
 * <ol>
 *   <li>For every class (in any file in the program), collect every {@code
 *       session.getAttribute("k")} and {@code session.setAttribute("k", ...)} call. The key {@code
 *       "k"} is the first argument (must be a string literal for the checker to fire -- runtime
 *       keys can't be analysed statically).
 *   <li>For each key with at least one {@code get} and at least one {@code set} across the program,
 *       fire once.
 * </ol>
 *
 * <p>The DFA checker doesn't attempt to verify synchronization -- the AST checker does that for
 * in-method accesses. The DFA version is purely the "is the same attribute touched from multiple
 * methods" signal, which the AST can't see.
 */
public final class ServletAtomicityDfaChecker implements DfaChecker {

  /**
   * The shared maps for this checker's whole-program facts.
   *
   * <p>They are in the context, not in this instance, because a parallel run gives every worker its
   * own checker instance -- and this checker needs to know about the {@code getAttribute} in one
   * function and the {@code setAttribute} in ANOTHER. An instance field would only ever hold the
   * facts this worker's own slice produced, so the cross-method finding would silently never be
   * emitted.
   */
  private Map<String, Set<String>> getSites(AnalysisContext ctx) {
    return ctx.programFacts().sharedMap("servlet-atomicity-dfa.getSites");
  }

  private Map<String, Set<String>> setSites(AnalysisContext ctx) {
    return ctx.programFacts().sharedMap("servlet-atomicity-dfa.setSites");
  }

  @Override
  public String name() {
    return "servlet-atomicity-dfa";
  }

  @Override
  public CheckerConfig config(AnalysisContext ctx) {
    CheckerConfig c = ctx.config().checkers().byName(name()).orElse(null);
    if (c != null) return c;
    return new CheckerConfig(
        name(),
        true,
        "HIGH",
        "CWE-362",
        1,
        "full",
        null,
        "io.github.maijunsec.plumb.dfa.checkers.controlflow.ServletAtomicityDfaChecker",
        "DFA-based SERVLET_ATOMICITY");
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.kind != TacInstruction.Kind.CALL) return;
    if (ins.calleeSig == null) return;
    if (ins.args == null || ins.args.isEmpty()) return;
    String method = methodName(ins.calleeSig);
    if (!"getAttribute".equals(method) && !"setAttribute".equals(method)) return;
    // The IR's convention is that args[0] is ALWAYS the receiver slot, so the
    // attribute name is the first USER argument -- args[1].
    if (ins.args.size() < 2) return;
    if (!(ins.args.get(1) instanceof TacOperand.Const)) return;
    TacOperand.Const first = (TacOperand.Const) ins.args.get(1);
    if (!"STRING".equals(first.kind().name())) return;
    String attrName = String.valueOf(first.value());
    if ("getAttribute".equals(method)) {
      getSites(ctx)
          .computeIfAbsent(attrName, k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
          .add(fn.signature());
    } else {
      setSites(ctx)
          .computeIfAbsent(attrName, k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
          .add(fn.signature());
    }
  }

  @Override
  public void finish(AnalysisContext ctx) {
    Map<String, Set<String>> getSites = getSites(ctx);
    Map<String, Set<String>> setSites = setSites(ctx);
    for (String key : getSites.keySet()) {
      Set<String> gets = getSites.get(key);
      Set<String> sets = setSites.getOrDefault(key, Set.of());
      Set<String> all = new HashSet<>();
      all.addAll(gets);
      all.addAll(sets);
      // For cross-method atomicity we need at
      // least TWO different functions, AND at
      // least one get + one set. A single-method
      // get+set is the AST's job.
      if (all.size() < 2) continue;
      if (gets.isEmpty() || sets.isEmpty()) continue;
      // v2 trace: cross-method summary
      // shape. The two method sets
      // (get-sites, set-sites) are the parents
      // of a single VIOLATION node. Each
      // method's signature is exposed as a
      // Free operand so the AI dedup layer
      // can see "which methods race on this
      // attribute" without regex-parsing
      // the legacy flow string.
      TraceBuilder b = new TraceBuilder();
      java.util.List<OperandRef> ops = new java.util.ArrayList<>(2);
      ops.add(new OperandRef.Free("attr:" + key));
      ops.add(new OperandRef.Free("getMethods:" + gets.size() + ",setMethods:" + sets.size()));
      int handle =
          b.addViolation(
              TraceNode.Op.SUMMARY_SINK,
              ops,
              List.of(),
              "attribute '" + key + "' raced across " + all.size() + " method(s)",
              "",
              -1,
              -1,
              "");
      Trace v2 = b.build(List.of(handle), Trace.CompressionLevel.FULL);
      Finding f =
          Finding.dfaWithTrace(
              name(),
              name(),
              "SERVLET_ATOMICITY (DFA): attribute '"
                  + key
                  + "' is read by "
                  + gets.size()
                  + " method(s) and written by "
                  + sets.size()
                  + " method(s) — concurrent requests can race on"
                  + " the read-modify-write",
              RuleDef.Severity.HIGH,
              "CWE-362",
              "",
              -1,
              -1,
              key + " (read by " + gets + ", written by " + sets + ")",
              v2);
      ctx.reporter().reportWithTrace(f, v2);
    }
  }

  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
    return FunctionSummary.empty();
  }

  private static String methodName(String calleeSig) {
    // The method name of the callee. The shared reader cuts the qualified name at
    // the LAST of the separators a front end uses for "the class and the member"
    // -- the dot, the hash, the namespace backslash and the double colon -- and
    // the arity is cut first, so a module path that holds slashes of its own
    // cannot be mistaken for one.
    return CalleeKeyNormalizer.methodNameOfAll(calleeSig);
  }
}
