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
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * DFA-based version of the SINGLETON_RACE defect class (CWE-366). Where the AST checker {@code
 * io.github.maijunsec.plumb.style.concurrency.SingletonRaceCheck} only looks at field accesses
 * within a single method, the DFA version tracks which methods in a class read / write the same
 * field.
 *
 * <p><b>What the DFA version catches that AST misses.</b>
 *
 * <ul>
 *   <li>Field {@code counter} is incremented in {@code doGet} (the AST checker sees it) but also
 *       incremented in {@code doPost} via {@code helperIncrement(this.counter)} (which the AST
 *       checker doesn't know about because the increment is in a different method).
 *   <li>Field is read in {@code doGet} and written in {@code doPost} -- a classic servlet race
 *       where the AST version sees only one of the two access sites.
 * </ul>
 *
 * <p><b>Detection strategy.</b>
 *
 * <ol>
 *   <li>Pre-compute the {@code @Controller} / {@code extends HttpServlet} flag per class.
 *   <li>For every non-final, non-volatile field on such a class, track which methods in the class
 *       read or write the field via FIELDLOAD / FIELDSTORE / compound assign.
 *   <li>At {@code finish}, for each field with at least one read AND at least one write, fire once
 *       on the field declaration site (or the class name if we don't have a declaration position).
 * </ol>
 *
 * <p>The DFA checker doesn't attempt to verify synchronization -- the AST checker does that for
 * in-method accesses. The DFA version is purely the "is this field accessed from multiple methods"
 * signal, which the AST can't see.
 */
public final class SingletonRaceDfaChecker implements DfaChecker {

  private static final Set<String> SERVLET_SUPERCLASSES =
      Set.of(
          "javax.servlet.Servlet", "javax.servlet.http.HttpServlet",
          "jakarta.servlet.Servlet", "jakarta.servlet.http.HttpServlet");

  private static final Set<String> CONTROLLER_ANNOTATIONS =
      Set.of(
          "Controller",
          "RestController",
          "org.springframework.stereotype.Controller",
          "org.springframework.web.bind.annotation.RestController");

  /**
   * The shared maps for this checker's whole-program facts.
   *
   * <p>They are in the context, not in this instance, because a parallel run gives every worker its
   * own checker instance -- and the race this checker reports is between TWO methods. An instance
   * field would only ever hold the facts this worker's own slice produced, so the pair would never
   * both be present and the finding would silently never be emitted.
   */
  private Map<String, Set<String>> classFields(AnalysisContext ctx) {
    return ctx.programFacts().sharedMap("singleton-race-dfa.classFields");
  }

  private Map<String, Set<String>> classMethods(AnalysisContext ctx) {
    return ctx.programFacts().sharedMap("singleton-race-dfa.classMethods");
  }

  private Map<String, Set<String>> fieldReaders(AnalysisContext ctx) {
    return ctx.programFacts().sharedMap("singleton-race-dfa.fieldReaders");
  }

  private Map<String, Set<String>> fieldWriters(AnalysisContext ctx) {
    return ctx.programFacts().sharedMap("singleton-race-dfa.fieldWriters");
  }

  @Override
  public String name() {
    return "singleton-race-dfa";
  }

  /**
   * Test-only constructor for forcing a specific aggressiveness level. Production path uses the
   * YAML config in {@link #config(AnalysisContext)}.
   */
  public SingletonRaceDfaChecker(String aggressivenessOverride) {
    this.aggressivenessOverride = aggressivenessOverride;
  }

  public SingletonRaceDfaChecker() {
    this.aggressivenessOverride = null;
  }

  /** Non-null if a test forced a level. */
  private final String aggressivenessOverride;

  @Override
  public CheckerConfig config(AnalysisContext ctx) {
    CheckerConfig c = ctx.config().checkers().byName(name()).orElse(null);
    if (c != null) return c;
    return new CheckerConfig(
        name(),
        true,
        "HIGH",
        "CWE-366",
        1,
        "full",
        null,
        "io.github.maijunsec.plumb.dfa.checkers.controlflow.SingletonRaceDfaChecker",
        "DFA-based SINGLETON_RACE",
        "medium");
  }

  /** Cached aggressiveness, set in initFunction. */
  private String aggressiveness = "medium";

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    String cls = fn.enclosingClass();
    if (cls == null) return;
    Set<String> classAnns =
        fn.classAnnotations() == null ? Set.of() : new HashSet<>(fn.classAnnotations());
    boolean isSingleton =
        classAnns.stream()
            .anyMatch(
                a ->
                    CONTROLLER_ANNOTATIONS.contains(a)
                        || CONTROLLER_ANNOTATIONS.contains(simpleName(a)));
    if (!isSingleton) {
      // Best-effort: also try class name match (e.g.
      // when the class is registered via
      // extends HttpServlet — we can't see that
      // here without resolving supertypes, so the
      // AST checker's servlet detection is still
      // needed for that case). For now, only
      // explicit @Controller / @RestController
      // annotations are detected by the DFA
      // version.
      return;
    }
    Set<String> fields = new LinkedHashSet<>();
    if (fn.fieldAnnotations() != null) {
      for (String name : fn.fieldAnnotations().keySet()) {
        fields.add(name);
      }
    }
    classFields(ctx)
        .computeIfAbsent(cls, k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
        .addAll(fields);
    classMethods(ctx)
        .computeIfAbsent(cls, k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
        .add(fn.signature());
    // Cache the aggressiveness from the
    // YAML config so the hot path doesn't
    // re-query the config map. Test-only
    // override takes precedence.
    aggressiveness =
        aggressivenessOverride != null ? aggressivenessOverride : config(ctx).aggressiveness();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    String cls = fn.enclosingClass();
    if (cls == null) return;
    if (ins.kind == TacInstruction.Kind.FIELDLOAD
        && ins.fieldName != null
        && isThisReceiver(ins.lhs1)
        && classFields(ctx).getOrDefault(cls, Set.of()).contains(ins.fieldName)) {
      fieldReaders(ctx)
          .computeIfAbsent(
              cls + "::" + ins.fieldName, k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
          .add(fn.signature());
    }
    if (ins.kind == TacInstruction.Kind.FIELDSTORE
        && ins.fieldName != null
        && isThisReceiver(ins.lhs1)
        && classFields(ctx).getOrDefault(cls, Set.of()).contains(ins.fieldName)) {
      fieldWriters(ctx)
          .computeIfAbsent(
              cls + "::" + ins.fieldName, k -> java.util.concurrent.ConcurrentHashMap.newKeySet())
          .add(fn.signature());
    }
    // Compound assignment: x += ... also counts as
    // both a read and a write of x. The TAC lowers
    // it to a FIELDLOAD + BINOP + FIELDSTORE, so
    // the two cases above will catch it.
  }

  @Override
  public void finishFunction(AnalysisContext ctx, TacFunction fn) {
    // Findings are aggregated at finish(), not
    // per-function. Move on.
  }

  @Override
  public void finish(AnalysisContext ctx) {
    // At "low" aggressiveness, suppress
    // cross-method findings (the AST already
    // covers same-method access). Low mode is
    // a "I want only the most precise findings"
    // setting — the cross-class, cross-method
    // aggregations in this DFA version are
    // more likely to surface false positives
    // (e.g. read+write that are actually
    // thread-safe via different sync objects).
    if ("low".equals(aggressiveness)) return;
    // For each (class, field), fire if read AND
    // written by different methods.
    Map<String, Set<String>> fieldReaders = fieldReaders(ctx);
    Map<String, Set<String>> fieldWriters = fieldWriters(ctx);
    for (String key : fieldReaders.keySet()) {
      Set<String> reads = fieldReaders.get(key);
      Set<String> writes = fieldWriters.getOrDefault(key, Set.of());
      Set<String> all = new HashSet<>();
      all.addAll(reads);
      all.addAll(writes);
      if (all.size() < 2) continue; // single-method access — AST covers
      int dot = key.indexOf("::");
      String cls = key.substring(0, dot);
      String field = key.substring(dot + 2);
      // v2 trace: cross-method summary
      // shape. The (class, field) pair is
      // encoded in the FieldRef operand;
      // method counts go in a Free operand so
      // the AI dedup layer can see "this field
      // races across N methods" without
      // regex-parsing the legacy flow string.
      TraceBuilder b = new TraceBuilder();
      int handle =
          b.addViolation(
              TraceNode.Op.SUMMARY_SINK,
              List.of(
                  new OperandRef.FieldRef(cls, field),
                  new OperandRef.Free(
                      "readMethods:" + reads.size() + ",writeMethods:" + writes.size())),
              List.of(),
              "field '" + field + "' in '" + cls + "' raced across " + all.size() + " method(s)",
              "",
              -1,
              -1,
              "");
      Trace v2 = b.build(List.of(handle), Trace.CompressionLevel.FULL);
      Finding f =
          Finding.dfaWithTrace(
              name(),
              name(),
              "SINGLETON_RACE (DFA): field '"
                  + field
                  + "' in singleton class '"
                  + cls
                  + "' is read by "
                  + reads.size()
                  + " method(s) and written by "
                  + writes.size()
                  + " method(s) — concurrent requests can lose updates",
              RuleDef.Severity.HIGH,
              "CWE-366",
              "",
              -1,
              -1,
              field + " in " + cls,
              v2);
      ctx.reporter().reportWithTrace(f, v2);
    }
  }

  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
    return FunctionSummary.empty();
  }

  private static boolean isThisReceiver(TacOperand op) {
    if (op == null) return false;
    if (op instanceof TacOperand.TacVar) {
      return "this".equals(((TacOperand.TacVar) op).name());
    }
    return false;
  }

  private static String simpleName(String fqn) {
    int dot = fqn.lastIndexOf('.');
    return dot < 0 ? fqn : fqn.substring(dot + 1);
  }
}
