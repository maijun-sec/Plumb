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
 * Uncontrolled memory allocation checker
 * (CWE-789). Tainted NUMERIC data flowing into
 * the size arg of a heap-allocation site
 * (new HashMap(int) / new Vector(int) /
 * new byte[size] via ARRAYLEN, etc.) so an
 * attacker can OOM the JVM.
 *
 * <p>The source kind is
 * {@code plumb.numeric.overflow-hazard} (the
 * IntOverflowChecker numerical taint
 * propagation path), so tainted values
 * survive {@code Integer.parseInt(readLine())}
 * to reach the ctor. The domain is
 * NumericTaint, not StringTaint -- integer
 * allocation sizes are numeric, not string.
 *
 * <p>Sink family: mem-alloc.sinks.
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.config.SinkFamily;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.taint.GuardTracker;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.FlowStep;
import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.List;

public final class UncontrolledMemAllocChecker extends TaintedCheckerBase {
  private static final String PROMPT =
      """
      RULE: Uncontrolled memory allocation
      (CWE-789). This rule fires when a
      tainted numeric value flows into a
      heap-allocation site
      (new byte[tainted], new HashMap(int),
      new StringBuffer(tainted),
      ByteArrayOutputStream constructor with
      tainted initial size, etc.) so an
      attacker can OOM the JVM.

      A finding is a TRUE POSITIVE (TP) when
      the tainted value is not bounded before
      the allocation.

      A finding is a FALSE POSITIVE (FP) when
      the value is bounded (Math.min, parsed
      to a small int via Integer.parseInt with
      a known-format string, etc.) or comes
      from a constant config.

      A finding is UNKNOWN when you cannot
      tell from source + dataflow alone.
      """;

  public UncontrolledMemAllocChecker() {
    super(
        new TaintRule(
            "dfa-taint-uncontrolled-mem-alloc",
            // Share the IntOverflow numeric taint
            // path so parseInt(readLine()) →
            // numeric taint reaches the ctor.
            "plumb.numeric.overflow-hazard",
            "mem-alloc.sinks",
            "CWE-789",
            "HIGH",
            TaintDomain.NumericTaint.INSTANCE));
  }

  /**
   * The array-allocation site.
   *
   * <p><b>The gap this closes.</b> The sink family this rule uses names the CONSTRUCTOR calls that
   * take a size ({@code new ArrayList<>(n)}), and a family entry is matched against a call's callee
   * signature. An array allocation is not a call: the TAC states it as a {@code NEWARRAY}
   * instruction whose size lives in {@code lhs1}. So the family cannot match it, and {@code new
   * byte[size]} -- the most common unbounded allocation in Java -- was invisible to this rule, even
   * though the rule's own contract names it.
   *
   * <p><b>Why the size has to be bounded to be safe.</b> A size the program bounds is not an
   * unbounded allocation: {@code if (size <= 1024) { new byte[size]; }} allocates at most a
   * kilobyte, and reporting it would be the wrong finding. The engine's guard snapshot is what says
   * so, and {@link #sizeIsCapped} reads it.
   *
   * <p><b>Why this is the same defect the constructor site reports.</b> A byte array of
   * attacker-chosen length and an ArrayList of attacker-chosen length are the same defect -- the
   * client decides how much memory the server takes -- and CWE-789 is the class that names it. The
   * rule already reported one of them.
   */
  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    super.checkInstruction(ins, fn, ctx);
    if (ins.kind != TacInstruction.Kind.NEWARRAY) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar size)) return;
    if (!this.taintedVars.containsKey(size)) return;
    if (sizeIsCapped(size, ctx)) {
      return;
    }
    String src = this.labelOf(size);
    String flow = "taint: " + src + " -> " + this.rule.cwe();
    String msg = "Uncontrolled memory allocation: array of tainted size new T[" + size.name() + "]";
    FlowStep step =
        new FlowStep(
            "violation",
            "",
            ins.line,
            ins.column,
            fn == null ? "" : (fn.signature() == null ? "" : fn.signature()),
            flow);
    ctx.reporter()
        .report(
            Finding.dfa(
                this.rule.ruleId(),
                this.rule.ruleId(),
                msg,
                this.rule.severity(),
                this.rule.cwe(),
                "",
                ins.line,
                ins.column,
                flow,
                java.util.Collections.singletonList(step)));
  }

  /**
   * Is the size capped by a constant that is in force HERE?
   *
   * <p>A size the program has already bounded is not an unbounded allocation: {@code if (size <=
   * 1024) { new byte[size]; }} allocates at most a kilobyte, and reporting it would be the wrong
   * finding.
   *
   * <p>The bound that matters is the UPPER one. {@code size <= 1024} caps the allocation; {@code
   * size >= 0} says only that the size is not negative, and an allocation whose size is merely
   * known to be non-negative is exactly the allocation this rule is about.
   *
   * <p>The guards come from the ENGINE's snapshot, not from a tracker of this checker's own: the
   * engine collects them once per function, in linear instruction order, and records what was in
   * force at every instruction index. A tracker owned by the checker would be an instance field
   * shared by the parallel workers, so the answer would depend on the schedule -- and the snapshot
   * is position-aware, so a guard on a sibling branch cannot silence a sink outside it.
   *
   * <p>Only a NUMERIC guard answers this. {@code size <= array.length} is a bound against a dynamic
   * value, and it says nothing about how large the allocation can be.
   */
  private static boolean sizeIsCapped(TacOperand.TacVar size, AnalysisContext ctx) {
    if (ctx == null || size == null) return false;
    GuardTracker tracker = ctx.functionGuards();
    if (tracker == null) return false;
    int index = ctx.currentInstructionIndex();
    List<GuardTracker.Guard> guards =
        (tracker.hasRecordedPositions() && index >= 0)
            ? tracker.guardsAt(index)
            : tracker.activeGuards();
    if (guards == null || guards.isEmpty()) return false;
    for (GuardTracker.Guard g : guards) {
      if (g == null || !g.isNumeric()) continue;
      TacOperand.TacVar subject = g.boundedVar();
      if (subject == null || !subject.name().equals(size.name())) continue;
      if (g.op() == BinaryOperator.LE || g.op() == BinaryOperator.LT) return true;
    }
    return false;
  }

  @Override
  protected int sinkArgumentIndex(SinkFamily family, TacInstruction call) {
    // For new byte[intSize] the size is at
    // arg 0; for ByteArrayOutputStream(int)
    // constructor likewise. For String(byte[],
    // int, int) the bytes are at 0 (tainted),
    // for the StringBuffer(int) constructor
    // the size is at 0. We default to 0 which
    // matches most patterns; subclass with
    // arity-2 ctors would override.
    return 0;
  }

  @Override
  public String getAiPrompt(Finding finding) {
    return PROMPT;
  }
}
