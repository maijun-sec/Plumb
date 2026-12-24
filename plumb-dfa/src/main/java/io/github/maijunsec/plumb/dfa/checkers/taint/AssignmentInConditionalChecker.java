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
 * Decompiled with CFR 0.152.
 *
 * Could not load the following classes:
 *  io.github.maijunsec.plumb.dfa.config.FactKind
 *  io.github.maijunsec.plumb.dfa.engine.AnalysisContext
 *  io.github.maijunsec.plumb.dfa.engine.Finding
 *  io.github.maijunsec.plumb.dfa.fact.Fact
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain$PointerTaint
 *  io.github.maijunsec.plumb.dfa.taint.TaintRule
 *  io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase
 *  io.github.maijunsec.plumb.tac.ir.TacFunction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction$Kind
 *  io.github.maijunsec.plumb.tac.ir.TacOperand
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$Const
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$TacVar
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.config.FactKind;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.fact.Fact;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

public final class AssignmentInConditionalChecker extends TaintedCheckerBase {
  private final Set<TacOperand.TacVar> lastAssigned = new HashSet<TacOperand.TacVar>();

  public AssignmentInConditionalChecker() {
    super(
        new TaintRule(
            "dfa-taint-assignment-in-conditional",
            "plumb.nullable.may-be-null",
            "pointer.deref.sinks",
            "CWE-481",
            "MEDIUM",
            (TaintDomain) TaintDomain.PointerTaint.INSTANCE));
  }

  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    super.initFunction(ctx, fn);
    this.lastAssigned.clear();
  }

  /*
   * Enabled aggressive block sorting
   */
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    TacOperand tacOperand;
    super.checkInstruction(ins, fn, ctx);
    if (ins.kind == TacInstruction.Kind.MOVE
        && (tacOperand = ins.dest) instanceof TacOperand.TacVar) {
      TacOperand.TacVar d = (TacOperand.TacVar) tacOperand;
      if (!(ins.lhs1 instanceof TacOperand.Const)) {
        this.lastAssigned.add(d);
        return;
      }
    }
    if (ins.kind != TacInstruction.Kind.BRANCH) return;
    tacOperand = ins.lhs1;
    if (!(tacOperand instanceof TacOperand.TacVar)) return;
    TacOperand.TacVar v = (TacOperand.TacVar) tacOperand;
    if (this.lastAssigned.contains(v)) {
      this.emitMove(ctx, ins, v);
      return;
    }
    Optional<String> folded = AssignmentInConditionalChecker.foldedConstValue(ctx, (TacOperand) v);
    if (!folded.isPresent()) return;
    this.emitFoldedConst(ctx, ins, v, folded.get());
  }

  private static Optional<String> foldedConstValue(AnalysisContext ctx, TacOperand operand) {
    Optional kind = ctx.config().factKinds().byName("plumb.call.return-value-folded");
    if (kind.isEmpty()) {
      return Optional.empty();
    }
    List<Fact> facts =
        ctx.factBag().factsOfVar(AssignmentInConditionalChecker.operandName(operand));
    for (Fact f : facts) {
      String v;
      if (!f.hasKind((FactKind) kind.get()) || (v = f.value()) == null || !v.startsWith("const:"))
        continue;
      return Optional.of(v.substring("const:".length()));
    }
    return Optional.empty();
  }

  private static String operandName(TacOperand op) {
    if (op instanceof TacOperand.TacVar) {
      TacOperand.TacVar v = (TacOperand.TacVar) op;
      return v.name();
    }
    return null;
  }

  private void emitMove(AnalysisContext ctx, TacInstruction ins, TacOperand.TacVar v) {
    Finding finding =
        Finding.dfa(
            this.rule.ruleId(),
            this.rule.ruleId(),
            "Branch condition is the result of an assignment: did you mean '=='?",
            this.rule.severity(),
            this.rule.cwe(),
            "",
            ins.line,
            ins.column,
            "assignment-in-conditional: " + v.name());
    ctx.reporter().report(finding);
  }

  private void emitFoldedConst(
      AnalysisContext ctx, TacInstruction ins, TacOperand.TacVar v, String constValue) {
    Finding finding =
        Finding.dfa(
            this.rule.ruleId(),
            this.rule.ruleId(),
            "Branch condition folds to a constant: "
                + constValue
                + " \u2014 branch is dead/redundant (after cross-function fold)",
            this.rule.severity(),
            this.rule.cwe(),
            "",
            ins.line,
            ins.column,
            "assignment-in-conditional-folded: " + v.name() + " = " + constValue);
    ctx.reporter().report(finding);
  }
}
