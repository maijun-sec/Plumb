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
 *  io.github.maijunsec.plumb.dfa.config.SinkFamily
 *  io.github.maijunsec.plumb.dfa.engine.AnalysisContext
 *  io.github.maijunsec.plumb.dfa.engine.Finding
 *  io.github.maijunsec.plumb.dfa.taint.InputSourcePatterns
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain$StringTaint
 *  io.github.maijunsec.plumb.dfa.taint.TaintRule
 *  io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase
 *  io.github.maijunsec.plumb.tac.ir.TacFunction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction$Kind
 *  io.github.maijunsec.plumb.tac.ir.TacOperand
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$TacVar
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.config.SinkFamily;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.Optional;

public final class PathTraversalChecker extends TaintedCheckerBase {
  public PathTraversalChecker() {
    super(
        new TaintRule(
            "dfa-taint-path-traversal",
            "dfa-taint-untrusted-source",
            "file-path.sinks",
            // The same defect class is numbered differently by different
            // corpora: CWE-22 is the general "Path Traversal", CWE-23 is
            // "Relative Path Traversal" and CWE-36 is "Absolute Path
            // Traversal". One rule, every id that names the defect.
            "CWE-22,CWE-23,CWE-36",
            "HIGH",
            (TaintDomain) TaintDomain.StringTaint.INSTANCE));
  }

  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    TacOperand.TacVar d;
    Object object;
    String callee;
    super.checkInstruction(ins, fn, ctx);
    // The base class owns the "input source" label: it marks an input-source
    // call's destination with "input:<callee>" and the matching flow path.
    // This checker used to write that label again, with its own copy of the
    // format -- the two agreed only by coincidence, and a change to the base's
    // format would have left this checker writing the old one, so the same
    // source would carry two labels depending on which rule reported it.
    if (ins.kind == TacInstruction.Kind.NEW) {
      callee = ins.calleeSig;
      if (callee != null && (object = ins.dest) instanceof TacOperand.TacVar) {
        d = (TacOperand.TacVar) object;
        if (ins.args != null) {
          for (TacOperand arg : ins.args) {
            TacOperand.TacVar av;
            if (!(arg instanceof TacOperand.TacVar)
                || !this.taintedVars.containsKey(av = (TacOperand.TacVar) arg)) continue;
            this.taintedVars.put(d, factFor(d, "new(" + callee + "):" + this.labelOf(av)));
            break;
          }
        }
      }
      if (callee == null) {
        return;
      }
      // The lookup is asked WITH the language, so the family's language restriction applies
      // and the prefix-optional (relaxed) variant of a pattern is not consulted where its
      // premise does not hold. The language-neutral lookup asks every family with its shared
      // patterns, and that is how a script's `new URL(userInput)` came to be reported as a
      // path traversal against Java's `java.net.URL` constructor.
      Optional familyOpt = ctx.config().sinkFamilies().lookup(callee, fn.sourceLanguage());
      if (familyOpt.isEmpty()) {
        return;
      }
      SinkFamily family = (SinkFamily) familyOpt.get();
      if (!this.rule.matchesSinkFamily(family.name())) {
        return;
      }
      if (ins.args == null || ins.args.isEmpty()) {
        return;
      }
      int argIdx = this.sinkArgumentIndex(family, ins);
      if (argIdx < 0 || argIdx >= ins.args.size()) {
        return;
      }
      TacOperand arg = (TacOperand) ins.args.get(argIdx);
      if (!(arg instanceof TacOperand.TacVar)) {
        return;
      }
      TacOperand.TacVar av = (TacOperand.TacVar) arg;
      if (!this.taintedVars.containsKey(av)) {
        return;
      }
      ctx.reporter()
          .report(
              Finding.dfa(
                  this.rule.ruleId(),
                  this.rule.ruleId(),
                  "Path traversal: tainted path flows to " + callee,
                  this.rule.severity(),
                  this.rule.cwe(),
                  "",
                  ins.line,
                  ins.column,
                  "taint: " + this.labelOf(av) + " -> " + callee));
    }
  }
}
