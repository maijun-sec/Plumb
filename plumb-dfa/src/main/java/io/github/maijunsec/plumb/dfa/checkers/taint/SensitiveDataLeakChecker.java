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
 *  io.github.maijunsec.plumb.dfa.engine.AnalysisContext
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain$MixedTaint
 *  io.github.maijunsec.plumb.dfa.taint.TaintRule
 *  io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase
 *  io.github.maijunsec.plumb.tac.ir.TacFunction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction$Kind
 *  io.github.maijunsec.plumb.tac.ir.TacOperand
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$TacVar
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.List;

public final class SensitiveDataLeakChecker extends TaintedCheckerBase {
  private static final List<String> SENSITIVE_SOURCE_PATTERNS =
      List.of(
          ".getPassword",
          ".getSecret",
          ".getToken",
          ".getApiKey",
          ".getSessionId",
          ".getConnectionString",
          ".getJdbcUrl",
          ".getConfig",
          ".getApiSecret",
          ".get",
          "System.getenv",
          "System.getProperty");

  public SensitiveDataLeakChecker() {
    super(
        new TaintRule(
            "dfa-taint-data-leak",
            "plumb.sensitive.data",
            "sensitive.exfil.sinks",
            "CWE-200",
            "HIGH",
            (TaintDomain) TaintDomain.MixedTaint.INSTANCE));
  }

  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    TacOperand tacOperand;
    super.checkInstruction(ins, fn, ctx);
    if (ins.kind == TacInstruction.Kind.CALL
        && (tacOperand = ins.dest) instanceof TacOperand.TacVar) {
      TacOperand.TacVar d = (TacOperand.TacVar) tacOperand;
      String callee = ins.calleeSig;
      if (callee != null && SensitiveDataLeakChecker.isSensitiveSourceCall(callee)) {
        // This checker owns this marking: the base class does not know the
        // sensitive-source patterns, so without this line the value would
        // never be tainted and the rule would report nothing. It is a
        // deliberate re-tagging, not a duplicate of the base class's write.
        this.taintedVars.put(d, factFor(d, "sensitive:" + callee));
      }
    }
  }

  private static boolean isSensitiveSourceCall(String callee) {
    for (String pat : SENSITIVE_SOURCE_PATTERNS) {
      if (!callee.contains(pat)) continue;
      return true;
    }
    return false;
  }
}
