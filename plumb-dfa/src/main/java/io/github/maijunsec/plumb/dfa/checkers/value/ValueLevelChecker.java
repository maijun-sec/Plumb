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
package io.github.maijunsec.plumb.dfa.checkers.value;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.trace.PatternTrace;
import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.util.HashSet;
import java.util.Set;

/**
 * The base of the checkers that judge a program by the primitive it chooses.
 *
 * <p><b>Why these are not taint rules.</b> A taint rule answers "does this value reach that sink".
 * These rules answer "does the program <em>pick</em> a weak primitive here", and the answer is in
 * the call: the callee's name, the class being constructed, or a literal argument. No data flow has
 * to run for it to be true or false, and running one would only make it slower and no more certain.
 *
 * <p><b>Why they are not AST checks.</b> The AST checks exist for Java, where the source is parsed
 * into an AST. The other front ends lower the source into TAC, and the TAC is what the engine walks
 * -- so a rule that reads the TAC works for every language, and the TAC keeps the two facts these
 * rules need: the callee's name and the literal arguments.
 *
 * <p><b>What a subclass has to provide.</b> The path of the call and the instruction itself; the
 * answer is the defect, or {@code null} when there is none.
 */
public abstract class ValueLevelChecker implements DfaChecker {

  /** The defects this checker already reported in the current function. */
  private final Set<String> reported = new HashSet<>();

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    reported.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.calleeSig == null) {
      return;
    }
    // A call that the front end did not model is still a call, and for these rules it is the ONLY
    // thing that matters: PHP's front end lowers most of its calls to UNINTERPRETED, and a rule
    // that only looked at CALL would see almost nothing there.
    if (ins.kind != TacInstruction.Kind.CALL
        && ins.kind != TacInstruction.Kind.UNINTERPRETED
        && ins.kind != TacInstruction.Kind.NEW) {
      return;
    }
    String path = ValueLevelSignals.path(ins.calleeSig);
    if (path.isEmpty()) {
      return;
    }
    String defect = defect(path, ins);
    if (defect == null) {
      return;
    }
    // One finding per (line, rule, defect): the engine may walk a function more than once, and a
    // rule that fires twice for the same call is one finding with two voices.
    String key = ins.line + "|" + ruleId() + "|" + defect;
    if (!reported.add(key)) {
      return;
    }
    emit(ctx, fn, ins, defect);
  }

  /**
   * The defect this call carries, or {@code null} when it carries none.
   *
   * @param path the normalised path of the callee
   * @param ins the instruction
   * @return a short description of the defect
   */
  protected abstract String defect(String path, TacInstruction ins);

  /** The rule id the findings carry. */
  protected abstract String ruleId();

  /** The CWE the findings carry. */
  protected abstract String cwe();

  /** The severity the findings carry. */
  protected abstract RuleDef.Severity severity();

  /** The trace op the findings carry. */
  protected abstract TraceNode.Op op();

  /** The message the findings carry, given the defect. */
  protected abstract String message(String defect);

  /** The rule's human description, as the catalogue shows it. */
  protected abstract String description();

  /**
   * The rule this checker emits, with its CWE.
   *
   * <p>Declared here so that the rule id -&gt; CWE map can be read from the engine rather than from
   * a table maintained beside it, and so that {@code --rule} can select this rule by name. The id
   * and the CWE are the same ones the reporting call passes, so the map cannot describe a rule this
   * checker does not report.
   */
  @Override
  public io.github.maijunsec.plumb.rules.RuleDef ruleDef() {
    return new io.github.maijunsec.plumb.rules.RuleDef(
        new io.github.maijunsec.plumb.rules.RuleId(ruleId(), legacyName()),
        description(),
        severity(),
        io.github.maijunsec.plumb.rules.RuleDef.Type.SECURITY,
        java.util.List.of(cwe()),
        getClass().getName(),
        true,
        java.util.List.of());
  }

  /**
   * The legacy registry name of the rule: the id without its module prefix, in upper case.
   *
   * <p>So {@code dfa-value-weak-hash} is {@code VALUE_WEAK_HASH}. A RuleId has two names: the id is
   * what the finding carries and the name is what the older registry knows the rule by.
   */
  private String legacyName() {
    String id = ruleId();
    if (id.startsWith("dfa-")) {
      id = id.substring("dfa-".length());
    }
    return id.replace('-', '_').toUpperCase(java.util.Locale.ROOT);
  }

  private void emit(AnalysisContext ctx, TacFunction fn, TacInstruction ins, String defect) {
    PatternTrace.reportFree(
        ctx, fn, ins, op(), defect, name(), ruleId(), message(defect), severity(), cwe(), defect);
  }
}
