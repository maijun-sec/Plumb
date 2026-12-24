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
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;

/**
 * Server-side template injection (CWE-1336).
 *
 * <p>Tainted data flowing into a template engine's render path -- Freemarker, Velocity, Thymeleaf,
 * or a Spring template engine. The template is compiled and then EVALUATED, so the tainted value is
 * not text: it is code.
 *
 * <p>This is the same defect as expression injection ({@code expression-injection.sinks}) reached
 * through a template engine rather than through an expression API, so it is a separate family
 * because the sinks are separate symbols.
 */
public final class ServerSideTemplateInjectionChecker extends TaintedCheckerBase {

  private static final String PROMPT =
      """
      RULE: Server-side template injection (CWE-1336).
      This rule fires when a tainted string flows
      into a template engine (Freemarker,
      Velocity, Thymeleaf, or a Spring template
      render call).

      The risk is that the template is compiled
      and EVALUATED, so the tainted value is
      code, not text.

      A finding is a TRUE POSITIVE (TP) when
      the tainted value reaches the sink
      unescaped and unsanitised.

      A finding is a FALSE POSITIVE (FP) when
      the value is a fixed constant, or when it
      is validated or escaped before the call.

      A finding is UNKNOWN when you cannot tell
      from source + dataflow alone. Prefer
      UNKNOWN.
      """;

  public ServerSideTemplateInjectionChecker() {
    super(
        new TaintRule(
            "dfa-taint-template-injection",
            "dfa-taint-untrusted-source",
            "template-injection.sinks",
            "CWE-1336",
            "CRITICAL",
            TaintDomain.StringTaint.INSTANCE));
  }

  @Override
  public String getAiPrompt(Finding finding) {
    return PROMPT;
  }
}
