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
 * Privacy violation: personal data leaving the boundary it belongs inside.
 *
 * Sink family: privacy.sinks.
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;

/**
 * Privacy violation: personal data leaving the boundary it belongs inside.
 *
 * <p><b>Why this checker exists.</b> The family it watches -- {@code privacy.sinks} -- carried a
 * pattern set with no watcher. A family is a set of symbols; a checker is what looks at them.
 * Without a checker the pattern matched a call and the match led nowhere, so the defect class could
 * not produce a finding at all.
 */
public final class PrivacyViolationChecker extends TaintedCheckerBase {

  private static final String PROMPT =
      """
      RULE: Privacy violation
      (CWE-215/359/489/497).
      This rule fires when personal data
      reaches a destination outside the
      boundary it was collected for -- a
      third-party log, an analytics call, a
      response body, a shared store.

      A finding is a TRUE POSITIVE (TP) when
      the personal data reaches that
      destination without a consent or
      purpose check.

      A finding is a FALSE POSITIVE (FP) when
      the destination is the same trust
      domain, OR when the value is
      aggregated or anonymised first.

      A finding is UNKNOWN when you cannot
      decide from source + dataflow alone.
      """;

  public PrivacyViolationChecker() {
    super(
        new TaintRule(
            "dfa-taint-privacy-violation",
            "dfa-taint-untrusted-source",
            "privacy.sinks",
            "CWE-215,CWE-359,CWE-489,CWE-497",
            "MEDIUM",
            TaintDomain.MixedTaint.INSTANCE));
  }

  @Override
  public String getAiPrompt(Finding finding) {
    return PROMPT;
  }
}
