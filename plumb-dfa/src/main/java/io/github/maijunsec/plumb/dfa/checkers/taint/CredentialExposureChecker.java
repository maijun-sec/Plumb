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
 * Plaintext storage of a credential.
 *
 * Sink family: credential.sinks.
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;

/**
 * Plaintext storage of a credential.
 *
 * <p><b>Why this checker exists.</b> The family it watches -- {@code credential.sinks} -- carried a
 * pattern set with no watcher. A family is a set of symbols; a checker is what looks at them.
 * Without a checker the pattern matched a call and the match led nowhere, so the defect class could
 * not produce a finding at all.
 */
public final class CredentialExposureChecker extends TaintedCheckerBase {

  private static final String PROMPT =
      """
      RULE: Plaintext credential storage
      (CWE-256/798).
      This rule fires when a credential
      reaches a place that persists it in
      the clear -- a properties file, a
      database column, a log, a response
      body.

      A finding is a TRUE POSITIVE (TP) when
      the credential is stored or transmitted
      without being encrypted or hashed.

      A finding is a FALSE POSITIVE (FP) when
      the value comes from a vault or an
      environment variable that is read at
      use time and never persisted, OR when
      it is a one-way hash rather than the
      credential itself.

      A finding is UNKNOWN when you cannot
      decide from source + dataflow alone.
      """;

  public CredentialExposureChecker() {
    super(
        new TaintRule(
            "dfa-taint-credential-exposure",
            "dfa-taint-untrusted-source",
            "credential.sinks",
            "CWE-256,CWE-798",
            "HIGH",
            TaintDomain.StringTaint.INSTANCE));
  }

  @Override
  public String getAiPrompt(Finding finding) {
    return PROMPT;
  }
}
