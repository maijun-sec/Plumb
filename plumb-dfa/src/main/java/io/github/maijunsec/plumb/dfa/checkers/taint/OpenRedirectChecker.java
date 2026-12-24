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
 * Open redirect checker (CWE-601).
 * Tainted data flowing into HttpServletResponse
 * .sendRedirect(String) or
 * org.springframework.web.servlet.view.RedirectView
 * .setUrl / render.
 *
 * Sink family: open-redirect.sinks.
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.config.SinkFamily;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;

public final class OpenRedirectChecker extends TaintedCheckerBase {
  private static final String PROMPT =
      """
      RULE: Open redirect (CWE-601).
      This rule fires when a tainted URL flows
      into response.sendRedirect(String) (or
      Spring's RedirectView.setUrl / render)
      so an attacker can redirect users to a
      phishing or malware site.

      A finding is a TRUE POSITIVE (TP) when
      the tainted value is the redirect
      target without validation.

      A finding is a FALSE POSITIVE (FP) when
      the value is restricted to a known
      allow-list of internal paths OR when
      the value is the result of a relative-
      path resolver that strips / prefixes.

      A finding is UNKNOWN when you cannot
      tell from source + dataflow alone.
      """;

  public OpenRedirectChecker() {
    super(
        new TaintRule(
            "dfa-taint-open-redirect",
            "dfa-taint-untrusted-source",
            "open-redirect.sinks",
            "CWE-601",
            "MEDIUM",
            TaintDomain.StringTaint.INSTANCE));
  }

  @Override
  public String getAiPrompt(Finding finding) {
    return PROMPT;
  }

  /**
   * This family's question is WHERE the browser is sent.
   *
   * <p><b>Why the question is the same one the SSRF family asks.</b> An open redirect and an SSRF
   * are two shapes of one risk: the caller decides which host the server -- here, the browser --
   * ends up at. The character bound that answers the ordinary families says nothing about it: a
   * host like {@code api.svc.local} passes every character test and is still a destination the
   * caller chose.
   *
   * <p>What answers it is the same proof the SSRF family reads: the program checked the HOST of
   * this URL against an allow-list of literal hosts, so the redirect goes to one of those hosts
   * whatever the caller put in the URL. The proof is held against the SOURCE both values come from,
   * because the guard names the host and the sink receives the URL.
   *
   * @param family the sink family
   * @return true when the family's question is about the destination of a request
   */
  @Override
  protected boolean asksAboutDestination(SinkFamily family) {
    return "open-redirect.sinks".equals(family.name());
  }
}
