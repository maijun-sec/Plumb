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

import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.util.regex.Pattern;

/**
 * CWE-330: the program draws a security value from a predictable generator.
 *
 * <p><b>Why the taint rule cannot see it.</b> The existing {@code insecure-random} family watches
 * for a value that ARRIVES from a predictable source. This defect is the opposite shape: the value
 * is GENERATED, and the generator is the problem. There is no source to trace from, so a taint rule
 * has nothing to hold on to.
 *
 * <p><b>What makes a generator predictable.</b> A linear congruential generator, the Mersenne
 * Twister, and the C library's {@code rand()} all publish a small state and produce a sequence an
 * attacker can reproduce from a few observed outputs. A cryptographically secure generator does
 * not: {@code random_bytes}, {@code random_int}, {@code secrets}, {@code SecureRandom}, {@code
 * crypto/rand}. The rule knows the first list and does not fire on the second.
 */
public final class PredictableRandomValueChecker extends ValueLevelChecker {

  private static final String RULE_ID = "dfa-value-predictable-random";

  /** The generators whose output an attacker can predict. */
  private static final Pattern[] PREDICTABLE = {
    // PHP's non-cryptographic generators.
    Pattern.compile("^(rand|mt_rand|mt_srand|lcg_value|str_shuffle|array_rand|shuffle)$"),
    // PHP 8's Random\Mt19937 -- the Mersenne Twister, in the engine's own namespace.
    Pattern.compile("(^|\\.)mt19937(\\.|$)"),
    // Python's random module. The members are named so that random.SystemRandom and
    // random._inst -- which are not predictable -- do not fall in.
    Pattern.compile(
        "^random\\.(random|randint|randrange|choice|choices|uniform|getrandbits|shuffle|sample"
            + "|randbytes|seed|new)$"),
    // Java's Random and SplittableRandom, and ThreadLocalRandom.
    Pattern.compile(
        "^java\\.util\\.random\\.(new|nextint|nextlong|nextdouble|nextfloat|nextboolean"
            + "|nextgaussian|ints|longs|doubles)$"),
    Pattern.compile("^java\\.util\\.splittablerandom\\."),
    Pattern.compile("^java\\.util\\.concurrent\\.threadlocalrandom\\."),
    // JavaScript's Math.random, and the lodash helper that is just as predictable.
    Pattern.compile("^math\\.random$"),
    Pattern.compile("^lodash\\.random$"),
    // Go's math/rand. crypto/rand is a different path and is not predictable.
    Pattern.compile("^math\\.rand\\."),
    // C's generators.
    Pattern.compile("^(rand|srand|random|drand48|lrand48|mrand48)$"),
  };

  @Override
  public String name() {
    return "PredictableRandomValue";
  }

  @Override
  protected String defect(String path, TacInstruction ins) {
    for (Pattern pattern : PREDICTABLE) {
      if (pattern.matcher(path).find()) {
        return "predictable generator: " + path;
      }
    }
    return null;
  }

  @Override
  protected String ruleId() {
    return RULE_ID;
  }

  @Override
  protected String cwe() {
    return "CWE-330";
  }

  @Override
  protected RuleDef.Severity severity() {
    return RuleDef.Severity.MEDIUM;
  }

  @Override
  protected TraceNode.Op op() {
    return TraceNode.Op.WEAK_PRNG;
  }

  @Override
  protected String description() {
    return "A predictable generator is used where an unpredictable one is needed";
  }

  @Override
  protected String message(String defect) {
    return "A predictable generator is used ("
        + defect
        + "). Its output can be reproduced by an attacker; use random_bytes, random_int, secrets,"
        + " SecureRandom or crypto/rand";
  }

  private static final String AI_PROMPT =
      """
      RULE: Use of a predictable random number generator (CWE-330).
      This rule fires when a value that must be
      unpredictable -- a token, a session id, a key, a
      salt, a nonce -- is drawn from a generator whose
      output an attacker can reproduce.

      A finding is a TRUE POSITIVE (TP) when the value is
      used for a security decision: a reset token, a
      session id, a password, a key, a CSRF token.

      A finding is a FALSE POSITIVE (FP) when the value is
      only used for non-security purposes such as a
      jitter, a load-balancing choice or a test fixture.

      A finding is UNKNOWN when you cannot tell from
      source + dataflow alone.
      """;

  @Override
  public String getAiPrompt(io.github.maijunsec.plumb.reporter.Finding finding) {
    return AI_PROMPT;
  }
}
