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
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * CWE-327: the program encrypts with a broken cipher, or with a broken mode.
 *
 * <p><b>Two kinds of weakness, one rule.</b> The cipher itself can be broken -- RC4, DES, Blowfish,
 * IDEA -- or the mode can be broken -- ECB, because it encrypts identical blocks to identical
 * ciphertext and leaks the structure of the plaintext. A program that uses AES is not thereby safe;
 * AES in ECB mode is exactly the defect this rule is about.
 *
 * <p><b>Two shapes.</b> Sometimes the class being constructed is the cipher ({@code new
 * phpseclib3\Crypt\RC4()}, {@code new RC4Engine()}); sometimes a literal argument names the cipher
 * or the mode ({@code openssl_encrypt($data, 'des-ecb', $key)}, {@code
 * crypto.createCipher('aes-256-ecb', key)}).
 */
public final class WeakCipherValueChecker extends ValueLevelChecker {

  private static final String RULE_ID = "dfa-value-weak-cipher";

  /** Segments whose NAME is a broken cipher or a broken mode. */
  private static final Set<String> WEAK_SEGMENTS =
      Set.of("des", "idea", "rc2", "ecb", "arc4", "rc4");

  /** Parts of a segment that make it a broken cipher: RC4Engine, DESede, TripleDES, Blowfish. */
  private static final Set<String> WEAK_PARTS = Set.of("rc4", "blowfish", "desede", "tripledes");

  /** The factories where a LITERAL argument names the cipher or the mode. */
  private static final Pattern[] CIPHER_FACTORIES = {
    // PHP names the cipher in a literal: openssl_encrypt and openssl_decrypt are
    // the same weakness seen from the two ends of the channel.
    Pattern.compile("(^|\\.)openssl_(en|de)crypt$"),
    Pattern.compile("^crypto\\.createcipher(iv)?$"), // Node
    Pattern.compile("(^|\\.)cipher$"), // Python's cryptography
    // Java's Cipher.getInstance names the algorithm in a literal.
    Pattern.compile("\\.getinstance$"),
  };

  /**
   * The names that make a literal a broken cipher or a broken mode.
   *
   * <p>The order is the order the names are looked for in, most specific first: DESede is reported
   * as DESede and not as the des inside it.
   */
  private static final List<String> WEAK_NAMES =
      List.of("desede", "tripledes", "3des", "blowfish", "arcfour", "rc4", "ecb", "idea", "des");

  @Override
  public String name() {
    return "WeakCipherValue";
  }

  @Override
  protected String defect(String path, TacInstruction ins) {
    for (String segment : ValueLevelSignals.segments(path)) {
      if (WEAK_SEGMENTS.contains(segment)) {
        return "weak cipher: " + segment;
      }
      for (String part : WEAK_PARTS) {
        if (segment.contains(part)) {
          return "weak cipher: " + segment;
        }
      }
    }
    for (Pattern pattern : CIPHER_FACTORIES) {
      if (!pattern.matcher(path).find()) {
        continue;
      }
      List<String> literals = ValueLevelSignals.literalArguments(ins);
      for (String literal : literals) {
        String compact = ValueLevelSignals.compact(literal);
        for (String name : WEAK_NAMES) {
          if (compact.contains(name)) {
            return "weak cipher: " + name;
          }
        }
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
    return "CWE-327";
  }

  @Override
  protected RuleDef.Severity severity() {
    return RuleDef.Severity.MEDIUM;
  }

  @Override
  protected TraceNode.Op op() {
    return TraceNode.Op.WEAK_CRYPTO_ALGO;
  }

  @Override
  protected String description() {
    return "A broken cipher or a broken cipher mode is used to encrypt a value";
  }

  @Override
  protected String message(String defect) {
    return "A broken cipher or cipher mode is used ("
        + defect
        + "). RC4, DES, Blowfish and IDEA are broken, and ECB mode encrypts identical blocks to"
        + " identical ciphertext";
  }

  private static final String AI_PROMPT =
      """
      RULE: Use of a broken or risky cipher (CWE-327).
      This rule fires when the program encrypts with a
      cipher that is broken -- RC4, DES, Blowfish, IDEA --
      or with ECB mode, which encrypts identical blocks to
      identical ciphertext.

      A finding is a TRUE POSITIVE (TP) when the ciphertext
      protects something an attacker can reach: a session
      token, a stored credential, a payload.

      A finding is a FALSE POSITIVE (FP) when the cipher is
      used for a legacy format that has to stay readable, or
      when the value is not secret.

      A finding is UNKNOWN when you cannot tell from
      source + dataflow alone.
      """;

  @Override
  public String getAiPrompt(io.github.maijunsec.plumb.reporter.Finding finding) {
    return AI_PROMPT;
  }
}
