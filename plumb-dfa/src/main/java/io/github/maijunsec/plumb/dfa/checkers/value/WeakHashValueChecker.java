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
 * CWE-328: the program digests with a broken hash.
 *
 * <p>The defect is the choice, not the flow. MD5 and SHA-1 are collision-broken; a digest that
 * authenticates a message, signs it, or derives a key from it can be forged. The value being
 * digested does not have to come from anywhere in particular: hashing a constant with MD5 is still
 * a program that will be broken when the digest is used to authenticate something.
 *
 * <p><b>Two shapes.</b> Sometimes the call IS the weak hash ({@code md5($data)}); sometimes the
 * call is a factory and a literal argument names the algorithm ({@code hash_init('md4')}, {@code
 * MessageDigest.getInstance("SHA-1")}, {@code crypto.createHash('md5')}). Both are decided by the
 * instruction.
 *
 * <p><b>Why a literal and not a value.</b> A literal is the program saying which algorithm it
 * wants. A variable holding an algorithm name is the program not saying, and a rule that fired on
 * it would be guessing.
 */
public final class WeakHashValueChecker extends ValueLevelChecker {

  private static final String RULE_ID = "dfa-value-weak-hash";

  /** The calls that ARE a weak hash. */
  private static final Pattern[] WEAK_HASH_CALLS = {
    // PHP's global functions, and any other language's bare global of the same name.
    Pattern.compile("^(md2|md4|md5|sha1)$"),
    // Python's hashlib.
    Pattern.compile("^hashlib\\.(md2|md4|md5|sha1)$"),
    // Ruby's Digest::MD5.new, Go's md5.New(), and Python's Crypto.Hash.MD4.new.
    // The package prefix is optional because the importing package differs:
    // a bare MD4 and a Crypto.Hash.MD4 are the same broken digest.
    Pattern.compile("^(.*\\.)?(md2|md4|md5|sha1)\\.new$"),
    // A class named after the digest: MD4Digest, Sha1Digest.
    Pattern.compile("(md2|md4|md5|sha1)digest"),
    // Apache commons' DigestUtils.md5Hex / sha1Hex.
    Pattern.compile("(md2|md4|md5|sha1)hex$"),
  };

  /** The factories where a LITERAL argument names the algorithm. */
  private static final Pattern[] HASH_FACTORIES = {
    Pattern.compile("^(hash|hash_init)$"), // PHP
    Pattern.compile("^hashlib\\.new$"), // Python
    Pattern.compile("^crypto\\.createhash$"), // Node
    // Java's MessageDigest.getInstance names the algorithm in a literal.
    Pattern.compile("\\.getinstance$"),
    // Node's crypto.subtle.digest: its receiver is a computed expression, so the
    // front end has no qualified name to write and the method name is all it has.
    Pattern.compile("^digest$"),
  };

  /** The algorithm names that are broken. */
  private static final Set<String> WEAK_ALGORITHMS = Set.of("md2", "md4", "md5", "sha1", "sha");

  @Override
  public String name() {
    return "WeakHashValue";
  }

  @Override
  protected String defect(String path, TacInstruction ins) {
    for (Pattern pattern : WEAK_HASH_CALLS) {
      if (pattern.matcher(path).find()) {
        return "weak hash: " + path;
      }
    }
    for (Pattern pattern : HASH_FACTORIES) {
      if (!pattern.matcher(path).find()) {
        continue;
      }
      List<String> literals = ValueLevelSignals.literalArguments(ins);
      for (String literal : literals) {
        String normalised = ValueLevelSignals.compact(literal);
        if (WEAK_ALGORITHMS.contains(normalised)) {
          return "weak hash: " + normalised;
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
    return "CWE-328";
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
    return "A broken hash algorithm is used to digest a value";
  }

  @Override
  protected String message(String defect) {
    return "A broken hash algorithm is used ("
        + defect
        + "). MD5 and SHA-1 are collision-broken; use SHA-256 or SHA-3 instead";
  }

  private static final String AI_PROMPT =
      """
      RULE: Use of a broken hash algorithm (CWE-328).
      This rule fires when the program digests with an
      algorithm that is broken for collision resistance:
      MD2, MD4, MD5 or SHA-1.

      A finding is a TRUE POSITIVE (TP) when the digest
      authenticates a message, signs it, derives a key
      from it, or identifies a file the program trusts.

      A finding is a FALSE POSITIVE (FP) when the digest is
      a non-security checksum, a cache key, or a fingerprint
      that no decision depends on.

      A finding is UNKNOWN when you cannot tell from
      source + dataflow alone.
      """;

  @Override
  public String getAiPrompt(io.github.maijunsec.plumb.reporter.Finding finding) {
    return AI_PROMPT;
  }
}
