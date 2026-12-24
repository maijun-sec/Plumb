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

import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayList;
import java.util.List;

/**
 * The plumbing the value-level checkers share.
 *
 * <p><b>What a value-level defect is.</b> A taint rule asks "does this value reach that sink". A
 * value-level defect asks a different question: "does the program <em>choose</em> a weak primitive
 * here". The answer is in the call itself -- the callee's name, the class being constructed, or a
 * literal argument -- and no data flow has to run for it to be true or false.
 *
 * <p><b>Why the taint framework cannot carry it.</b> The sink families match a callee and say which
 * argument carries the tainted value; there is no place in that schema for "and only when that
 * argument is the literal {@code md4}". A literal is not tainted, so a taint rule never sees it.
 * The value knowledge therefore lives here, in the checker, where it can be read.
 *
 * <p><b>The one shape every front end agreed on.</b> The callee signature carries the name, the
 * receiver and the arity, in a notation that differs per language:
 *
 * <pre>
 *   \hash_init/1                        PHP, a global function
 *   App\Http\Controllers\X::cookie/9    PHP, a method
 *   java.security.MessageDigest.getInstance/1
 *   hashlib.md5/1                       Python
 *   math/rand.Int/1                     Go
 *   phpseclib3\Crypt\RC4.&lt;init&gt;/0    a constructor
 * </pre>
 *
 * <p>{@link #path(String)} turns all of them into the same thing: a lower-case dotted path with
 * {@code <init>} spelled {@code new}. A rule then reads as a table of paths, and the table is the
 * same shape for every language.
 */
final class ValueLevelSignals {

  private ValueLevelSignals() {}

  /**
   * The normalised path of a callee signature.
   *
   * <p>{@code App\Http\Controllers\X::cookie/9} becomes {@code app.http.controllers.x.cookie};
   * {@code phpseclib3\Crypt\RC4.<init>/0} becomes {@code phpseclib3.crypt.rc4.new}; {@code
   * math/rand.Int/1} becomes {@code math.rand.int}.
   *
   * @param calleeSig the signature as the front end wrote it
   * @return the normalised path, or an empty string when there is no signature
   */
  static String path(String calleeSig) {
    if (calleeSig == null) {
      return "";
    }
    String s = calleeSig;
    // the arity is the last "/N"; a path may contain a slash of its own (Go), so the arity is
    // only stripped when the slash is followed by digits at the END of the signature.
    int slash = s.lastIndexOf('/');
    if (slash >= 0 && slash + 1 < s.length() && isAllDigits(s.substring(slash + 1))) {
      s = s.substring(0, slash);
    }
    s = s.replace("::", ".");
    s = s.replace('\\', '.');
    s = s.replace('/', '.');
    s = s.replace("<init>", "new");
    StringBuilder out = new StringBuilder(s.length());
    boolean lastWasDot = true; // leading dots are dropped
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '.') {
        if (!lastWasDot) {
          out.append('.');
        }
        lastWasDot = true;
      } else {
        out.append(Character.toLowerCase(c));
        lastWasDot = false;
      }
    }
    String path = out.toString();
    while (path.endsWith(".")) {
      path = path.substring(0, path.length() - 1);
    }
    return path;
  }

  /** The dot-separated segments of a normalised path. */
  static List<String> segments(String path) {
    List<String> out = new ArrayList<>();
    for (String part : path.split("\\.")) {
      if (!part.isEmpty()) {
        out.add(part);
      }
    }
    return out;
  }

  /**
   * A literal compacted into one comparable name: lower case, every separator gone.
   *
   * <p>So {@code "DESede/CBC/PKCS5Padding"} gives {@code desedecbcpkcs5padding}, {@code
   * "des-ede3-cbc"} gives {@code desede3cbc}, and {@code "SHA-1"} gives {@code sha1}.
   *
   * <p><b>Why not split it into words.</b> A split at every upper-case letter cuts {@code DESede}
   * into {@code d|e|sede} and loses the acronym, and the acronym is the whole point: DESede is
   * Triple DES. A split at every non-alphanumeric character does better, but then {@code "desede"}
   * is still one word that no word list holds, while the names that matter -- des, desede, ecb, rc4
   * -- are all INSIDE it. Comparing inside the compacted name sees the name.
   */
  static String compact(String literal) {
    if (literal == null) {
      return "";
    }
    StringBuilder out = new StringBuilder(literal.length());
    for (int i = 0; i < literal.length(); i++) {
      char c = literal.charAt(i);
      if (Character.isLetterOrDigit(c)) {
        out.append(Character.toLowerCase(c));
      }
    }
    return out.toString();
  }

  /**
   * The string a literal operand holds, or {@code null} when it does not hold a string.
   *
   * <p>Only a real constant counts. A variable that happens to hold a string is not a literal: the
   * difference between "the program says md5" and "the program may end up with md5" is the whole
   * difference between a definite finding and a guess.
   */
  static String literal(TacOperand operand) {
    if (!(operand instanceof TacOperand.Const c)) {
      return null;
    }
    if (c.kind() != TacOperand.Const.Kind.STRING) {
      return null;
    }
    Object value = c.value();
    return value == null ? null : String.valueOf(value);
  }

  /** The string literals among a call's arguments. */
  static List<String> literalArguments(TacInstruction ins) {
    List<String> out = new ArrayList<>();
    if (ins.args == null) {
      return out;
    }
    for (TacOperand operand : ins.args) {
      String literal = literal(operand);
      if (literal != null) {
        out.add(literal);
      }
    }
    return out;
  }

  /** Whether every character of the text is a digit. */
  private static boolean isAllDigits(String s) {
    for (int i = 0; i < s.length(); i++) {
      if (!Character.isDigit(s.charAt(i))) {
        return false;
      }
    }
    return true;
  }
}
