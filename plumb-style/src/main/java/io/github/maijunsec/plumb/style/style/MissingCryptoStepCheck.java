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
package io.github.maijunsec.plumb.style.style;

import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * CWE-325 (Missing Required Cryptographic Step).
 *
 * <p>Detects code that uses {@code Cipher} (encryption) without a corresponding {@code Mac}
 * (message authentication) step. The encryption-only scheme omits the message authentication that
 * CWE-325 requires.
 *
 * <p>The analysis is an AST walk of every {@link MethodCallExpr}: any call to {@code
 * Cipher.getInstance / init / doFinal / update} without any sibling {@code Mac.*} call in the same
 * file fires the finding on the first cipher call line.
 */
public final class MissingCryptoStepCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          // rule_id aligned with
          // plumb_rule_to_cwe.json (`Cwe325` —
          // ["325"]).
          new RuleId("ast-style-missing-crypto-step", "MISSING_CRYPTO_STEP"),
          "Cipher used without MAC step (CWE-325).",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.BAD_PRACTICE,
          List.of("CWE-325"),
          "io.github.maijunsec.plumb.style.MissingCryptoStepCheck",
          true,
          List.of("ast-style-missing-crypto-step-style", "missing-crypto-step"));

  /** Per-file accumulator state. Cleared in init() before each file's walk. */
  private final Set<Integer> cipherLines = new HashSet<>();

  private boolean hasMac = false;
  private boolean reported = false;

  @Override
  public String name() {
    return "missing-crypto-step";
  }

  @Override
  public void init(StyleContext ctx) {
    cipherLines.clear();
    hasMac = false;
    reported = false;
  }

  @Override
  public void visit(MethodCallExpr mc, StyleContext ctx) {
    String name = mc.getNameAsString();
    if (!isCipherOrMacCall(name)) return;
    String recv = receiverName(mc.getScope().orElse(null));
    if (recv == null) return;
    int line = mc.getBegin().map(p -> p.line).orElse(-1);
    if ("Cipher".equals(recv)) {
      cipherLines.add(line);
    } else if ("Mac".equals(recv)) {
      hasMac = true;
    }
  }

  @Override
  public void finish(StyleContext ctx) {
    if (reported) return;
    if (cipherLines.isEmpty()) return;
    if (hasMac) return;
    int firstLine = cipherLines.stream().mapToInt(Integer::intValue).min().orElse(-1);
    ctx.report(
        firstLine,
        -1,
        DEFAULT_RULE,
        "Cipher used without MAC step (CWE-325).",
        RuleDef.Severity.MEDIUM,
        "missing-crypto-step@line " + firstLine);
    reported = true;
  }

  private static boolean isCipherOrMacCall(String name) {
    switch (name) {
      case "getInstance":
      case "init":
      case "doFinal":
      case "update":
        return true;
      default:
        return false;
    }
  }

  /**
   * Returns the simple name of the receiver if it is a {@link NameExpr}; otherwise null. The caller
   * compares to "Cipher" / "Mac" to classify the call.
   */
  private static String receiverName(com.github.javaparser.ast.expr.Expression scope) {
    if (scope instanceof NameExpr ne) {
      return ne.getNameAsString();
    }
    return null;
  }
}
