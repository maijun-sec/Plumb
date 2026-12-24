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
package io.github.maijunsec.plumb.style.error;

import com.github.javaparser.ast.stmt.ThrowStmt;
import com.github.javaparser.ast.stmt.TryStmt;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/** throw in finally : swallows original exception. */
public final class ThrowInFinallyCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-error-throw-in-finally", "THROW_IN_FINALLY"),
          "throw in finally : swallows original exception",
          RuleDef.Severity.HIGH,
          RuleDef.Type.BUG,
          List.of("CWE-584"),
          "io.github.maijunsec.plumb.style.ThrowInFinallyCheck",
          true,
          List.of("ast-error-in-finally", "throw-in-finally"));

  @Override
  public String name() {
    return "throw-in-finally";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ThrowStmt n, StyleContext ctx) {
    if (!isInFinally(n)) return;
    int line = n.getBegin().map(p -> p.line).orElse(-1);
    int col = n.getBegin().map(p -> p.column).orElse(-1);
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "throw in finally block : swallows original exception",
        RuleDef.Severity.HIGH,
        "throw");
  }

  private static boolean isInFinally(com.github.javaparser.ast.Node n) {
    var cur = n.getParentNode().orElse(null);
    while (cur != null) {
      if (cur instanceof TryStmt t) {
        return t.getFinallyBlock().isPresent() && t.getFinallyBlock().get().containsWithin(n);
      }
      cur = cur.getParentNode().orElse(null);
    }
    return false;
  }
}
