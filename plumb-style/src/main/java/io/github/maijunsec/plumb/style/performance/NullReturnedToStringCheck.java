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
package io.github.maijunsec.plumb.style.performance;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.NullLiteralExpr;
import com.github.javaparser.ast.stmt.ReturnStmt;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/**
 * toString() returning null.
 *
 * <p>Pattern D: per-method {@link MethodDeclaration} visit. For toString() methods, walk the body
 * once looking for {@link ReturnStmt} returning {@link NullLiteralExpr}. Replaces visit(CU) + 2
 * findAll with a single per-method walk triggered by AstDispatcher.
 */
public final class NullReturnedToStringCheck implements AstChecker {
  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-performance-null-returned-tostring", "NULL_RETURNED_TOSTRING"),
          "toString() returning null",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of(),
          "io.github.maijunsec.plumb.style.NullReturnedToStringCheck",
          true,
          List.of("ast-performance-returned-tostring", "null-returned-tostring"));

  @Override
  public String name() {
    return "null-returned-tostring";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(MethodDeclaration m, StyleContext ctx) {
    if (!m.getNameAsString().equals("toString")) return;
    if (!m.getBody().isPresent()) return;
    m.getBody()
        .get()
        .walk(
            Node.class,
            n -> {
              if (n instanceof ReturnStmt) {
                ReturnStmt ret = (ReturnStmt) n;
                if (ret.getExpression().isPresent()
                    && ret.getExpression().get() instanceof NullLiteralExpr) {
                  int line = ret.getBegin().map(p -> p.line).orElse(-1);
                  int col = ret.getBegin().map(p -> p.column).orElse(-1);
                  ctx.report(
                      line,
                      col,
                      DEFAULT_RULE,
                      "toString() should not return null",
                      RuleDef.Severity.LOW,
                      "toString");
                }
              }
            });
  }
}
