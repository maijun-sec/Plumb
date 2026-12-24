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

import com.github.javaparser.ast.Modifier;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/** utility class method should not return new instance. */
public final class SingletonClassReturningNewInstanceCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-singleton-returning-new", "SINGLETON_RETURNING_NEW"),
          "utility class method should not return new instance",
          RuleDef.Severity.LOW,
          RuleDef.Type.BAD_PRACTICE,
          List.of(),
          "io.github.maijunsec.plumb.style.SingletonClassReturningNewInstanceCheck",
          false,
          List.of(
              "ast-style-singleton-returning-new",
              "singleton-returning-new")); // R-834: disabled by default (0 TP / 100% FP on Juliet

  // Disabled by default: this rule reports a style preference rather than a defect.

  @Override
  public String name() {
    return "singleton-returning-new";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(MethodDeclaration n, StyleContext ctx) {
    // Only fire for static methods.
    boolean isStatic =
        n.getModifiers().stream().anyMatch(m -> m.getKeyword() == Modifier.Keyword.STATIC);
    if (!isStatic) return;
    String returnType = n.getType().toString();
    // Look for `return new...` in the body.
    n.findAll(ObjectCreationExpr.class)
        .forEach(
            oc -> {
              // Use asString() to get the full type name
              // (e.g. "java.lang.String" not "String").
              String ctorType = oc.getType().asString();
              if (!returnType.equals(ctorType)) {
                int line = oc.getBegin().map(p -> p.line).orElse(-1);
                int col = oc.getBegin().map(p -> p.column).orElse(-1);
                ctx.report(
                    line,
                    col,
                    DEFAULT_RULE,
                    "Utility method returns new instance of " + ctorType,
                    RuleDef.Severity.LOW,
                    ctorType);
              }
            });
  }
}
