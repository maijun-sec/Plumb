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
package io.github.maijunsec.plumb.style.bug;

import com.github.javaparser.ast.expr.*;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.rules.RuleParameter;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/**
 * Compare against boolean literal directly (use 'x' or '!x').
 *
 * <p>**Parameters**
 *
 * <p>| Name | Type | Default | Description | | ---- | ---- | ------- | ----------- | |
 * `ignoreEnclosed` | BOOLEAN | `true` | Skip == true inside parentheses (common in ternaries) |
 */
public final class IncorrectReturnValueCheckChecker implements AstChecker {

  private static final RuleParameter[] PARAMS = {
    new RuleParameter(
        "ignoreEnclosed",
        "Skip == true inside parentheses (common in ternaries)",
        RuleParameter.Type.BOOLEAN,
        "true"),
  };

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-bug-incorrect-return-check", "INCORRECT_RETURN_CHECK"),
          "Compare against boolean literal directly (use 'x' or '!x')",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of("CWE-253"),
          "io.github.maijunsec.plumb.style.IncorrectReturnValueCheckChecker",
          true,
          List.of("ast-bug-incorrect-return-check", "incorrect-return-check"),
          List.of(PARAMS));

  @Override
  public String name() {
    return "incorrect-return-check";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(BinaryExpr n, StyleContext ctx) {
    if (n.getOperator() != BinaryExpr.Operator.EQUALS
        && n.getOperator() != BinaryExpr.Operator.NOT_EQUALS) return;
    if (paramBool(ctx, "ignoreEnclosed", true)) {
      // Only fire when the boolean literal is at the
      // top-level (not wrapped in a parenthesised
      // expression that is itself part of a larger
      // ternary).
      if (n.getParentNode().orElse(null) instanceof EnclosedExpr) {
        var grand = n.getParentNode().get().getParentNode().orElse(null);
        if (grand instanceof ConditionalExpr) return;
      }
    }
    boolean leftIsBool = n.getLeft() instanceof BooleanLiteralExpr;
    boolean rightIsBool = n.getRight() instanceof BooleanLiteralExpr;
    if (!leftIsBool && !rightIsBool) return;
    Expression other = leftIsBool ? n.getRight() : n.getLeft();
    int line = n.getBegin().map(p -> p.line).orElse(-1);
    int col = n.getBegin().map(p -> p.column).orElse(-1);
    String op = n.getOperator() == BinaryExpr.Operator.EQUALS ? "==" : "!=";
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "Comparison '"
            + other
            + " "
            + op
            + " "
            + n.getLeft()
            + "' : use '"
            + (n.getOperator() == BinaryExpr.Operator.NOT_EQUALS ? "!" : "")
            + other
            + "' directly",
        RuleDef.Severity.LOW,
        op);
  }

  private static boolean paramBool(StyleContext ctx, String name, boolean def) {
    Boolean override = ctx.paramOverride(name, Boolean.class);
    if (override != null) return override;
    for (RuleParameter p : PARAMS) {
      if (p.name().equals(name)) return p.boolDefault();
    }
    return def;
  }
}
