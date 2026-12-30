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
 * An assertion whose condition can never hold (CWE-617).
 *
 * <p>An `assert e` throws when `e` is false. If `e` is false on EVERY execution, the assertion is
 * not a check -- it is an unconditional abort that only waits for assertions to be enabled. That
 * is the shape Juliet's CWE-617 family carries (`assert false` and `assert "".length() > 0`).
 *
 * <p>The judgement is a small three-valued evaluation of the condition: TRUE / FALSE / UNKNOWN.
 * Only a condition that is provably FALSE is reported; anything the evaluator cannot decide stays
 * UNKNOWN and is silent, because "the tool could not fold this" is not evidence of a defect.
 *
 * <p>What the evaluator understands: boolean literals, `!`, the six relational operators over
 * integer constants, `&&` / `||` (including the short-circuit cases that decide the result without
 * the unknown operand), integer literals, and `length()` on a string literal. Everything else --
 * variables, method calls on anything else, floating point, casts, ternaries -- is UNKNOWN.
 *
 * <p>The TAC frontend does not model assertions at all (`StatementTranslator.translateAssert`
 * emits the predicate expression and nothing else, so `assert false` contributes no instruction),
 * which is why this shape is an AST rule and not a DFA one.
 */
package io.github.maijunsec.plumb.style.security;

import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.BooleanLiteralExpr;
import com.github.javaparser.ast.expr.EnclosedExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.IntegerLiteralExpr;
import com.github.javaparser.ast.expr.LongLiteralExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.UnaryExpr;
import com.github.javaparser.ast.stmt.AssertStmt;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.math.BigInteger;
import java.util.List;

public final class AlwaysFalseAssertionCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-security-always-false-assertion", "ALWAYS_FALSE_ASSERTION"),
          "Assertion whose condition can never hold: it throws on every execution",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.SECURITY,
          List.of("CWE-617"),
          "io.github.maijunsec.plumb.style.security.AlwaysFalseAssertionCheck",
          true,
          List.of("ast-security-always-false-assertion", "always-false-assertion"));

  @Override
  public String name() {
    return "always-false-assertion";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(AssertStmt a, StyleContext ctx) {
    Expression check = a.getCheck();
    if (check == null) return;
    if (truth(check) != Truth.FALSE) return;
    int line = a.getBegin().map(p -> p.line).orElse(-1);
    int col = a.getBegin().map(p -> p.column).orElse(-1);
    String snippet = check.toString();
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "Assertion `"
            + snippet
            + "` can never hold: with assertions enabled it throws on every execution (CWE-617)",
        RuleDef.Severity.MEDIUM,
        snippet);
  }

  /** Three-valued truth. UNKNOWN is the answer for everything not provable either way. */
  private enum Truth {
    TRUE,
    FALSE,
    UNKNOWN
  }

  private static Expression unwrap(Expression e) {
    while (e instanceof EnclosedExpr ee) {
      e = ee.getInner();
    }
    return e;
  }

  /**
   * Whether the expression is provably true, provably false, or neither.
   *
   * <p>The short-circuit cases are deliberate: {@code false && x} is false whatever {@code x} is,
   * and {@code x && false} is false as well (either the left side is false, or the right side is
   * evaluated and is false). The same holds for {@code ||} with true.
   */
  private static Truth truth(Expression expr) {
    Expression e = unwrap(expr);
    if (e instanceof BooleanLiteralExpr b) {
      return b.getValue() ? Truth.TRUE : Truth.FALSE;
    }
    if (e instanceof UnaryExpr u && u.getOperator() == UnaryExpr.Operator.LOGICAL_COMPLEMENT) {
      Truth inner = truth(u.getExpression());
      if (inner == Truth.TRUE) return Truth.FALSE;
      if (inner == Truth.FALSE) return Truth.TRUE;
      return Truth.UNKNOWN;
    }
    if (e instanceof BinaryExpr be) {
      switch (be.getOperator()) {
        case AND:
          {
            Truth l = truth(be.getLeft());
            Truth r = truth(be.getRight());
            if (l == Truth.FALSE || r == Truth.FALSE) return Truth.FALSE;
            if (l == Truth.TRUE && r == Truth.TRUE) return Truth.TRUE;
            return Truth.UNKNOWN;
          }
        case OR:
          {
            Truth l = truth(be.getLeft());
            Truth r = truth(be.getRight());
            if (l == Truth.TRUE || r == Truth.TRUE) return Truth.TRUE;
            if (l == Truth.FALSE && r == Truth.FALSE) return Truth.FALSE;
            return Truth.UNKNOWN;
          }
        case EQUALS:
        case NOT_EQUALS:
        case LESS:
        case LESS_EQUALS:
        case GREATER:
        case GREATER_EQUALS:
          {
            BigInteger l = intValue(be.getLeft());
            BigInteger r = intValue(be.getRight());
            if (l == null || r == null) return Truth.UNKNOWN;
            int c = l.compareTo(r);
            boolean result;
            switch (be.getOperator()) {
              case EQUALS:
                result = c == 0;
                break;
              case NOT_EQUALS:
                result = c != 0;
                break;
              case LESS:
                result = c < 0;
                break;
              case LESS_EQUALS:
                result = c <= 0;
                break;
              case GREATER:
                result = c > 0;
                break;
              default: // GREATER_EQUALS
                result = c >= 0;
                break;
            }
            return result ? Truth.TRUE : Truth.FALSE;
          }
        default:
          return Truth.UNKNOWN;
      }
    }
    return Truth.UNKNOWN;
  }

  /**
   * The exact integer value of a constant expression, or null when it is not one.
   *
   * <p>{@link BigInteger} rather than {@code long}: a literal wider than 64 bits would otherwise
   * wrap and the comparison would answer about a value the source never wrote.
   */
  private static BigInteger intValue(Expression expr) {
    Expression e = unwrap(expr);
    if (e instanceof IntegerLiteralExpr || e instanceof LongLiteralExpr) {
      try {
        Number n =
            e instanceof IntegerLiteralExpr i ? i.asNumber() : ((LongLiteralExpr) e).asNumber();
        return new BigInteger(n.toString());
      } catch (RuntimeException ex) {
        // A literal shape this reader does not understand is not a constant it can trust.
        return null;
      }
    }
    if (e instanceof UnaryExpr u) {
      if (u.getOperator() == UnaryExpr.Operator.MINUS) {
        BigInteger inner = intValue(u.getExpression());
        return inner == null ? null : inner.negate();
      }
      if (u.getOperator() == UnaryExpr.Operator.PLUS) {
        return intValue(u.getExpression());
      }
      return null;
    }
    if (e instanceof MethodCallExpr m
        && m.getNameAsString().equals("length")
        && m.getArguments().isEmpty()
        && m.getScope().isPresent()
        && unwrap(m.getScope().get()) instanceof StringLiteralExpr s) {
      return BigInteger.valueOf(s.getValue().length());
    }
    return null;
  }
}
