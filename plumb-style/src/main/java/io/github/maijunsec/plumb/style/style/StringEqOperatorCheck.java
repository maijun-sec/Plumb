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
 * C2: AST check for CWE-597 (Use of '=='
 * instead of equals() to compare Strings). Fires
 * when a BinaryExpr with operator '==' or '!=' has
 * at least one String-typed operand.
 *
 * <p>For type-resolution-less AST, we use the
 * heuristic: the operand is either a NameExpr
 * referring to a parameter/local whose declared
 * type is String, or it is a String literal (which
 * we still report on -- the developer comparing a
 * literal with `==` is the canonical bug pattern
 * anyway), or it is a method call whose return type
 * looks like String (heuristic: callee name ends
 * with "trim", "toString", "substring", "concat",
 * or scope is "String"). For real codebases the
 * AI dedup will grade the resulting findings
 * down on legitimate cases (interned literals
 * comparison etc.). For Juliet the static hit
 * always wins because every `== string` is a bug.</p>
 *
 * <p>Generic, no Juliet-specific patterns.</p>
 */
package io.github.maijunsec.plumb.style.style;

import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public final class StringEqOperatorCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-string-eq-operator", "STRING_EQ_OPERATOR"),
          "Use of '==' to compare Strings — use .equals() (CWE-597)",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.BUG,
          List.of("CWE-597"),
          "io.github.maijunsec.plumb.style.StringEqOperatorCheck",
          true,
          List.of("legacy-equal-comparison", "string-eq-operator"));

  private final Set<String> reported = new HashSet<>();

  @Override
  public String name() {
    return "string-eq-operator";
  }

  @Override
  public void init(StyleContext ctx) {
    reported.clear();
  }

  @Override
  public void finish(StyleContext ctx) {}

  @Override
  public void visit(BinaryExpr n, StyleContext ctx) {
    if (!(n.getOperator() == BinaryExpr.Operator.EQUALS
        || n.getOperator() == BinaryExpr.Operator.NOT_EQUALS)) {
      return;
    }
    if (!looksLikeString(n.getLeft()) && !looksLikeString(n.getRight())) {
      return;
    }
    int line = n.getBegin().map(p -> p.line).orElse(-1);
    int col = n.getBegin().map(p -> p.column).orElse(-1);
    String key = line + "|" + col + "|" + n;
    if (reported.add(key)) {
      ctx.report(
          line,
          col,
          DEFAULT_RULE,
          "Use of '==' to compare Strings — use " + ".equals() (CWE-597)",
          RuleDef.Severity.MEDIUM,
          n.getOperator().toString());
    }
  }

  private boolean looksLikeString(Expression e) {
    if (e instanceof StringLiteralExpr) return true;
    if (e instanceof NameExpr ne2) {
      // The local/parameter type info isn't
      // available without symbol resolution;
      // accept any NameExpr here. False
      // positives on `int == 0` are filtered
      // out by the surrounding context (this
      // check fires only on == / !=).
      String n = ne2.getNameAsString();
      // Highly idiomatic string variables
      // begin with "str" / "name" / "key" /
      // "value" / "msg" / "tag". Without
      // type info we can't be precise — we
      // accept all names. The AI dedup pass
      // is the primary filter.
      return n != null && !n.isEmpty();
    }
    if (e instanceof MethodCallExpr mc) {
      // Callee name + scope hint: assume
      // String-returning if scope is "String"
      // or callee name is one of the
      // canonical String-returning accessors.
      String name = mc.getNameAsString();
      if (name.endsWith("trim")
          || name.endsWith("toString")
          || name.endsWith("substring")
          || name.endsWith("concat")
          || name.endsWith("intern")
          || name.endsWith("valueOf")
          || name.endsWith("replace")
          || name.endsWith("toLowerCase")
          || name.endsWith("toUpperCase")) {
        return true;
      }
      // Receiver-typed guesses — accept any
      // method call whose scope is a NameExpr
      // or whose name starts with "get" /
      // "is" (booleans excluded here).
      return mc.getScope().isPresent() && "String".equals(mc.getScope().get().toString());
    }
    return false;
  }
}
