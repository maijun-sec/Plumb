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

import com.github.javaparser.ast.stmt.IfStmt;
import com.github.javaparser.ast.stmt.Statement;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/** if/else if chain : consider switch. */
public final class IfElseStmtCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-if-else-stmt", "IF_ELSE_STMT"),
          "if/else if chain : consider switch",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of(),
          "io.github.maijunsec.plumb.style.IfElseStmtCheck",
          true,
          List.of("ast-style-else-stmt", "if-else-stmt"));

  @Override
  public String name() {
    return "if-else-stmt";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(IfStmt n, StyleContext ctx) {
    Statement elseBranch = n.getElseStmt().orElse(null);
    int chainLength = 0;
    Statement cur = elseBranch;
    while (cur instanceof IfStmt) {
      chainLength++;
      cur = ((IfStmt) cur).getElseStmt().orElse(null);
    }
    if (chainLength < 2) return;
    int line = n.getBegin().map(p -> p.line).orElse(-1);
    int col = n.getBegin().map(p -> p.column).orElse(-1);
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "if/else if chain of " + (chainLength + 1) + " branches : consider switch",
        RuleDef.Severity.LOW,
        "if");
  }
}
