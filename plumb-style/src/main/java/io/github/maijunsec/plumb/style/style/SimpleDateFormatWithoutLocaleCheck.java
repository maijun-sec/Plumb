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

import com.github.javaparser.ast.expr.ObjectCreationExpr;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/** SimpleDateFormat should use Locale-specific constructor. */
public final class SimpleDateFormatWithoutLocaleCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-simpledateformatwithoutlocale", "SIMPLEDATEFORMATWITHOUTLOCALE"),
          "SimpleDateFormat should use Locale-specific constructor",
          RuleDef.Severity.LOW,
          RuleDef.Type.BUG,
          List.of(),
          "io.github.maijunsec.plumb.style.SimpleDateFormatWithoutLocaleCheck",
          true,
          List.of("ast-style-simple-date-format", "simpledateformatwithoutlocalecheck"));

  @Override
  public String name() {
    return "simpledateformatwithoutlocale";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ObjectCreationExpr oc, StyleContext ctx) {
    if (oc.getType() instanceof com.github.javaparser.ast.type.ClassOrInterfaceType) {
      String name =
          ((com.github.javaparser.ast.type.ClassOrInterfaceType) oc.getType()).getNameAsString();
      if (name.equals("SimpleDateFormat") && oc.getArguments().size() == 1) {
        int line = oc.getBegin().map(p -> p.line).orElse(-1);
        int col = oc.getBegin().map(p -> p.column).orElse(-1);
        ctx.report(
            line,
            col,
            DEFAULT_RULE,
            "SimpleDateFormat should specify Locale for thread-safety",
            RuleDef.Severity.MEDIUM,
            name);
      }
    }
  }
}
