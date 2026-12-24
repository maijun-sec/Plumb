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

import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/** class shares a simple name with its superclass (NM_SAME_SIMPLE_NAME_AS_SUPERCLASS). */
public final class NmSameSimpleNameAsSuperCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-nm-same-name-super", "NM_SAME_NAME_SUPER"),
          "class shares a simple name with its superclass (NM_SAME_SIMPLE_NAME_AS_SUPERCLASS)",
          RuleDef.Severity.LOW,
          RuleDef.Type.NAMING,
          List.of(),
          "io.github.maijunsec.plumb.style.NmSameSimpleNameAsSuperCheck",
          true,
          List.of("ast-style-same-simple-name-as-superclass", "nm-same-name-super"));

  @Override
  public String name() {
    return "nm-same-name-super";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ClassOrInterfaceDeclaration cid, StyleContext ctx) {
    String myName = cid.getNameAsString();
    for (ClassOrInterfaceType ext : cid.getExtendedTypes()) {
      if (ext.getNameAsString().equals(myName) && !ext.getNameWithScope().equals(myName)) {
        int line = cid.getBegin().map(p -> p.line).orElse(-1);
        int col = cid.getBegin().map(p -> p.column).orElse(-1);
        ctx.report(
            line,
            col,
            DEFAULT_RULE,
            "Class '" + myName + "' shares its simple name with its superclass",
            RuleDef.Severity.LOW,
            myName);
      }
    }
  }
}
