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
package io.github.maijunsec.plumb.style.naming;

import com.github.javaparser.ast.Modifier;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.ConstructorDeclaration;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/** class with only static members should be a utility class. */
public final class UseUtilityClassCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-naming-use-utility-class", "USE_UTILITY_CLASS"),
          "class with only static members should be a utility class",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of(),
          "io.github.maijunsec.plumb.style.UseUtilityClassCheck",
          true,
          List.of("ast-naming-utility-class", "use-utility-class"));

  @Override
  public String name() {
    return "use-utility-class";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ClassOrInterfaceDeclaration n, StyleContext ctx) {
    if (n.isInterface()) return;
    // Check: all non-static methods are zero, and
    // there's at least one static method.
    boolean hasNonStaticMethod = false;
    boolean hasStaticMember = false;
    boolean hasCtor = false;
    for (var m : n.getMembers()) {
      if (m instanceof ConstructorDeclaration) {
        hasCtor = true;
        continue;
      }
      if (m instanceof com.github.javaparser.ast.nodeTypes.NodeWithModifiers) {
        boolean isStatic =
            ((com.github.javaparser.ast.nodeTypes.NodeWithModifiers<?>) m)
                .getModifiers().stream()
                    .anyMatch(mod -> mod.getKeyword() == Modifier.Keyword.STATIC);
        if (isStatic) {
          hasStaticMember = true;
        } else if (m instanceof com.github.javaparser.ast.body.MethodDeclaration) {
          hasNonStaticMethod = true;
        }
      }
    }
    if (hasNonStaticMethod) return;
    if (!hasStaticMember) return;
    if (hasCtor) return;
    int line = n.getBegin().map(p -> p.line).orElse(-1);
    int col = n.getBegin().map(p -> p.column).orElse(-1);
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "Class with only static members : add a private constructor",
        RuleDef.Severity.LOW,
        n.getNameAsString());
  }
}
