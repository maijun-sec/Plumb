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

/** implements unrelated interfaces (EC_UNRELATED_INTERFACES). */
public final class EcUnrelatedInterfacesCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-ec-unrelated-iface", "EC_UNRELATED_IFACE"),
          "implements unrelated interfaces (EC_UNRELATED_INTERFACES)",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of(),
          "io.github.maijunsec.plumb.style.EcUnrelatedInterfacesCheck",
          true,
          List.of("ast-style-unrelated-interfaces", "ec-unrelated-iface"));

  @Override
  public String name() {
    return "ec-unrelated-iface";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ClassOrInterfaceDeclaration n, StyleContext ctx) {
    if (n.getImplementedTypes().size() < 2) return;
    // Heuristic: if the class implements both
    // Comparator AND something unrelated (not
    // Comparable, Iterable, etc.), flag.
    boolean hasComparator = false;
    boolean hasOther = false;
    for (ClassOrInterfaceType impl : n.getImplementedTypes()) {
      String name = impl.getNameAsString();
      if ("Comparator".equals(name)) hasComparator = true;
      else if (!"Comparable".equals(name)
          && !"Iterable".equals(name)
          && !"Serializable".equals(name)
          && !"Closeable".equals(name)
          && !"AutoCloseable".equals(name)) {
        hasOther = true;
      }
    }
    if (hasComparator && hasOther) {
      int line = n.getBegin().map(p -> p.line).orElse(-1);
      int col = n.getBegin().map(p -> p.column).orElse(-1);
      ctx.report(
          line,
          col,
          DEFAULT_RULE,
          "Class implements Comparator and an unrelated interface",
          RuleDef.Severity.LOW,
          "Comparator");
    }
  }
}
