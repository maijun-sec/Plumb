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
package io.github.maijunsec.plumb.style.design;

import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import com.github.javaparser.ast.type.Type;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.rules.RuleParameter;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;
import java.util.Set;

/**
 * Use the interface type, not the concrete class.
 *
 * <p>**Parameters**
 *
 * <p>| Name | Type | Default | Description | | ---- | ---- | ------- | ----------- | |
 * `allowedConcreteTypes` | STRING | `` | Comma-separated list of concrete type names to skip |
 */
public final class LooseCouplingCheck implements AstChecker {

  private static final Set<String> CONCRETE_TO_INTERFACE =
      Set.of(
          "ArrayList",
          "LinkedList",
          "Vector",
          "Stack",
          "HashSet",
          "LinkedHashSet",
          "TreeSet",
          "HashMap",
          "LinkedHashMap",
          "TreeMap",
          "Hashtable",
          "Properties");

  private static final RuleParameter[] PARAMS = {
    new RuleParameter(
        "allowedConcreteTypes",
        "Comma-separated list of concrete type names to skip",
        RuleParameter.Type.STRING,
        ""),
  };

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-design-loose-coupling", "LOOSE_COUPLING"),
          "Use the interface type, not the concrete class",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of(),
          "io.github.maijunsec.plumb.style.LooseCouplingCheck",
          true,
          List.of("ast-design-loose-coupling", "design-loose-coupling", "loose-type-coupling"),
          List.of(PARAMS));

  @Override
  public String name() {
    return "loose-type-coupling";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(MethodDeclaration n, StyleContext ctx) {
    if (n.getType() instanceof ClassOrInterfaceType ct) {
      checkType(
          n.getType(),
          ct.getNameAsString(),
          n.getNameAsString(),
          n.getBegin().map(p -> p.line).orElse(-1),
          n.getBegin().map(p -> p.column).orElse(-1),
          ctx);
    }
  }

  @Override
  public void visit(FieldDeclaration n, StyleContext ctx) {
    // n.getElementType() returns the *component* type for
    // arrays, e.g. `int` for `int[]`. Use getCommonType()
    // for the declared type.
    Type t = n.getCommonType();
    if (t instanceof ClassOrInterfaceType ct) {
      String name = ct.getNameAsString();
      checkType(
          t,
          name,
          n.getVariables().get(0).getNameAsString(),
          n.getBegin().map(p -> p.line).orElse(-1),
          n.getBegin().map(p -> p.column).orElse(-1),
          ctx);
    }
  }

  private void checkType(Type t, String name, String owner, int line, int col, StyleContext ctx) {
    if (!CONCRETE_TO_INTERFACE.contains(name)) return;
    String allowed = paramString(ctx, "allowedConcreteTypes", "");
    for (String a : allowed.split(",")) {
      if (a.trim().equals(name)) return;
    }
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "Type '"
            + name
            + "' (in '"
            + owner
            + "') should be replaced with the corresponding interface",
        RuleDef.Severity.LOW,
        name);
  }

  private static String paramString(StyleContext ctx, String name, String def) {
    String override = ctx.paramOverride(name, String.class);
    if (override != null) return override;
    for (RuleParameter p : PARAMS) {
      if (p.name().equals(name)) return p.defaultValue();
    }
    return def;
  }
}
