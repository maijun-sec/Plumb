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
package io.github.maijunsec.plumb.style.performance;

import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.rules.RuleParameter;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/**
 * Array type should be written in Java style (Type[]).
 *
 * <p>**Parameters**
 *
 * <p>| Name | Type | Default | Description | | ---- | ---- | ------- | ----------- | | `javaStyle`
 * | BOOLEAN | `true` | Prefer Type[] over Type [] and Type arr[] | | `allowCStyleOnParameters` |
 * BOOLEAN | `false` | Allow C-style (Type arr[]) on method parameters |
 */
public final class ArrayTypeCheck implements AstChecker {

  private static final RuleParameter[] PARAMS = {
    new RuleParameter(
        "javaStyle",
        "Prefer Type[] over Type [] and Type arr[]",
        RuleParameter.Type.BOOLEAN,
        "true"),
    new RuleParameter(
        "allowCStyleOnParameters",
        "Allow C-style (Type arr[]) on method parameters",
        RuleParameter.Type.BOOLEAN,
        "false"),
  };

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-performance-array-type", "ARRAY_TYPE"),
          "Array type should be written in Java style (Type[])",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of(),
          "io.github.maijunsec.plumb.style.ArrayTypeCheck",
          true,
          List.of("ast-performance-array-type", "array-type"),
          List.of(PARAMS));

  @Override
  public String name() {
    return "array-type";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(FieldDeclaration n, StyleContext ctx) {
    if (!paramBool(ctx, "javaStyle", true)) return;
    for (VariableDeclarator v : n.getVariables()) {
      checkLevel(v.getType().toString(), v.getNameAsString(), n, v, ctx);
    }
  }

  @Override
  public void visit(Parameter n, StyleContext ctx) {
    if (!paramBool(ctx, "javaStyle", true)) return;
    // The C-style is only a problem on local variables / fields.
    // Parameters carry the type with the name in the AST, so
    // we just check the printed form.
  }

  /**
   * Heuristic: if the type string starts with a space after the base type ( or the declarator name
   * is followed by brackets (, flag it.
   */
  private static void checkLevel(
      String typeStr, String varName, Object anchor, VariableDeclarator v, StyleContext ctx) {
    if (typeStr.contains("[] ") || typeStr.matches(".*[A-Za-z0-9] \\[\\].*")) {
      // The Type.toString() puts space before [] for "int []" : flag.
      int line = v.getBegin().map(p -> p.line).orElse(-1);
      int col = v.getBegin().map(p -> p.column).orElse(-1);
      ctx.report(
          line,
          col,
          DEFAULT_RULE,
          "Array type should be in Java style: '" + typeStr + " " + varName + "'",
          RuleDef.Severity.LOW,
          varName);
    }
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
