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

import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/**
 * {@code StringBuffer} field in a {@link Serializable} class is not thread-safe -- use {@code
 * StringBuilder}.
 */
public final class StringBufferFieldInSerialClassCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-performance-string-buffer-field-serial", "STRING_BUFFER_FIELD_SERIAL"),
          "StringBuffer is not safe in serializable class",
          RuleDef.Severity.LOW,
          RuleDef.Type.BUG,
          List.of(),
          "io.github.maijunsec.plumb.style.StringBufferFieldInSerialClassCheck",
          true,
          List.of("ast-performance-string-buffer-field-serial", "string-buffer-field-serial"));

  @Override
  public String name() {
    return "string-buffer-field-serial";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ClassOrInterfaceDeclaration c, StyleContext ctx) {
    boolean serializable =
        c.getImplementedTypes().stream().anyMatch(t -> "Serializable".equals(t.getNameAsString()));
    if (!serializable) return;
    for (FieldDeclaration f : c.getFields()) {
      if (!(f.getElementType() instanceof ClassOrInterfaceType ct)) continue;
      String name = ct.getNameAsString();
      if (!"StringBuffer".equals(name)) continue;
      int line = f.getBegin().map(p -> p.line).orElse(-1);
      int col = f.getBegin().map(p -> p.column).orElse(-1);
      ctx.report(
          line,
          col,
          DEFAULT_RULE,
          "StringBuffer is not thread-safe; use StringBuilder in serial class",
          RuleDef.Severity.MEDIUM,
          name);
    }
  }
}
