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
 * unused import -- remove it.
 *
 * <p><b>pattern A rewrite.</b> The previous
 * implementation had a {@code for (ImportDeclaration)} loop
 * with THREE {@code n.findAll(...)} calls inside it
 * (NameExpr + ClassOrInterfaceType + AnnotationExpr) -- worst
 * case N_imp × 3 walks. The new implementation hoists the
 * 3 sets out of the loop: a single walk of the
 * CompilationUnit populates 3 sets, then we check each
 * import against the pre-computed sets. Total: 1 walk per
 * file (was N_imp × 3).</p>
 */
package io.github.maijunsec.plumb.style.style;

import com.github.javaparser.ast.ImportDeclaration;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.MarkerAnnotationExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.NormalAnnotationExpr;
import com.github.javaparser.ast.expr.SingleMemberAnnotationExpr;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public final class UnusedImportCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-unused-import", "UNUSED_IMPORT"),
          "unused import — remove it",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of(),
          "io.github.maijunsec.plumb.style.UnusedImportCheck",
          false,
          List.of(
              "ast-style-unused-import",
              "unused-import")); // R-836 step_f: disabled by default (0 TP / 100% FP on Juliet

  // Disabled by default: this rule reports a style preference rather than a defect.

  /** Per-file: all import declarations for the current CU. Populated in init(). */
  private final List<ImportDeclaration> importsBuffer = new java.util.ArrayList<>();

  private final Set<String> usedNames = new HashSet<>();
  private final Set<String> usedTypes = new HashSet<>();
  private final Set<String> usedAnnotations = new HashSet<>();

  @Override
  public String name() {
    return "unused-import";
  }

  @Override
  public void init(StyleContext ctx) {
    usedNames.clear();
    usedTypes.clear();
    usedAnnotations.clear();
    importsBuffer.clear();
    com.github.javaparser.ast.CompilationUnit unit = ctx.source().unit();
    if (unit != null) {
      importsBuffer.addAll(unit.getImports());
    }
  }

  public void visit(NameExpr x, StyleContext ctx) {
    usedNames.add(x.getNameAsString());
  }

  public void visit(ClassOrInterfaceType t, StyleContext ctx) {
    usedTypes.add(t.getNameAsString());
    usedTypes.add(t.asString());
  }

  /** */
  public void visit(AnnotationExpr a, StyleContext ctx) {
    usedAnnotations.add(a.getNameAsString());
  }

  public void visit(MarkerAnnotationExpr a, StyleContext ctx) {
    usedAnnotations.add(a.getNameAsString());
  }

  public void visit(NormalAnnotationExpr a, StyleContext ctx) {
    usedAnnotations.add(a.getNameAsString());
  }

  public void visit(SingleMemberAnnotationExpr a, StyleContext ctx) {
    usedAnnotations.add(a.getNameAsString());
  }

  @Override
  public void finish(StyleContext ctx) {
    if (importsBuffer.isEmpty()) return;
    for (ImportDeclaration imp : importsBuffer) {
      String name = imp.getNameAsString();
      String simpleName = name.contains(".") ? name.substring(name.lastIndexOf('.') + 1) : name;
      // Used as identifier (foo.bar / foo)
      boolean usedInCode =
          usedNames.contains(name) || usedNames.stream().anyMatch(s -> s.startsWith(name + "."));
      // Used as type (incl. fully-qualified)
      boolean usedAsType =
          usedTypes.contains(simpleName)
              || usedTypes.contains(name)
              || usedTypes.stream().anyMatch(s -> s.startsWith(name + "."));
      // Used as annotation
      boolean usedAsAnnotation =
          usedAnnotations.contains(simpleName)
              || usedAnnotations.stream().anyMatch(s -> s.endsWith("." + simpleName));
      if (usedInCode || usedAsType || usedAsAnnotation) continue;
      int line = imp.getBegin().map(b -> b.line).orElse(-1);
      int col = imp.getBegin().map(b -> b.column).orElse(-1);
      ctx.report(
          line, col, DEFAULT_RULE, "Unused import '" + name + "'", RuleDef.Severity.LOW, name);
    }
  }
}
