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
 * CWE-491 (Object hijack: protected clone() not declared final).
 *
 * <p>Detects a class that overrides {@code clone()} with
 * {@code protected} access AND does NOT mark it {@code final}.
 * Subclasses can then re-override and break the prototype-chain
 * contract.</p>
 *
 * <p>Detection: per-node visit on every {@code MethodDeclaration}
 * named {@code clone} (no params). If the modifier set contains
 * {@code protected} but NOT {@code final}, fire CWE-491.</p>
 *
 * <p><b>pattern D rewrite.</b> The previous
 * implementation used {@code visit(CompilationUnit)} +
 * {@code n.walk(MethodDeclaration.class, ...)} (1 explicit walk,
 * redundant with the dispatcher's walk). The new implementation
 * uses {@code visit(MethodDeclaration)} dispatched by
 * {@code AstDispatcher} in its single walk -- 0 redundant walks.</p>
 */
package io.github.maijunsec.plumb.style.style;

import com.github.javaparser.ast.Modifier;
import com.github.javaparser.ast.body.MethodDeclaration;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public final class ClassBasedIssueCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-class-based-issue-491", "CLASS_BASED_ISSUE_491"),
          "protected clone() not declared final (CWE-491).",
          RuleDef.Severity.LOW,
          RuleDef.Type.BAD_PRACTICE,
          List.of("CWE-491"),
          "io.github.maijunsec.plumb.style.ClassBasedIssueCheck",
          true,
          List.of("ast-style-class-based-issue-491-style", "class-based-issue-491"));

  private final Set<String> reported = new HashSet<>();

  @Override
  public String name() {
    return "class-based-issue-491";
  }

  @Override
  public void init(StyleContext ctx) {
    reported.clear();
  }

  @Override
  public void visit(MethodDeclaration m, StyleContext ctx) {
    if (!"clone".equals(m.getNameAsString())) return;
    if (m.getParameters().size() != 0) return;
    boolean isProtected =
        m.getModifiers().stream().anyMatch(mod -> mod.getKeyword() == Modifier.Keyword.PROTECTED);
    boolean isFinal =
        m.getModifiers().stream().anyMatch(mod -> mod.getKeyword() == Modifier.Keyword.FINAL);
    if (!isProtected || isFinal) return;
    int line = m.getBegin().map(p -> p.line).orElse(-1);
    String key = "cwe491|" + m.getNameAsString() + "|" + line;
    if (!reported.add(key)) return;
    ctx.report(
        line,
        -1,
        DEFAULT_RULE,
        "protected clone() not declared final (CWE-491)."
            + " Subclasses can re-override and break the"
            + " prototype-chain contract. Add 'final' to"
            + " the clone() modifier list.",
        RuleDef.Severity.LOW,
        "cwe491@clone-line " + line);
  }
}
