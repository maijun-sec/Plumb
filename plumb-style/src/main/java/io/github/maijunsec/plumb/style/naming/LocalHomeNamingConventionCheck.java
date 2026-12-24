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
 * <p>The previous checker was a no-op
 * ({@code // Heuristic: skip — would need EJB type resolution.}). It
 * existed only to occupy a RuleRegistry slot. Marking the rule
 * {@code enabled=false} causes
 * {@link io.github.maijunsec.plumb.style.AstCheckerRegistry#tryRegister} to drop it
 * from {@code builtins()} and {@code registeredNames()}.
 *
 * <p>Detection would require type resolution (an {@code @LocalHome}
 * interface annotation lookup, not simple AST). Replace when an
 * annotation-processing pass is available.
 */
package io.github.maijunsec.plumb.style.naming;

import com.github.javaparser.ast.CompilationUnit;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/** EJB local home should end with LocalHome — STUB, not registered. */
@Deprecated
public final class LocalHomeNamingConventionCheck implements AstChecker {

  /** R-AST-FIX-2026-10-18: enabled=false. */
  private static final RuleDef DISABLED_RULE =
      new RuleDef(
          new RuleId(
              "ast-naming-local-home-naming-NOT-IMPLEMENTED", "LOCAL_HOME_NAMING_NOT_IMPLEMENTED"),
          "EJB LocalHome should end with LocalHome — STUB, not registered",
          RuleDef.Severity.LOW,
          RuleDef.Type.STYLE,
          List.of(),
          "io.github.maijunsec.plumb.style.LocalHomeNamingConventionCheck",
          /* enabled */ false);

  @Override
  public String name() {
    return "local-home-naming-STUB";
  }

  @Override
  public RuleDef rule() {
    return DISABLED_RULE;
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(CompilationUnit n, StyleContext ctx) {}
}
