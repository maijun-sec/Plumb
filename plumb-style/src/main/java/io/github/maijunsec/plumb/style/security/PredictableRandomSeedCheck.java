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
 * Flags a random seed that is predictable, so the generated values are
 * too (CWE-332 / CWE-336).
 *
 * <p>Two patterns fire:</p>
 * <ol>
 *   <li>{@code new Random(42)} or {@code new SecureRandom(seed)} —
 *       the seed is a compile-time int / long literal,
 *       so the resulting sequence is deterministic.</li>
 *   <li>{@code random.setSeed(N)} where {@code N} is a
 *       compile-time int / long literal. The legacy
 *       AST-only check covers the ctor; this version
 *       also covers the setter.</li>
 * </ol>
 *
 * <p>Variable seeds (e.g. {@code System.currentTimeMillis()})
 * are out of scope here -- the DFA half used a
 * const-var tracker that the AST half does not
 * re-implement.</p>
 */
package io.github.maijunsec.plumb.style.security;

import com.github.javaparser.ast.expr.IntegerLiteralExpr;
import com.github.javaparser.ast.expr.LongLiteralExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;
import java.util.Set;

public final class PredictableRandomSeedCheck implements AstChecker {

  private static final Set<String> RNG_TYPES = Set.of("Random", "SecureRandom");

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-security-predictable-random-seed", "PREDICTABLE_RANDOM_SEED"),
          "Predictable random-number seed (CWE-332 / CWE-336)",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.SECURITY,
          List.of("CWE-332", "CWE-336"),
          "io.github.maijunsec.plumb.style.security.PredictableRandomSeedCheck",
          true,
          List.of("dfa-security-predictable-rng-seed", "predictable-random-seed"));

  @Override
  public String name() {
    return "predictable-random-seed";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ObjectCreationExpr n, StyleContext ctx) {
    String typeName = n.getType().getNameAsString();
    if (!RNG_TYPES.contains(typeName)) return;
    if (n.getArguments().isEmpty()) return;
    com.github.javaparser.ast.expr.Expression seed = n.getArgument(0);
    if (!isIntOrLongLiteral(seed)) return;
    emit(n, ctx, typeName, n.toString());
  }

  @Override
  public void visit(MethodCallExpr n, StyleContext ctx) {
    if (!"setSeed".equals(n.getNameAsString())) return;
    if (n.getArguments().isEmpty()) return;
    com.github.javaparser.ast.expr.Expression arg = n.getArgument(0);
    if (!isIntOrLongLiteral(arg)) return;
    // setSeed is a method on a Random / SecureRandom
    // receiver; the call is enough to fire (no need
    // to inspect the receiver type — the AST half is
    // conservative).
    emit(n, ctx, "setSeed", n.toString());
  }

  private static boolean isIntOrLongLiteral(com.github.javaparser.ast.expr.Expression e) {
    return e instanceof IntegerLiteralExpr || e instanceof LongLiteralExpr;
  }

  private void emit(com.github.javaparser.ast.Node n, StyleContext ctx, String what, String expr) {
    ctx.report(
        n.getBegin().map(p -> p.line).orElse(-1),
        n.getBegin().map(p -> p.column).orElse(-1),
        DEFAULT_RULE,
        "Predictable random seed: "
            + what
            + " with a compile-time literal — "
            + "use System.currentTimeMillis() or a "
            + "SecureRandom without a seed (CWE-332)",
        RuleDef.Severity.MEDIUM,
        expr);
  }
}
