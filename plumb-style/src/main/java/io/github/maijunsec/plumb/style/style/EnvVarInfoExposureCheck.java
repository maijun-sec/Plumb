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

import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;

/**
 * CWE-526 (Information Exposure Through Environment Variables).
 *
 * <p>Fires when a single statement contains both an env-var read ({@code System.getenv(...)}) and a
 * response / log writer call ({@code getWriter()}, {@code getOutputStream()}, {@code IO.writeLine},
 * etc.).
 */
public final class EnvVarInfoExposureCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-env-var-info-exposure", "ENV_VAR_INFO_EXPOSURE"),
          "System.getenv() result is written to a response / log writer (CWE-526).",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.BAD_PRACTICE,
          List.of("CWE-526"),
          "io.github.maijunsec.plumb.style.EnvVarInfoExposureCheck",
          true,
          List.of("ast-style-env-var-info-exposure-style", "env-var-info-exposure"));

  @Override
  public String name() {
    return "env-var-info-exposure";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(MethodCallExpr mc, StyleContext ctx) {
    if (!isWriterCall(mc)) return;
    if (!containsGetenv(mc)) return;
    int line = mc.getBegin().map(p -> p.line).orElse(-1);
    ctx.report(
        line,
        -1,
        DEFAULT_RULE,
        "System.getenv() result is written to a"
            + " response / log writer at line "
            + line
            + "; environment variable is exposed to"
            + " remote callers (CWE-526).",
        RuleDef.Severity.MEDIUM,
        "env-var-info-exposure@writer-line " + line);
  }

  private static boolean isWriterCall(MethodCallExpr mc) {
    String name = mc.getNameAsString();
    if ("getWriter".equals(name) || "getOutputStream".equals(name)) {
      return true;
    }
    if ("println".equals(name) || "print".equals(name)) {
      return true;
    }
    if ("writeLine".equals(name) || "write".equals(name)) {
      if (mc.getScope().isPresent()
          && mc.getScope().get() instanceof NameExpr ne
          && "IO".equals(ne.getNameAsString())) {
        return true;
      }
    }
    return false;
  }

  private static boolean containsGetenv(MethodCallExpr mc) {
    final boolean[] found = {false};
    mc.walk(
        MethodCallExpr.class,
        sub -> {
          if (found[0]) return;
          if ("getenv".equals(sub.getNameAsString())
              && sub.getScope().isPresent()
              && sub.getScope().get() instanceof NameExpr ne
              && "System".equals(ne.getNameAsString())) {
            found[0] = true;
          }
        });
    return found[0];
  }
}
