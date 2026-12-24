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
 * A7: AST check for CWE-533 / CWE-534
 * (Information Exposure Through Server-Log /
 * Debug-Log Files). Fires when a method-call whose
 * name is `log` / `info` / `warning` / `severe` /
 * `finer` / `finest` / `debug` (or whose scope name
 * ends with `Log`) has an argument that calls
 * `getId()` / `getSessionId()` / `getPassword()` /
 * `getUsername()` — universal "logging sensitive
 * info" pattern.
 *
 * <p>Generic: the rule matches the shape of the call, not any
 * particular file or fixture layout.</p>
 */
package io.github.maijunsec.plumb.style.style;

import com.github.javaparser.ast.expr.MethodCallExpr;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public final class LogInfoLeakCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-log-info-leak", "LOG_INFO_LEAK"),
          "Sensitive value (session id / password) is logged (CWE-533/534)",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.SECURITY,
          List.of("CWE-533", "CWE-534"),
          "io.github.maijunsec.plumb.style.LogInfoLeakCheck",
          true,
          List.of("ast-style-log-info-leak", "log-info-leak"));

  private static final Set<String> LOG_METHOD_NAMES =
      Set.of(
          "log", "info", "warning", "warn", "severe", "debug", "finer", "finest", "fine", "trace",
          "config");

  private static final Set<String> SENSITIVE_METHODS =
      Set.of(
          "getId",
          "getSessionId",
          "getPassword",
          "getUsername",
          "getUser",
          "getSecret",
          "getKey",
          "getToken",
          "getApiKey");

  private final Set<String> reported = new HashSet<>();

  @Override
  public String name() {
    return "log-info-leak";
  }

  @Override
  public void init(StyleContext ctx) {
    reported.clear();
  }

  @Override
  public void finish(StyleContext ctx) {}

  @Override
  public void visit(MethodCallExpr n, StyleContext ctx) {
    if (!LOG_METHOD_NAMES.contains(n.getNameAsString())) return;
    // Walk the argument tree for sensitive getters.
    for (var arg : n.getArguments()) {
      if (containsSensitiveGetter(arg)) {
        int line = n.getBegin().map(p -> p.line).orElse(-1);
        int col = n.getBegin().map(p -> p.column).orElse(-1);
        String key = line + "|" + col + "|leak";
        if (reported.add(key)) {
          ctx.report(
              line,
              col,
              DEFAULT_RULE,
              "Log call carries a sensitive value "
                  + "(session id, password, etc.) — "
                  + "strip before logging (CWE-533/534)",
              RuleDef.Severity.MEDIUM,
              n.toString());
        }
        return;
      }
    }
  }

  private boolean containsSensitiveGetter(com.github.javaparser.ast.expr.Expression e) {
    if (e instanceof MethodCallExpr mc) {
      if (SENSITIVE_METHODS.contains(mc.getNameAsString())) return true;
      for (var sub : mc.getArguments()) {
        if (containsSensitiveGetter(sub)) return true;
      }
      if (mc.getScope().isPresent() && containsSensitiveGetter(mc.getScope().get())) {
        return true;
      }
    }
    if (e instanceof com.github.javaparser.ast.expr.BinaryExpr be) {
      if (containsSensitiveGetter(be.getLeft())) return true;
      if (containsSensitiveGetter(be.getRight())) return true;
    }
    if (e instanceof com.github.javaparser.ast.expr.EnclosedExpr ee) {
      return containsSensitiveGetter(ee.getInner());
    }
    return false;
  }
}
