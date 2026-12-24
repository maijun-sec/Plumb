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
 * C1: AST-style CWE-546 (Suspicious Comment) checker.
 */
package io.github.maijunsec.plumb.style.style;

// Note: this checker needs cross-cutting enumeration (getAllContainedComments
// getOrphanComments). The Comment / LineComment / BlockComment types are
// not in the AstChecker interface, so per-type visit wouldn't be dispatched.
// We keep visit(CompilationUnit) as a legitimate cross-file scan, justified
// by the orphan-comment requirement. Add a TODO for future dispatcher
// extension to support per-Comment dispatch.

import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.comments.BlockComment;
import com.github.javaparser.ast.comments.Comment;
import com.github.javaparser.ast.comments.LineComment;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** CWE-546: Suspicious Comment. */
public final class SuspiciousCommentCheck implements AstChecker {

  private static final List<String> SUSPICIOUS_KEYWORDS =
      List.of("BUG", "FIXME", "HACK", "LATER", "TODO");

  private static final Pattern SUSPICIOUS_RE;

  static {
    StringBuilder sb = new StringBuilder("^\\s*(?:");
    for (int i = 0; i < SUSPICIOUS_KEYWORDS.size(); i++) {
      if (i > 0) sb.append('|');
      sb.append(Matcher.quoteReplacement(SUSPICIOUS_KEYWORDS.get(i)));
    }
    sb.append(")\\b");
    SUSPICIOUS_RE = Pattern.compile(sb.toString(), Pattern.CASE_INSENSITIVE);
  }

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-suspicious-comment", "SUSPICIOUS_COMMENT"),
          "Suspicious comment indicating unfinished or buggy code (CWE-546)",
          RuleDef.Severity.INFO,
          RuleDef.Type.BAD_PRACTICE,
          List.of("CWE-546"),
          "io.github.maijunsec.plumb.style.style.SuspiciousCommentCheck",
          true,
          List.of("ast-style-suspicious-comment-style", "suspicious-comment"));

  @Override
  public String name() {
    return "suspicious-comment";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(CompilationUnit n, StyleContext ctx) {
    for (Comment c : n.getAllContainedComments()) {
      if (c instanceof LineComment lc) {
        checkComment(lc.getContent(), lc.getBegin().map(p -> p.line).orElse(-1), "line", ctx);
      } else if (c instanceof BlockComment bc) {
        checkComment(bc.getContent(), bc.getBegin().map(p -> p.line).orElse(-1), "block", ctx);
      }
    }
    for (Comment c : n.getOrphanComments()) {
      if (c instanceof LineComment lc) {
        checkComment(lc.getContent(), lc.getBegin().map(p -> p.line).orElse(-1), "line", ctx);
      } else if (c instanceof BlockComment bc) {
        checkComment(bc.getContent(), bc.getBegin().map(p -> p.line).orElse(-1), "block", ctx);
      }
    }
  }

  private void checkComment(String content, int line, String kind, StyleContext ctx) {
    if (content == null) return;
    Matcher m = SUSPICIOUS_RE.matcher(content);
    if (!m.find()) return;
    String kw = m.group().trim().toUpperCase();
    ctx.report(
        line,
        -1,
        DEFAULT_RULE,
        "Suspicious `" + kw + "` " + kind + " comment indicates unfinished or buggy code (CWE-546)",
        RuleDef.Severity.LOW,
        kw);
  }
}
