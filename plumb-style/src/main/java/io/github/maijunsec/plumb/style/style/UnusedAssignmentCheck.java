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

import com.github.javaparser.Position;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * A store whose value can never be read again (UNUSED_ASSIGNMENT).
 *
 * <p>The first version flagged every {@code x = ...;} statement: it could not tell a dead store
 * from a live one, so it reported the store that feeds the very next line. The judgement is now the
 * dead-store question: <b>is there a read after this store that can still observe the value it
 * wrote?</b>
 *
 * <p>The occurrences of the name after the store are collected from the store's scope -- the
 * enclosing method when the name is one of its locals or parameters, the compilation unit when it
 * is a field, because another method may read a field -- and ordered by source position. An
 * occurrence that is the target of a plain {@code =} is an overwrite rather than a read. A read is
 * a witness that keeps the store alive unless an overwrite always runs before it, which is the case
 * when that overwrite sits in the read's own block or in a block that encloses it; an overwrite
 * nested deeper than the read's own block may not run, so it does not block the read. The
 * right-hand side of an assignment is evaluated before its target is written, so {@code x = x + 1}
 * reads the stored value and its own target does not block that read.
 *
 * <p>Only a plain name is a store to a variable: {@code a[0] = x} and {@code o.f = x} write into
 * something that was already read, so they are not this rule's subject.
 *
 * <p>What the rule deliberately does not see: a read that only happens on a path the source order
 * does not express (a read textually before the store in a loop body), a branch that a constant
 * condition makes unreachable, and a store whose value escapes through a call the AST cannot
 * follow. All three leave the rule silent rather than guessing.
 */
public final class UnusedAssignmentCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-unused-assignment", "UNUSED_ASSIGNMENT"),
          "variable is assigned but never used (or overwritten immediately)",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.BUG,
          List.of("CWE-563"),
          "io.github.maijunsec.plumb.style.UnusedAssignmentCheck",
          true,
          List.of("ast-style-unused-assignment", "unused-assignment"));

  @Override
  public String name() {
    return "unused-assignment";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ExpressionStmt n, StyleContext ctx) {
    if (!(n.getExpression() instanceof AssignExpr a)) return;
    if (a.getOperator() != AssignExpr.Operator.ASSIGN) return;
    // `a[0] = x` and `o.f = x` read the name they write into; they are not a store to a variable.
    if (!(a.getTarget() instanceof NameExpr target)) return;
    String name = target.getNameAsString();
    if (isLiveStore(target, name)) return;
    int line = n.getBegin().map(p -> p.line).orElse(-1);
    int col = n.getBegin().map(p -> p.column).orElse(-1);
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "Assignment to '" + name + "' : verify the value is used",
        RuleDef.Severity.LOW,
        name);
  }

  /**
   * True when some read after this store can still observe the value it wrote.
   *
   * <p>The occurrences of the name after the store are walked in source order. An occurrence that
   * is the target of a plain {@code =} is an overwrite, not a read, so it is not itself a witness;
   * but it does block a later read when it always runs before that read -- which is what "sits in
   * the read's own block, or in a block that encloses it" says. A read that survives is a witness
   * and the store is live.
   */
  private static boolean isLiveStore(NameExpr target, String name) {
    Position at = target.getBegin().orElse(null);
    if (at == null) return true; // no position: nothing can be ordered, so stay quiet.
    Node scope = scopeOf(target, name);
    if (scope == null) return true;

    List<NameExpr> after = new ArrayList<>();
    for (NameExpr e : scope.findAll(NameExpr.class)) {
      if (e == target) continue;
      if (!name.equals(e.getNameAsString())) continue;
      Position p = e.getBegin().orElse(null);
      if (p == null) continue;
      if (p.compareTo(at) <= 0) continue;
      after.add(e);
    }
    if (after.isEmpty()) return false; // nothing mentions the name again: the store is dead.
    after.sort(Comparator.comparing(e -> e.getBegin().orElseThrow()));

    for (NameExpr read : after) {
      if (isPlainAssignTarget(read)) continue; // an overwrite is not a read.
      if (!isBlocked(read, after)) return true;
    }
    return false;
  }

  /**
   * Is this read reached only after an overwrite that always runs before it? An overwrite always
   * runs before the read when it is in the read's own block or in a block that encloses it. An
   * overwrite in a block nested deeper than the read's own is not counted: the branch around it may
   * not be taken, and then the read still sees the stored value.
   */
  private static boolean isBlocked(NameExpr read, List<NameExpr> after) {
    Position readAt = read.getBegin().orElse(null);
    BlockStmt readBlock = read.findAncestor(BlockStmt.class).orElse(null);
    if (readAt == null || readBlock == null) return false;
    Node readParent = read.findAncestor(AssignExpr.class).orElse(null);
    for (NameExpr candidate : after) {
      Position p = candidate.getBegin().orElse(null);
      if (p == null || p.compareTo(readAt) >= 0) continue;
      if (!isPlainAssignTarget(candidate)) continue;
      // `x = x + 1` reads the name before it overwrites it: the assignment's own target does not
      // block a read that sits inside that assignment's value.
      if (candidate.getParentNode().orElse(null) == readParent) continue;
      BlockStmt candidateBlock = candidate.findAncestor(BlockStmt.class).orElse(null);
      if (candidateBlock == null) continue;
      for (Node up = readBlock; up != null; up = up.getParentNode().orElse(null)) {
        if (up == candidateBlock) return true;
      }
    }
    return false;
  }

  /** Is this occurrence the target of a plain {@code =} (as opposed to any kind of read)? */
  private static boolean isPlainAssignTarget(NameExpr e) {
    Node parent = e.getParentNode().orElse(null);
    return parent instanceof AssignExpr a
        && a.getTarget() == e
        && a.getOperator() == AssignExpr.Operator.ASSIGN;
  }

  /**
   * The node whose occurrences of {@code name} decide the store: the enclosing method when the name
   * is one of its locals or parameters, the compilation unit when it is a field or when there is no
   * enclosing method at all.
   */
  private static Node scopeOf(NameExpr target, String name) {
    MethodDeclaration method = target.findAncestor(MethodDeclaration.class).orElse(null);
    if (method != null && declaresLocally(method, name)) return method;
    return target.findCompilationUnit().orElse(null);
  }

  private static boolean declaresLocally(MethodDeclaration method, String name) {
    for (VariableDeclarator v : method.findAll(VariableDeclarator.class)) {
      if (v.getNameAsString().equals(name)) return true;
    }
    for (Parameter p : method.getParameters()) {
      if (p.getNameAsString().equals(name)) return true;
    }
    return false;
  }
}
