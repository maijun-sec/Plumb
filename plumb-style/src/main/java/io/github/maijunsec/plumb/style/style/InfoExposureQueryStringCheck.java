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

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.ArrayAccessExpr;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.BooleanLiteralExpr;
import com.github.javaparser.ast.expr.CastExpr;
import com.github.javaparser.ast.expr.CharLiteralExpr;
import com.github.javaparser.ast.expr.DoubleLiteralExpr;
import com.github.javaparser.ast.expr.EnclosedExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.IntegerLiteralExpr;
import com.github.javaparser.ast.expr.LongLiteralExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.NullLiteralExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.expr.TextBlockLiteralExpr;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * User-controlled input in a SQL query string (CWE-89).
 *
 * <p>Heuristic: flag a {@code StringLiteralExpr} that reads like a query ({@code "select ..."},
 * {@code "from ..."}, {@code "insert ..."}, {@code "update ..."}, {@code "delete ..."}, {@code
 * "merge ..."}) <em>and</em> that some value which is not provably a constant gets interpolated
 * into.
 *
 * <p>The first version flagged the literal alone, which made the rule report a static query, a
 * fully parameterised {@code prepareStatement("... where name=?")}, and a query that concatenates a
 * value the method itself proves to be a literal. Those three shapes carry no user input at all.
 * The judgement is therefore two questions, asked in this order:
 *
 * <ol>
 *   <li><b>Is anything interpolated into this query?</b> The literal has to sit in a {@code +}
 *       chain, or be bound to a name -- through parentheses or a cast as well -- that is later
 *       concatenated, {@code +=}-appended or {@code append(...)}-ed with something else in the same
 *       scope, or be the format string of {@code String.format(fmt, args...)}, {@code
 *       String.format(locale, fmt, args...)} or {@code "...".formatted(args...)}: the arguments
 *       after the format string are the interpolated values.
 *   <li><b>Can every interpolated value be proved constant in the enclosing method?</b> A value is
 *       proved constant when the local variable behind it is assigned nothing but literals (and
 *       concatenations of literals) inside the method, optionally through one pure {@code String}
 *       call such as {@code split} / {@code trim} / {@code substring} whose arguments are constant.
 *       A parameter, a field, a variable with no assignment in the method, or any assignment whose
 *       right-hand side is not provable is <em>not</em> constant -- the rule then reports.
 * </ol>
 *
 * <p>AST-only: there is no data flow here, so "not provably constant" is the conservative answer
 * and the rule reports on it. What the rule deliberately does not see: a literal handed to a helper
 * method that builds the query, a value that only becomes user input in another method, and a
 * format call it does not recognise -- {@code MessageFormat.format}, a {@code Formatter}, or a
 * {@code String.format} whose first argument it cannot tell is a {@code Locale}.
 */
public final class InfoExposureQueryStringCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-style-info-exposure-querystring", "INFO_EXPOSURE_QUERYSTRING"),
          "Possible user input in a SQL/JPQL string literal (CWE-89)",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.SECURITY,
          List.of("CWE-89"),
          "io.github.maijunsec.plumb.style.InfoExposureQueryStringCheck",
          true,
          List.of("ast-style-info-exposure-querystring-style", "info-exposure-querystring"));

  /**
   * The {@code String} methods whose result depends on the receiver and on its arguments only, so a
   * constant receiver with constant arguments yields a constant result. Deliberately small: a
   * method that is not listed makes the value unknown, and an unknown value is reported.
   */
  private static final Set<String> PURE_STRING_METHODS =
      Set.of(
          "split",
          "trim",
          "strip",
          "substring",
          "toLowerCase",
          "toUpperCase",
          "replace",
          "replaceAll",
          "replaceFirst",
          "concat",
          "toString",
          "intern",
          "repeat");

  /** The builders whose {@code append} is a string interpolation the literal can end up in. */
  private static final Set<String> APPENDER_TYPES = Set.of("StringBuilder", "StringBuffer");

  @Override
  public String name() {
    return "info-exposure-querystring";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(StringLiteralExpr s, StyleContext ctx) {
    String v = s.getValue();
    if (v == null || !looksLikeQuery(v)) return;

    MethodDeclaration method = s.findAncestor(MethodDeclaration.class).orElse(null);
    List<Expression> interpolations = interpolations(s, method);
    for (Expression e : interpolations) {
      if (hasOperandThatIsNotProvablyConstant(e, method)) {
        report(s, v, ctx);
        return;
      }
    }
  }

  private static void report(StringLiteralExpr s, String v, StyleContext ctx) {
    int line = s.getBegin().map(p -> p.line).orElse(-1);
    int col = s.getBegin().map(p -> p.column).orElse(-1);
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "Possible user-controlled string in a SQL/JPQL query ("
            + v
            + ") - use PreparedStatement / named parameters instead (CWE-89).",
        RuleDef.Severity.MEDIUM,
        "query-string:" + v);
  }

  private static boolean looksLikeQuery(String v) {
    String low = v.toLowerCase(Locale.ROOT);
    return low.startsWith("select ")
        || low.startsWith("from ")
        || low.startsWith("insert ")
        || low.startsWith("update ")
        || low.startsWith("delete ")
        || low.startsWith("merge ");
  }

  // ── question 1: is anything interpolated into this query? ──

  /**
   * Every expression that interpolates a value into the query this literal belongs to. Empty when
   * the literal is a complete query on its own and nothing is ever concatenated onto it.
   */
  private static List<Expression> interpolations(StringLiteralExpr s, MethodDeclaration method) {
    List<Expression> out = new ArrayList<>();
    Expression chain = concatChainOf(s);
    if (chain != null) out.add(chain);
    List<Expression> formatted = formatArgumentsOf(s);
    if (formatted != null) out.addAll(formatted);
    if (!out.isEmpty()) return out;
    String bound = boundName(s);
    if (bound == null) return out;
    Node scope = method != null ? method : s.findCompilationUnit().orElse(null);
    if (scope == null) return out;
    for (BinaryExpr b : scope.findAll(BinaryExpr.class)) {
      if (b.getOperator() != BinaryExpr.Operator.PLUS) continue;
      if (operandsOf(b).stream().anyMatch(o -> isDirectReadOf(o, bound))) out.add(b);
    }
    for (AssignExpr a : scope.findAll(AssignExpr.class)) {
      if (a.getOperator() == AssignExpr.Operator.PLUS && isDirectReadOf(a.getTarget(), bound)) {
        out.add(a.getValue());
      }
    }
    for (MethodCallExpr c : scope.findAll(MethodCallExpr.class)) {
      if (!"append".equals(c.getNameAsString())) continue;
      if (c.getScope().isPresent() && isDirectReadOf(c.getScope().get(), bound)) out.add(c);
    }
    return out;
  }

  /** The outermost {@code +} chain the literal sits in, or null when it sits in none. */
  private static Expression concatChainOf(StringLiteralExpr s) {
    Expression top = null;
    Node parent = s.getParentNode().orElse(null);
    while (parent instanceof EnclosedExpr
        || parent instanceof CastExpr
        || (parent instanceof BinaryExpr b && b.getOperator() == BinaryExpr.Operator.PLUS)) {
      if (parent instanceof BinaryExpr b && b.getOperator() == BinaryExpr.Operator.PLUS) top = b;
      parent = parent.getParentNode().orElse(null);
    }
    return top;
  }

  /** The name this literal is bound to, when it is bound to one; null otherwise. */
  private static String boundName(StringLiteralExpr s) {
    Node direct = s.getParentNode().orElse(null);
    if (direct instanceof ObjectCreationExpr creation
        && APPENDER_TYPES.contains(creation.getType().getNameAsString())) {
      Node[] up = unwrapToParent(creation);
      return nameOfBinding(up[0], up[1]);
    }
    Node[] up = unwrapToParent(s);
    return nameOfBinding(up[0], up[1]);
  }

  /** The declared or assigned name, when {@code node} is the initializer / the assigned value. */
  private static String nameOfBinding(Node node, Node parent) {
    if (parent instanceof VariableDeclarator decl
        && decl.getInitializer().isPresent()
        && decl.getInitializer().get() == node) {
      return decl.getNameAsString();
    }
    if (parent instanceof AssignExpr assign && assign.getValue() == node) {
      Expression target = assign.getTarget();
      if (target instanceof NameExpr name) return name.getNameAsString();
    }
    return null;
  }

  /**
   * The node itself and its parent, after climbing through parentheses and casts: {@code ("select
   * ...")} binds to the same name as {@code "select ..."} does.
   */
  private static Node[] unwrapToParent(Node start) {
    Node node = start;
    Node parent = node.getParentNode().orElse(null);
    while (parent instanceof EnclosedExpr || parent instanceof CastExpr) {
      node = parent;
      parent = parent.getParentNode().orElse(null);
    }
    return new Node[] {node, parent};
  }

  /**
   * The values a format call interpolates into this literal when the literal is the format string:
   * the arguments after it in {@code String.format(fmt, args...)} / {@code String.format(locale,
   * fmt, args...)}, or the arguments of {@code "...".formatted(args...)}. Null when the literal is
   * not a format string; an empty list when the call interpolates nothing into it.
   */
  private static List<Expression> formatArgumentsOf(StringLiteralExpr s) {
    // The format string may itself be a '+' chain ("select ... %s" + suffix), so climb through the
    // chain as well as through parentheses and casts before looking for the call.
    Node node = s;
    Node parent = node.getParentNode().orElse(null);
    while (parent instanceof EnclosedExpr
        || parent instanceof CastExpr
        || (parent instanceof BinaryExpr chain
            && chain.getOperator() == BinaryExpr.Operator.PLUS)) {
      node = parent;
      parent = parent.getParentNode().orElse(null);
    }
    if (!(parent instanceof MethodCallExpr call)) return null;
    if ("formatted".equals(call.getNameAsString())
        && call.getScope().isPresent()
        && call.getScope().get() == node) {
      return new ArrayList<>(call.getArguments());
    }
    if (!"format".equals(call.getNameAsString()) || !isStaticStringScope(call)) return null;
    List<Expression> args = call.getArguments();
    int index = -1;
    for (int i = 0; i < args.size(); i++) {
      if (args.get(i) == node) {
        index = i;
        break;
      }
    }
    if (index == 0) return new ArrayList<>(args.subList(1, args.size()));
    if (index == 1 && looksLikeLocale(args.get(0))) {
      return new ArrayList<>(args.subList(2, args.size()));
    }
    return null;
  }

  /**
   * Is this call made on {@code String} itself -- {@code String.format}, {@code
   * java.lang.String.format}?
   */
  private static boolean isStaticStringScope(MethodCallExpr call) {
    if (call.getScope().isEmpty()) return false;
    Expression scope = call.getScope().get();
    if (scope instanceof NameExpr name) return "String".equals(name.getNameAsString());
    if (scope instanceof FieldAccessExpr field) return "String".equals(field.getNameAsString());
    return false;
  }

  /**
   * The {@code String.format(Locale, String, Object...)} overload puts a locale first. It is
   * recognised by name only: anything else leaves the literal alone rather than guessing that the
   * argument before the format string is not interpolated.
   */
  private static boolean looksLikeLocale(Expression e) {
    return e.toString().toLowerCase(Locale.ROOT).contains("locale");
  }

  /**
   * Is this expression a plain read of the name -- the variable itself, an element of it, or a
   * field of it? A call on the name ({@code sql.length()}) is not: what it yields is not the query.
   */
  private static boolean isDirectReadOf(Expression e, String name) {
    if (e instanceof NameExpr n) return n.getNameAsString().equals(name);
    if (e instanceof ArrayAccessExpr a) return isDirectReadOf(a.getName(), name);
    if (e instanceof FieldAccessExpr f) return isDirectReadOf(f.getScope(), name);
    if (e instanceof EnclosedExpr enclosed) return isDirectReadOf(enclosed.getInner(), name);
    if (e instanceof CastExpr cast) return isDirectReadOf(cast.getExpression(), name);
    return false;
  }

  // ── question 2: can every interpolated value be proved constant? ──

  /**
   * True when at least one operand of the interpolation is not provably a constant -- which is the
   * conservative answer for a parameter, a field, a call result, or a local the method assigns
   * something else to.
   */
  private static boolean hasOperandThatIsNotProvablyConstant(
      Expression e, MethodDeclaration method) {
    for (Expression operand : operandsOf(e)) {
      if (!isProvablyConstant(operand, method, 0, new HashSet<>(), null)) return true;
    }
    return false;
  }

  /** The leaves of a {@code +} chain (or the arguments of an {@code append}). */
  private static List<Expression> operandsOf(Expression e) {
    List<Expression> out = new ArrayList<>();
    collectOperands(e, out);
    return out;
  }

  private static void collectOperands(Expression e, List<Expression> out) {
    if (e instanceof BinaryExpr b && b.getOperator() == BinaryExpr.Operator.PLUS) {
      collectOperands(b.getLeft(), out);
      collectOperands(b.getRight(), out);
      return;
    }
    if (e instanceof EnclosedExpr enclosed) {
      collectOperands(enclosed.getInner(), out);
      return;
    }
    if (e instanceof CastExpr cast) {
      collectOperands(cast.getExpression(), out);
      return;
    }
    if (e instanceof MethodCallExpr call && "append".equals(call.getNameAsString())) {
      for (Expression arg : call.getArguments()) collectOperands(arg, out);
      return;
    }
    out.add(e);
  }

  /**
   * @param selfName the name whose own assignments are being proved, when this expression is one of
   *     them and reads the name itself ({@code sql = sql + x}); a read of that name then counts as
   *     constant, because every other assignment to it is required to be constant too. Null
   *     everywhere else, so a cycle between two different names stays unknown.
   */
  private static boolean isProvablyConstant(
      Expression e, MethodDeclaration method, int depth, Set<String> visiting, String selfName) {
    if (e instanceof StringLiteralExpr
        || e instanceof TextBlockLiteralExpr
        || e instanceof CharLiteralExpr
        || e instanceof IntegerLiteralExpr
        || e instanceof LongLiteralExpr
        || e instanceof DoubleLiteralExpr
        || e instanceof BooleanLiteralExpr
        || e instanceof NullLiteralExpr) {
      return true;
    }
    if (e instanceof EnclosedExpr enclosed) {
      return isProvablyConstant(enclosed.getInner(), method, depth, visiting, selfName);
    }
    if (e instanceof CastExpr cast) {
      return isProvablyConstant(cast.getExpression(), method, depth, visiting, selfName);
    }
    if (e instanceof BinaryExpr b && b.getOperator() == BinaryExpr.Operator.PLUS) {
      return isProvablyConstant(b.getLeft(), method, depth, visiting, selfName)
          && isProvablyConstant(b.getRight(), method, depth, visiting, selfName);
    }
    if (e instanceof ArrayAccessExpr a) {
      // The element of an array carries the array's provenance; the index does not change it.
      return isProvablyConstant(a.getName(), method, depth, visiting, selfName);
    }
    if (e instanceof NameExpr n) {
      if (selfName != null && n.getNameAsString().equals(selfName)) return true;
      return isNameProvablyConstant(n.getNameAsString(), method, depth, visiting);
    }
    if (e instanceof MethodCallExpr call) {
      return isPureCallOnConstant(call, method, depth, visiting, selfName);
    }
    // A field access, a conditional, an assignment, an object creation, ... : unknown.
    return false;
  }

  private static boolean isPureCallOnConstant(
      MethodCallExpr call,
      MethodDeclaration method,
      int depth,
      Set<String> visiting,
      String selfName) {
    if (method == null || depth > 2) return false;
    if (!PURE_STRING_METHODS.contains(call.getNameAsString())) return false;
    if (call.getScope().isEmpty() || !(call.getScope().get() instanceof NameExpr scope)) {
      return false;
    }
    for (Expression arg : call.getArguments()) {
      if (!isProvablyConstant(arg, method, depth, visiting, selfName)) return false;
    }
    if (selfName != null && scope.getNameAsString().equals(selfName)) return true;
    return isNameProvablyConstant(scope.getNameAsString(), method, depth + 1, visiting);
  }

  /**
   * Does this value accumulate onto the name itself -- {@code sql + x}, or a pure {@code String}
   * call on it? That is the one shape where a read of the name is not a cycle: what it reads is the
   * value the other assignments are already required to prove constant.
   */
  private static boolean isSelfAccumulation(Expression value, String name) {
    for (Expression leaf : operandsOf(value)) {
      if (isDirectReadOf(leaf, name)) return true;
    }
    if (value instanceof MethodCallExpr call
        && PURE_STRING_METHODS.contains(call.getNameAsString())
        && call.getScope().isPresent()
        && isDirectReadOf(call.getScope().get(), name)) {
      return true;
    }
    return false;
  }

  /**
   * A name is provably constant when it is a local variable of the method (never a parameter, never
   * a field) and every assignment to it inside the method is provably constant. No assignment at
   * all means unknown: the value comes from somewhere this method does not show.
   */
  private static boolean isNameProvablyConstant(
      String name, MethodDeclaration method, int depth, Set<String> visiting) {
    if (method == null) return false;
    if (visiting.contains(name)) return false;
    if (method.getParameters().stream().anyMatch(p -> p.getNameAsString().equals(name))) {
      return false;
    }

    List<Expression> values = new ArrayList<>();
    boolean declaredLocally = false;
    for (VariableDeclarator decl : method.findAll(VariableDeclarator.class)) {
      if (!decl.getNameAsString().equals(name)) continue;
      declaredLocally = true;
      decl.getInitializer().ifPresent(values::add);
    }
    if (!declaredLocally) return false;

    for (AssignExpr assign : method.findAll(AssignExpr.class)) {
      Expression target = assign.getTarget();
      if (target instanceof NameExpr n && n.getNameAsString().equals(name)) {
        values.add(assign.getValue());
      } else if (target instanceof ArrayAccessExpr a) {
        Expression arrayName = a.getName();
        if (arrayName instanceof NameExpr n && n.getNameAsString().equals(name)) {
          return false; // an element store can put anything into the array
        }
      }
    }
    if (values.isEmpty()) return false;

    Set<String> next = new HashSet<>(visiting);
    next.add(name);
    for (Expression value : values) {
      String self = isSelfAccumulation(value, name) ? name : null;
      if (!isProvablyConstant(value, method, depth, next, self)) return false;
    }
    return true;
  }
}
