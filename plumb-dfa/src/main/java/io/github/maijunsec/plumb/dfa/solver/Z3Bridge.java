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
package io.github.maijunsec.plumb.dfa.solver;

import com.microsoft.z3.ArithExpr;
import com.microsoft.z3.BoolExpr;
import com.microsoft.z3.Context;
import com.microsoft.z3.Expr;
import com.microsoft.z3.IntExpr;
import com.microsoft.z3.IntNum;
import com.microsoft.z3.Solver;
import com.microsoft.z3.Status;
import java.util.Map;
import java.util.Set;

/**
 * Real Z3 native bridge.
 *
 * <p>Wraps the {@code com.microsoft.z3} package (vendored as {@code tools.aqua:z3-turnkey:4.14.0})
 * to evaluate the same {@link SolverZ3Bridge} predicate DSL the {@link LocalSolverBridge} uses.
 * Production code can swap the bridge via {@link
 * io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase#setSolverBridge} without touching the
 * checker logic.
 *
 * <h2>Why two bridges?</h2>
 *
 * <p>{@link LocalSolverBridge} is a pure-Java recursive-descent parser + interpreter. It always
 * works (no native lib required) but is bounded to the subset of expressions we explicitly handle
 * (numbers, strings, bool, basic arithmetic, comparisons). The Z3 bridge handles the same DSL by
 * re-using the {@link LocalSolverBridge}'s parser and feeding the resulting {@link BoolExpr} AST to
 * a real {@link com.microsoft.z3.Solver}. If the native Z3 lib is missing or the solver is
 * unreachable, the bridge falls back to {@link LocalSolverBridge}'s result so the caller never
 * blocks on a missing native lib.
 *
 * <p>The fallback is asked <b>the same question</b> the native bridge was asked, not the other kind
 * of question this bridge can answer. Asking the other kind would make the engine's behaviour
 * depend on whether the machine happens to have the native library — the same code, two answers.
 */
public final class Z3Bridge implements SolverZ3Bridge {

  private final SolverZ3Bridge fallback;

  public Z3Bridge() {
    this(new LocalSolverBridge());
  }

  public Z3Bridge(SolverZ3Bridge fallback) {
    this.fallback = fallback;
  }

  @Override
  public Result check(String predicate, Map<String, Object> bindings) {
    if (predicate == null || predicate.isBlank()) {
      return Result.SAT;
    }
    Result nativeResult = nativeCheck(predicate, bindings == null ? Map.of() : bindings, false);
    return nativeResult != null ? nativeResult : fallback.check(predicate, bindings);
  }

  /**
   * {@inheritDoc}
   *
   * <p>The native library already answers this question the way it is asked: an identifier it is
   * not given becomes an integer CONSTANT ({@code mkIntConst}), and Z3 then decides whether the
   * formula has a satisfying assignment.
   *
   * <p>When the native library is not available, the fallback is asked THE SAME QUESTION rather
   * than the evaluation question — which is what makes the answer the same on a machine with the
   * library and a machine without it. Falling back to {@code fallback.check} instead would answer
   * "satisfiable" for every formula, and the engine's behaviour would depend on the machine.
   */
  @Override
  public Result checkSatisfiable(String predicate) {
    if (predicate == null || predicate.isBlank()) {
      return Result.SAT;
    }
    Result nativeResult = nativeCheck(predicate, Map.of(), true);
    return nativeResult != null ? nativeResult : fallback.checkSatisfiable(predicate);
  }

  /**
   * The native library's answer, or {@code null} when it could not be asked.
   *
   * <p>{@code null} means "no answer from Z3": the library is missing, the context could not be
   * created, or the predicate could not be parsed. The caller then decides what to do — the
   * evaluation question falls back to evaluating, the satisfiability question falls back to the
   * pure-Java decision.
   *
   * @param satisfiability whether the question is the SATISFIABILITY one; the EVALUATION question
   *     cannot be answered for an identifier that was not given a value, and says so
   */
  private Result nativeCheck(
      String predicate, Map<String, Object> bindings, boolean satisfiability) {
    // The native library's loader unpacks about 18 MB into a temporary
    // directory and cannot delete it -- the loaded library is locked -- so
    // every process that touches Z3 leaves one behind. The cleanup removes
    // the ones earlier processes left. It runs BEFORE the library is loaded,
    // so the directory this process is about to create cannot be one of the
    // candidates.
    Z3NativeLibraryCleaner.clean();
    try (Context ctx = new Context()) {
      Solver solver = ctx.mkSolver();
      Z3AstBuilder builder = new Z3AstBuilder(ctx, bindings);
      BoolExpr ast;
      try {
        ast = builder.parse(predicate);
      } catch (Exception e) {
        // Malformed input — the caller falls back.
        return null;
      }
      // The EVALUATION question needs a value for every identifier: one it was not given is a
      // value this bridge cannot produce, so the predicate cannot be evaluated at all. The answer
      // is "satisfiable", because the path might be reachable. The SATISFIABILITY question is
      // different: an identifier it was not given is a FREE variable, and the question is whether
      // some assignment of it satisfies the predicate.
      if (!satisfiability && builder.sawUnboundIdentifier()) {
        return Result.SAT;
      }
      solver.add(ast);
      Status s = solver.check();
      switch (s) {
        case SATISFIABLE:
          return Result.SAT;
        case UNSATISFIABLE:
          return Result.UNSAT;
        case UNKNOWN:
          return Result.UNKNOWN;
        default:
          return Result.UNKNOWN;
      }
    } catch (Throwable t) {
      // Native Z3 not available
      // (ClassNotFoundException,
      // UnsatisfiedLinkError,
      // Z3Exception, etc.) — no answer
      // from the native library.
      return null;
    }
  }

  @Override
  public Set<String> referencedVars(String predicate) {
    return fallback.referencedVars(predicate);
  }

  /**
   * Recursive-descent parser that emits Z3 expressions. Mirrors {@link LocalSolverBridge}'s grammar
   * exactly. {@code NUMBER} → Int, {@code STRING} → Int 0 (we don't model Z3's String theory here),
   * {@code BOOL} → Bool, {@code IDENT} → looked up in {@code bindings} (Int).
   */
  private static final class Z3AstBuilder {
    private final java.util.List<String> tokens = new java.util.ArrayList<>();
    private int pos;
    private final Context ctx;
    private final java.util.Map<String, Object> bindings;

    /**
     * The free constants, ONE per name.
     *
     * <p>The map makes an invariant explicit: the identifier {@code x} is the SAME variable in
     * every place it appears in one predicate, so {@code (x > 5) && (x < 3)} is a claim about one
     * value and not about two.
     *
     * <p>What the map is <b>not</b> is a fix. {@code Context.mkIntConst} already shares same-name
     * constants inside one context — measured: two calls return the same AST id, and a solver over
     * two such calls refutes {@code (x > 5) && (x < 3)} — so this map is not load-bearing, and the
     * mutation battery carries a control that says exactly that ({@code CONSTANTS-MAP-REDUNDANT}).
     * It is kept because a reader of this file should not have to know Z3's hash-consing behaviour
     * to know that the two comparisons are about one value.
     *
     * <p>The reason the engine never got this answer was not the constant: it never asked the
     * question. See {@link
     * io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase#isPathSuppressed}, which used to hand
     * the solver only the pair of guards it had already decided arithmetically.
     */
    private final java.util.Map<String, IntExpr> freeConstants = new java.util.HashMap<>();

    /** Whether the predicate named an identifier that was not given a value. */
    private boolean sawUnboundIdentifier;

    Z3AstBuilder(Context ctx, java.util.Map<String, Object> bindings) {
      this.ctx = ctx;
      this.bindings = bindings;
    }

    /** Whether the predicate named an identifier that was not given a value. */
    boolean sawUnboundIdentifier() {
      return sawUnboundIdentifier;
    }

    BoolExpr parse(String predicate) {
      tokens.clear();
      pos = 0;
      tokens.addAll(tokenize(predicate));
      Expr value = parseOr();
      if (value instanceof BoolExpr b) {
        return b;
      }
      // A predicate that is not a comparison carries no claim for the solver to
      // check. The local bridge answers SAT for it, and so does this one.
      return ctx.mkTrue();
    }

    private Expr parseOr() {
      Expr left = parseAnd();
      while (pos < tokens.size() && tokens.get(pos).equals("||")) {
        pos++;
        Expr right = parseAnd();
        left = ctx.mkOr(asBool(left), asBool(right));
      }
      return left;
    }

    private Expr parseAnd() {
      Expr left = parseNot();
      while (pos < tokens.size() && tokens.get(pos).equals("&&")) {
        pos++;
        Expr right = parseNot();
        left = ctx.mkAnd(asBool(left), asBool(right));
      }
      return left;
    }

    private Expr parseNot() {
      if (pos < tokens.size() && tokens.get(pos).equals("!")) {
        pos++;
        return ctx.mkNot(asBool(parseNot()));
      }
      return parseCmp();
    }

    private Expr parseCmp() {
      Expr left = parseAddSub();
      if (pos >= tokens.size()) {
        return left;
      }
      String op = tokens.get(pos);
      if (op.equals("==")
          || op.equals("!=")
          || op.equals("<")
          || op.equals("<=")
          || op.equals(">")
          || op.equals(">=")) {
        pos++;
        Expr right = parseAddSub();
        if (op.equals("==")) {
          return ctx.mkEq(asInt(left), asInt(right));
        } else if (op.equals("!=")) {
          return ctx.mkNot(ctx.mkEq(asInt(left), asInt(right)));
        } else if (op.equals("<")) {
          return ctx.mkLt(asInt(left), asInt(right));
        } else if (op.equals("<=")) {
          return ctx.mkLe(asInt(left), asInt(right));
        } else if (op.equals(">")) {
          return ctx.mkGt(asInt(left), asInt(right));
        } else {
          return ctx.mkGe(asInt(left), asInt(right));
        }
      }
      // No comparison operator follows, so the expression's VALUE is the value
      // of the comparison. The local bridge reads it the same way, and it is
      // what makes "(1 + 32767)" the number 32768 rather than a claim about it.
      return left;
    }

    private Expr parseAddSub() {
      Expr left = parseMulDiv();
      while (pos < tokens.size() && (tokens.get(pos).equals("+") || tokens.get(pos).equals("-"))) {
        String op = tokens.get(pos);
        pos++;
        Expr right = parseMulDiv();
        if (op.equals("+")) {
          left = ctx.mkAdd(asInt(left), asInt(right));
        } else {
          left = ctx.mkSub(asInt(left), asInt(right));
        }
      }
      return left;
    }

    private Expr parseMulDiv() {
      Expr left = parseAtom();
      while (pos < tokens.size() && (tokens.get(pos).equals("*") || tokens.get(pos).equals("/"))) {
        String op = tokens.get(pos);
        pos++;
        Expr right = parseAtom();
        if (op.equals("*")) {
          left = ctx.mkMul(asInt(left), asInt(right));
        } else {
          left = ctx.mkDiv(asInt(left), asInt(right));
        }
      }
      return left;
    }

    private Expr parseAtom() {
      if (pos >= tokens.size()) {
        return ctx.mkInt(0);
      }
      String tok = tokens.get(pos++);
      if (tok.equals("(")) {
        // The parenthesised expression can be a COMPARISON, not only an
        // arithmetic one: the checkers write their predicates as
        // "((x + 1) > LIMIT || (x + 1) < -LIMIT)", and a parenthesised
        // comparison is the whole reason the guard is inside the brackets.
        // Parsing only the arithmetic part here turned every such predicate
        // into "true", which made the solver unable to refute ANY of them.
        Expr e = parseOr();
        if (pos < tokens.size() && tokens.get(pos).equals(")")) {
          pos++;
        }
        return e;
      }
      if (tok.equals("true")) return ctx.mkTrue();
      if (tok.equals("false")) return ctx.mkFalse();
      if (tok.equals("-") || tok.equals("+")) {
        // A signed literal. The sign belongs to the NUMBER: "-2147483648" is
        // one literal, and reading it as the name of a free variable would
        // turn the lower bound of every type range into an unknown value.
        Expr value = parseAtom();
        return tok.equals("-") ? ctx.mkSub(ctx.mkInt(0), asInt(value)) : asInt(value);
      }
      // String literal.
      if (tok.startsWith("\"")) {
        return ctx.mkInt(tok.length());
      }
      try {
        long v = Long.parseLong(tok);
        return ctx.mkInt(v);
      } catch (NumberFormatException ignore) {
        Object v = bindings.get(tok);
        if (v instanceof Long lv) {
          return ctx.mkInt(lv);
        }
        if (v instanceof Number nv) {
          return ctx.mkInt(nv.longValue());
        }
        if (v instanceof Boolean bv) {
          return bv ? ctx.mkTrue() : ctx.mkFalse();
        }
        if (v instanceof String sv) {
          return ctx.mkInt(sv.length());
        }
        // A free variable. It is the SAME variable everywhere it appears in this predicate, so it
        // is looked up in the map rather than created afresh.
        sawUnboundIdentifier = true;
        return freeConstant(tok);
      }
    }

    /**
     * The constant for a free variable, one per name.
     *
     * <p>See the field's javadoc: the same name is one variable throughout the predicate.
     */
    private IntExpr freeConstant(String name) {
      return freeConstants.computeIfAbsent(name, ctx::mkIntConst);
    }

    private IntExpr asInt(Expr e) {
      if (e instanceof IntExpr) return (IntExpr) e;
      if (e instanceof IntNum) return (IntNum) e;
      if (e instanceof BoolExpr) {
        return (IntExpr) ctx.mkITE((BoolExpr) e, ctx.mkInt(1), ctx.mkInt(0));
      }
      if (e instanceof ArithExpr) {
        // Real / etc. — fall back to 0.
        return ctx.mkInt(0);
      }
      return ctx.mkInt(0);
    }

    private BoolExpr asBool(Expr e) {
      if (e instanceof BoolExpr) return (BoolExpr) e;
      if (e instanceof IntNum) {
        long v = ((IntNum) e).getInt();
        return v != 0 ? ctx.mkTrue() : ctx.mkFalse();
      }
      if (e instanceof IntExpr) {
        // A number is true when it is not zero. The local bridge reads it the
        // same way, and the difference matters: reading a number as "number ==
        // 0" is the opposite of what the predicate says.
        return ctx.mkNot(ctx.mkEq(e, ctx.mkInt(0)));
      }
      // A value the bridge cannot decide (a real, say): the path might be
      // reachable, so it is true.
      return ctx.mkTrue();
    }
  }

  private static java.util.List<String> tokenize(String s) {
    java.util.List<String> out = new java.util.ArrayList<>();
    int i = 0;
    while (i < s.length()) {
      char c = s.charAt(i);
      if (Character.isWhitespace(c)) {
        i++;
        continue;
      }
      if (i + 1 < s.length()) {
        String two = s.substring(i, i + 2);
        if (two.equals("||")
            || two.equals("&&")
            || two.equals("==")
            || two.equals("!=")
            || two.equals("<=")
            || two.equals(">=")) {
          out.add(two);
          i += 2;
          continue;
        }
      }
      if ("+-*/()!<>".indexOf(c) >= 0) {
        out.add(String.valueOf(c));
        i++;
        continue;
      }
      if (c == '"' || c == '\'') {
        char quote = c;
        int j = i + 1;
        StringBuilder sb = new StringBuilder();
        while (j < s.length() && s.charAt(j) != quote) {
          sb.append(s.charAt(j));
          j++;
        }
        out.add("\"" + sb + "\"");
        i = Math.min(j + 1, s.length());
        continue;
      }
      int j = i;
      while (j < s.length()) {
        char cj = s.charAt(j);
        if (Character.isWhitespace(cj) || "+-*/()!<>\"'".indexOf(cj) >= 0) {
          break;
        }
        j++;
      }
      out.add(s.substring(i, j));
      i = j;
    }
    return out;
  }
}
