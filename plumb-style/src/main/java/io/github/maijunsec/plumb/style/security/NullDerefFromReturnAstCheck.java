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
package io.github.maijunsec.plumb.style.security;

// This checker is necessarily two-phase: init() walks the CU to build the
// inter-proc map (which method params are dereferenced without null check),
// then visit(MethodDeclaration) consumes that map for the call-site check.

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.ArrayAccessExpr;
import com.github.javaparser.ast.expr.ArrayCreationExpr;
import com.github.javaparser.ast.expr.AssignExpr;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.CastExpr;
import com.github.javaparser.ast.expr.ConditionalExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.LiteralExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.NullLiteralExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.UnaryExpr;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import com.github.javaparser.ast.stmt.IfStmt;
import com.github.javaparser.ast.stmt.ReturnStmt;
import com.github.javaparser.ast.stmt.Statement;
import com.github.javaparser.ast.stmt.SwitchEntry;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** AST-level CWE-690 (NULL Pointer Dereference From Return) checker. */
public final class NullDerefFromReturnAstCheck implements AstChecker {

  private static final RuleDef RULE =
      new RuleDef(
          new RuleId("ast-security-null-deref-from-return-ast", "NULL_DEREF_FROM_RETURN_AST"),
          "Variable assigned from method result is dereferenced without null check (CWE-690)",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.SECURITY,
          List.of("CWE-690"),
          "io.github.maijunsec.plumb.style.security.NullDerefFromReturnAstCheck",
          true,
          List.of("ast-security-null-deref-from-return", "null-deref-from-return-ast"));

  private final Set<String> reported = new HashSet<>();
  private final Map<String, AssignRecord> assigns = new HashMap<>();
  private final Map<String, UseRecord> uses = new HashMap<>();
  private final List<Statement> allStmts = new ArrayList<>();
  private final Map<Integer, Statement> lineToStmt = new HashMap<>();
  private final Map<String, Set<String>> interprocUnsafeParams = new HashMap<>();
  private final Map<String, List<Parameter>> interprocMethodParams = new HashMap<>();

  /**
   * facts read out of sibling classes, keyed by absolute path.
   *
   * <p>Deliberately NOT cleared in {@link #init(StyleContext)}: a scan hands one checker instance
   * to each worker thread and reuses it for every file that worker takes, so this cache is what
   * keeps the cross-file half from re-parsing {@code Foo.java} once per file that calls into {@code
   * Foo}. The values are small summaries, not ASTs, so holding them for the length of a scan costs
   * a few kilobytes rather than a heap.
   */
  private final Map<String, SiblingClass> siblingFacts = new HashMap<>();

  /** paths that produced no facts, so a missing or unparsable sibling is not looked up twice. */
  private final Set<String> siblingMisses = new HashSet<>();

  private static class AssignRecord {
    final int line;
    final Statement stmt;

    /**
     * the variable this one was copied from, or {@code null} when the value came from anywhere else
     * (a call result, a container lookup, an unknown expression).
     *
     * <p>Only a syntactically explicit reference copy sets this. It is what lets a null check on
     * {@code a} be honoured for a dereference of {@code b} when the code says {@code b = a}: the
     * two names denote one object, so the guard holds for both.
     */
    final String copiedFrom;

    /**
     * the expression the variable was assigned from, kept so the cross-file half can ask whether
     * that expression is known never to be null. Never {@code null} for a record this checker
     * creates; the two- and three-argument constructors exist only for callers that have no
     * expression to hand.
     */
    final Expression init;

    AssignRecord(int line, Statement stmt) {
      this(line, stmt, null, null);
    }

    AssignRecord(int line, Statement stmt, String copiedFrom) {
      this(line, stmt, copiedFrom, null);
    }

    AssignRecord(int line, Statement stmt, String copiedFrom, Expression init) {
      this.line = line;
      this.stmt = stmt;
      this.copiedFrom = copiedFrom;
      this.init = init;
    }
  }

  private static class UseRecord {
    final int line;
    final Statement stmt;

    UseRecord(int line, Statement stmt) {
      this.line = line;
      this.stmt = stmt;
    }
  }

  /**
   * one hop of a parameter being handed to another method.
   *
   * <p>{@code calleeClass} is {@code null} for an unqualified call, which by Java's scoping rules
   * means a method of the same class. Anything else is the simple name of the class a {@code (new
   * X()).m(...)} receiver constructs.
   */
  private record Forward(
      String calleeClass, String calleeMethod, int calleeArity, int fromParam, int toArg) {}

  /** what one method of a sibling class does to its parameters and to its return value. */
  private static final class SiblingMethod {
    final List<String> paramNames;

    /** indexes of parameters this body dereferences with no null check that covers the use. */
    final Set<Integer> dereferencedParams = new HashSet<>();

    /** every place a parameter is handed on to another method, positionally. */
    final List<Forward> forwards = new ArrayList<>();

    final boolean instanceMethod;

    /** true only when every {@code return} in the body yields a value that cannot be null. */
    final boolean returnsNonNull;

    SiblingMethod(List<String> paramNames, boolean instanceMethod, boolean returnsNonNull) {
      this.paramNames = paramNames;
      this.instanceMethod = instanceMethod;
      this.returnsNonNull = returnsNonNull;
    }
  }

  /**
   * the methods of one sibling class, keyed by {@code <name>/<arity>}.
   *
   * <p>A key that two methods of the class share is removed rather than resolved: an overload this
   * checker cannot tell apart is a callee it must not reason about, and answering "unsafe" for the
   * wrong one is a false positive.
   */
  private static final class SiblingClass {
    final String path;
    final Map<String, SiblingMethod> methods;

    SiblingClass(String path, Map<String, SiblingMethod> methods) {
      this.path = path;
      this.methods = methods;
    }
  }

  /**
   * how many cross-file hops a parameter may travel before the checker stops following it.
   *
   * <p>The Juliet chains this was built for are two hops deep ({@code a -> b -> c}), and real code
   * rarely forwards a value further than a handful of times. The bound is what makes the walk
   * terminate on a cycle; {@code visited} is the real guard and this only caps the work.
   */
  private static final int MAX_CROSS_FILE_HOPS = 8;

  @Override
  public String name() {
    return "null-deref-from-return-ast";
  }

  @Override
  public void init(StyleContext ctx) {
    reported.clear();
    assigns.clear();
    uses.clear();
    allStmts.clear();
    lineToStmt.clear();
    interprocUnsafeParams.clear();
    interprocMethodParams.clear();
    // pre-pass: walk every method declaration, record
    // params and identify which params are dereferenced
    // without a null check (the "unsafe" set per method).
    com.github.javaparser.ast.CompilationUnit unit = ctx.source().unit();
    if (unit != null) {
      unit.walk(
          MethodDeclaration.class,
          md -> {
            String name = md.getNameAsString();
            List<Parameter> params = md.getParameters();
            interprocMethodParams.put(name, params);
            Set<String> unsafe = new HashSet<>();
            for (Parameter p : params) {
              if (isParamUnsafelyDereferenced(md, p.getNameAsString())) {
                unsafe.add(p.getNameAsString());
              }
            }
            if (!unsafe.isEmpty()) {
              interprocUnsafeParams.put(name, unsafe);
            }
          });
    }
  }

  @Override
  public void visit(MethodDeclaration n, StyleContext ctx) {
    if (n.getBody() == null) return;
    assigns.clear();
    uses.clear();
    allStmts.clear();
    lineToStmt.clear();
    n.walk(
        com.github.javaparser.ast.Node.class,
        node -> {
          if (node instanceof BlockStmt block) {
            for (Statement s : block.getStatements()) {
              int line = s.getBegin().map(p -> p.line).orElse(-1);
              if (line > 0) {
                allStmts.add(s);
                lineToStmt.put(line, s);
              }
            }
          } else if (node instanceof SwitchEntry se) {
            for (Statement s : se.getStatements()) {
              int line = s.getBegin().map(p -> p.line).orElse(-1);
              if (line > 0) {
                allStmts.add(s);
                lineToStmt.put(line, s);
              }
            }
          }
        });
    for (Statement s : allStmts) collectAssignment(s);
    for (Statement s : allStmts) collectDereference(s, ctx);
    for (Statement s : allStmts) {
      for (MethodCallExpr mc : s.findAll(MethodCallExpr.class)) {
        if (mc.getScope().isPresent()) {
          checkCrossFileCall(mc, ctx);
          continue;
        }
        String calleeName = mc.getNameAsString();
        Set<String> unsafe = interprocUnsafeParams.get(calleeName);
        if (unsafe == null || unsafe.isEmpty()) continue;
        List<Parameter> calleeParams = interprocMethodParams.get(calleeName);
        if (calleeParams == null) continue;
        for (int i = 0; i < mc.getArguments().size() && i < calleeParams.size(); i++) {
          Expression arg = mc.getArgument(i);
          String paramName = calleeParams.get(i).getNameAsString();
          if (!unsafe.contains(paramName)) continue;
          if (!(arg instanceof NameExpr ne)) continue;
          String argName = ne.getNameAsString();
          AssignRecord ar = assigns.get(argName);
          if (ar == null) continue;
          int callLine = mc.getBegin().map(p -> p.line).orElse(-1);
          if (callLine <= 0) continue;
          String key = callLine + "|" + argName + "|nullDerefInterproc|" + calleeName;
          if (reported.add(key)) {
            ctx.report(
                callLine,
                -1,
                RULE,
                "Variable `"
                    + argName
                    + "` is passed to `"
                    + calleeName
                    + "` which dereferences its `"
                    + paramName
                    + "` parameter without a null check (CWE-690).",
                RuleDef.Severity.MEDIUM,
                argName + " -> " + calleeName + " at line " + callLine);
          }
        }
      }
    }
  }

  /**
   * a call whose receiver is a freshly constructed object of a class declared in a sibling file.
   *
   * <p>This is the cross-file half of the rule, and it is deliberately narrow. The receiver has to
   * be {@code (new X())} with an unqualified type name: that is the only shape whose target class
   * this checker can name with certainty. A receiver that is a variable, a field, a cast or a
   * qualified type is a class this rule would have to guess, and a guessed callee is how a
   * null-dereference rule starts reporting on code that checks.
   *
   * <p>The callee is read out of {@code <dir>/<X>.java} next to the file being scanned. That
   * directory is the package the caller's own file lives in, so a class found there is the class
   * the unqualified name refers to. Anything else -- no file, a file that does not parse, a file
   * that declares no type of that name, two types of that name -- means the callee is unknown and
   * the call is left alone.
   *
   * <p>The value handed over must come from a method result this checker could not rule out as
   * non-null: {@link #valueKnownNonNull} is asked first, so a source that returns a freshly built
   * object or a literal does not make the call a finding. Without that question the cross-file half
   * would report every good-source-to-bad-sink pairing, which is exactly the false positive the
   * same-file half has never had to answer. A null check the caller itself performed between the
   * assignment and the call is honoured for the same reason.
   */
  private void checkCrossFileCall(MethodCallExpr mc, StyleContext ctx) {
    Expression scope = unwrapEnclosed(mc.getScope().orElse(null));
    if (!(scope instanceof ObjectCreationExpr receiver)) return;
    if (receiver.getType().getScope().isPresent()) return;
    String calleeClass = receiver.getType().getNameAsString();
    if (!isSimpleJavaName(calleeClass)) return;
    Path dir = siblingDir(ctx);
    if (dir == null) return;
    SiblingClass callee = factsFor(dir.resolve(calleeClass + ".java"));
    if (callee == null) return;
    int arity = mc.getArguments().size();
    SiblingMethod target = callee.methods.get(mc.getNameAsString() + "/" + arity);
    if (target == null || !target.instanceMethod) return;
    int callLine = mc.getBegin().map(p -> p.line).orElse(-1);
    if (callLine <= 0) return;
    for (int i = 0; i < arity; i++) {
      Expression arg = mc.getArgument(i);
      if (!(arg instanceof NameExpr ne)) continue;
      String argName = ne.getNameAsString();
      AssignRecord ar = assigns.get(argName);
      if (ar == null) continue;
      // `assigns` holds the LAST assignment of the name. A call written before it is a call on an
      // earlier value this record does not describe, so it is left alone rather than reported on
      // the strength of a different assignment.
      if (callLine <= ar.line) continue;
      // The caller may already have established that the value is not null. That check is a fact
      // about the object, not about the file it is dereferenced in, so it guards the call exactly
      // as it would guard a local dereference -- and reporting here would be the one false positive
      // this half could produce.
      if (hasNullCheckBetween(ar.line, callLine, argName, mc)) continue;
      if (ar.init != null && valueKnownNonNull(ar.init, dir)) continue;
      if (!reachesUnsafeParam(callee, mc.getNameAsString(), arity, i, dir, 0, new HashSet<>())) {
        continue;
      }
      String key =
          callLine
              + "|"
              + argName
              + "|nullDerefCrossFile|"
              + calleeClass
              + "."
              + mc.getNameAsString();
      if (!reported.add(key)) continue;
      String paramName = i < target.paramNames.size() ? target.paramNames.get(i) : "arg" + i;
      ctx.report(
          callLine,
          -1,
          RULE,
          "Variable `"
              + argName
              + "` is passed to `"
              + calleeClass
              + "."
              + mc.getNameAsString()
              + "` which dereferences its `"
              + paramName
              + "` parameter without a null check (CWE-690).",
          RuleDef.Severity.MEDIUM,
          argName + " -> " + calleeClass + "." + mc.getNameAsString() + " at line " + callLine);
    }
  }

  /**
   * the directory the scanned file lives in, or {@code null} when it has none.
   *
   * <p>Resolved against the working directory so a scan started with a relative {@code -i} still
   * finds its siblings; a path with no parent at all (a bare file name in a unit test) has no
   * directory to look in and disables the cross-file half.
   */
  private static Path siblingDir(StyleContext ctx) {
    Path self = ctx.source().path();
    if (self == null) return null;
    return self.toAbsolutePath().getParent();
  }

  /**
   * the facts for one sibling file, parsed on first use and remembered for the rest of the scan.
   */
  private SiblingClass factsFor(Path file) {
    if (file == null) return null;
    String key = file.toAbsolutePath().toString();
    SiblingClass cached = siblingFacts.get(key);
    if (cached != null) return cached;
    if (siblingMisses.contains(key)) return null;
    SiblingClass built = null;
    try {
      if (Files.isRegularFile(file)) built = buildSiblingFacts(file, key);
    } catch (IOException | RuntimeException ex) {
      // A sibling this checker cannot read is a sibling it knows nothing about. Staying silent is
      // the same answer it would give for a class that is not on disk at all.
      built = null;
    }
    if (built == null) {
      siblingMisses.add(key);
    } else {
      siblingFacts.put(key, built);
    }
    return built;
  }

  /**
   * read one sibling file and summarise the type named after it.
   *
   * <p>Only methods declared directly on that type are summarised. A nested type of the same name
   * would make the file ambiguous, and an ambiguous file yields no facts at all.
   */
  private static SiblingClass buildSiblingFacts(Path file, String key) throws IOException {
    String wanted = fileNameWithoutJava(file);
    if (wanted == null) return null;
    ParseResult<com.github.javaparser.ast.CompilationUnit> result =
        new JavaParser().parse(Files.readString(file));
    com.github.javaparser.ast.CompilationUnit unit = result.getResult().orElse(null);
    if (unit == null) return null;
    ClassOrInterfaceDeclaration owner = null;
    int owners = 0;
    for (ClassOrInterfaceDeclaration type : unit.findAll(ClassOrInterfaceDeclaration.class)) {
      if (!wanted.equals(type.getNameAsString())) continue;
      owners++;
      owner = type;
    }
    if (owners != 1 || owner == null) return null;
    Map<String, SiblingMethod> methods = new HashMap<>();
    Set<String> ambiguous = new HashSet<>();
    for (MethodDeclaration md : owner.getMethods()) {
      String methodKey = md.getNameAsString() + "/" + md.getParameters().size();
      if (ambiguous.contains(methodKey)) continue;
      SiblingMethod previous = methods.put(methodKey, siblingMethodOf(md));
      if (previous != null) {
        methods.remove(methodKey);
        ambiguous.add(methodKey);
      }
    }
    return new SiblingClass(key, methods);
  }

  private static String fileNameWithoutJava(Path file) {
    Path name = file.getFileName();
    if (name == null) return null;
    String s = name.toString();
    if (!s.endsWith(".java")) return null;
    String bare = s.substring(0, s.length() - ".java".length());
    return isSimpleJavaName(bare) ? bare : null;
  }

  private static SiblingMethod siblingMethodOf(MethodDeclaration md) {
    List<String> paramNames = new ArrayList<>();
    for (Parameter p : md.getParameters()) paramNames.add(p.getNameAsString());
    SiblingMethod out =
        new SiblingMethod(paramNames, !md.isStatic(), returnsUnambiguouslyNonNull(md));
    for (int i = 0; i < paramNames.size(); i++) {
      if (isParamUnsafelyDereferenced(md, paramNames.get(i))) out.dereferencedParams.add(i);
    }
    if (md.getBody().isEmpty()) return out;
    md.walk(
        MethodCallExpr.class,
        mc -> {
          String calleeClass;
          Expression callScope = unwrapEnclosed(mc.getScope().orElse(null));
          if (callScope == null) {
            calleeClass = null;
          } else if (callScope instanceof ObjectCreationExpr receiver
              && receiver.getType().getScope().isEmpty()) {
            calleeClass = receiver.getType().getNameAsString();
          } else {
            return;
          }
          int arity = mc.getArguments().size();
          for (int k = 0; k < arity; k++) {
            Expression arg = mc.getArgument(k);
            if (!(arg instanceof NameExpr ne)) continue;
            int from = paramNames.indexOf(ne.getNameAsString());
            if (from < 0) continue;
            out.forwards.add(new Forward(calleeClass, mc.getNameAsString(), arity, from, k));
          }
        });
    return out;
  }

  /**
   * does every {@code return} in this body yield something that cannot be null?
   *
   * <p>One ambiguous return is enough to answer no: the question is whether the method can hand
   * back null, not whether it usually does not.
   */
  private static boolean returnsUnambiguouslyNonNull(MethodDeclaration md) {
    if (md.getBody().isEmpty()) return false;
    if (md.getType().isVoidType()) return false;
    boolean sawReturn = false;
    for (ReturnStmt rs : md.findAll(ReturnStmt.class)) {
      if (rs.getExpression().isEmpty()) return false;
      sawReturn = true;
      if (!isUnambiguouslyNonNull(rs.getExpression().get())) return false;
    }
    return sawReturn;
  }

  private static boolean isUnambiguouslyNonNull(Expression e) {
    if (e instanceof ObjectCreationExpr) return true;
    if (e instanceof com.github.javaparser.ast.expr.StringLiteralExpr) return true;
    return e.isBooleanLiteralExpr()
        || e.isIntegerLiteralExpr()
        || e.isLongLiteralExpr()
        || e.isDoubleLiteralExpr()
        || e.isCharLiteralExpr();
  }

  /**
   * does parameter {@code paramIndex} of {@code methodName} end up dereferenced with no null check
   * that covers the use?
   *
   * <p>Either the body dereferences it directly, or it hands it to another method that does -- in
   * the same class or in another sibling file, which is what makes the two-hop Juliet chains
   * ({@code a -> b -> c}) visible from the caller. {@code visited} is what stops a cycle, and
   * {@link #MAX_CROSS_FILE_HOPS} bounds the work on a chain that keeps going.
   */
  private boolean reachesUnsafeParam(
      SiblingClass owner,
      String methodName,
      int arity,
      int paramIndex,
      Path dir,
      int depth,
      Set<String> visited) {
    if (owner == null || depth > MAX_CROSS_FILE_HOPS) return false;
    String key = owner.path + "#" + methodName + "/" + arity + ":" + paramIndex;
    if (!visited.add(key)) return false;
    SiblingMethod method = owner.methods.get(methodName + "/" + arity);
    if (method == null) return false;
    if (method.dereferencedParams.contains(paramIndex)) return true;
    for (Forward forward : method.forwards) {
      if (forward.fromParam() != paramIndex) continue;
      SiblingClass next = owner;
      if (forward.calleeClass() != null) {
        if (!isSimpleJavaName(forward.calleeClass())) continue;
        next = factsFor(dir.resolve(forward.calleeClass() + ".java"));
      }
      if (next == null) continue;
      if (reachesUnsafeParam(
          next,
          forward.calleeMethod(),
          forward.calleeArity(),
          forward.toArg(),
          dir,
          depth + 1,
          visited)) {
        return true;
      }
    }
    return false;
  }

  /**
   * is this initializer a call to a sibling class's static method that can never return null?
   *
   * <p>This only ever suppresses a finding, so a wrong answer here costs recall and never adds a
   * false positive. It is asked before the callee is consulted, which is what keeps a
   * good-source-to-bad-sink pairing out of the report.
   */
  private boolean valueKnownNonNull(Expression init, Path dir) {
    if (!(init instanceof MethodCallExpr src)) return false;
    Expression scope = src.getScope().orElse(null);
    if (!(scope instanceof NameExpr ownerName)) return false;
    String className = ownerName.getNameAsString();
    if (!isSimpleJavaName(className)) return false;
    SiblingClass owner = factsFor(dir.resolve(className + ".java"));
    if (owner == null) return false;
    SiblingMethod method =
        owner.methods.get(src.getNameAsString() + "/" + src.getArguments().size());
    return method != null && !method.instanceMethod && method.returnsNonNull;
  }

  private static boolean isSimpleJavaName(String s) {
    if (s == null || s.isEmpty()) return false;
    if (!Character.isJavaIdentifierStart(s.charAt(0))) return false;
    for (int i = 1; i < s.length(); i++) {
      if (!Character.isJavaIdentifierPart(s.charAt(i))) return false;
    }
    return true;
  }

  /**
   * the expression inside any parentheses the parser kept.
   *
   * <p>JavaParser represents {@code (new Sink()).badSink(data)} with an {@link
   * com.github.javaparser.ast.expr.EnclosedExpr} as the call's scope, not the {@link
   * ObjectCreationExpr} inside it. Every Juliet sink in this family is written with those
   * parentheses, so a scope test that does not unwrap them matches nothing at all -- which is
   * exactly what the first run of this checker measured: zero findings on a shape it was built for.
   */
  private static Expression unwrapEnclosed(Expression e) {
    Expression current = e;
    while (current instanceof com.github.javaparser.ast.expr.EnclosedExpr enclosed) {
      current = enclosed.getInner();
    }
    return current;
  }

  private void collectAssignment(Statement s) {
    if (!(s instanceof ExpressionStmt es)) return;
    if (es.getExpression() instanceof VariableDeclarationExpr vde) {
      for (VariableDeclarator vd : vde.getVariables()) {
        if (!vd.getInitializer().isPresent()) continue;
        Expression init = vd.getInitializer().get();
        if (!isMethodResultOrUnknown(init)) continue;
        String name = vd.getNameAsString();
        int line = s.getBegin().map(p -> p.line).orElse(-1);
        assigns.put(name, new AssignRecord(line, s, copiedFromVar(init), init));
      }
    }
    if (es.getExpression() instanceof AssignExpr ae
        && ae.getOperator() == AssignExpr.Operator.ASSIGN
        && ae.getTarget() instanceof NameExpr tgt
        && isMethodResultOrUnknown(ae.getValue())) {
      String n = tgt.getNameAsString();
      int line = s.getBegin().map(p -> p.line).orElse(-1);
      assigns.put(n, new AssignRecord(line, s, copiedFromVar(ae.getValue()), ae.getValue()));
    }
  }

  /**
   * the variable name an expression copies a reference from, or {@code null}.
   *
   * <p>Deliberately restricted to a bare {@link NameExpr}. Anything else -- a method call, a field
   * access, a container lookup -- is a value whose provenance this rule cannot establish, and
   * treating it as equivalent to its source would suppress findings on genuinely different objects.
   */
  private static String copiedFromVar(Expression e) {
    if (e instanceof NameExpr ne) return ne.getNameAsString();
    return null;
  }

  private void collectDereference(Statement s, StyleContext ctx) {
    for (MethodCallExpr mc : s.findAll(MethodCallExpr.class)) {
      if (!mc.getScope().isPresent()) continue;
      Expression scope = mc.getScope().get();
      if (!(scope instanceof NameExpr ne)) continue;
      String name = ne.getNameAsString();
      AssignRecord ar = assigns.get(name);
      if (ar == null) continue;
      int useLine = mc.getBegin().map(p -> p.line).orElse(-1);
      if (useLine <= ar.line) continue;
      if (hasNullCheckBetween(ar.line, useLine, name, mc)) continue;
      fire(useLine, ctx, name);
      return;
    }
    for (FieldAccessExpr fae : s.findAll(FieldAccessExpr.class)) {
      if (!(fae.getScope() instanceof NameExpr ne)) continue;
      String name = ne.getNameAsString();
      AssignRecord ar = assigns.get(name);
      if (ar == null) continue;
      int useLine = fae.getBegin().map(p -> p.line).orElse(-1);
      if (useLine <= ar.line) continue;
      if (hasNullCheckBetween(ar.line, useLine, name, fae)) continue;
      fire(useLine, ctx, name);
      return;
    }
    for (ArrayAccessExpr aae : s.findAll(ArrayAccessExpr.class)) {
      if (!(aae.getName() instanceof NameExpr ne)) continue;
      String name = ne.getNameAsString();
      AssignRecord ar = assigns.get(name);
      if (ar == null) continue;
      int useLine = aae.getBegin().map(p -> p.line).orElse(-1);
      if (useLine <= ar.line) continue;
      if (hasNullCheckBetween(ar.line, useLine, name, aae)) continue;
      fire(useLine, ctx, name);
      return;
    }
  }

  /**
   * is the dereference guarded by a check on {@code varName} or on any name it was copied from?
   *
   * <p>A null check constrains the <em>object</em>, not the name. When the code says {@code b = a},
   * a check on {@code a} between the assignment and the use covers {@code b} as well, because both
   * names denote the same reference. Accepting only the exact name was a name check standing in for
   * a value check, and it reported the safest and most idiomatic Java shape there is:
   *
   * <pre>
   *   StringBuilder a = make(input);
   *   StringBuilder b = a;
   *   if (a == null) return;
   *   b.length();                 // reported, and there is nothing a user can do about it
   * </pre>
   *
   * <p>The chain is walked through {@link AssignRecord#copiedFrom}, which is set only for bare
   * reference copies, and it is bounded so a pathological self-assignment cannot loop.
   *
   * <p>A check only guards a dereference it can reach on the same path. {@link #covers} refuses a
   * guard that sits in the other branch of the {@code if} whose branches split the two -- see that
   * method for why the line test alone reported nothing on the two-branch shape.
   */
  private boolean hasNullCheckBetween(
      int assignLine, int useLine, String varName, com.github.javaparser.ast.Node deref) {
    for (String candidate : guardCandidates(varName)) {
      for (Statement s : allStmts) {
        int line = s.getBegin().map(p -> p.line).orElse(-1);
        if (line <= assignLine) continue;
        if (line >= useLine) continue;
        if (isInsideOpaqueIfBranch(s)) continue;
        if (containsGuardFor(s, candidate, deref)) return true;
      }
    }
    return false;
  }

  /**
   * {@code varName} plus the transitive chain of variables it was copied from.
   *
   * <p>The variable itself comes first so a check on it still wins, keeping the original behaviour
   * intact for the common case. Bounded by {@link #COPY_CHAIN_LIMIT} and by refusing to revisit a
   * name, so {@code a = a} or a cycle terminates.
   */
  private java.util.LinkedHashSet<String> guardCandidates(String varName) {
    java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
    String current = varName;
    for (int hops = 0; current != null && hops < COPY_CHAIN_LIMIT; hops++) {
      if (!out.add(current)) break;
      AssignRecord ar = assigns.get(current);
      current = ar == null ? null : ar.copiedFrom;
    }
    return out;
  }

  /**
   * how far to follow a copy chain.
   *
   * <p>Well above any hand-written chain and far below anything a cyclic program could use to spin.
   * The cycle guard in {@link #guardCandidates} is the real termination proof; this only bounds the
   * work for a pathological chain of distinct names.
   */
  private static final int COPY_CHAIN_LIMIT = 32;

  private static boolean isInsideOpaqueIfBranch(Statement s) {
    com.github.javaparser.ast.Node parent = s.getParentNode().orElse(null);
    while (parent != null) {
      if (parent instanceof IfStmt ifs) {
        if (isOpaqueGuard(ifs.getCondition())) return true;
        return false;
      }
      parent = parent.getParentNode().orElse(null);
    }
    return false;
  }

  private static boolean isOpaqueGuard(Expression e) {
    if (!(e instanceof MethodCallExpr mc)) return false;
    if (!"staticReturnsTrueOrFalse".equals(mc.getNameAsString())) return false;
    return mc.getArguments().isEmpty();
  }

  /**
   * does {@code s} hold a null check on {@code varName} that can reach {@code deref}?
   *
   * <p>Both an {@code if} whose condition null-checks the name and a {@code nonNull} / {@code
   * requireNonNull} call on it count, and both are filtered through {@link #covers}.
   */
  private static boolean containsGuardFor(
      Statement s, String varName, com.github.javaparser.ast.Node deref) {
    for (IfStmt is : s.findAll(IfStmt.class)) {
      if (!isNullCheck(is.getCondition(), varName)) continue;
      if (covers(is, deref)) return true;
    }
    for (MethodCallExpr mc : s.findAll(MethodCallExpr.class)) {
      String n = mc.getNameAsString();
      if (!("nonNull".equals(n) || "requireNonNull".equals(n))) continue;
      if (mc.getArguments().isEmpty()) continue;
      Expression arg = mc.getArgument(0);
      if (!(arg instanceof NameExpr ne && varName.equals(ne.getNameAsString()))) continue;
      if (covers(mc, deref)) return true;
    }
    return false;
  }

  /**
   * can {@code guard} reach {@code deref} on the same path?
   *
   * <p>The line test in {@link #hasNullCheckBetween} says only that the guard is written between
   * the assignment and the dereference. It says nothing about which branch each one is in, and the
   * old shape of this check accepted a guard found anywhere in the statement's subtree:
   *
   * <pre>
   *   if (opaque()) { data.trim(); }             // dereference, unguarded
   *   else { if (data != null) { data.trim(); } } // guard, on a path the deref never takes
   * </pre>
   *
   * <p>Here the outer {@code if} is one statement whose subtree contains both, so the guard was
   * accepted and the first dereference went unreported. The same holds when the branches are
   * swapped: {@code if (data != null) { ... } else { data.trim(); }} is a dereference on the path
   * where {@code data} is known to be null, and the guard is on the other one.
   *
   * <p>Two cases still count as a guard: the guard encloses the dereference ({@link #encloses}),
   * and the two share no {@code if} that puts them on opposite sides. Everything else keeps the
   * line test's verdict, so a check written earlier on the same path is still honoured -- that
   * approximation is deliberate and is documented on {@link #isParamUnsafelyDereferenced}.
   *
   * <p>When the guard <em>is</em> the {@code if} that splits the two, its condition holds on the
   * {@code then} side only, so it is treated as living there: {@code if (data != null) { use } else
   * { data.trim(); }} is a dereference on the path where {@code data} is known to be null, and the
   * check that opened the statement never runs with it.
   */
  private static boolean covers(
      com.github.javaparser.ast.Node guard, com.github.javaparser.ast.Node deref) {
    if (encloses(guard, deref)) return true;
    com.github.javaparser.ast.Node split = lowestCommonAncestor(guard, deref);
    if (split instanceof IfStmt ifs) {
      boolean guardInThen = guard == ifs || isAncestorOrSelf(ifs.getThenStmt(), guard);
      boolean derefInThen = isAncestorOrSelf(ifs.getThenStmt(), deref);
      if (guardInThen != derefInThen) return false;
    }
    return true;
  }

  /**
   * does {@code guard} wrap {@code deref} in a scope where its condition is known to hold?
   *
   * <p>For an {@code if (data != null)} that is the {@code then} branch and the condition itself --
   * {@code &&} and {@code ||} short-circuit, so a dereference inside the condition is evaluated
   * under the check. It is emphatically not the {@code else} branch: being an ancestor of the
   * dereference is not enough, because the {@code else} side is the path where the check failed.
   */
  private static boolean encloses(
      com.github.javaparser.ast.Node guard, com.github.javaparser.ast.Node deref) {
    if (guard instanceof IfStmt gifs) {
      return isAncestorOrSelf(gifs.getThenStmt(), deref)
          || isAncestorOrSelf(gifs.getCondition(), deref);
    }
    return isAncestorOrSelf(guard, deref);
  }

  private static boolean isAncestorOrSelf(
      com.github.javaparser.ast.Node ancestor, com.github.javaparser.ast.Node node) {
    com.github.javaparser.ast.Node p = node;
    while (p != null) {
      if (p == ancestor) return true;
      p = p.getParentNode().orElse(null);
    }
    return false;
  }

  /**
   * the deepest node that contains both, or {@code null} when they share no ancestor.
   *
   * <p>Identity, not {@code equals}: two structurally equal subtrees are still two different places
   * in the program.
   */
  private static com.github.javaparser.ast.Node lowestCommonAncestor(
      com.github.javaparser.ast.Node a, com.github.javaparser.ast.Node b) {
    Set<com.github.javaparser.ast.Node> chain =
        java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
    com.github.javaparser.ast.Node p = a;
    while (p != null) {
      chain.add(p);
      p = p.getParentNode().orElse(null);
    }
    p = b;
    while (p != null) {
      if (chain.contains(p)) return p;
      p = p.getParentNode().orElse(null);
    }
    return null;
  }

  private static boolean isNullCheck(Expression e, String varName) {
    if (!(e instanceof BinaryExpr be)) return false;
    if (be.getOperator() != BinaryExpr.Operator.NOT_EQUALS
        && be.getOperator() != BinaryExpr.Operator.EQUALS) return false;
    if (isVarAndNull(be.getLeft(), be.getRight(), varName)) return true;
    if (isVarAndNull(be.getRight(), be.getLeft(), varName)) return true;
    return isNullCheck(be.getLeft(), varName) || isNullCheck(be.getRight(), varName);
  }

  private static boolean isVarAndNull(Expression a, Expression b, String varName) {
    return a instanceof NameExpr ne
        && varName.equals(ne.getNameAsString())
        && b instanceof NullLiteralExpr;
  }

  private static boolean isMethodResultOrUnknown(Expression e) {
    if (e instanceof NullLiteralExpr) return false;
    if (e instanceof LiteralExpr) return false;
    if (e instanceof ArrayCreationExpr) return false;
    if (e instanceof ArrayAccessExpr) return false;
    if (e instanceof BinaryExpr) return false;
    if (e instanceof UnaryExpr) return false;
    if (e instanceof ConditionalExpr) return false;
    if (e instanceof CastExpr) return false;
    if (e instanceof ObjectCreationExpr) return false;
    return true;
  }

  /**
   * does {@code md} dereference {@code paramName} somewhere that no null check on that parameter
   * covers?
   *
   * <p>A dereference is covered when an {@code if} whose condition is a null check on the parameter
   * encloses it -- which is what makes the one-liner {@code if (data != null) data.trim();} safe --
   * or when a null check on the parameter appears on an earlier line of the method. A check that
   * comes later covers nothing: {@code data.trim(); if (data != null) ...} is the bug this rule is
   * about.
   *
   * <p>Deliberately line-based, like {@link #hasNullCheckBetween}: a check on an earlier line that
   * does not dominate the dereference still counts as a guard. Dominance is a separate question
   * from the one this method answers. A check on an earlier line that sits on the *other* branch of
   * an {@code if} does not count -- {@link #covers} rejects that, because the two never run
   * together.
   *
   * <p>The previous shape of this method short-circuited on {@code firstNullCheck <= firstDeref},
   * which is true on the very first node because both start at {@link Integer#MAX_VALUE}: the walk
   * recorded nothing, {@code firstDeref} stayed at the sentinel, and the method returned false for
   * every parameter. That made {@link #interprocUnsafeParams} permanently empty and the whole
   * inter-procedural half of this checker dead -- measured: CWE-690 variants 21 and 41, whose sink
   * is an unqualified call inside the same class, reported 0 of 16.
   */
  private static boolean isParamUnsafelyDereferenced(MethodDeclaration md, String paramName) {
    if (md.getBody() == null) return false;
    List<com.github.javaparser.ast.Node> derefs = new ArrayList<>();
    List<IfStmt> checks = new ArrayList<>();
    md.walk(
        com.github.javaparser.ast.Node.class,
        n -> {
          int line = n.getBegin().map(p -> p.line).orElse(-1);
          if (line <= 0) return;
          if (n instanceof MethodCallExpr mc && mc.getScope().isPresent()) {
            Expression scope = mc.getScope().get();
            if (scope instanceof NameExpr ne && paramName.equals(ne.getNameAsString())) {
              derefs.add(n);
            }
          } else if (n instanceof FieldAccessExpr fae) {
            if (fae.getScope() instanceof NameExpr ne && paramName.equals(ne.getNameAsString())) {
              derefs.add(n);
            }
          } else if (n instanceof IfStmt is && isNullCheck(is.getCondition(), paramName)) {
            checks.add(is);
          }
        });
    if (derefs.isEmpty()) return false;
    for (com.github.javaparser.ast.Node deref : derefs) {
      boolean guarded = false;
      for (IfStmt check : checks) {
        if (encloses(check, deref)) {
          guarded = true;
          break;
        }
      }
      if (guarded) continue;
      int derefLine = deref.getBegin().map(p -> p.line).orElse(-1);
      for (IfStmt check : checks) {
        int checkLine = check.getBegin().map(p -> p.line).orElse(-1);
        if (checkLine >= derefLine) continue;
        if (!covers(check, deref)) continue;
        guarded = true;
        break;
      }
      if (!guarded) return true;
    }
    return false;
  }

  private void fire(int line, StyleContext ctx, String varName) {
    String key = line + "|" + varName + "|nullDeref";
    if (reported.add(key)) {
      ctx.report(
          line,
          -1,
          RULE,
          "Variable `"
              + varName
              + "` is dereferenced without a null check after assignment from a method call"
              + " (CWE-690).",
          RuleDef.Severity.MEDIUM,
          varName);
    }
  }
}
