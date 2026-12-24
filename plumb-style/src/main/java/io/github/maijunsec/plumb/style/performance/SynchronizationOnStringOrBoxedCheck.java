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
package io.github.maijunsec.plumb.style.performance;

import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.stmt.SynchronizedStmt;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import com.github.javaparser.ast.type.Type;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Synchronize on interned String / boxed primitive is unsafe (use a private Object lock). */
public final class SynchronizationOnStringOrBoxedCheck implements AstChecker {

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId(
              "ast-performance-synchronization-on-string-or-boxed",
              "SYNCHRONIZATION_ON_STRING_OR_BOXED"),
          "Synchronize on interned String / boxed primitive is unsafe (use a private Object lock)",
          RuleDef.Severity.HIGH,
          RuleDef.Type.MULTITHREADING,
          List.of("CWE-820"),
          "io.github.maijunsec.plumb.style.SynchronizationOnStringOrBoxedCheck",
          true,
          List.of("ast-performance-string-boxed", "synchronization-on-string-or-boxed"));

  /**
   * The FORBIDDEN_TYPES set narrowed to the most common narrowed to the most common Java SE types
   * (boxed primitives + String + Optional + a few time types). We match by simple type name.
   */
  private static final Set<String> FORBIDDEN_TYPES =
      Set.of(
          "String",
          "Boolean",
          "Byte",
          "Character",
          "Double",
          "Float",
          "Integer",
          "Long",
          "Short",
          "Optional",
          "OptionalInt",
          "OptionalLong",
          "OptionalDouble",
          "Instant",
          "LocalDate",
          "LocalTime",
          "LocalDateTime");

  @Override
  public String name() {
    return "synchronization-on-string-or-boxed";
  }

  @Override
  public void init(StyleContext ctx) {}

  @Override
  public void visit(ClassOrInterfaceDeclaration n, StyleContext ctx) {
    // First pass: collect forbidden-type field names
    // (per-class) and per-method forbidden-type local
    // var names. We do this before walking
    // SynchronizedStmts.
    final Set<String> forbiddenFields = new HashSet<>();
    for (FieldDeclaration f : n.getFields()) {
      final String typeName = typeBaseName(f.getElementType());
      // The helper answers null for a type that is not a class type -- a primitive, an array,
      // a type variable -- and an immutable Set does not answer "no" for a null argument: it
      // throws. So the null has to be answered here. A field whose type is not a class type
      // is not one of the forbidden locks, so skipping it is the answer the rule wants.
      if (typeName != null && FORBIDDEN_TYPES.contains(typeName)) {
        for (VariableDeclarator v : f.getVariables()) {
          forbiddenFields.add(v.getNameAsString());
        }
      }
    }
    // Walk each method's body for synchronized statements.
    for (MethodDeclaration m : n.getMethods()) {
      // Collect local var types within this method.
      final Map<String, String> localVarTypes = new HashMap<>();
      m.getBody()
          .ifPresent(
              body ->
                  body.walk(
                      com.github.javaparser.ast.stmt.ExpressionStmt.class,
                      es -> {
                        if (es.getExpression()
                            instanceof com.github.javaparser.ast.expr.VariableDeclarationExpr vde) {
                          final String typeName = typeBaseName(vde.getElementType());
                          vde.getVariables()
                              .forEach(v -> localVarTypes.put(v.getNameAsString(), typeName));
                        }
                      }));
      // Walk synchronized statements.
      m.getBody()
          .ifPresent(
              body ->
                  body.walk(
                      SynchronizedStmt.class,
                      sync -> {
                        final Expression lock = sync.getExpression();
                        if (lock == null) return;
                        // Direct string literal: always fires
                        // (interned string).
                        if (lock.isStringLiteralExpr()) {
                          fire(ctx, sync, "String");
                          return;
                        }
                        // NameExpr: check against forbidden fields
                        // and forbidden-type locals.
                        if (lock instanceof NameExpr ne) {
                          final String name = ne.getNameAsString();
                          if (forbiddenFields.contains(name)) {
                            fire(ctx, sync, "Field " + name);
                            return;
                          }
                          final String localType = localVarTypes.get(name);
                          if (localType != null && FORBIDDEN_TYPES.contains(localType)) {
                            fire(ctx, sync, localType);
                          }
                        }
                      }));
    }
  }

  private static String typeBaseName(Type t) {
    if (t instanceof ClassOrInterfaceType coi) {
      return coi.getNameAsString();
    }
    if (t.isPrimitiveType()) {
      // Synchronize on a primitive autoboxes it
      // (e.g. synchronized (int) : Integer.valueOf).
      // That's a different rule ( etc.); we
      // narrow to reference types.
      return null;
    }
    return null;
  }

  private void fire(StyleContext ctx, SynchronizedStmt sync, String typeName) {
    ctx.report(
        sync.getBegin().map(p -> p.line).orElse(-1),
        sync.getBegin().map(p -> p.column).orElse(-1),
        DEFAULT_RULE,
        "Synchronize on a new \"Object\" instead of "
            + "the type '"
            + typeName
            + "' (which is shared/cached)",
        RuleDef.Severity.HIGH,
        typeName);
  }
}
