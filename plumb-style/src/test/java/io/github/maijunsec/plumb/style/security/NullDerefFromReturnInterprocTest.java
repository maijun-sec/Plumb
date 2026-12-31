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

import static org.assertj.core.api.Assertions.assertThat;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.AstDispatcher;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The inter-procedural half of {@link NullDerefFromReturnAstCheck} was dead code.
 *
 * <h2>The defect</h2>
 *
 * <p>{@code isParamUnsafelyDereferenced} opened its walk with {@code if (firstNullCheck <=
 * firstDeref) return;}. Both counters start at {@link Integer#MAX_VALUE}, so that comparison is
 * true on the very first node, the walk records nothing, {@code firstDeref} stays at the sentinel,
 * and the method returns {@code false} for every parameter of every method. {@code
 * interprocUnsafeParams} therefore stayed permanently empty and the call-site half of the checker
 * -- the part that reports {@code bad()} handing a maybe-null value to a {@code badSink(String
 * data)} that dereferences it -- never fired once.
 *
 * <p>Measured on the CWE-690 family with the R55 jar: variants 21 and 41, whose sink is an
 * unqualified call inside the same class, reported 0 of 16.
 *
 * <h2>What the fix does and does not do</h2>
 *
 * <p>A dereference of the parameter is covered when an {@code if} null-checking the parameter
 * encloses it, or when such a check sits on an earlier line. A check that comes later covers
 * nothing. The line-based half is the same approximation the single-method half already uses, so a
 * guarded dereference followed by an unguarded one is still missed -- {@link
 * #guardedUseFollowedByAnUnguardedOne_staysSilent()} pins that gap by name.
 */
class NullDerefFromReturnInterprocTest {

  private static StyleContext ctxFor(String src) {
    JavaParser parser = new JavaParser();
    ParseResult<CompilationUnit> result = parser.parse(src);
    assertThat(result.isSuccessful()).as("parse").isTrue();
    ParsedSource ps =
        new ParsedSource(
            java.nio.file.Paths.get("Test.java"),
            "Test.java",
            result.getResult().get(),
            new ArrayList<>());
    return new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
  }

  private static List<Finding> run(String src) {
    StyleContext ctx = ctxFor(src);
    try {
      new AstDispatcher()
          .register(NullDerefFromReturnAstCheck.class.getDeclaredConstructor().newInstance())
          .run(ctx);
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
    return ctx.findings();
  }

  private static String wrap(String body) {
    return "import java.util.*;\n"
        + "class T {\n"
        + "  String make(String s) { return s; }\n"
        + "  static class Box { int size; }\n"
        + body
        + "}\n";
  }

  // ── the shapes that must report ────────────────────────────────────────

  @Test
  void sinkDereferencesItsParameter_fires() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    String data = make(\"x\");\n"
                + "    badSink(data);\n"
                + "  }\n"
                + "  void badSink(String data) {\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src)).as("badSink dereferences data with no null check anywhere").isNotEmpty();
  }

  @Test
  void sinkDereferencesParameterThroughAFieldAccess_fires() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    Box data = makeBox();\n"
                + "    badSink(data);\n"
                + "  }\n"
                + "  Box makeBox() { return null; }\n"
                + "  void badSink(Box data) {\n"
                + "    int n = data.size;\n"
                + "    System.out.println(n);\n"
                + "  }\n");
    assertThat(run(src)).as("a field read is a dereference too").isNotEmpty();
  }

  @Test
  void sinkDereferencesParameterThenChecksNull_fires() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    String data = make(\"x\");\n"
                + "    badSink(data);\n"
                + "  }\n"
                + "  void badSink(String data) {\n"
                + "    String t = data.trim();\n"
                + "    if (data == null) { return; }\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src)).as("a check that comes after the dereference guards nothing").isNotEmpty();
  }

  /**
   * A guarded dereference followed by an unguarded one stays silent, and the test says so rather
   * than asserting a capability the rule does not have.
   *
   * <p>A null check on an earlier line counts as a guard for a later dereference, which is the same
   * line-window approximation the single-method half uses in {@code hasNullCheckBetween}. It cannot
   * tell "the check dominates this dereference" from "the check sits in a sibling branch", so it
   * errs towards silence here. Making it dominance-sensitive is a separate question from the dead
   * branch this round fixes, and flipping this assertion to {@code isNotEmpty()} would document a
   * capability the rule does not have.
   */
  @Test
  void guardedUseFollowedByAnUnguardedOne_staysSilent() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    String data = make(\"x\");\n"
                + "    badSink(data);\n"
                + "  }\n"
                + "  void badSink(String data) {\n"
                + "    if (data != null) { System.out.println(data.length()); }\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src))
        .as("named gap: an earlier-line null check covers the later dereference")
        .isEmpty();
  }

  // ── the shapes that must stay silent ───────────────────────────────────

  @Test
  void sinkChecksNullBeforeDereferencing_staysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = make(\"x\");\n"
                + "    okSink(data);\n"
                + "  }\n"
                + "  void okSink(String data) {\n"
                + "    if (data != null) {\n"
                + "      String t = data.trim();\n"
                + "      System.out.println(t);\n"
                + "    }\n"
                + "  }\n");
    assertThat(run(src)).as("the check covers the dereference").isEmpty();
  }

  @Test
  void sinkChecksNullOnTheSameLine_staysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = make(\"x\");\n"
                + "    okSink(data);\n"
                + "  }\n"
                + "  void okSink(String data) {\n"
                + "    if (data != null) data.trim();\n"
                + "  }\n");
    assertThat(run(src)).as("an enclosing null check covers the one-liner").isEmpty();
  }

  @Test
  void sinkNeverDereferencesTheParameter_staysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = make(\"x\");\n"
                + "    okSink(data);\n"
                + "  }\n"
                + "  void okSink(String data) {\n"
                + "    System.out.println(\"len=\" + data);\n"
                + "  }\n");
    assertThat(run(src)).as("nothing is dereferenced").isEmpty();
  }

  @Test
  void callerPassesALiteral_staysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = \"hardcoded\";\n"
                + "    badSink(data);\n"
                + "  }\n"
                + "  void badSink(String data) {\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src))
        .as("a literal cannot be null, so there is no maybe-null value to pass")
        .isEmpty();
  }

  @Test
  void callerPassesAFreshObject_staysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    Box data = new Box();\n"
                + "    badSink(data);\n"
                + "  }\n"
                + "  void badSink(Box data) {\n"
                + "    int n = data.size;\n"
                + "    System.out.println(n);\n"
                + "  }\n");
    assertThat(run(src)).as("new Box() is never null").isEmpty();
  }

  @Test
  void callOnAnotherObjectStaysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = make(\"x\");\n"
                + "    other.badSink(data);\n"
                + "  }\n"
                + "  T other;\n"
                + "  void badSink(String data) {\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src)).as("a scoped call is not a call into this class's own method").isEmpty();
  }

  /**
   * Two hops stay silent, and the test says so instead of pretending the rule reaches further.
   *
   * <p>{@code bad()} passes to {@code mid()}, which passes to {@code badSink()}. Whether the value
   * reaching {@code badSink} is the maybe-null one is a question about the call chain, not about
   * one method's body, and this checker answers it for one hop only.
   */
  @Test
  void twoHopsAwayStaysSilent() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    String data = make(\"x\");\n"
                + "    mid(data);\n"
                + "  }\n"
                + "  void mid(String data) {\n"
                + "    badSink(data);\n"
                + "  }\n"
                + "  void badSink(String data) {\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src)).as("named gap: the chain is two hops long").isEmpty();
  }

  // ── no regression on the single-method half ────────────────────────────

  @Test
  void singleMethodDereferenceStillFires() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    String data = make(\"x\");\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src)).as("the original single-method shape is untouched").isNotEmpty();
  }

  @Test
  void singleMethodGuardedDereferenceStaysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = make(\"x\");\n"
                + "    if (data == null) { return; }\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src)).as("the original guard still works").isEmpty();
  }
}
