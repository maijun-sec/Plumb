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
 * A null check in the other branch of an {@code if} is not a guard for a dereference in this one.
 *
 * <h2>The defect</h2>
 *
 * <p>{@code hasNullCheckBetween} looked for a guard by walking every statement between the
 * assignment and the dereference and asking {@code containsNullCheck}, which searched the
 * statement's whole subtree with {@code findAll(IfStmt.class)}. An {@code if / else} is one
 * statement, so a check written in either branch was accepted for a dereference in the other:
 *
 * <pre>
 *   if (opaque()) { data.trim(); }              // unguarded dereference
 *   else { if (data != null) { data.trim(); } } // the check, on a path the deref never takes
 * </pre>
 *
 * <p>Measured on the CWE-690 family with the R56 jar: variant 12, whose bad method is exactly this
 * shape, reported 4 of 8 -- the four silent files being the three {@code *_trim} shapes and {@code
 * Class_StringBuilder}.
 *
 * <h2>What the fix does and does not do</h2>
 *
 * <p>{@code covers} rejects a guard that sits on the opposite side of the {@code if} whose branches
 * split it from the dereference. It does not make the check dominance-sensitive: a guard on an
 * earlier line of the same path is still honoured, so {@link
 * #earlierCheckOnTheSamePathGuardsLaterDereference_staysSilent()} and {@link
 * #guardedUseFollowedByAnUnguardedOne_staysSilent()} still hold.
 */
class NullDerefFromReturnBranchGuardTest {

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

  /** The CWE-690 variant 12 shape: opaque gate, dereference in one branch, check in the other. */
  @Test
  void checkInTheOtherBranchOfTheOpaqueGate_fires() {
    String src =
        wrap(
            "  static boolean staticReturnsTrueOrFalse() { return true; }\n"
                + "  void bad() {\n"
                + "    String data;\n"
                + "    if (staticReturnsTrueOrFalse()) {\n"
                + "      data = make(\"x\");\n"
                + "    } else {\n"
                + "      data = make(\"y\");\n"
                + "    }\n"
                + "    if (staticReturnsTrueOrFalse()) {\n"
                + "      String t = data.trim();\n"
                + "      System.out.println(t);\n"
                + "    } else {\n"
                + "      if (data != null) {\n"
                + "        String t = data.trim();\n"
                + "        System.out.println(t);\n"
                + "      }\n"
                + "    }\n"
                + "  }\n");
    assertThat(run(src))
        .as("the check is on a path the first dereference never takes")
        .isNotEmpty();
  }

  /** The check opens the statement, so it holds on the then side and not on the else side. */
  @Test
  void checkOpensTheIfAndDereferenceIsInTheElse_fires() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    String data = make(\"x\");\n"
                + "    if (data != null) {\n"
                + "      System.out.println(data.length());\n"
                + "    } else {\n"
                + "      String t = data.trim();\n"
                + "      System.out.println(t);\n"
                + "    }\n"
                + "  }\n");
    assertThat(run(src)).as("on the else path data is known to be null").isNotEmpty();
  }

  /** The same defect through a field read rather than a method call. */
  @Test
  void checkInTheOtherBranchAndDereferenceIsAFieldRead_fires() {
    String src =
        wrap(
            "  Box makeBox() { return null; }\n"
                + "  void bad() {\n"
                + "    Box data = makeBox();\n"
                + "    if (data != null) {\n"
                + "      System.out.println(\"ok\");\n"
                + "    } else {\n"
                + "      int n = data.size;\n"
                + "      System.out.println(n);\n"
                + "    }\n"
                + "  }\n");
    assertThat(run(src)).as("a field read on the null path is the same bug").isNotEmpty();
  }

  /** The inter-procedural half reads the callee's body, and it had the same blind spot. */
  @Test
  void sinkGuardsOnlyTheOtherBranchOfItsOwnIf_fires() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    String data = make(\"x\");\n"
                + "    badSink(data);\n"
                + "  }\n"
                + "  void badSink(String data) {\n"
                + "    if (data.isEmpty()) {\n"
                + "      String t = data.trim();\n"
                + "      System.out.println(t);\n"
                + "    } else {\n"
                + "      if (data != null) {\n"
                + "        System.out.println(data.length());\n"
                + "      }\n"
                + "    }\n"
                + "  }\n");
    assertThat(run(src))
        .as("the callee dereferences on the branch its own check does not cover")
        .isNotEmpty();
  }

  // ── the shapes that must stay silent ───────────────────────────────────

  /** Both branches guard before dereferencing: the goodB2G shape of variant 12. */
  @Test
  void bothBranchesGuardBeforeDereferencing_staysSilent() {
    String src =
        wrap(
            "  static boolean staticReturnsTrueOrFalse() { return true; }\n"
                + "  void goodB2G() {\n"
                + "    String data;\n"
                + "    if (staticReturnsTrueOrFalse()) {\n"
                + "      data = make(\"x\");\n"
                + "    } else {\n"
                + "      data = make(\"x\");\n"
                + "    }\n"
                + "    if (staticReturnsTrueOrFalse()) {\n"
                + "      if (data != null) {\n"
                + "        String t = data.trim();\n"
                + "        System.out.println(t);\n"
                + "      }\n"
                + "    } else {\n"
                + "      if (data != null) {\n"
                + "        String t = data.trim();\n"
                + "        System.out.println(t);\n"
                + "      }\n"
                + "    }\n"
                + "  }\n");
    assertThat(run(src)).as("every dereference sits under its own check").isEmpty();
  }

  /** A check in a sibling branch does not guard this one, but an enclosing check does. */
  @Test
  void dereferenceEnclosedByACheckOutsideTheBranching_staysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = make(\"x\");\n"
                + "    if (data != null) {\n"
                + "      if (data.isEmpty()) {\n"
                + "        String t = data.trim();\n"
                + "        System.out.println(t);\n"
                + "      } else {\n"
                + "        System.out.println(data.length());\n"
                + "      }\n"
                + "    }\n"
                + "  }\n");
    assertThat(run(src)).as("the enclosing check covers both inner branches").isEmpty();
  }

  /** The line approximation is untouched: an earlier check on the same path still guards. */
  @Test
  void earlierCheckOnTheSamePathGuardsLaterDereference_staysSilent() {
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

  /** A guard on a different statement entirely, with no branching between the two. */
  @Test
  void requireNonNullBeforeTheDereference_staysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = make(\"x\");\n"
                + "    java.util.Objects.requireNonNull(data);\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "  }\n");
    assertThat(run(src)).as("requireNonNull on the same path guards the dereference").isEmpty();
  }

  // ── no regression ──────────────────────────────────────────────────────

  /** R56's named gap: an earlier-line check still covers a later dereference. */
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

  /** R56's variant 21 shape still reports. */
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
    assertThat(run(src)).as("the inter-procedural half still reports").isNotEmpty();
  }

  /** The single-method half still reports when nothing guards the dereference. */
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

  /** A check that comes after the dereference still covers nothing. */
  @Test
  void checkAfterTheDereferenceStillFires() {
    String src =
        wrap(
            "  void bad() {\n"
                + "    String data = make(\"x\");\n"
                + "    String t = data.trim();\n"
                + "    System.out.println(t);\n"
                + "    if (data != null) { System.out.println(\"late\"); }\n"
                + "  }\n");
    assertThat(run(src)).as("a later check guards nothing").isNotEmpty();
  }

  /**
   * A branch deeper than one level still keeps its guard when the checks nest with the dereference.
   * The test pins the boundary rather than claiming more reach than the rule has.
   */
  @Test
  void nestedChecksOnTheSameSideStillGuard_staysSilent() {
    String src =
        wrap(
            "  void ok() {\n"
                + "    String data = make(\"x\");\n"
                + "    if (data != null) {\n"
                + "      if (data.isEmpty()) {\n"
                + "        System.out.println(data.trim());\n"
                + "      }\n"
                + "    }\n"
                + "  }\n");
    assertThat(run(src)).as("the outer check encloses the inner dereference").isEmpty();
  }
}
