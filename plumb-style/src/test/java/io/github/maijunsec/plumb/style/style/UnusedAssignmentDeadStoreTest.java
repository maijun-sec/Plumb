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

import static org.assertj.core.api.Assertions.assertThat;

import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.StaticJavaParser;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.AstDispatcher;
import io.github.maijunsec.plumb.style.StyleContext;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * {@code ast-style-unused-assignment} used to flag EVERY {@code x = ...;} statement, which is what
 * the rule's own comment admitted ("we simply flag any assignment to a name"). R59 turns it into
 * the dead-store check its name and description already claim: a store is reported only when the
 * next occurrence of that name in its scope is another plain assignment that overwrites it, or when
 * there is no later occurrence at all.
 *
 * <p>The "must report" cases are the ones the old engine already reported, so they are the
 * no-regression pins. The "must stay silent" cases are the ones the old engine reported and the new
 * one must not: a store whose value is read afterwards, in any of the shapes a read can take.
 */
class UnusedAssignmentDeadStoreTest {

  private static final String RULE = "ast-style-unused-assignment";

  @BeforeAll
  static void setupParser() {
    StaticJavaParser.getParserConfiguration()
        .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17);
  }

  private static List<Finding> run(String name, String sourceText) {
    ParsedSource ps = new JavaSourceParser().parseFromString(Path.of(name), sourceText);
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher().register(new UnusedAssignmentCheck()).run(ctx);
    return ctx.findings();
  }

  private static long count(String name, String sourceText) {
    return run(name, sourceText).stream().filter(f -> RULE.equals(f.ruleId())).count();
  }

  private static void reports(String name, String src, long expected) {
    assertThat(count(name, src)).as("%s must report %d", name, expected).isEqualTo(expected);
  }

  private static void silent(String name, String src) {
    assertThat(count(name, src)).as("%s must stay silent", name).isZero();
  }

  // ── must report: the store is dead ──

  @Test
  void aStoreThatIsNeverReadAgain() {
    reports(
        "NeverRead.java",
        "class NeverRead {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "  }\n"
            + "}\n",
        1L);
  }

  @Test
  void aStoreOverwrittenByTheNextStatement() {
    reports(
        "Overwritten.java",
        "class Overwritten {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "    data = 10;\n"
            + "    System.out.println(data);\n"
            + "  }\n"
            + "}\n",
        1L);
  }

  @Test
  void everyStoreInAChainOfOverwritesIsDead() {
    reports(
        "Chain.java",
        "class Chain {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "    data = 0;\n"
            + "    data = 10;\n"
            + "    System.out.println(data);\n"
            + "  }\n"
            + "}\n",
        2L);
  }

  @Test
  void aStoreWhoseOnlyReadComesBeforeIt() {
    reports(
        "ReadBefore.java",
        "class ReadBefore {\n"
            + "  void m() {\n"
            + "    int data = 1;\n"
            + "    System.out.println(data);\n"
            + "    data = 5;\n"
            + "  }\n"
            + "}\n",
        1L);
  }

  @Test
  void aStoreToAParameterThatIsNeverRead() {
    reports(
        "Param.java",
        "class Param {\n" + "  void m(int p) {\n" + "    p = 5;\n" + "  }\n" + "}\n",
        1L);
  }

  @Test
  void aStoreToAFieldNoMethodEverReads() {
    reports(
        "Field.java",
        "class Field {\n" + "  int f;\n" + "  void m() {\n" + "    f = 5;\n" + "  }\n" + "}\n",
        1L);
  }

  @Test
  void aStoreOverwrittenFromAnEnclosingBlock() {
    // The inner block always runs to its end, so the outer assignment always wins: the inner store
    // is dead whatever the branch around the outer one does.
    reports(
        "OuterOverwrite.java",
        "class OuterOverwrite {\n"
            + "  void m(boolean c) {\n"
            + "    int data;\n"
            + "    {\n"
            + "      data = 5;\n"
            + "    }\n"
            + "    data = 10;\n"
            + "    System.out.println(data);\n"
            + "  }\n"
            + "}\n",
        1L);
  }

  // ── must stay silent: the store is live ──

  @Test
  void aStoreWhoseValueIsReadAfterwards() {
    silent(
        "Read.java",
        "class Read {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "    System.out.println(data);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aStoreReadInABranch() {
    silent(
        "BranchRead.java",
        "class BranchRead {\n"
            + "  void m(boolean c) {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "    if (c) {\n"
            + "      System.out.println(data);\n"
            + "    }\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aStoreReadByACompoundAssignment() {
    silent(
        "Compound.java",
        "class Compound {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "    data += 1;\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aStoreReadByAnIncrement() {
    silent(
        "Increment.java",
        "class Increment {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "    data++;\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aStoreReadByItsOwnRightHandSide() {
    // `data = data + 1` evaluates its right-hand side first, so the 1 stored above IS read. The
    // second store is read by the println, so neither store is dead.
    silent(
        "SelfRead.java",
        "class SelfRead {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 1;\n"
            + "    data = data + 1;\n"
            + "    System.out.println(data);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aStoreReadThroughAnElementOrAField() {
    silent(
        "Element.java",
        "class Element {\n"
            + "  void m() {\n"
            + "    int[] a;\n"
            + "    a = new int[2];\n"
            + "    System.out.println(a[0]);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aStoreWhoseOverwriteDoesNotDominateIt() {
    // `data = 10` sits in a branch of the store's own block, so when the branch is not taken the
    // stored 5 is the value that gets read. The rule cannot prove the store dead, so it stays
    // quiet.
    silent(
        "NotDominating.java",
        "class NotDominating {\n"
            + "  void m(boolean c) {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "    if (c) {\n"
            + "      data = 10;\n"
            + "    }\n"
            + "    System.out.println(data);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aStoreWhoseOverwriteIsInTheOtherBranch() {
    silent(
        "SiblingBranch.java",
        "class SiblingBranch {\n"
            + "  void m(boolean c) {\n"
            + "    int data;\n"
            + "    if (c) {\n"
            + "      data = 5;\n"
            + "    } else {\n"
            + "      data = 10;\n"
            + "    }\n"
            + "    System.out.println(data);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aReadInAnotherMethodDoesNotRescueAField() {
    // The field IS read, by another method, so the store in m() is live.
    silent(
        "FieldRead.java",
        "class FieldRead {\n"
            + "  int f;\n"
            + "  void m() {\n"
            + "    f = 5;\n"
            + "  }\n"
            + "  void n() {\n"
            + "    System.out.println(f);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aSameNamedLocalInAnotherMethodDoesNotMakeAStoreLive() {
    // `data` in n() is a different variable. The store in m() has no read of its own, so it is dead
    // -- this pins that the scope is the method, not the compilation unit, for a local.
    reports(
        "TwoLocals.java",
        "class TwoLocals {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "  }\n"
            + "  void n() {\n"
            + "    int data = 1;\n"
            + "    System.out.println(data);\n"
            + "  }\n"
            + "}\n",
        1L);
  }

  @Test
  void anElementOrAFieldTargetIsNotAStoreToAVariable() {
    silent(
        "NotAName.java",
        "class NotAName {\n"
            + "  int[] a = new int[2];\n"
            + "  Holder h = new Holder();\n"
            + "  void m() {\n"
            + "    a[0] = 5;\n"
            + "    h.f = 5;\n"
            + "  }\n"
            + "  static class Holder { int f; }\n"
            + "}\n");
  }

  @Test
  void aStoreReadInsideALambda() {
    silent(
        "LambdaRead.java",
        "class LambdaRead {\n"
            + "  void m() {\n"
            + "    int data;\n"
            + "    data = 5;\n"
            + "    Runnable r = () -> System.out.println(data);\n"
            + "    r.run();\n"
            + "  }\n"
            + "}\n");
  }
}
