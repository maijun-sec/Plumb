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
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A sink that lives in another file of the same directory is still a sink.
 *
 * <h2>The defect</h2>
 *
 * <p>The inter-procedural half of {@link NullDerefFromReturnAstCheck} built its table from {@code
 * unit.walk(MethodDeclaration.class)} -- the compilation unit being scanned and nothing else. A
 * call written as {@code (new Sink()).badSink(data)} has a scope, so it was skipped before the
 * table was ever consulted, and the callee was in another file the table never saw anyway.
 *
 * <p>Measured on the CWE-690 family with the R57 jar: variants 22a, 51a, 52a, 53a and 54a reported
 * 0 of 8 bad methods each. 22a and 51a are one hop ({@code a -> b}); 52a, 53a and 54a are two
 * ({@code a -> b -> c}), because the middle file only forwards the parameter on.
 *
 * <h2>What the fix does and does not do</h2>
 *
 * <p>{@code checkCrossFileCall} resolves {@code <dir>/<TypeName>.java} next to the file being
 * scanned, summarises the type declared there, and reports a call whose argument is a variable this
 * checker could not prove non-null and whose parameter reaches an unguarded dereference -- directly
 * or through a bounded chain of forwards.
 *
 * <p>It answers "unsafe" only for a callee it can name with certainty: the receiver must be {@code
 * (new X())} with an unqualified type name, the file must declare exactly one type of that name,
 * and the method must be unambiguous by name and arity. It also asks whether the caller's value
 * came from a sibling static method that can never return null, so a good-source-to-bad-sink
 * pairing stays silent -- the cross-file half must not report what the same-file half never had to
 * judge.
 *
 * <p>The same-file half is untouched: every test in {@link NullDerefFromReturnBranchGuardTest} and
 * {@link NullDerefFromReturnInterprocTest} still describes the behaviour it described before.
 */
class NullDerefFromReturnCrossFileTest {

  @TempDir Path dir;

  private void write(String fileName, String source) throws IOException {
    Files.writeString(dir.resolve(fileName), source);
  }

  /** Parse the caller from disk so its path has a real parent directory to resolve siblings in. */
  private List<Finding> runCaller(String callerFileName) throws Exception {
    Path caller = dir.resolve(callerFileName);
    ParseResult<CompilationUnit> result = new JavaParser().parse(Files.readString(caller));
    assertThat(result.isSuccessful()).as("parse " + callerFileName).isTrue();
    ParsedSource ps =
        new ParsedSource(caller, callerFileName, result.getResult().get(), new ArrayList<>());
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher()
        .register(NullDerefFromReturnAstCheck.class.getDeclaredConstructor().newInstance())
        .run(ctx);
    return ctx.findings();
  }

  private static final String HELPER =
      "public class Helper {\n"
          + "  static String maybeNull() { return null; }\n"
          + "  static String neverNull() { return new String(\"x\"); }\n"
          + "}\n";

  // ── the shapes that must report ────────────────────────────────────────

  /** The variant 22a / 51a shape: one hop, the callee dereferences its parameter. */
  @Test
  void sinkInASiblingFileDereferencesItsParameter_fires() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new Sink()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("the dereference is one hop away, in the same directory")
        .isNotEmpty();
  }

  /** The variant 52a / 53a / 54a shape: the middle file only forwards the parameter on. */
  @Test
  void sinkTwoHopsAwayThroughAForwardingFile_fires() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Middle.java",
        "public class Middle {\n"
            + "  public void badSink(String data) {\n"
            + "    (new Sink()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new Middle()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("a forwarding hop does not launder the value")
        .isNotEmpty();
  }

  /** The callee dereferences on a path its own null check does not cover. */
  @Test
  void sinkChecksOnlyTheOtherBranch_fires() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  static boolean opaque() { return true; }\n"
            + "  public void badSink(String data) {\n"
            + "    if (opaque()) {\n"
            + "      String t = data.trim();\n"
            + "      System.out.println(t);\n"
            + "    } else {\n"
            + "      if (data != null) { System.out.println(data.length()); }\n"
            + "    }\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new Sink()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("the check is on a path the dereference never takes")
        .isNotEmpty();
  }

  /** The parameter is handed on positionally, not at index zero. */
  @Test
  void theUnsafeParameterIsNotTheFirstOne_fires() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(int n, String data) {\n"
            + "    System.out.println(n);\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new Sink()).badSink(1, data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("position 1 is the one that gets dereferenced")
        .isNotEmpty();
  }

  // ── the shapes that must stay silent ───────────────────────────────────

  /** The goodB2G shape: the callee checks before it dereferences. */
  @Test
  void sinkChecksBeforeDereferencing_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void goodSink(String data) {\n"
            + "    if (data != null) {\n"
            + "      String t = data.trim();\n"
            + "      System.out.println(t);\n"
            + "    }\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void good() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new Sink()).goodSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java")).as("the callee guards its own parameter").isEmpty();
  }

  /**
   * The goodG2B shape: the sink is a bad sink, but the value came from a source that can never be
   * null. Without the source-side question the cross-file half would report this.
   */
  @Test
  void valueFromASourceThatNeverReturnsNull_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void goodG2B() {\n"
            + "    String data = Helper.neverNull();\n"
            + "    (new Sink()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("a source that returns a fresh object cannot hand over null")
        .isEmpty();
  }

  /** A source with one null return and one non-null return can hand over null. */
  @Test
  void sourceWithAnAmbiguousReturn_stillReports() throws Exception {
    write(
        "Helper.java",
        "public class Helper {\n"
            + "  static String sometimes(String s) {\n"
            + "    if (s == null) { return null; }\n"
            + "    return new String(s);\n"
            + "  }\n"
            + "}\n");
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.sometimes(\"x\");\n"
            + "    (new Sink()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("one null return is enough to make the source nullable")
        .isNotEmpty();
  }

  /** The callee file is not on disk, so the callee is unknown. */
  @Test
  void calleeFileIsAbsent_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new Missing()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java")).as("an unknown callee is not an unsafe callee").isEmpty();
  }

  /** Two overloads the checker cannot tell apart: it must not pick one. */
  @Test
  void ambiguousOverloadInTheCallee_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "  public void badSink(StringBuilder data) {\n"
            + "    if (data != null) { System.out.println(data.length()); }\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new Sink()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("name plus arity cannot separate these two, so neither is used")
        .isEmpty();
  }

  /** A receiver that is a variable is a class this checker cannot name. */
  @Test
  void receiverIsAVariable_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    Sink s = new Sink();\n"
            + "    s.badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("a variable receiver is out of scope, not a silent bug")
        .isEmpty();
  }

  /** A static callee is not what {@code (new X()).m()} means. */
  @Test
  void calleeMethodIsStatic_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public static void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new Sink()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("an instance receiver does not select a static method")
        .isEmpty();
  }

  /** The argument is not a bare name, so there is no variable to trace. */
  @Test
  void argumentIsNotABareName_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    (new Sink()).badSink(Helper.maybeNull());\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("an expression argument is a value this rule does not track")
        .isEmpty();
  }

  /** A call written before the assignment describes a value the record does not hold. */
  @Test
  void callPrecedesTheAssignment_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = \"literal\";\n"
            + "    (new Sink()).badSink(data);\n"
            + "    data = Helper.maybeNull();\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("the later assignment is not the value the call received")
        .isEmpty();
  }

  /**
   * The caller checks the value itself before handing it over. The check is a fact about the
   * object, so it guards the call exactly as it would guard a local dereference.
   */
  @Test
  void callerChecksBeforePassing_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "Sink.java",
        "public class Sink {\n"
            + "  public void badSink(String data) {\n"
            + "    String t = data.trim();\n"
            + "    System.out.println(t);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void good() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    if (data != null) {\n"
            + "      (new Sink()).badSink(data);\n"
            + "    }\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("the caller's own check guards the value it hands over")
        .isEmpty();
  }

  /** A cycle between two files must terminate rather than report. */
  @Test
  void aCycleBetweenTwoSiblings_staysSilent() throws Exception {
    write("Helper.java", HELPER);
    write(
        "A.java",
        "public class A {\n"
            + "  public void badSink(String data) {\n"
            + "    (new B()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    write(
        "B.java",
        "public class B {\n"
            + "  public void badSink(String data) {\n"
            + "    (new A()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    write(
        "Caller.java",
        "public class Caller {\n"
            + "  public void bad() {\n"
            + "    String data = Helper.maybeNull();\n"
            + "    (new A()).badSink(data);\n"
            + "  }\n"
            + "}\n");
    assertThat(runCaller("Caller.java"))
        .as("two files that only forward never dereference")
        .isEmpty();
  }
}
