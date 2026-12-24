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
package io.github.maijunsec.plumb.tac.frontend.kotlin;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The owner of a Kotlin call the compiler could not resolve.
 *
 * <p><b>WHY THE OWNER IS THE WHOLE QUESTION.</b> The catalogue's sink families are anchored to a
 * qualified name ({@code ^java\.lang\.Runtime\.exec}). A call that arrives with no owner matches no
 * family at all, so the sink is never named: the analysis runs, produces nothing, and the file
 * looks clean.
 *
 * <p><b>WHY A CALL CAN HAVE NO OWNER.</b> The owner comes from the resolved symbol, and the
 * compiler resolves a call only when it can pick an overload. A call whose argument carries no type
 * has no overload to pick -- and the parameter of a lambda bound to a local variable is exactly
 * that: the local's type is inferred FROM the lambda, so nothing outside it says what the parameter
 * is, and the compiler cannot infer it either when the body's only use is an overloaded call.
 *
 * <p><b>THE RULE THIS FILE PINS.</b> A call the compiler could not resolve is named by the
 * RECEIVER's type. The receiver is what the call is made on, its type is what the source declared,
 * and it is the one thing that is still there when the call itself is not resolved.
 *
 * <p><b>WHAT THAT COSTS, PINNED AS WELL.</b> The receiver's type is the class the call is made ON,
 * not the class the method is DECLARED in. The two differ when the method is inherited, and the
 * fixtures below make them differ on purpose: {@code write(String)} is declared in {@code
 * java.io.Writer} and inherited by {@code java.io.BufferedWriter}, so the resolved call names the
 * declaring class and the unresolved one names the receiver's class. A family anchored to the
 * declaring class is then missed -- a missing finding, which is recoverable -- rather than matched
 * against the wrong family.
 *
 * <p><b>WHY THE FIXTURES ARE JDK TYPES.</b> The rule reads a type out of the ANALYSIS SESSION, and
 * the session is what resolves the fixture's types. A class the fixture declares itself is resolved
 * by the session only when that session can see the file it was declared in; a class from the JDK
 * is resolved by every session, because the JDK is a module of every one of them. Pinning the rule
 * on JDK types therefore pins the rule itself, not the fixture's packaging.
 */
class KotlinUnresolvedCallOwnerTest {

  /** The shared session. */
  private static KotlinTestSupport support;

  /**
   * The program under test.
   *
   * <p>The receiver is a {@code java.io.BufferedWriter}, whose {@code write(String)} is INHERITED
   * from {@code java.io.Writer}. The write call has five overloads, so an argument of unknown type
   * fits none of them and the call cannot be resolved.
   *
   * @param parameterType the lambda parameter's type, or {@code null} to leave it to the compiler
   * @return the program
   */
  private static String program(String parameterType) {
    String parameter = parameterType == null ? "value" : "value: " + parameterType;
    return String.join(
        "\n",
        "import java.io.BufferedWriter",
        "import java.io.StringWriter",
        "",
        "fun run(cmd: String) {",
        "    val action = { " + parameter + " -> BufferedWriter(StringWriter()).write(value) }",
        "    action(cmd)",
        "}");
  }

  @BeforeAll
  static void setUp() {
    support = new KotlinTestSupport();
  }

  @AfterAll
  static void tearDown() {
    // The session is a JVM-wide singleton and is released by a shutdown hook.
    if (support != null) {
      support.cleanUp();
    }
  }

  @Test
  @DisplayName("a call the compiler cannot resolve is named by the receiver's type")
  void aCallTheCompilerCannotResolveIsNamedByTheReceiversType() {
    // The lambda's parameter has no type of its own, so the call inside the body has no
    // overload to pick and does not resolve.
    assertThat(writeCalleeSig(program(null)))
        .as(
            "the sink families are anchored to a qualified name, so a call with no owner matches"
                + " no family at all: the receiver's type is what names it")
        .isEqualTo("java.io.BufferedWriter.write/1");
  }

  @Test
  @DisplayName("a call that resolves keeps the owner the compiler gave it")
  void aCallThatResolvesKeepsTheOwnerTheCompilerGaveIt() {
    // The same program with the parameter's type spelled out: the compiler resolves the
    // call, and the owner is the class that DECLARES the method.
    assertThat(writeCalleeSig(program("String")))
        .as(
            "the resolved owner must not change: the fix only speaks for the calls that have none,"
                + " and the declaring class is not the receiver's class")
        .isEqualTo("java.io.Writer.write/1");
  }

  @Test
  @DisplayName("a call on a receiver that is itself a call is named by the receiver's type")
  void aCallOnAReceiverThatIsItselfACallIsNamedByTheReceiversType() {
    // The receiver is a CALL here, not a name and not a construction: the type the
    // rule reads is the type of that call's result. This is the shape a command
    // sink has -- `Runtime.getRuntime().exec(value)`.
    String source =
        String.join(
            "\n",
            "fun run(cmd: String) {",
            "    val action = { value -> Runtime.getRuntime().exec(value) }",
            "    action(cmd)",
            "}");

    assertThat(execCalleeSig(source))
        .as(
            "the receiver's own call resolved -- it had no untyped argument -- so the type it"
                + " returns is the one thing that is still there when the sink's own call does"
                + " not resolve")
        .isEqualTo("java.lang.Runtime.exec/1");
  }

  @Test
  @DisplayName("a call with no receiver keeps the bare name")
  void aCallWithNoReceiverKeepsTheBareName() {
    // There is no receiver to read a type from, so the call names itself and no family
    // matches it. That is silence rather than a wrong answer.
    String source =
        String.join(
            "\n",
            "fun run(cmd: String) {",
            "    val action = { value -> write(value) }",
            "    action(cmd)",
            "}");

    assertThat(writeCalleeSig(source))
        .as("an unqualified call has no receiver, so there is nothing to name it by")
        .isEqualTo("write/1");
  }

  /**
   * The callee signature of the {@code write} call inside the lifted closure.
   *
   * @param source the Kotlin source
   * @return the signature, or {@code "<none>"} when the program has no such call
   */
  private static String writeCalleeSig(String source) {
    TacFrontend.ParseResult result = support.parse(source);
    for (TacFunction fn : result.functions()) {
      if (!fn.name().contains("$L$")) {
        // The closure's body is lifted into a function of its own; the call inside the
        // body lives there.
        continue;
      }
      List<String> sigs =
          fn.instructions().stream()
              .filter(i -> i.kind == TacInstruction.Kind.CALL)
              .map(i -> i.calleeSig)
              .filter(s -> s != null && s.contains("write"))
              .toList();
      if (!sigs.isEmpty()) {
        return sigs.get(0);
      }
    }
    return "<none>";
  }

  /**
   * The callee signature of the {@code exec} call inside the lifted closure.
   *
   * @param source the Kotlin source
   * @return the signature, or {@code "<none>"} when the program has no such call
   */
  private static String execCalleeSig(String source) {
    TacFrontend.ParseResult result = support.parse(source);
    for (TacFunction fn : result.functions()) {
      if (!fn.name().contains("$L$")) {
        // The closure's body is lifted into a function of its own; the call inside the
        // body lives there.
        continue;
      }
      List<String> sigs =
          fn.instructions().stream()
              .filter(i -> i.kind == TacInstruction.Kind.CALL)
              .map(i -> i.calleeSig)
              .filter(s -> s != null && s.contains("exec"))
              .toList();
      if (!sigs.isEmpty()) {
        return sigs.get(0);
      }
    }
    return "<none>";
  }
}
