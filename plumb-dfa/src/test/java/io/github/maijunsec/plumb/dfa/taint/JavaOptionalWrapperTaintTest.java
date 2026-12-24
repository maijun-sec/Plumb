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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.SsrfChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * An Optional is a BOX around a value, and the box carries the value's taint.
 *
 * <p><b>Why the box has to be modelled.</b> The shape a real program writes is:
 *
 * <pre>
 *   String v = Optional.ofNullable(userInput).orElse("");
 *   new Socket(v, 80);
 * </pre>
 *
 * <p>Before this model the chain broke at the box. The engine does not assume that a call it does
 * not know passes its argument's taint on -- that assumption is what makes the false-positive rate
 * bearable -- so {@code Optional.ofNullable(userInput)} came back clean, and everything read out of
 * that clean box was clean too. The value the caller sent was in the program, on the way to the
 * socket, and the engine could not see it.
 *
 * <p>Two tables carry the knowledge, and both are the tables' own subject: the factory that BOXES a
 * value, and the accessor that UNBOXES it.
 *
 * <p><b>What is NOT here.</b> {@code orElseGet} is deliberately absent: it returns the SUPPLIER's
 * value when the box is empty, and that value never came out of the box. A box that holds the
 * caller's value says nothing about the supplier's value.
 */
class JavaOptionalWrapperTaintTest {

  private static final String RULE = "dfa-taint-ssrf";

  @TempDir Path tmp;

  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    // A source that does not lower to functions cannot produce a finding, so a witness that
    // expects NO finding would pass for the wrong reason. The programs here must lower.
    assertThat(program.functions()).as("the source must lower to functions").isNotEmpty();

    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            BuiltinFactKinds.registryWithBuiltins(),
            base.checkers(),
            base.cweMappings(),
            base.tuning(),
            base.receiverPassthroughTable(),
            base.languageSemantics(),
            base.argumentPassthrough());

    FindingReporter reporter =
        new DfaEngine(cfg, List.of(new SsrfChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (RULE.equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  /** The value read out of a box that holds the caller's value. */
  private static final String OR_ELSE_AFTER_OF_NULLABLE =
      """
      package app;

      public class C {
        public void fetch(String userInput) {
          String v = java.util.Optional.ofNullable(userInput).orElse("");
          new java.net.Socket(v, 80);
        }
      }
      """;

  /** The same, through the factory that refuses an empty value. */
  private static final String OR_ELSE_AFTER_OF =
      """
      package app;

      public class C {
        public void fetch(String userInput) {
          String v = java.util.Optional.of(userInput).orElse("");
          new java.net.Socket(v, 80);
        }
      }
      """;

  /** The value read out of a box that was kept in a variable. */
  private static final String GET_FROM_A_KEPT_BOX =
      """
      package app;

      public class C {
        public void fetch(String userInput) {
          java.util.Optional<String> box = java.util.Optional.ofNullable(userInput);
          String v = box.get();
          new java.net.Socket(v, 80);
        }
      }
      """;

  /**
   * A box around a value nobody chose.
   *
   * <p>The control for the box: it carries the taint of what is INSIDE it, and it does not invent
   * taint of its own.
   */
  private static final String BOX_AROUND_A_CONSTANT =
      """
      package app;

      public class C {
        public void fetch() {
          String v = java.util.Optional.ofNullable("api.svc.local").orElse("");
          new java.net.Socket(v, 80);
        }
      }
      """;

  /**
   * The box is asked whether it holds something, and nothing is read out of it.
   *
   * <p>The control for the accessor: the BOX is not the sink, the value read out of it is.
   */
  private static final String BOX_ONLY_IS_CHECKED =
      """
      package app;

      public class C {
        public void fetch(String userInput) {
          boolean present = java.util.Optional.ofNullable(userInput).isPresent();
          new java.net.Socket(present ? "api.svc.local" : "cdn.acmecdn.net", 80);
        }
      }
      """;

  /**
   * A box built around a call the SYMBOL SOLVER cannot type.
   *
   * <p>The servlet API is not on the classpath, so {@code getParameter} is untyped, so the factory
   * that wraps it is untyped, so the box has no type -- and an accessor called on an untyped box is
   * emitted with a {@code scope} receiver that no rule can match. The box is still a box: the
   * factory says what it makes, and that does not depend on what it was given.
   */
  private static final String OR_ELSE_AFTER_AN_UNTYPED_CALL =
      """
      package app;

      public class C {
        public void fetch(javax.servlet.http.HttpServletRequest request) {
          String v = java.util.Optional.ofNullable(request.getParameter("name")).orElse("");
          new java.net.Socket(v, 80);
        }
      }
      """;

  /** A box that holds the caller's value hands that value to the reader. */
  @Test
  void aValueReadOutOfABoxCarriesTheBoxsTaint() throws Exception {
    List<Finding> out = scan(OR_ELSE_AFTER_OF_NULLABLE, "OptionalOrElse.java");
    assertThat(out).as("the value came out of the box").hasSize(1);
  }

  /** The same, through the other factory. */
  @Test
  void aValueReadOutOfAnOfBoxCarriesTheBoxsTaint() throws Exception {
    List<Finding> out = scan(OR_ELSE_AFTER_OF, "OptionalOf.java");
    assertThat(out).as("the value came out of the box").hasSize(1);
  }

  /** A box kept in a variable hands its value over too. */
  @Test
  void aBoxKeptInAVariableHandsItsValueOver() throws Exception {
    List<Finding> out = scan(GET_FROM_A_KEPT_BOX, "OptionalGet.java");
    assertThat(out).as("the value came out of the box").hasSize(1);
  }

  /** A box around a value nobody chose carries nothing. */
  @Test
  void aBoxAroundAConstantCarriesNothing() throws Exception {
    List<Finding> out = scan(BOX_AROUND_A_CONSTANT, "OptionalConstant.java");
    assertThat(out)
        .as("the box carries the taint of what is inside it, and nothing else")
        .isEmpty();
  }

  /** A box that is only asked about is not a sink. */
  @Test
  void aBoxThatIsOnlyAskedAboutIsNotASink() throws Exception {
    List<Finding> out = scan(BOX_ONLY_IS_CHECKED, "OptionalIsPresent.java");
    assertThat(out).as("the box is not the sink; the value read out of it is").isEmpty();
  }

  /** A box is a box whatever the type of the call it wraps. */
  @Test
  void aBoxAroundAnUntypedCallStillCarriesTheTaint() throws Exception {
    List<Finding> out = scan(OR_ELSE_AFTER_AN_UNTYPED_CALL, "OptionalUntypedArgument.java");
    assertThat(out)
        .as("the factory says what it makes, whatever the argument's type was")
        .hasSize(1);
  }
}
