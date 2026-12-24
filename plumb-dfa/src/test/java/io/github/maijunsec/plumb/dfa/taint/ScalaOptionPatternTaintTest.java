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

import io.github.maijunsec.plumb.dfa.checkers.taint.CommandInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A Scala pattern binds a value that came out of the box it matched.
 *
 * <h2>The shape this is about</h2>
 *
 * <p>A Scala {@code Option} is a BOX around a value. Reading the box gives the value back, and a
 * pattern that matches the box binds what the box held.
 *
 * <p>The compiler rewrites a tuple pattern into TWO calls:
 *
 * <pre>
 *   case (a, b)   =&gt;   Tuple2.unapply(x)   // an Option
 *                  =&gt;   Option.get(...)      // the value itself
 * </pre>
 *
 * <p>So a value that reached the pattern from the client has to survive two calls to reach the
 * bound name, and the Scala front end lowers the pattern the way the compiler rewrites it.
 *
 * <h2>What was lost</h2>
 *
 * <p>Both calls are library calls with no plumb-side summary, and the engine had no rule for them:
 * the result of a call the engine cannot see inside was CLEAN. The value the pattern bound was
 * therefore clean, and a sink that consumed it was never reported.
 *
 * <h2>Why the control matters most</h2>
 *
 * <p>The third test is the control: a pattern that matches a CLEAN value must bind nothing. A rule
 * that said "a pattern binds a tainted value" would pass the first test and report every pattern in
 * the program.
 */
@DisplayName("Taint: a Scala pattern binds the value the box held")
class ScalaOptionPatternTaintTest {

  /** The source: the environment of the process. */
  private static final String SOURCE_CALL = "java.lang.System.getenv/1";

  /** The extractor the compiler rewrites a tuple pattern into. */
  private static final String UNAPPLY_CALL = "scala.Tuple2$.unapply/1";

  /** The call that reads the box. */
  private static final String GET_CALL = "scala.Option.get/1";

  /** The sink: the call that runs a command. */
  private static final String SINK_CALL = "java.lang.Runtime.exec/1";

  @Test
  @DisplayName("the rule names the Scala box and the Scala extractor")
  void theRuleNamesTheScalaBoxAndTheScalaExtractor() {
    EngineConfig config = ConfigLoader.loadFromClasspath();

    assertThat(config.isReceiverPassthroughEligible(GET_CALL, SourceLanguage.SCALA))
        .as("`opt.get` returns what the box holds, so the box's taint is the result's taint")
        .isTrue();
    assertThat(config.isReceiverPassthroughEligible(UNAPPLY_CALL, SourceLanguage.SCALA))
        .as("an extractor yields what it was given, so the receiver's taint is the result's taint")
        .isTrue();
    assertThat(config.isReceiverPassthroughEligible(GET_CALL, SourceLanguage.JAVA))
        .as("a Java program has no `scala.Option`, and the rule must not reach it")
        .isFalse();
    assertThat(config.isReceiverPassthroughEligible(UNAPPLY_CALL, SourceLanguage.JAVA))
        .as("`unapply` is Scala's own convention, and the rule must not reach a Java program")
        .isFalse();
  }

  @Test
  @DisplayName("the taint in the matched value reaches the sink through the pattern")
  void theTaintInTheMatchedValueReachesTheSinkThroughThePattern() {
    List<Finding> findings = scan(true);

    assertThat(findings)
        .as(
            "the value the pattern bound came out of the box, and the box came out of the"
                + " matched value -- so the taint that was in the matched value is still there"
                + " when the sink reads the bound name")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a pattern that matches a clean value binds nothing")
  void aPatternThatMatchesACleanValueBindsNothing() {
    List<Finding> findings = scan(false);

    assertThat(findings)
        .as(
            "nothing put attacker-controlled text into this value, so the value the pattern"
                + " binds is clean too. A rule that tainted every pattern would report this one")
        .isEmpty();
  }

  // ---- the programs ---------------------------------------------------------------------------

  /**
   * The Scala program, as the front end lowers it.
   *
   * <pre>
   *   val matched = &lt;the environment, or a literal&gt;
   *   matched match {
   *     case (a, b) =&gt; ...
   *   }
   * </pre>
   *
   * <p>The pattern is lowered the way the compiler rewrites it: the extractor is called on the
   * matched value, the box is read, and the product's first field is read out of what the box held.
   *
   * @param tainted whether the matched value holds attacker-controlled text
   * @return the function under analysis
   */
  private static TacFunction scalaRun(boolean tainted) {
    TacOperand.TacVar source = temp("t_source");
    TacOperand.TacVar matched = temp("t_matched");
    TacOperand.TacVar box = temp("t_box");
    TacOperand.TacVar inner = temp("t_inner");
    TacOperand.TacVar host = temp("t_host");
    TacOperand.TacVar command = temp("t_command");
    TacOperand.TacVar receiver = temp("t_runtime");

    List<TacInstruction> instructions = new ArrayList<>();
    if (tainted) {
      instructions.add(call(SOURCE_CALL, source, List.of(str("X")), 10));
    } else {
      instructions.add(move(source, str("literal"), 10));
    }
    instructions.add(move(matched, source, 11));
    // The compiler rewrites `case (a, b)` into these two calls.
    instructions.add(call(UNAPPLY_CALL, box, List.of(matched), 12));
    instructions.add(call(GET_CALL, inner, List.of(box), 13));
    // The product's first field: `_1`.
    instructions.add(fieldLoad(host, inner, "_1", 14));
    instructions.add(move(command, host, 15));
    // The sink. The TAC keeps the receiver in args[0], so the command is args[1].
    instructions.add(call(SINK_CALL, temp("t_result"), List.of(receiver, command), 16));
    return new TacFunction(
        "run",
        "demo.Scala.run():void",
        TacType.VOID,
        List.of(),
        List.of(matched, box, inner, host, command, receiver),
        instructions,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.SCALA,
        IrPrecision.SOURCE_FULL);
  }

  // ---- the harness ---------------------------------------------------------------------------

  private static List<Finding> scan(boolean tainted) {
    TacProgram program = new TacProgram(Path.of("Scala.scala"), "demo.Scala");
    program.addFunction(scalaRun(tainted));
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new CommandInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId().startsWith("dfa-taint-")) out.add(f);
    }
    return out;
  }

  // ---- the instruction builders ----------------------------------------------------------------

  private static TacOperand.TacVar temp(String name) {
    return new TacOperand.TacVar(name, TacType.UNKNOWN, true);
  }

  private static TacOperand.Const str(String value) {
    return TacOperand.Const.ofString(value);
  }

  private static TacInstruction call(
      String callee, TacOperand dest, List<TacOperand> args, int line) {
    return TacInstruction.builder(TacInstruction.Kind.CALL)
        .calleeSig(callee)
        .dest(dest)
        .args(args)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction fieldLoad(
      TacOperand dest, TacOperand recv, String field, int line) {
    return TacInstruction.builder(TacInstruction.Kind.FIELDLOAD)
        .dest(dest)
        .lhs1(recv)
        .fieldName(field)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction move(TacOperand dest, TacOperand src, int line) {
    return TacInstruction.builder(TacInstruction.Kind.MOVE)
        .dest(dest)
        .lhs1(src)
        .line(line)
        .column(1)
        .build();
  }
}
