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

import io.github.maijunsec.plumb.dfa.checkers.taint.XssInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.config.SinkFamily;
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
 * A sink whose tainted value can sit at ANY argument position.
 *
 * <p><b>The gap this closes.</b> The catalogue could name a fixed position, the receiver, or the
 * last argument. None of them names "the second of three", which is where the tainted value sits in
 * the shape that matters here:
 *
 * <pre>
 *   printf("%s %s", $tainted, "safe");
 * </pre>
 *
 * <p>Both values are written to the response, and how many values the call carries is the caller's
 * choice -- so the position cannot be written down at all. The last-argument sentinel named the
 * last value, which is the SAFE one here, and the finding was lost.
 *
 * <p><b>Why the position is resolved at the call site.</b> The catalogue declares a SIGNATURE, and
 * a signature does not say how many arguments the call passed. So the sentinel travels through the
 * catalogue unresolved and is expanded against the call's own argument list, where that list is
 * known.
 *
 * <p><b>Why the receiver is not one of the arguments.</b> A call keeps its receiver in the first
 * slot -- for a PHP global function that slot holds the namespace the name was qualified with --
 * while a constructor's slots ARE the user arguments. The two therefore count their user arguments
 * differently, and the expansion has to know which kind of call it is looking at.
 */
@DisplayName("Taint: a sink that names every argument")
class R1111AllUserArgsSinkIndexTest {

  private static final String XSS_RULE = "dfa-taint-xss-injection";

  // ------------------------------------------------------------------ the resolver

  @Test
  @DisplayName("the sentinel names every user argument")
  void theSentinelNamesEveryUserArgument() {
    // A call with a receiver slot and three user arguments: the receiver is not
    // one of them.
    assertThat(
            SinkFamily.resolveUserArgIndexes(
                new int[] {SinkFamily.ALL_USER_ARGS_ARG_INDEX}, 4, true))
        .containsExactly(0, 1, 2);
  }

  @Test
  @DisplayName("a constructor's slots are the user arguments")
  void aConstructorsSlotsAreTheUserArguments() {
    assertThat(
            SinkFamily.resolveUserArgIndexes(
                new int[] {SinkFamily.ALL_USER_ARGS_ARG_INDEX}, 3, false))
        .containsExactly(0, 1, 2);
  }

  @Test
  @DisplayName("the sentinel and an explicit position that overlaps are named once")
  void theSentinelAndAnExplicitPositionThatOverlapsAreNamedOnce() {
    // The catalogue may name the format string explicitly AND every argument. The
    // format string is one of the arguments, so it is one position, not two.
    assertThat(
            SinkFamily.resolveUserArgIndexes(
                new int[] {0, SinkFamily.ALL_USER_ARGS_ARG_INDEX}, 3, true))
        .containsExactly(0, 1);
  }

  @Test
  @DisplayName("the receiver keeps its own place in the expansion")
  void theReceiverKeepsItsOwnPlaceInTheExpansion() {
    // The receiver is not in the argument list, so the caller has to check it
    // separately -- the expansion must not turn it into an argument position.
    assertThat(
            SinkFamily.resolveUserArgIndexes(
                new int[] {SinkFamily.RECEIVER_ARG_INDEX, SinkFamily.ALL_USER_ARGS_ARG_INDEX},
                3,
                true))
        .containsExactly(SinkFamily.RECEIVER_ARG_INDEX, 0, 1);
  }

  @Test
  @DisplayName("a call with no arguments names nothing")
  void aCallWithNoArgumentsNamesNothing() {
    assertThat(
            SinkFamily.resolveUserArgIndexes(
                new int[] {SinkFamily.ALL_USER_ARGS_ARG_INDEX}, 1, true))
        .isEmpty();
  }

  // ------------------------------------------------------------------ the catalogue

  @Test
  @DisplayName("the PHP response sink names every argument of printf")
  void thePhpResponseSinkNamesEveryArgumentOfPrintf() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    SinkFamily xss =
        config
            .sinkFamilies()
            .byName("xss.sinks")
            .orElseThrow(() -> new AssertionError("xss.sinks missing from the catalogue"));

    assertThat(xss.argIndexesFor("\\printf/3", SourceLanguage.PHP))
        .as("printf writes the format AND every value it is given")
        .contains(SinkFamily.ALL_USER_ARGS_ARG_INDEX);
  }

  // ------------------------------------------------------------------ end to end

  /**
   * The PHP handler that formats a response, as the front end lowers it.
   *
   * <p>Measured against the PHP side car: the receiver slot of a global function holds the
   * NAMESPACE the name was qualified with, so the format string is the first user argument and the
   * values follow it.
   *
   * @param tainted whether the first value carries the taint
   * @param language the language the function is written in
   * @return the function under analysis
   */
  private static TacFunction printfHandler(boolean tainted, SourceLanguage language) {
    TacOperand.TacVar request = new TacOperand.TacVar("request", TacType.UNKNOWN, false);
    TacOperand.TacVar value = new TacOperand.TacVar("value", TacType.STRING, false);
    TacOperand.TacVar safe = new TacOperand.TacVar("safe", TacType.STRING, false);

    List<TacInstruction> instructions = new ArrayList<>();
    // $value = $_GET['v'];
    instructions.add(move(value, tainted ? request : safe, 10));
    // printf("%s %s", $value, "safe");
    instructions.add(
        blackBox(
            "\\printf/3",
            temp("t9"),
            List.of(TacOperand.Const.ofString(""), TacOperand.Const.ofString("%s %s"), value, safe),
            12));
    return new TacFunction(
        "handle",
        "app\\handle(string):string",
        TacType.STRING,
        List.of(request),
        List.of(value, safe),
        instructions,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        language,
        IrPrecision.SOURCE_FULL);
  }

  private static TacOperand.TacVar temp(String name) {
    return new TacOperand.TacVar(name, TacType.UNKNOWN, true);
  }

  private static TacInstruction blackBox(
      String callee, TacOperand dest, List<TacOperand> args, int line) {
    return TacInstruction.builder(TacInstruction.Kind.UNINTERPRETED)
        .calleeSig(callee)
        .dest(dest)
        .args(args)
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

  private List<Finding> scan(TacFunction function, EngineConfig config) {
    TacProgram program = new TacProgram(Path.of("handler.php"), "app");
    program.addFunction(function);
    FindingReporter reporter =
        new DfaEngine(config, List.of(new XssInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId().startsWith("dfa-taint-")) out.add(f);
    }
    return out;
  }

  @Test
  @DisplayName("a tainted value in the middle of the values reaches the response")
  void aTaintedValueInTheMiddleOfTheValuesReachesTheResponse() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    List<Finding> findings = scan(printfHandler(true, SourceLanguage.PHP), config);

    assertThat(findings)
        .as("the value is the SECOND of the two, and the last one is safe")
        .anyMatch(f -> f.ruleId().equals(XSS_RULE) && f.message().contains("\\printf/3"));
  }

  @Test
  @DisplayName("a call whose values are all safe stays quiet")
  void aCallWhoseValuesAreAllSafeStaysQuiet() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    List<Finding> findings = scan(printfHandler(false, SourceLanguage.PHP), config);

    assertThat(findings).as("nothing here is tainted").isEmpty();
  }

  @Test
  @DisplayName("the mechanism works for any sink that names every argument")
  void theMechanismWorksForAnySinkThatNamesEveryArgument() {
    // The catalogue-independent half: a sink that declares the sentinel is checked at
    // every argument, whatever the catalogue says about PHP's printf.
    EngineConfig config = ConfigLoader.loadFromClasspath();
    config
        .sinkFamilies()
        .register(
            new SinkFamily(
                "xss.sinks",
                "CWE-79",
                "HIGH",
                true,
                0,
                List.of(
                    new SinkFamily.SinkPattern(
                        "^\\\\everyArgument/3", SinkFamily.ALL_USER_ARGS_ARG_INDEX))));

    TacProgram program = new TacProgram(Path.of("handler.php"), "app");
    program.addFunction(everyArgumentHandler());
    FindingReporter reporter =
        new DfaEngine(config, List.of(new XssInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);

    assertThat(reporter.all())
        .as("the middle argument is tainted and the sink names every argument")
        .anyMatch(f -> f.ruleId().equals(XSS_RULE) && f.message().contains("\\everyArgument/3"));
  }

  /**
   * The handler for the catalogue-independent half: a sink with three user arguments whose MIDDLE
   * one carries the taint.
   *
   * @return the function under analysis
   */
  private static TacFunction everyArgumentHandler() {
    TacOperand.TacVar request = new TacOperand.TacVar("request", TacType.UNKNOWN, false);
    TacOperand.TacVar value = new TacOperand.TacVar("value", TacType.STRING, false);
    TacOperand.TacVar safe = new TacOperand.TacVar("safe", TacType.STRING, false);

    List<TacInstruction> instructions = new ArrayList<>();
    instructions.add(move(value, request, 10));
    instructions.add(
        blackBox(
            "\\everyArgument/3",
            temp("t9"),
            List.of(TacOperand.Const.ofString(""), safe, value, safe),
            12));
    return new TacFunction(
        "handle",
        "app\\handle(string):string",
        TacType.STRING,
        List.of(request),
        List.of(value, safe),
        instructions,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.PHP,
        IrPrecision.SOURCE_FULL);
  }
}
