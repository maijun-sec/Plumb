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
package io.github.maijunsec.plumb.dfa.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A function that runs out of memory is given up -- the whole function, not just the checker that
 * hit the limit.
 *
 * <p><b>Why this matters.</b> A scan that dies produces no report at all, and a report that says
 * "this function was not analysed" is worth more than nothing: the findings the other functions
 * produced are real, and the reader is told which part of the program was not looked at. TCPDF's
 * {@code writeHTML} is the case that showed it -- one function exhausted the heap, and the file
 * reported no findings at all.
 *
 * <p><b>Why the FUNCTION and not the checker.</b> The checkers share one walk over the
 * instructions, and the next checker walks the same instructions and allocates the same way. So
 * after one checker runs out of memory, the next one would run out of memory too -- and the heap is
 * already nearly full when it starts. The retries are what actually killed the scan.
 *
 * <p><b>Why the summary is not published.</b> The summary describes what the checker observed about
 * the callee, and a walk that stopped halfway has not observed the whole thing. A caller that read
 * such a summary would take the callee for clean, which is the wrong answer in the dangerous
 * direction. No summary means "unknown", and unknown is the safe reading.
 *
 * <p>The out-of-memory is INJECTED rather than provoked: a checker that throws one on a named
 * function reproduces the shape deterministically, where a program that really exhausts the heap
 * would do it only on a machine with a small heap.
 */
@DisplayName("Engine: a function that runs out of memory is abandoned")
class OutOfMemoryAbandonsTheFunctionTest {

  /** The signature of the function whose analysis runs out of memory. */
  private static final String BOOM = "boom";

  @Test
  @DisplayName("the scan continues and the other function is analysed")
  void theScanContinuesAndTheOtherFunctionIsAnalysed() {
    RecordingChecker second = new RecordingChecker();

    assertThatCode(() -> run(new OutOfMemoryChecker(), second))
        .as("an out-of-memory in one function must not take the scan down")
        .doesNotThrowAnyException();

    assertThat(second.visited)
        .as("the function after the one that ran out of memory is still analysed")
        .contains("fine");
  }

  @Test
  @DisplayName("the other checkers do not walk the function again")
  void theOtherCheckersDoNotWalkTheFunctionAgain() {
    RecordingChecker second = new RecordingChecker();

    run(new OutOfMemoryChecker(), second);

    assertThat(second.visited)
        .as("the function was given up, so the next checker never walks it")
        .doesNotContain(BOOM);
  }

  @Test
  @DisplayName("the function that ran out of memory is not summarised")
  void theFunctionThatRanOutOfMemoryIsNotSummarised() {
    RecordingChecker second = new RecordingChecker();

    run(new OutOfMemoryChecker(), second);

    assertThat(second.summarised)
        .as("a walk that stopped halfway has not observed the whole function")
        .doesNotContain(BOOM);
    assertThat(second.summarised)
        .as("the function that was analysed is summarised as usual")
        .contains("fine");
  }

  /**
   * Run the engine over a program with two functions: one whose analysis runs out of memory and one
   * that does not.
   *
   * @param checkers the checkers to run, in order
   */
  private static void run(DfaChecker... checkers) {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    TacProgram program = new TacProgram(Path.of("handler.php"), "app");
    program.addFunction(function(BOOM, "app\\boom():void"));
    program.addFunction(function("fine", "app\\fine():void"));
    new DfaEngine(config, List.of(checkers), "global", null)
        .runWithGlobalStore(List.of(program), 0);
  }

  /**
   * A function with one instruction, so the engine walks it and the checkers see it.
   *
   * @param name the function name
   * @param signature the function signature
   * @return the function
   */
  private static TacFunction function(String name, String signature) {
    TacOperand.TacVar local = new TacOperand.TacVar(name + "Local", TacType.UNKNOWN, false);
    List<TacInstruction> instructions = new ArrayList<>();
    instructions.add(
        TacInstruction.builder(TacInstruction.Kind.MOVE)
            .dest(local)
            .lhs1(TacOperand.Const.ofString("x"))
            .line(10)
            .column(1)
            .build());
    return new TacFunction(
        name,
        signature,
        TacType.VOID,
        List.of(),
        List.of(local),
        instructions,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.JAVA,
        IrPrecision.SOURCE_FULL);
  }

  /**
   * The checker that runs out of memory, on one named function.
   *
   * <p>It throws on the FIRST instruction of that function, which is where the real thing throws:
   * the allocation that fails is the first one the walk asks for.
   */
  private static final class OutOfMemoryChecker implements DfaChecker {
    @Override
    public String name() {
      return "test-out-of-memory";
    }

    @Override
    public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
      if (fn.name().contains(BOOM)) {
        throw new OutOfMemoryError("injected: the function under analysis runs out of memory");
      }
    }
  }

  /** A checker that records what it was asked to do. */
  private static final class RecordingChecker implements DfaChecker {
    private final Set<String> visited = new LinkedHashSet<>();
    private final Set<String> summarised = new LinkedHashSet<>();

    @Override
    public String name() {
      return "test-recording";
    }

    @Override
    public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
      visited.add(fn.name());
    }

    @Override
    public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
      summarised.add(fn.name());
      return FunctionSummary.empty();
    }
  }
}
