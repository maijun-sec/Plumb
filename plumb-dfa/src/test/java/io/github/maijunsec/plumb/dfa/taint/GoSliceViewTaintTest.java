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
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A Go slice expression is a VIEW of the collection, and the taint has to cross it.
 *
 * <h2>The shape this is about</h2>
 *
 * <p>{@code s := v[lo:hi]} does not copy {@code v}: it names a window onto {@code v}'s storage. The
 * elements of the slice ARE the elements of the collection, so whatever was attacker controlled in
 * the collection is still attacker controlled in the slice.
 *
 * <p>The Go side car has no callee for a language construct, so it lowers the expression to a
 * synthetic call. The call's owner is the side car's placeholder for "no owner at all", and the
 * collection goes into the RECEIVER SLOT, because the TAC reserves {@code args[0]} for the
 * receiver:
 *
 * <pre>
 *   CALL &lt;go&gt;.slice/3  dest=@slice  args=[@collection, @lo, @hi]
 * </pre>
 *
 * <h2>What was lost</h2>
 *
 * <p>The engine had no rule for that shape, so the slice result was a variable nothing wrote --
 * indistinguishable from a clean one. The taint stopped at the slice, and a sink that consumed the
 * slice was never reported: the scan finished, reported success, and said nothing.
 *
 * <h2>Why the control matters most</h2>
 *
 * <p>The second test is the control: a slice of a CLEAN collection must carry nothing. A fix that
 * said "a slice result is tainted" would pass the first test and be useless -- and it would report
 * every slice in the program.
 */
@DisplayName("Taint: a Go slice expression is a view of the collection, and the taint crosses it")
class GoSliceViewTaintTest {

  /** The source: the environment of the process. */
  private static final String SOURCE_CALL = "os.Getenv/1";

  /** The sink: the Go package-level function that runs a command. */
  private static final String SINK_CALL = "os/exec.Command/2";

  /** The synthetic call the Go front end lowers a slice expression to. */
  private static final String SLICE_CALL = "<go>.slice/3";

  @Test
  @DisplayName("the rule names the synthetic slice, and it is the Go side car's own shape")
  void theRuleNamesTheSyntheticSliceAndItIsTheGoSideCarsOwnShape() {
    EngineConfig config = ConfigLoader.loadFromClasspath();

    assertThat(config.isReceiverPassthroughEligible(SLICE_CALL, SourceLanguage.GO))
        .as("`v[0:2]` is `<go>.slice/3`, and the collection is in the receiver slot")
        .isTrue();
    assertThat(config.isReceiverPassthroughEligible(SLICE_CALL, SourceLanguage.JAVA))
        .as("a Java program has no `<go>` placeholder, and the rule must not reach it")
        .isFalse();
  }

  @Test
  @DisplayName("a rule for `slice` does not match the longer name that starts with it")
  void aRuleForSliceDoesNotMatchTheLongerNameThatStartsWithIt() {
    EngineConfig config = ConfigLoader.loadFromClasspath();

    assertThat(config.isReceiverPassthroughEligible("<go>.sliced/3", SourceLanguage.GO))
        .as("the patterns are matched with find(), so the word boundary is what says `slice`")
        .isFalse();
  }

  @Test
  @DisplayName("the taint in the collection reaches a sink that consumes the slice")
  void theTaintInTheCollectionReachesASinkThatConsumesTheSlice() {
    List<Finding> findings = scan(true);

    assertThat(findings)
        .as(
            "the slice is a window onto the collection, so the elements of the slice are the"
                + " elements of the collection -- and the taint that was in them is still there"
                + " when the sink reads them")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a slice of a clean collection carries nothing")
  void aSliceOfACleanCollectionCarriesNothing() {
    List<Finding> findings = scan(false);

    assertThat(findings)
        .as(
            "nothing put attacker-controlled text into this collection, so the slice of it is"
                + " clean too. A rule that tainted every slice would report this one")
        .isEmpty();
  }

  // ---- the programs ---------------------------------------------------------------------------

  /**
   * The Go program, as the front end lowers it.
   *
   * <pre>
   *   v := []byte(os.Getenv("X"))   // or a literal, when the collection is clean
   *   s := v[0:2]
   *   exec.Command("sh", "-c", string(s))
   * </pre>
   *
   * @param tainted whether the collection holds attacker-controlled text
   * @return the function under analysis
   */
  private static TacFunction goMain(boolean tainted) {
    TacOperand.TacVar collection = new TacOperand.TacVar("v", TacType.UNKNOWN, false);
    TacOperand.TacVar slice = temp("t_slice");
    TacOperand.TacVar text = temp("t_text");

    List<TacInstruction> instructions = new ArrayList<>();
    // v := []byte(os.Getenv("X")) -- a CONVERSION is a CAST, not a call.
    TacOperand.TacVar source = temp("t_source");
    if (tainted) {
      instructions.add(call(SOURCE_CALL, source, List.of(str("os"), str("X")), 14));
    } else {
      instructions.add(move(source, str("literal"), 14));
    }
    instructions.add(cast(collection, source, 15));
    // s := v[0:2] -- the synthetic call, with the collection in the receiver slot.
    instructions.add(call(SLICE_CALL, slice, List.of(collection, intConst(0), intConst(2)), 16));
    // string(s) -- a conversion again.
    instructions.add(cast(text, slice, 17));
    // exec.Command("sh", "-c", string(s))
    instructions.add(
        call(SINK_CALL, temp("t_cmd"), List.of(str("os/exec"), str("sh"), str("-c"), text), 18));
    return new TacFunction(
        "main",
        "main.main():void",
        TacType.VOID,
        List.of(),
        List.of(collection),
        instructions,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.GO,
        IrPrecision.SOURCE_FULL);
  }

  // ---- the harness ---------------------------------------------------------------------------

  private static List<Finding> scan(boolean tainted) {
    TacProgram program = new TacProgram(Path.of("main.go"), "main");
    program.addFunction(goMain(tainted));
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

  private static TacOperand.Const intConst(int value) {
    return TacOperand.Const.ofInt(value);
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

  private static TacInstruction cast(TacOperand dest, TacOperand src, int line) {
    return TacInstruction.builder(TacInstruction.Kind.UNARYOP)
        .dest(dest)
        .lhs1(src)
        .unop(UnaryOperator.CAST)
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
