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
package io.github.maijunsec.plumb.tac.frontend.python;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The Python frontend: the value a generator produces reaches the driver.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>Python had no generator at all: a {@code yield} was reported as a construct with no lowering,
 * and the value it produced became an unknown. So a program that read the environment in a
 * generator and wrote it into a command scanned clean -- the yield's data never left the generator,
 * because the generator was never lowered.
 *
 * <h2>What the front end does now</h2>
 *
 * <p>A {@code yield} is a state machine: the value is evaluated in the generator's own stream, the
 * execution LEAVES the function at the yield, and the function names the state it can be resumed
 * in. The value itself goes into an ENVELOPE -- an object the generator RETURNS -- so that the
 * driver's own iteration protocol reads it out, the way it reads the elements of a list out.
 *
 * <p>The entry the value goes into is one the analysis does not name: the driver cannot know which
 * of the values it gets first, so a read of ANY entry of the envelope sees the value. That is the
 * conservative direction, and it keeps a clean value later from taking the taint away.
 *
 * <p>Each assertion here says ONE thing, so that a mutation can refute exactly one of them.
 */
@DisplayName("Python: the value a generator produces reaches the driver")
class PythonGeneratorEnvelopeTest {

  /** The name of the local the envelope lives in. */
  private static final String ENVELOPE = "gen_envelope";

  /** A generator whose yield hands a value to the driver. */
  private static final String GENERATOR =
      """
      def gen(value):
          yield value
      """;

  /** A function with no yield at all: the control. */
  private static final String CONTROL =
      """
      def plain(value):
          return value
      """;

  @Test
  @DisplayName("the value the generator produces is put in the envelope")
  void theValueTheGeneratorProducesIsPutInTheEnvelope(@TempDir Path directory) throws IOException {
    TacFunction generator = theGenerator(directory);

    assertThat(generator.instructions())
        .as(
            "the generator's own slot is not enough: it lives in the generator's frame, and nothing"
                + " outside the function can name it")
        .anyMatch(
            instruction ->
                instruction.kind == TacInstruction.Kind.ARRAYSTORE
                    && instruction.lhs1 instanceof TacOperand.TacVar receiver
                    && ENVELOPE.equals(receiver.name()));
  }

  @Test
  @DisplayName("the generator hands the envelope back, so the driver can read it")
  void theGeneratorHandsTheEnvelopeBack(@TempDir Path directory) throws IOException {
    TacFunction generator = theGenerator(directory);

    assertThat(generator.instructions())
        .as(
            "the envelope is what crosses the call boundary: a generator that keeps it would keep"
                + " the value it produces to itself")
        .anyMatch(
            instruction ->
                instruction.kind == TacInstruction.Kind.RETURN
                    && instruction.lhs1 instanceof TacOperand.TacVar returned
                    && ENVELOPE.equals(returned.name()));
  }

  @Test
  @DisplayName("the generator names the state it can be resumed in")
  void theGeneratorNamesTheStateItCanBeResumedIn(@TempDir Path directory) throws IOException {
    TacFunction generator = theGenerator(directory);

    assertThat(generator.resumePoints())
        .as(
            "the execution LEAVES the function at the yield, and the function has to say where it"
                + " picks up again -- otherwise the TAC cannot tell a resume from a fall-through")
        .isNotEmpty();
  }

  @Test
  @DisplayName("the instruction where the execution leaves is marked as a suspend point")
  void theInstructionWhereTheExecutionLeavesIsMarkedAsASuspendPoint(@TempDir Path directory)
      throws IOException {
    TacFunction generator = theGenerator(directory);

    assertThat(generator.instructions())
        .as("without a marked instruction there is nothing that says where the execution leaves")
        .anyMatch(TacInstruction::isSuspending);
  }

  @Test
  @DisplayName("a function with no yield hands back nothing")
  void aFunctionWithNoYieldHandsBackNothing(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = PythonTestSupport.translateAll(directory, CONTROL);
    TacFunction plain = PythonTestSupport.functionNamed(functions, "plain");

    assertThat(plain).as("the function plain must be in the stream").isNotNull();
    assertThat(plain.instructions())
        .as("a function that produces nothing has no envelope to hand back")
        .noneMatch(
            instruction ->
                instruction.kind == TacInstruction.Kind.ARRAYSTORE
                    && instruction.lhs1 instanceof TacOperand.TacVar receiver
                    && ENVELOPE.equals(receiver.name()));
  }

  // ---- the harness ---------------------------------------------------------------------------

  /** The generator function of a translation. */
  private static TacFunction theGenerator(Path directory) throws IOException {
    List<TacFunction> functions = PythonTestSupport.translateAll(directory, GENERATOR);
    TacFunction generator = PythonTestSupport.functionNamed(functions, "gen");
    if (generator == null) {
      throw new AssertionError("the generator is not in the stream");
    }
    return generator;
  }
}
