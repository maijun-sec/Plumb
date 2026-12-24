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
package io.github.maijunsec.plumb.tac.frontend.php;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The PHP frontend: the value a generator produces reaches the driver.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>A generator hands its values to whoever drives it, and the driver is usually another function:
 * {@code foreach (gen() as $x) { sink($x); } }. The value the generator produced has to cross that
 * call boundary, or the sink never sees the data that came from outside the program.
 *
 * <p>The value was put in the generator's own SLOT -- a local -- and a local is not a thing
 * anything outside the function can name. The driver read the value out of the iterator, the
 * iterator held nothing the analysis could see, and the generator's data stopped there.
 *
 * <h2>What the front end does now</h2>
 *
 * <p>The generator produces an ENVELOPE: an object it RETURNS, with the values it produces in it.
 * The driver's iteration reads the values out of that object, so the value crosses the boundary
 * without any new rule. The entry the value goes into is one the analysis does not name: the driver
 * cannot know which of the values it gets first, so a read of ANY entry sees the value.
 *
 * <p>Each assertion here says ONE thing, so that a mutation can refute exactly one of them.
 */
@DisplayName("PHP: the value a generator produces reaches the driver")
class PhpGeneratorEnvelopeTest {

  /** The name of the local the envelope lives in. */
  private static final String ENVELOPE = "t_gen_envelope";

  /** A generator whose yield hands a value to the driver. */
  private static final String GENERATOR =
      """
      <?php
      function gen($value) {
          yield $value;
      }
      """;

  /** A function with no yield at all: the control. */
  private static final String CONTROL =
      """
      <?php
      function plain($value) {
          return $value;
      }
      """;

  @Test
  @DisplayName("the value the generator produces is put in the envelope")
  void theValueTheGeneratorProducesIsPutInTheEnvelope(@TempDir Path directory) throws IOException {
    TacFunction generator = theGenerator(translateAll(GENERATOR, directory));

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
    TacFunction generator = theGenerator(translateAll(GENERATOR, directory));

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
    TacFunction generator = theGenerator(translateAll(GENERATOR, directory));

    assertThat(generator.resumePoints())
        .as(
            "the execution LEAVES the function at the yield, and the function has to say where it"
                + " picks up again -- otherwise the TAC cannot tell a resume from a fall-through")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a function with no yield hands back nothing")
  void aFunctionWithNoYieldHandsBackNothing(@TempDir Path directory) throws IOException {
    List<TacFunction> functions = translateAll(CONTROL, directory);
    TacFunction plain =
        functions.stream()
            .filter(function -> "plain".equals(function.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the function plain is not in the stream"));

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
  private static TacFunction theGenerator(List<TacFunction> functions) {
    return functions.stream()
        .filter(function -> "gen".equals(function.name()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("the generator is not in the stream"));
  }

  /** Every function the front end produced, translated through the real sidecar. */
  private static List<TacFunction> translateAll(String source, Path directory) throws IOException {
    Path file = directory.resolve("app.php");
    Files.writeString(file, source);

    try (PhpTacFrontend frontend = new PhpTacFrontend()) {
      assumeTrue(
          sidecarAvailable(),
          "the PHP front end needs Node and the sidecar's own parser dependency: run npm ci in"
              + " plumb-frontend/php-sidecar");

      TacFrontend.ParseResult result = frontend.parse(source, file, null);
      return result.functions();
    }
  }

  /**
   * Whether the sidecar can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the parser the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean sidecarAvailable() {
    if (PhpSidecarClient.locateNode() == null) {
      return false;
    }
    Path script = PhpSidecarClient.locateScript(null);
    if (script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("php-parser"));
  }
}
