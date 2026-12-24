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
package io.github.maijunsec.plumb.dfa.checkers.taint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import org.junit.jupiter.api.Test;

/**
 * A checker must survive a type it could not work out.
 *
 * <h2>Why this matters</h2>
 *
 * <p>The engine asks a checker one question per instruction, and a checker may ask a question back:
 * "what class is this?" When the type was not a class type, the accessor that answers that question
 * THREW -- and the throw did not cost the one question. It cost the whole checker, for the whole
 * function: the engine catches a checker failure per function and moves on, so every other finding
 * that checker would have made in that function was lost, and the only trace was a WARN line in the
 * log.
 *
 * <p>That is not a hypothetical. A TypeScript sample (CVE-2025-49223) produced {@code Checker
 * dfa-taint-leak failed on core.__top(): java.lang.IllegalStateException: not CLASS: UNKNOWN}, and
 * the file reported nothing at all. A dynamic front end leaves a variable's type UNKNOWN whenever
 * it could not work the type out, and it leaves an ARRAY type when the variable holds an array --
 * both are ordinary answers of "I do not know", not a bug in the program under analysis.
 *
 * <p>So the rule of thumb this test pins: a checker that ASKS a question about a type must use the
 * kind-safe accessor, and the throwing one stays for the places where a non-class type really would
 * be a bug in the engine.
 */
class ResourceLeakUnknownTypeTest {

  private static TacInstruction newWith(TacType type) {
    return TacInstruction.builder(TacInstruction.Kind.NEW)
        .dest(new TacOperand.TacVar("t_t0", type, true))
        .ctorType(type)
        .build();
  }

  @Test
  void anAllocationWhoseTypeIsUnknownIsNotALeak() {
    // A dynamic front end could not work the type out. "I do not know" is not "it leaks", and it is
    // certainly not an exception.
    assertThatCode(() -> new ResourceLeakChecker().isAllocSite(newWith(TacType.UNKNOWN)))
        .doesNotThrowAnyException();
  }

  @Test
  void aCloseableAllocationIsStillRecognised() {
    // The positive control: the kind-safe accessor must not turn the checker into one that
    // recognises nothing. Without it, a "fix" that answered "unknown" for every type would pass
    // the test above and lose every real leak.
    assertThat(
            new ResourceLeakChecker()
                .isAllocSite(newWith(TacType.ofClass("java.io.FileInputStream"))))
        .as("a FileInputStream can leak")
        .isTrue();
    assertThat(new ResourceLeakChecker().isAllocSite(newWith(TacType.ofClass("java.lang.String"))))
        .as("a String cannot leak")
        .isFalse();
  }

  @Test
  void anAllocationWhoseTypeIsAnArrayIsNotALeak() {
    // `new byte[1024]` reaches the checker as a NEW whose destination carries an ARRAY type.
    assertThatCode(
            () -> new ResourceLeakChecker().isAllocSite(newWith(TacType.arrayOf(TacType.BYTE))))
        .doesNotThrowAnyException();
  }

  @Test
  void theKindSafeAccessorAnswersNullWhereTheThrowingOneThrows() {
    assertThat(TacType.UNKNOWN.classNameOrNull()).isNull();
    assertThat(TacType.arrayOf(TacType.BYTE).classNameOrNull()).isNull();
    assertThat(TacType.ofClass("java.io.FileInputStream").classNameOrNull())
        .isEqualTo("java.io.FileInputStream");

    // The throwing accessor is still the right one where a non-class type IS a bug.
    assertThatCode(() -> TacType.UNKNOWN.className()).isInstanceOf(IllegalStateException.class);
  }
}
