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
package io.github.maijunsec.plumb.dfa.summary;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.cg.FunctionSignature;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A summary is looked up under a key read at the LAST slash.
 *
 * <p><b>Why this claim lives here.</b> The IR spells a callee as {@code "<qualified
 * name>/<arity>"}, and the arity is a number appended at the end -- so the separator is the last
 * slash. The script front ends spell a module as the file's path under the scan root, so a file in
 * a subdirectory has a module name that holds a slash of its own ({@code "ts/Helper"}), and its
 * call signature {@code "ts/Helper.build/1"} holds TWO slashes.
 *
 * <p><b>Why the key matters.</b> The key a call site looks a callee's summary up under is built
 * from the signature: the method name, the class's SIMPLE name, and the arity. A parser that cuts
 * the signature at the first slash does not produce a wrong key -- it produces NO key at all: the
 * text after that slash is not a number, so the parser gives up and the summary is never found. The
 * callee's return shape is then never folded into the caller, and the callee's side effects are
 * never recorded.
 *
 * <p><b>What the cases claim.</b> A signature whose owner holds a slash yields the same key a
 * signature without one yields, and a signature that is not a shape the parser understands still
 * yields nothing.
 */
@DisplayName("A summary is looked up under a key read at its last slash")
class SummaryKeySlashTest {

  @Test
  @DisplayName("a signature whose owner holds a slash still names the callee")
  void slashHoldingOwnerStillNamesTheCallee() {
    FunctionSignature sig = SummaryApplier.fallbackParse("ts/Helper.build/1", null);

    assertThat(sig)
        .as(
            "the signature has to yield a key. A parser that cuts at the first slash sees a text"
                + " after that slash that is not a number, gives up, and the summary is never"
                + " found -- so the callee's return shape never reaches the caller")
        .isNotNull();
    assertThat(sig.method()).isEqualTo("build");
    assertThat(sig.className()).isEqualTo("ts/Helper");
  }

  @Test
  @DisplayName("a signature whose owner holds no slash is read the way it always was")
  void plainOwnerIsUnchanged() {
    FunctionSignature sig = SummaryApplier.fallbackParse("Helper.build/1", null);

    assertThat(sig).isNotNull();
    assertThat(sig.method()).isEqualTo("build");
    assertThat(sig.className()).isEqualTo("Helper");
  }

  @Test
  @DisplayName("a signature that is not a shape the parser understands still yields nothing")
  void anUnknownShapeStillYieldsNothing() {
    // A signature with no arity is read the way it always was, when its owner holds no slash.
    assertThat(SummaryApplier.fallbackParse("Helper.build", null)).isNotNull();
    // A text after the arity slash that is not a number is not a shape this parser understands.
    assertThat(SummaryApplier.fallbackParse("ts/Helper.build/x", null)).isNull();
    assertThat(SummaryApplier.fallbackParse("", null)).isNull();
  }
}
