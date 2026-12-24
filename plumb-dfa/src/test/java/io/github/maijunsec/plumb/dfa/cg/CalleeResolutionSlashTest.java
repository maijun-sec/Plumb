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
package io.github.maijunsec.plumb.dfa.cg;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A call is resolved under a name read at the LAST slash.
 *
 * <p><b>Why this claim lives here.</b> The IR spells a callee as {@code "<qualified
 * name>/<arity>"}, and the arity is a number appended at the end -- so the separator is the last
 * slash. The script front ends spell a module as the file's path under the scan root, so a file in
 * a subdirectory has a module name that holds a slash of its own ({@code "ts/Helper"}), and its
 * call signature {@code "ts/Helper.run/1"} holds TWO slashes.
 *
 * <p><b>Why the resolution matters.</b> The call graph connects a caller to a callee by comparing a
 * key, and the key it compares is the bare name and the arity. A parser that cuts the signature at
 * the first slash produces a key that is not in the index, so the edge is never built and the
 * callee is analysed as a node nobody calls.
 *
 * <p><b>What the cases claim.</b> A call whose owner holds a slash resolves to the same function a
 * call whose owner does not resolves to, and a call that names a function the program does not have
 * still resolves to nothing.
 */
@DisplayName("A call is resolved under a name read at its last slash")
class CalleeResolutionSlashTest {

  /** The function the program declares under the bare name {@code run/1}. */
  private static final String CANONICAL = "run(String):void";

  @Test
  @DisplayName("a call whose owner holds a slash resolves to the function it names")
  void slashHoldingOwnerResolvesToTheFunction() {
    String resolved =
        CallGraphBuilder.r48ResolveCalleeSigCore(
            sig -> false,
            "ts/Helper.run/1",
            Map.of("run/1", List.of(CANONICAL)),
            Map.of(),
            List.of());

    assertThat(resolved)
        .as(
            "the call has to resolve. A parser that cuts at the first slash keeps the whole"
                + " signature as the name, the index has no entry for it, and the edge to the"
                + " callee is never built")
        .isEqualTo(CANONICAL);
  }

  @Test
  @DisplayName("a call whose owner holds no slash is read the way it always was")
  void plainOwnerResolvesToTheFunction() {
    String resolved =
        CallGraphBuilder.r48ResolveCalleeSigCore(
            sig -> false, "Helper.run/1", Map.of("run/1", List.of(CANONICAL)), Map.of(), List.of());

    assertThat(resolved).isEqualTo(CANONICAL);
  }

  @Test
  @DisplayName("a call that names a function the program does not have resolves to nothing")
  void anUnknownCalleeResolvesToNothing() {
    String resolved =
        CallGraphBuilder.r48ResolveCalleeSigCore(
            sig -> false,
            "ts/Helper.absent/1",
            Map.of("run/1", List.of(CANONICAL)),
            Map.of(),
            List.of());

    assertThat(resolved).isEqualTo("ts/Helper.absent/1");
  }
}
