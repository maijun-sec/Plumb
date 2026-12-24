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
 * The Python iteration protocol, as the side car lowers it.
 *
 * <p><b>Why there are TWO shapes.</b> Python iterates an iterable through {@code __iter__} and
 * {@code __next__}, but the side car only models the protocol when the iterable's TYPE is not
 * known: a generator, an iterator, a file -- something whose length and whose elements the analysis
 * cannot work out. When the type IS known -- a list, a tuple -- the element is read by index, which
 * is what the protocol would have produced, and which tells the analysis the length as well. The
 * two shapes are not alternatives: a program gets the one its iterable's type asks for.
 *
 * <p><b>Why the element is the RESULT of {@code __next__}.</b> Python's {@code __next__} returns
 * the element itself. It is not a pair of a value and a done flag -- that is JavaScript's iterator
 * result, and the shape Python used to be lowered into. Reading a {@code ["value"]} out of it says
 * that the element is a MEMBER of what {@code __next__} returned, which is a different thing
 * entirely, and it is what made the element's taint disappear: the engine's iterator propagation
 * taints the result of {@code __next__}, and a read of a member of it is not that result.
 *
 * <p><b>Why this is a shape assertion and not a position one.</b> The loop's instructions move
 * whenever anything above them changes. What has to stay true is the RELATION between them: the
 * loop variable is assigned the result of the {@code __next__} call, and nothing reads a member of
 * it.
 */
@DisplayName("Python: the iteration protocol hands out the element itself")
class PythonIteratorLoweringTest {

  /** The iterable's type is not known, so the loop goes through the protocol. */
  private static final String SOURCE =
      """
      def handle(request):
          items = make_items(request)
          for x in items:
              use(x)
          return x
      """;

  /** The iterable is a list, so its type IS known and the element is read by index. */
  private static final String LIST_SOURCE =
      """
      def handle(request):
          items = [request]
          for x in items:
              use(x)
          return x
      """;

  @Test
  @DisplayName("the loop variable is the result of __next__")
  void theLoopVariableIsTheResultOfNext(@TempDir Path directory) throws IOException {
    TacFunction handle = translate(directory, SOURCE);

    TacInstruction next = PythonTestSupport.firstCallTo(handle, "__next__");
    assertThat(next).as("the iteration protocol must call __next__").isNotNull();
    assertThat(next.dest)
        .as("__next__ returns the element, so it must produce a value")
        .isInstanceOf(TacOperand.TacVar.class);

    TacOperand.TacVar element = (TacOperand.TacVar) next.dest;
    TacInstruction assignment = PythonTestSupport.moveTo(handle, "x");
    assertThat(assignment).as("the loop variable is never assigned").isNotNull();
    assertThat(assignment.lhs1)
        .as("the loop variable is the result of __next__, not a member of it")
        .isEqualTo(element);

    assertThat(handle.instructions())
        .as(
            "nothing may read a member out of what __next__ returned: Python's __next__ returns"
                + " the element, so a \"value\" read would be reading a member of the element")
        .noneMatch(
            i ->
                i.kind == TacInstruction.Kind.ARRAYLOAD
                    && i.lhs1 instanceof TacOperand.TacVar v
                    && element.equals(v));
  }

  @Test
  @DisplayName("the protocol calls carry the real Python method names")
  void theProtocolCallsCarryTheRealPythonMethodNames(@TempDir Path directory) throws IOException {
    TacFunction handle = translate(directory, SOURCE);

    TacInstruction iter = PythonTestSupport.firstCallTo(handle, "__iter__");
    assertThat(iter).as("the iteration protocol must call __iter__").isNotNull();
    assertThat(iter.args)
        .as("the receiver comes first: __iter__ is called ON the iterable")
        .isNotEmpty();
    assertThat(iter.args.get(0))
        .as("the receiver of __iter__ is the iterable itself")
        .isInstanceOf(TacOperand.TacVar.class);

    TacInstruction next = PythonTestSupport.firstCallTo(handle, "__next__");
    assertThat(next).as("the iteration protocol must call __next__").isNotNull();
    assertThat(next.args)
        .as("the receiver comes first: __next__ is called ON the iterator")
        .isNotEmpty();
    assertThat(next.args.get(0))
        .as("the receiver of __next__ is the iterator that __iter__ returned")
        .isInstanceOf(TacOperand.TacVar.class);
  }

  @Test
  @DisplayName("a list of a known type is read by index, not through the protocol")
  void aListOfAKnownTypeIsReadByIndex(@TempDir Path directory) throws IOException {
    TacFunction handle = translate(directory, LIST_SOURCE);

    assertThat(PythonTestSupport.firstCallTo(handle, "__iter__"))
        .as("the list's type is known, so the protocol is not what the loop needs")
        .isNull();
    assertThat(PythonTestSupport.firstCallTo(handle, "__next__"))
        .as(
            "the element of a known list is read by index, which is what the protocol would"
                + " produce")
        .isNull();

    TacInstruction load = theArrayLoadOf(handle, "items");
    assertThat(load)
        .as("the element is read out of the list, so the loop has an array read")
        .isNotNull();
    TacInstruction assignment = PythonTestSupport.moveTo(handle, "x");
    assertThat(assignment).as("the loop variable is never assigned").isNotNull();
    assertThat(assignment.lhs1)
        .as("the loop variable is the element that was read out of the list")
        .isEqualTo(load.dest);
  }

  /**
   * The read out of the named array, or null when the function has none.
   *
   * <p>The array is named and not the one a list literal builds: a literal is filled through a
   * TEMPORARY, so the first read of the function would be a read of the literal.
   */
  private static TacInstruction theArrayLoadOf(TacFunction function, String arrayName) {
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind == TacInstruction.Kind.ARRAYLOAD
          && instruction.lhs1 instanceof TacOperand.TacVar receiver
          && arrayName.equals(receiver.name())) {
        return instruction;
      }
    }
    return null;
  }

  // ---- the harness ---------------------------------------------------------------------------

  /** Translate the source and return the function under test. */
  private static TacFunction translate(Path directory, String source) throws IOException {
    List<TacFunction> functions = PythonTestSupport.translateAll(directory, source);
    TacFunction handle = PythonTestSupport.functionNamed(functions, "handle");
    assertThat(handle).as("the function must be in the stream").isNotNull();
    return handle;
  }
}
