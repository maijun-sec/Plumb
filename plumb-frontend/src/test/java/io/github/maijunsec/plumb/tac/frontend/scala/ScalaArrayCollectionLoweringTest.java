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
package io.github.maijunsec.plumb.tac.frontend.scala;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * How the Scala frontend lowers an array literal and an indexed read.
 *
 * <p><b>Why the TAC shape is what the test asserts.</b> The dataflow engine reads the IR, not the
 * source. An array allocation is stated as {@code NEWARRAY dest = new <component>[size]}, with the
 * SIZE in {@code lhs1}; an indexed read is stated as {@code ARRAYLOAD dest = base[index]}. A front
 * end that lowers a construct into something else does not lose the construct -- it loses the
 * MEANING of it, because the rules that could act on it have nothing to look at.
 *
 * <p><b>What each defect cost.</b>
 *
 * <ul>
 *   <li>The array literal was a CALL on the {@code Array} companion, so the array had no length: no
 *       rule about bounds could compare an index with it.
 *   <li>The element read out of a collection was a CALL, so the taint of the collection stopped at
 *       the call instead of reaching the value that was read out of it.
 *   <li>The index into an array was a CALL, so the rules that look at an index and at an array's
 *       length had nothing to look at.
 * </ul>
 *
 * <p><b>Why the taint assertion is about the LOAD and not about a finding.</b> The engine's half of
 * the taint rule lives in the DFA module, which the frontend's tests cannot reach. What the
 * frontend owes the engine is the shape the engine propagates taint through: an {@code ARRAYLOAD}
 * whose base is the container, so that the container's taint reaches the element that is read out
 * of it.
 */
class ScalaArrayCollectionLoweringTest {

  /** The shared scaffolding. */
  private static ScalaTestSupport support;

  @BeforeAll
  static void setUp() {
    support = new ScalaTestSupport();
  }

  // ------------------------------------------------------------------
  // The array literal carries its length
  // ------------------------------------------------------------------

  /**
   * An array literal is an allocation whose size is the number of its elements.
   *
   * <p>The size is what the rules about bounds compare an index with, so a literal that carries
   * none leaves the engine unable to say whether an index is inside the array.
   */
  @Test
  @DisplayName("an array literal is allocated with its length")
  void anArrayLiteralIsAllocatedWithItsLength() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Demo {",
                "  def make(): Array[Int] = Array(1, 2, 3)",
                "}"));

    TacFunction fn = find(result.functions(), "demo.Demo.make");
    assertThat(fn).as("the function must be lowered").isNotNull();

    TacInstruction allocation =
        fn.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.NEWARRAY)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the array literal must be an allocation"));

    assertThat(allocation.lhs1)
        .as("the allocation's size is in lhs1, per the IR contract")
        .isInstanceOf(TacOperand.Const.class);
    assertThat(((TacOperand.Const) allocation.lhs1).value())
        .as("the array has three elements")
        .isEqualTo(3);
    assertThat(allocation.ctorType)
        .as("the allocation names the component type")
        .isEqualTo(io.github.maijunsec.plumb.tac.ir.TacType.INT);
  }

  /**
   * The elements of an array literal are stored into it.
   *
   * <p>An array whose length is known but whose contents are not is an array the analysis can say
   * nothing about: a tainted element would be invisible, and a read of that element would produce a
   * clean value.
   */
  @Test
  @DisplayName("the elements of an array literal are stored into it")
  void theElementsOfAnArrayLiteralAreStoredIntoIt() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Demo {",
                "  def make(): Array[Int] = Array(1, 2, 3)",
                "}"));

    TacFunction fn = find(result.functions(), "demo.Demo.make");
    assertThat(fn).as("the function must be lowered").isNotNull();

    List<TacInstruction> stores =
        fn.instructions().stream().filter(i -> i.kind == TacInstruction.Kind.ARRAYSTORE).toList();
    assertThat(stores).as("one store per element").hasSize(3);
    assertThat(stores.get(0).lhs2)
        .as("the first element is stored at index 0")
        .isEqualTo(TacOperand.Const.ofInt(0));
    assertThat(stores.get(2).lhs2)
        .as("the third element is stored at index 2")
        .isEqualTo(TacOperand.Const.ofInt(2));
  }

  /**
   * An array literal whose element type is INFERRED is allocated with its length too.
   *
   * <p><b>Why the shape of the compiler's tree matters here.</b> The compiler builds such a literal
   * as an application of an application: the inner application carries the elements, and the outer
   * one carries the {@code ClassTag} the compiler supplies. A front end that reads only the outer
   * application sees a single argument -- the {@code ClassTag} -- and loses the elements and the
   * length with them.
   */
  @Test
  @DisplayName("an array literal with an inferred element type is allocated with its length")
  void anArrayLiteralWithAnInferredElementTypeIsAllocatedWithItsLength() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Demo {",
                "  def make() = Array(\"x\", \"y\", \"z\")",
                "}"));

    TacFunction fn = find(result.functions(), "demo.Demo.make");
    assertThat(fn).as("the function must be lowered").isNotNull();

    TacInstruction allocation =
        fn.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.NEWARRAY)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the array literal must be an allocation"));

    assertThat(allocation.lhs1)
        .as("the allocation's size is in lhs1, per the IR contract")
        .isInstanceOf(TacOperand.Const.class);
    assertThat(((TacOperand.Const) allocation.lhs1).value())
        .as("the array has three elements")
        .isEqualTo(3);
    assertThat(allocation.ctorType)
        .as("the allocation names the component type")
        .isEqualTo(io.github.maijunsec.plumb.tac.ir.TacType.STRING);

    List<TacInstruction> stores =
        fn.instructions().stream().filter(i -> i.kind == TacInstruction.Kind.ARRAYSTORE).toList();
    assertThat(stores).as("one store per element").hasSize(3);
  }

  // ------------------------------------------------------------------
  // The element read out of a collection
  // ------------------------------------------------------------------

  /**
   * The element read out of a collection is a load out of that collection.
   *
   * <p>The engine propagates the taint of a container into the value read out of it through an
   * {@code ARRAYLOAD} whose base is the container. A CALL carries neither the container nor the
   * fact that the argument is an index, so the taint stopped at the call.
   */
  @Test
  @DisplayName("the element read out of a collection is a load out of that collection")
  void theElementReadOutOfACollectionIsALoadOutOfThatCollection() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Demo {",
                "  def read(items: List[String], i: Int): String = items(i)",
                "}"));

    TacFunction fn = find(result.functions(), "demo.Demo.read");
    assertThat(fn).as("the function must be lowered").isNotNull();

    TacInstruction load =
        fn.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.ARRAYLOAD)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the element read must be a load"));

    assertThat(load.lhs1).as("the load reads out of the collection").isEqualTo(param(fn, "items"));
    assertThat(load.lhs2).as("the load's index is the argument").isEqualTo(param(fn, "i"));
    assertThat(callSignatures(fn))
        .as("the read is no longer a call, so nothing hides the container from the engine")
        .noneMatch(signature -> signature.endsWith(".apply/1"));
  }

  // ------------------------------------------------------------------
  // The index into an array
  // ------------------------------------------------------------------

  /**
   * The index into an array is a load out of that array.
   *
   * <p>The rule about array bounds looks at an indexed access and at the length of the array it
   * addresses; it needs the access to be an {@code ARRAYLOAD}, and it needs the INDEX to be a
   * variable -- a constant index says nothing about an index that came from outside.
   *
   * <p>The front end's half is the load. The engine's half -- the rule that compares the index with
   * the array's length -- is the DFA module's, and it needs no change: it already reads the shape
   * this lowering produces.
   */
  @Test
  @DisplayName("the index into an array is a load out of that array")
  void theIndexIntoAnArrayIsALoadOutOfThatArray() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Demo {",
                "  def read(a: Array[String], i: Int): String = a(i)",
                "}"));

    TacFunction fn = find(result.functions(), "demo.Demo.read");
    assertThat(fn).as("the function must be lowered").isNotNull();

    TacInstruction load =
        fn.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.ARRAYLOAD)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the array access must be a load"));

    assertThat(load.lhs1).as("the load reads out of the array").isEqualTo(param(fn, "a"));
    assertThat(load.lhs2)
        .as("the index is the variable the program used")
        .isEqualTo(param(fn, "i"));
    assertThat(load.lhs2)
        .as("the index is a VARIABLE, which is what the bounds rule needs")
        .isInstanceOf(TacOperand.TacVar.class);
    assertThat(callSignatures(fn))
        .as("the access is no longer a call, so the bounds rule has something to look at")
        .noneMatch(signature -> signature.endsWith(".apply/1"));
  }

  // ------------------------------------------------------------------
  // The helpers
  // ------------------------------------------------------------------

  /** The function with a name, or {@code null}. */
  private static TacFunction find(List<TacFunction> functions, String name) {
    return functions.stream().filter(fn -> name.equals(fn.name())).findFirst().orElse(null);
  }

  /** The parameter of a function with a name. */
  private static TacOperand.TacVar param(TacFunction fn, String name) {
    return fn.params().stream()
        .filter(p -> name.equals(p.name()))
        .findFirst()
        .orElseThrow(() -> new AssertionError("the parameter " + name + " must be there"));
  }

  /** The callee signatures of a function's calls. */
  private static List<String> callSignatures(TacFunction fn) {
    return fn.instructions().stream()
        .filter(i -> i.kind == TacInstruction.Kind.CALL && i.calleeSig != null)
        .map(i -> i.calleeSig)
        .toList();
  }
}
