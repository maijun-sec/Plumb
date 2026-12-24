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

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * How the Scala frontend lowers a COLLECTION FACTORY: {@code List(x)}, {@code Vector(x)}.
 *
 * <p><b>Why the factory needs its own lowering.</b> The compiler builds it as a call on the
 * collection's companion object, and the elements arrive as the call's varargs sequence. A CALL
 * carries neither the elements nor the fact that the result is a container, so the value never got
 * INTO the container: a tainted element was dropped at the factory, and the read of that element
 * out of the container found a clean value.
 *
 * <p><b>Why the shape is what the test asserts.</b> The engine propagates taint through a store
 * into a container and a load out of it. The store is an {@code ARRAYSTORE} whose container is the
 * value the factory RETURNED, and the load is an {@code ARRAYLOAD} whose base is the variable that
 * value was moved into. A front end that lowers the factory into anything else does not lose the
 * factory -- it loses the CONTENTS of the container, and with them every taint that was in them.
 */
class ScalaCollectionFactoryLoweringTest {

  /** The shared scaffolding. */
  private static ScalaTestSupport support;

  @BeforeAll
  static void setUp() {
    support = new ScalaTestSupport();
  }

  // ------------------------------------------------------------------
  // The elements get into the container
  // ------------------------------------------------------------------

  /**
   * The elements of a collection factory are stored into the container the factory returns.
   *
   * <p>The store's container has to be the call's RESULT: the container does not exist before the
   * factory ran, and the read of an element out of the collection reads that very value.
   */
  @Test
  @DisplayName("a collection factory stores its elements into the container it returns")
  void aCollectionFactoryStoresItsElementsIntoTheContainerItReturns() {
    TacFunction fn = run();

    TacInstruction store = only(fn, TacInstruction.Kind.ARRAYSTORE);
    assertThat(store.lhs1).as("the element is stored into the container").isNotNull();

    // The container is the result of the factory call: the store names the
    // value the call produced.
    TacInstruction factory = callProducing(fn, store.lhs1);
    assertThat(factory).as("the container is reachable from the call's result").isNotNull();
    assertThat(factory.calleeSig)
        .as("the call is the collection factory")
        .startsWith("scala.collection.");
    assertThat(factory.args)
        .as("the elements are the call's arguments as well")
        .contains(store.dest);
  }

  /**
   * The element read out of a factory-built collection comes out of the container that was built.
   *
   * <p>This is the half that carries the taint: the store puts the value into the container, and
   * the load reads the value back out of the SAME container. A load out of any other value would
   * find a clean element, and the taint would stop at the factory.
   */
  @Test
  @DisplayName(
      "the element read out of a factory-built collection comes out of the container that was"
          + " built")
  void theElementReadOutOfAFactoryBuiltCollectionComesOutOfTheContainerThatWasBuilt() {
    TacFunction fn = run();

    TacInstruction store = only(fn, TacInstruction.Kind.ARRAYSTORE);
    TacInstruction load = only(fn, TacInstruction.Kind.ARRAYLOAD);
    TacOperand container = store.lhs1;

    // The variable the collection is bound to IS the container the factory
    // returned.
    TacOperand.TacVar items =
        fn.locals().stream()
            .filter(l -> "items".equals(l.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the collection must be bound to a local"));
    TacInstruction move =
        fn.instructions().stream()
            .filter(i -> i.kind == TacInstruction.Kind.MOVE)
            .filter(i -> items.equals(i.dest))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the collection must be bound to a local"));
    assertThat(move.lhs1)
        .as("the local holds the container the factory returned")
        .isEqualTo(container);

    // The element is read out of that same container.
    assertThat(load.lhs1).as("the element comes back out of the container").isEqualTo(items);
    assertThat(load.lhs2)
        .as("the read's index is the position of the element")
        .isEqualTo(TacOperand.Const.ofInt(0));
  }

  // ------------------------------------------------------------------
  // The negative control
  // ------------------------------------------------------------------

  /**
   * A collection built from a CLEAN value stores that clean value.
   *
   * <p>The store is there either way -- the factory always stores what it was given -- so the
   * difference between a vulnerable program and a clean one is the VALUE that is stored, not the
   * shape of the lowering. This is the control that says the lowering does not invent taint.
   */
  @Test
  @DisplayName("a collection built from a clean value stores the clean value")
  void aCollectionBuiltFromACleanValueStoresTheCleanValue() {
    TacFunction fn =
        support
            .parse(
                String.join(
                    "\n",
                    "package demo",
                    "",
                    "class Demo {",
                    "  def run(): Unit = {",
                    "    val items = List(\"clean\")",
                    "    val element = items(0)",
                    "  }",
                    "}"))
            .functions()
            .stream()
            .filter(f -> f.name().endsWith(".run"))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the function must be lowered"));

    TacInstruction store = only(fn, TacInstruction.Kind.ARRAYSTORE);
    assertThat(store.dest)
        .as("the stored value is the clean literal")
        .isInstanceOf(TacOperand.Const.class);
    assertThat(((TacOperand.Const) store.dest).value()).isEqualTo("clean");
  }

  // ------------------------------------------------------------------
  // The helpers
  // ------------------------------------------------------------------

  /** The function that builds a collection out of a tainted element. */
  private static TacFunction run() {
    return support
        .parse(
            String.join(
                "\n",
                "package demo",
                "",
                "import java.io.BufferedReader",
                "",
                "class Demo {",
                "  def run(r: BufferedReader): Unit = {",
                "    val items = List(r.readLine())",
                "    val element = items(0)",
                "  }",
                "}"))
        .functions()
        .stream()
        .filter(f -> f.name().endsWith(".run"))
        .findFirst()
        .orElseThrow(() -> new AssertionError("the function must be lowered"));
  }

  /** The one instruction of a kind. */
  private static TacInstruction only(TacFunction fn, TacInstruction.Kind kind) {
    List<TacInstruction> matches = fn.instructions().stream().filter(i -> i.kind == kind).toList();
    assertThat(matches).as("one " + kind + " in " + fn.name()).hasSize(1);
    return matches.get(0);
  }

  /** The call whose result is a value. */
  private static TacInstruction callProducing(TacFunction fn, TacOperand value) {
    return fn.instructions().stream()
        .filter(i -> i.kind == TacInstruction.Kind.CALL)
        .filter(i -> value.equals(i.dest))
        .findFirst()
        .orElse(null);
  }
}
