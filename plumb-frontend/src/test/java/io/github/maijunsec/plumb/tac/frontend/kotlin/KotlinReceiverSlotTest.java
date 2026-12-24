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
package io.github.maijunsec.plumb.tac.frontend.kotlin;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The receiver slot of a Kotlin call.
 *
 * <p><b>The defect this pins.</b> The engine binds a callee's formal parameter <i>i</i> to {@code
 * args[i+1]}, and it resolves a catalogue position the same way: a pattern that declares "the first
 * user argument" reads {@code args[1]}. Every other front end keeps a slot at {@code args[0]} for
 * that to be true -- the receiver for an instance call, a constant naming the type or the owner for
 * a static one.
 *
 * <p>The Kotlin front end did not. A call with no receiver -- a top-level function such as {@code
 * println(message)}, or a static member -- put its first user argument at {@code args[0]}, so every
 * position the catalogue declared for it named the wrong argument: the first was out of reach
 * altogether, and the second was read as the first. A Kotlin program that printed
 * attacker-controlled input was reported as clean code, and the catalogue said the CWE was handled.
 *
 * <p><b>Why the slot holds the owner.</b> The other front ends write a constant naming the type or
 * the owner there, and that is what the slot now holds for Kotlin: the class the call is declared
 * in, or the package a top-level function is declared in -- the same owner the callee signature
 * names, so the two cannot disagree about who the call is made on. A call that names no owner holds
 * null.
 */
@DisplayName("Kotlin: the receiver slot is always there")
class KotlinReceiverSlotTest {

  /** The CALL whose callee signature starts with the given text. */
  private static TacInstruction callNamed(String source, String calleePrefix) {
    KotlinTestSupport support = new KotlinTestSupport();
    for (TacFunction fn : support.parse(source).functions()) {
      for (TacInstruction ins : fn.instructions()) {
        if (ins.kind == TacInstruction.Kind.CALL
            && ins.calleeSig != null
            && ins.calleeSig.startsWith(calleePrefix)) {
          return ins;
        }
      }
    }
    return null;
  }

  @Test
  @DisplayName("a call with no receiver keeps the slot, and the user argument follows it")
  void aCallWithNoReceiverKeepsTheSlot() {
    TacInstruction call =
        callNamed(
            """
            fun run(message: String) {
              println(message)
            }
            """,
            "kotlin.io.println/");

    assertThat(call).as("the call to println").isNotNull();
    assertThat(call.args).as("the receiver slot plus the one user argument").hasSize(2);
    assertThat(call.args.get(0))
        .as("the slot holds the owner, which is a constant and not a value of the program")
        .isInstanceOf(TacOperand.Const.class);
    assertThat(call.args.get(1))
        .as("the user argument is in the second slot, where the engine reads it")
        .isInstanceOf(TacOperand.TacVar.class);
  }

  @Test
  @DisplayName("the slot of a receiver-less call names the owner the signature names")
  void theSlotOfAReceiverlessCallNamesTheOwner() {
    TacInstruction call =
        callNamed(
            """
            fun run(message: String) {
              println(message)
            }
            """,
            "kotlin.io.println/");

    assertThat(call).as("the call to println").isNotNull();
    assertThat(call.calleeSig)
        .as("the signature names the package the function lives in")
        .isEqualTo("kotlin.io.println/1");
    assertThat(call.args.get(0))
        .as("the slot holds the same owner the signature names")
        .isEqualTo(TacOperand.Const.ofString("kotlin.io"));
  }

  @Test
  @DisplayName("a call on a receiver keeps the receiver in the first slot")
  void aCallOnAReceiverKeepsTheReceiverInTheFirstSlot() {
    TacInstruction call =
        callNamed(
            """
            fun run(message: String) {
              message.trim()
            }
            """,
            "kotlin.text.trim/");

    assertThat(call).as("the call to trim").isNotNull();
    assertThat(call.args).as("the receiver and nothing else").hasSize(1);
    assertThat(call.args.get(0))
        .as("the receiver is a value of the program, not a constant")
        .isInstanceOf(TacOperand.TacVar.class);
  }
}
