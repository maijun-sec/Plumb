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
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Who owns a field slot on the Scala side, and what the implicit {@code this} is.
 *
 * <p><b>Why the owner matters.</b> A field slot belongs to the class of the object it is read from
 * or written to. The front end writes the owner into the IR, and a write and the read that has to
 * see it must name the SAME owner -- otherwise the slot is two slots, and a property written in one
 * method is invisible to a read in another.
 *
 * <p><b>Why the {@code this} needs a type.</b> The engine keys a class-level field by the
 * RECEIVER'S TYPE, and a receiver whose type the IR does not state names no class at all. A {@code
 * this} of an unknown type therefore never registered a class-level key, and the property a method
 * wrote was invisible to the method that read it back.
 */
class ScalaFieldOwnerTest {

  /** The shared scaffolding. */
  private static ScalaTestSupport support;

  @BeforeAll
  static void setUp() {
    support = new ScalaTestSupport();
  }

  // ------------------------------------------------------------------
  // The implicit this
  // ------------------------------------------------------------------

  /**
   * The implicit {@code this} carries the class the function belongs to.
   *
   * <p>The type is the class's SHORT name, because that is the name the function's enclosing class
   * carries, and the engine compares the receiver's type against it.
   */
  @Test
  @DisplayName("the implicit this carries the enclosing class")
  void theImplicitThisCarriesTheEnclosingClass() {
    TacFunction fn = method("write", propertySource());

    TacOperand.TacVar self =
        fn.locals().stream()
            .filter(l -> "this".equals(l.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the function must have an implicit this"));

    assertThat(self.type())
        .as("the receiver's type is what the engine keys a class-level field on")
        .isNotNull();
    assertThat(self.type().kind()).as("the receiver names a CLASS").isEqualTo(TacType.Kind.CLASS);
    assertThat(self.type().className())
        .as("the receiver carries the enclosing class")
        .isEqualTo(fn.enclosingClass());
  }

  // ------------------------------------------------------------------
  // The enclosing class's own slot
  // ------------------------------------------------------------------

  /**
   * A property written in one method and read in another names the SAME owner.
   *
   * <p>The write and the read are in different functions, so nothing but the owner connects them.
   * Two owners would be two slots, and the property would be invisible across the methods.
   */
  @Test
  @DisplayName("a property written in one method and read in another names the same owner")
  void aPropertyWrittenInOneMethodAndReadInAnotherNamesTheSameOwner() {
    TacFrontend.ParseResult result = support.parse(propertySource());

    TacInstruction store = fieldAccess(method("write", result), TacInstruction.Kind.FIELDSTORE);
    TacInstruction load = fieldAccess(method("read", result), TacInstruction.Kind.FIELDLOAD);

    assertThat(store.fieldName).isEqualTo("secret");
    assertThat(load.fieldName).isEqualTo("secret");

    assertThat(store.ownerType)
        .as("the owner of the slot is the enclosing class")
        .isNotNull()
        .isEqualTo(method("write", result).enclosingClass());
    assertThat(load.ownerType)
        .as("the read must name the same owner as the write, or the two are different slots")
        .isEqualTo(store.ownerType);
  }

  /**
   * The class initialiser's write names the same owner as a method's write.
   *
   * <p>The initialiser is a function of its own, and it writes the same slot the methods read. A
   * third spelling for the same slot would be a third slot.
   */
  @Test
  @DisplayName("the class initializer's write names the same owner as a method's write")
  void theClassInitializersWriteNamesTheSameOwnerAsAMethodsWrite() {
    TacFrontend.ParseResult result = support.parse(propertySource());

    TacInstruction initializer =
        result.functions().stream()
            .filter(fn -> fn.name().endsWith("secret$init"))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the initializer must be lowered"))
            .instructions()
            .stream()
            .filter(i -> i.kind == TacInstruction.Kind.FIELDSTORE)
            .findFirst()
            .orElseThrow(() -> new AssertionError("the initializer must write the field"));
    TacInstruction store = fieldAccess(method("write", result), TacInstruction.Kind.FIELDSTORE);

    assertThat(initializer.ownerType)
        .as("the initializer and the method write the same slot")
        .isEqualTo(store.ownerType);
  }

  // ------------------------------------------------------------------
  // Another object's slot
  // ------------------------------------------------------------------

  /**
   * The slot of an object that is NOT the enclosing class belongs to that object's class.
   *
   * <p>The rule is the class of the RECEIVER. When the receiver carries a class type, the owner is
   * that class; when it does not, the slot has NO owner at all. Either way the slot never borrows
   * the class the function happens to live in: {@code box.cmd} is not {@code Demo.cmd}, and putting
   * it in {@code Demo}'s field table would let it meet a field of the same name on another object
   * of that class.
   */
  @Test
  @DisplayName("the slot of another object belongs to that object's class")
  void theSlotOfAnotherObjectBelongsToThatObjectsClass() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Holder {",
                "  var cmd: String = \"\"",
                "}",
                "",
                "class Demo {",
                "  def run(box: Holder, value: String): Unit = {",
                "    box.cmd = value",
                "    val read = box.cmd",
                "  }",
                "}"));

    TacFunction run =
        result.functions().stream()
            .filter(fn -> fn.name().endsWith(".run"))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the function must be lowered"));
    TacInstruction store = fieldAccess(run, TacInstruction.Kind.FIELDSTORE);
    TacInstruction load = fieldAccess(run, TacInstruction.Kind.FIELDLOAD);

    // The owner is the class of the RECEIVER -- and the rule holds either way.
    TacOperand.TacVar receiver = (TacOperand.TacVar) store.lhs1;
    TacType receiverType = receiver.type();
    if (receiverType != null && receiverType.kind() == TacType.Kind.CLASS) {
      assertThat(store.ownerType)
          .as("the slot belongs to the receiver's own class")
          .isEqualTo(receiverType.className());
    } else {
      // The front end could not state the receiver's class, so the slot has NO
      // owner. It must not borrow the enclosing class.
      assertThat(store.ownerType)
          .as("a slot whose receiver's class is unknown has no owner")
          .isNull();
    }
    assertThat(load.ownerType)
        .as("the read must name the same owner as the write")
        .isEqualTo(store.ownerType);
    if (store.ownerType != null) {
      assertThat(store.ownerType)
          .as("the local's class, not the class the function lives in")
          .doesNotEndWith("Demo");
    }
  }

  // ------------------------------------------------------------------
  // One spelling for one class
  // ------------------------------------------------------------------

  /**
   * The implicit {@code this} and an explicit receiver name the class the SAME way.
   *
   * <p>The engine keys a class-level field by the receiver's TYPE. A field written through {@code
   * this} and read through a variable is one field, so the two receivers have to name their class
   * the same way. When they did not, the field was written into one slot and read out of another:
   * the taint stopped at the slot boundary, and a field that WAS read looked written and never read
   * -- a finding about a field nobody left unread.
   */
  @Test
  @DisplayName("the implicit this and an explicit receiver name the class the same way")
  void theImplicitThisAndAnExplicitReceiverNameTheClassTheSameWay() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Demo {",
                "  var own: String = \"\"",
                "",
                "  def run(other: Demo, value: String): Unit = {",
                "    own = value",
                "    other.own = value",
                "  }",
                "}"));

    TacFunction run =
        result.functions().stream()
            .filter(fn -> fn.name().endsWith(".run"))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the function must be lowered"));

    TacOperand.TacVar self =
        run.locals().stream()
            .filter(l -> "this".equals(l.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError("the function must have an implicit this"));

    TacOperand.TacVar explicit = null;
    for (TacInstruction ins : run.instructions()) {
      if (ins.kind != TacInstruction.Kind.FIELDSTORE) {
        continue;
      }
      TacOperand.TacVar receiver = (TacOperand.TacVar) ins.lhs1;
      if (!"this".equals(receiver.name())) {
        explicit = receiver;
      }
    }
    assertThat(explicit).as("the function must write a field on another object").isNotNull();

    assertThat(self.type().className())
        .as("the two receivers must name one class, not two spellings of it")
        .isEqualTo(explicit.type().className());
    assertThat(self.type().className())
        .as("the class's identity is its qualified name")
        .isEqualTo(run.enclosingClass());
  }

  // ------------------------------------------------------------------
  // The helpers
  // ------------------------------------------------------------------

  /** A source with a property that is written in one method and read in another. */
  private static String propertySource() {
    return String.join(
        "\n",
        "package demo",
        "",
        "class Demo {",
        "  var secret: String = \"\"",
        "",
        "  def write(value: String): Unit = {",
        "    secret = value",
        "  }",
        "",
        "  def read(): String = secret",
        "}");
  }

  /** The method with a name. */
  private static TacFunction method(String name, TacFrontend.ParseResult result) {
    return result.functions().stream()
        .filter(fn -> fn.name().endsWith("." + name))
        .findFirst()
        .orElseThrow(() -> new AssertionError("the method " + name + " must be lowered"));
  }

  /** The method with a name, in a source. */
  private static TacFunction method(String name, String source) {
    return method(name, support.parse(source));
  }

  /** The one field access of a kind in a function. */
  private static TacInstruction fieldAccess(TacFunction fn, TacInstruction.Kind kind) {
    List<TacInstruction> matches = fn.instructions().stream().filter(i -> i.kind == kind).toList();
    assertThat(matches).as("one " + kind + " in " + fn.name()).hasSize(1);
    return matches.get(0);
  }
}
