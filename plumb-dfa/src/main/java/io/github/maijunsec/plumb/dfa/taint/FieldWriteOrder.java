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
package io.github.maijunsec.plumb.dfa.taint;

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;

/**
 * WHEN two writes to one field happened.
 *
 * <h2>Why this exists</h2>
 *
 * <p>A field holds one value, and the value it holds is the one the LAST write put there. The
 * engine applies that rule inside one function: the per-function tracker remembers the taint of the
 * most recent write, and a write with a clean value clears it.
 *
 * <p>Across functions the rule needs the ORDER of the two writes, and the order is what this reader
 * answers. The class-level tracker is program-wide and says only <em>who</em> wrote the field, not
 * <em>when</em>; the reader that has a clean write of its own needs to know whether the other
 * function's write came before or after it.
 *
 * <p>The order comes from the reader's own instructions: a function that calls the writer AFTER the
 * clean write runs the writer after the clean write, so the writer's write is the newer one.
 *
 * <h2>The shape it answers</h2>
 *
 * <p>A closure that captures a variable and writes it is the shape that needs this: the enclosing
 * method initialises the captured variable (a clean write) and the closure overwrites it with a
 * tainted value (the class-level write). The closure runs after the initialisation, so the field
 * holds the tainted value -- and a reader that stops at "this function wrote it cleanly" never sees
 * that.
 *
 * <h2>How a call site is matched to a writer</h2>
 *
 * <p>A call names its callee as {@code owner.method/arity} ("CalleeCleans.fill/1") or as a
 * qualified name without an arity ("cases.C13LoopCarried$._$$anonfun"), and a function knows its
 * own name ("fill") and its owner ("mini.CalleeCleans"). Those are two spellings of one fact, so
 * both are cut into an owner and a method here, and the owners are compared by their LAST segment:
 * a package is a spelling, a class is an identity.
 */
public final class FieldWriteOrder {

  private FieldWriteOrder() {}

  /**
   * The identity of a function, as the two parts a call site names.
   *
   * @param owner the owner's last segment, or the empty string when the owner is unknown
   * @param method the method's name, or the empty string when it is unknown
   */
  public record Identity(String owner, String method) {

    /**
     * Whether this identity can be matched against a call site at all.
     *
     * @return true when the method is known
     */
    public boolean isKnown() {
      return method != null && !method.isEmpty();
    }
  }

  /**
   * The identity of a TAC function.
   *
   * <p>The function's own name is the authority. When it carries an owner
   * ("cases.C13LoopCarried$._$$anonfun") the owner is part of that name; when it does not ("fill"),
   * the owner is the function's enclosing class.
   *
   * @param fn the function
   * @return the identity, never null
   */
  public static Identity identityOf(TacFunction fn) {
    if (fn == null) return new Identity("", "");
    String name = fn.name() == null ? "" : fn.name();
    int dot = name.lastIndexOf('.');
    if (dot >= 0) {
      return new Identity(ownerLeaf(name.substring(0, dot)), name.substring(dot + 1));
    }
    String enclosing = fn.enclosingClass() == null ? "" : fn.enclosingClass();
    return new Identity(ownerLeaf(enclosing), name);
  }

  /**
   * The identity a call site names.
   *
   * @param calleeSig the call's callee signature
   * @return the identity, never null
   */
  public static Identity identityOfCallee(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return new Identity("", "");
    String base = stripArity(calleeSig);
    int dot = base.lastIndexOf('.');
    if (dot >= 0) {
      return new Identity(ownerLeaf(base.substring(0, dot)), base.substring(dot + 1));
    }
    return new Identity("", base);
  }

  /**
   * The index of the first call in {@code reader} that reaches the writer, strictly after {@code
   * afterIndex} and strictly before {@code beforeIndex}.
   *
   * <p>A call at that index runs the writer there, so the writer's write happens after everything
   * the reader did before that index and before everything the reader does after it.
   *
   * @param reader the function that reads the field
   * @param writer the identity of the function that wrote it
   * @param afterIndex the index the write must come after
   * @param beforeIndex the index the write must come before
   * @return the index of the call, or {@code -1} when the reader does not reach the writer there
   */
  public static int callSiteBetween(
      TacFunction reader, Identity writer, int afterIndex, int beforeIndex) {
    if (reader == null || writer == null || !writer.isKnown()) return -1;
    java.util.List<TacInstruction> instructions = reader.instructions();
    for (int i = 0; i < instructions.size(); i++) {
      if (i <= afterIndex || i >= beforeIndex) continue;
      TacInstruction ins = instructions.get(i);
      if (ins.kind != TacInstruction.Kind.CALL) continue;
      Identity callee = identityOfCallee(ins.calleeSig);
      if (!sameFunction(callee, writer)) continue;
      return i;
    }
    return -1;
  }

  /**
   * Whether a call site names the same function as a writer.
   *
   * <p>The method names must be equal. The owners are compared by their last segment, because a
   * package is a spelling and a class is an identity -- but a writer whose owner is unknown (the
   * fold path does not know it) matches on the method name alone.
   *
   * @param callee the identity the call site names
   * @param writer the identity of the writer
   * @return true when the two name one function
   */
  static boolean sameFunction(Identity callee, Identity writer) {
    if (callee == null || writer == null) return false;
    if (!writer.method().equals(callee.method())) return false;
    if (writer.owner().isEmpty()) return true;
    return writer.owner().equals(callee.owner());
  }

  /**
   * The last segment of an owner's name.
   *
   * <p>The owner is cut at its last dot first: a package is a spelling, and the class is what
   * follows it. A Scala object spells its name with a trailing dollar sign
   * ("cases.C13LoopCarried$") and a nested class with a dollar sign in the middle
   * ("cases.Outer$Inner"), so a trailing dollar sign is dropped and a dollar sign in the middle is
   * cut at.
   *
   * @param owner the owner's name
   * @return the last segment, or the empty string when there is none
   */
  private static String ownerLeaf(String owner) {
    if (owner == null || owner.isEmpty()) return "";
    String segment = owner;
    int dot = segment.lastIndexOf('.');
    if (dot >= 0) segment = segment.substring(dot + 1);
    if (segment.endsWith("$")) return segment.substring(0, segment.length() - 1);
    int dollar = segment.lastIndexOf('$');
    if (dollar >= 0) segment = segment.substring(dollar + 1);
    return segment;
  }

  /**
   * A callee signature without its arity: "CalleeCleans.fill/1" becomes "CalleeCleans.fill".
   *
   * @param calleeSig the callee signature
   * @return the signature without the arity
   */
  private static String stripArity(String calleeSig) {
    int slash = calleeSig.lastIndexOf('/');
    if (slash < 0) return calleeSig;
    String arity = calleeSig.substring(slash + 1);
    if (arity.isEmpty()) return calleeSig;
    for (int i = 0; i < arity.length(); i++) {
      if (!Character.isDigit(arity.charAt(i))) return calleeSig;
    }
    return calleeSig.substring(0, slash);
  }
}
