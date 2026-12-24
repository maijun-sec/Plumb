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
package io.github.maijunsec.plumb.dfa.points;

import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import java.util.Map;

/**
 * The calls whose RESULT IS one of their arguments.
 *
 * <p><b>Why this exists.</b> Some library calls hand the object they were given straight back:
 * {@code Object.freeze(o)} returns {@code o}. The engine's heap model had no way to say that, so
 * the destination of such a call pointed at NOTHING, and the object a program wrote into and the
 * object it read out of were two different locations. A taint written into a frozen object was
 * therefore invisible to the read that fetched it: the taint stopped between the write and the
 * read.
 *
 * <p><b>What the entry means.</b> The value is the index of the USER argument the result IS. The
 * TAC keeps a slot at {@code args[0]} for the receiver, so user argument 0 is {@code args[1]}.
 *
 * <p><b>Why the table is short.</b> Every row is a call whose own specification says the result IS
 * the argument -- not a call that merely reads it, and not a call that returns a COPY of it. A copy
 * is a different object, and claiming it is the same one would merge the fields of two objects that
 * a program deliberately kept apart. A call that is not in the table keeps the old behaviour: the
 * destination points at nothing, and the engine cannot say which object the result is.
 */
public final class ReturnsItsArgument {

  /**
   * The index of the user argument such a call hands back, by the call's qualified name.
   *
   * <p>The names are the engine's own callee keys without the arity, and both spellings of each
   * call are listed because the front end does not always qualify the owner the same way.
   */
  private static final Map<String, Integer> CALLS =
      Map.of(
          "ObjectConstructor.freeze", 0,
          "ObjectConstructor.seal", 0,
          "ObjectConstructor.preventExtensions", 0,
          "Object.freeze", 0,
          "Object.seal", 0,
          "Object.preventExtensions", 0);

  private ReturnsItsArgument() {}

  /**
   * Which argument the call hands back.
   *
   * <p>The signature may carry its arity ({@code Owner.call/1}) or not; the arity is a suffix, and
   * it is stripped only when it really is one, so a name that contains a slash is not cut in half.
   *
   * @param calleeSig the callee's signature; may be null
   * @return the index of the USER argument the result is, or null when the call does not do that
   */
  public static Integer argumentIndex(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return null;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null) return null;
    // The arity is dropped only when the slash is a separator and the arity is a number.
    String qualified = calleeSig;
    if (parts.hasArity() && !parts.qualified().isEmpty() && isArity(parts.arity())) {
      qualified = parts.qualified();
    }
    return CALLS.get(qualified);
  }

  /**
   * Whether a suffix is an arity.
   *
   * @param suffix the text after the last slash
   * @return true when the suffix is one or more digits
   */
  private static boolean isArity(String suffix) {
    if (suffix == null || suffix.isEmpty()) return false;
    for (int i = 0; i < suffix.length(); i++) {
      if (!Character.isDigit(suffix.charAt(i))) return false;
    }
    return true;
  }
}
