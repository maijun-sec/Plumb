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
package io.github.maijunsec.plumb.tac.ir;

/**
 * The parts of a callee signature.
 *
 * <p><b>Why this is a type and not three strings.</b> A callee signature is read by many contracts,
 * and each of them wants a different part of it: the call graph wants the bare key, the summary
 * lookup wants the owner's simple name, the sink catalogue wants the method name, and the
 * accumulator catalogue wants both the owner and the method. When each contract cuts the signature
 * itself, they can cut it differently, and one of them will eventually cut it at the wrong place.
 * The parts are therefore cut ONCE, here, and every contract reads the same answer.
 *
 * <p><b>How the signature is cut.</b> The IR spells a callee as {@code "<qualified name>/<arity>"},
 * and the arity is a number appended at the end -- so the separator is the LAST slash. The
 * qualified name is then cut at its LAST dot: everything before it is the owner, everything after
 * it is the method.
 *
 * <p><b>Why the owner may hold a slash.</b> The script front ends spell a module as the file's path
 * under the scan root, so a file in a subdirectory has a module name that holds a slash of its own
 * ({@code "ts/Helper"}). The qualified name of a function in that file is {@code "ts/Helper.run"},
 * and its call signature {@code "ts/Helper.run/1"} holds TWO slashes. Only the last one separates
 * the name from the arity.
 *
 * <p><b>Why the qualified name is carried as the signature spells it.</b> The owner and the method
 * are CUTS of the qualified name, and a cut can lose text: for a qualified name that starts with a
 * dot, the owner is empty and the method is the rest, so the two together are not the name. A
 * contract that wants the NAME -- rather than its parts -- has to have the name.
 *
 * <p><b>Why the dot is a question of its own.</b> {@link #hasOwner()} asks whether the qualified
 * name holds a dot at all; {@link #owner()} asks what the owner is, and an owner can be EMPTY even
 * when the name holds a dot. A contract that guards on "the name has no dot" and a contract that
 * guards on "the owner is empty" are guarding on different things, and the shared parse has to
 * answer both.
 *
 * @param qualified the signature without its arity, exactly as the signature spells it
 * @param owner the owner -- everything before the qualified name's last dot -- or the empty string
 *     when the qualified name holds no dot
 * @param method the method name -- everything after the qualified name's last dot, or the whole
 *     qualified name when it holds no dot
 * @param arity the arity, as the text after the arity slash, or {@code null} when the signature
 *     carries no arity
 */
public record CalleeKeyParts(String qualified, String owner, String method, String arity) {

  /**
   * Whether the signature carries an arity.
   *
   * @return true when the signature has an arity
   */
  public boolean hasArity() {
    return arity != null;
  }

  /**
   * Whether the qualified name holds a dot -- and so names an owner at all.
   *
   * <p>This is the question a contract asks before it cuts the name at its last dot. A qualified
   * name that holds no dot has no owner to cut; a qualified name whose dot comes FIRST has an
   * owner, and that owner is empty. The two answers differ, so they have different methods.
   *
   * @return true when the qualified name holds a dot
   */
  public boolean hasOwner() {
    return qualified.indexOf('.') >= 0;
  }

  /**
   * The method and the arity together: the BARE key.
   *
   * <p>This is the key the call graph matches on when one side knows the owner and the other does
   * not. It is deliberately coarser than the qualified key, so it is only used to FIND a candidate;
   * the candidate is then confirmed on the qualified key.
   *
   * @return the bare key
   */
  public String methodAndArity() {
    return arity == null ? method : method + "/" + arity;
  }
}
