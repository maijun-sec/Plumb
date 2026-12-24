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

import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import java.util.Set;

/**
 * The calls that turn a value into a NUMBER.
 *
 * <h2>Why this is a list and not a catalogue entry</h2>
 *
 * <p>A catalogue family says where data <em>comes from</em>: an untrusted value that crosses a
 * trust boundary. This list says what kind of value a call <em>produces</em>. The two are different
 * questions, and the catalogue has no place for the second one: a family is keyed by trust, and a
 * kind is not.
 *
 * <h2>Why the kind matters</h2>
 *
 * <p>A rule that consumes a string asks "is this value the client's text?". A number is not the
 * client's text: {@code parseInt("1; DROP TABLE users")} is {@code 1}, and {@code String(1)} is
 * {@code "1"} -- there is no payload in it whatever the sink is. The engine already believes this
 * ({@code TaintDomain} says "a number's TEXT is still a number's text"), but it could only apply
 * the rule when the front end named the type. The script front ends do not: {@code parseInt} comes
 * back as an unknown-typed temporary, so the value fell back to {@code MIXED}, and a mixed value
 * flows into every rule.
 *
 * <p>Naming the parser closes that gap with a claim the program itself makes: the call is a
 * conversion into a number, so the value it produces IS one.
 *
 * <h2>Why the match is on the METHOD name</h2>
 *
 * <p>The owner of a parser's call is spelled differently by every front end: {@code
 * parseInt.parseInt/2} in a script, {@code java.lang.Integer.parseInt/1} in Java, {@code
 * builtins.int/1} in Python. Those are the front end's words, and a front end that changes its
 * spelling would silently stop matching -- the same failure the catalogue's entries are written to
 * avoid. The method name is the part every one of them agrees on.
 *
 * <p>The Python builtins are the exception: {@code int} and {@code float} are words a program uses
 * for other things too, so they are matched only under the {@code builtins} owner the Python side
 * car names.
 */
public final class NumericParsers {

  /** The method names every front end spells the same way. */
  private static final Set<String> PARSER_METHODS =
      Set.of(
          "parseInt",
          "parseFloat",
          "parseLong",
          "parseShort",
          "parseByte",
          "parseDouble",
          "parseDecimal",
          "Atoi",
          "ParseInt",
          "ParseFloat",
          "ParseUint",
          "Number");

  /** The Python builtins, which are only a parser under the owner the side car names. */
  private static final Set<String> PYTHON_BUILTIN_PARSERS = Set.of("int", "float");

  private NumericParsers() {}

  /**
   * Whether the call turns its argument into a number.
   *
   * @param calleeSig the callee signature the front end produced
   * @return true when the call's result is a number
   */
  public static boolean isNumericParser(String calleeSig) {
    if (calleeSig == null || calleeSig.isEmpty()) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null || !parts.hasOwner()) return false;
    String owner = parts.owner();
    String method = parts.method();
    if (PARSER_METHODS.contains(method)) return true;
    return "builtins".equals(owner) && PYTHON_BUILTIN_PARSERS.contains(method);
  }
}
