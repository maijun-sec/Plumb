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

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * A bound on the tainted part of a value.
 *
 * <p><b>What it is about.</b> A guard that checks a value against an allowlist does not make the
 * value clean: it makes the value's <em>characters</em> narrow. The value is still the client's,
 * still reaches the sink, and still has to be reported -- unless the sink family's attack cannot be
 * expressed with the characters the allowlist leaves.
 *
 * <p>That is why this is a bound on characters and not a "the value is safe" flag. A path traversal
 * needs a separator, an XPath injection needs to leave the string literal, and an allowlist that
 * excludes the character the attack needs removes the attack while leaving the finding otherwise
 * intact.
 *
 * <p><b>Why it is a set and not a pattern.</b> The engine does not evaluate regular expressions: a
 * pattern is turned into the characters it admits ONCE, when the guard is read, and everything
 * after that is a set membership question. A set is also the shape that composes: two tainted
 * contributions joined into one value admit the union of their characters.
 *
 * <p><b>What it does not claim.</b> It does not claim the value is safe. It claims which characters
 * the value's tainted part cannot contain, and the sink check asks the family's own question about
 * those characters.
 *
 * <p><b>The literals are a stronger claim than the characters.</b> A guard whose pattern is an
 * anchored alternation of plain literals -- {@code ^(asc|desc|name|created)$} -- admits those
 * literals and nothing else, so the tainted part is one of the PROGRAM'S OWN words: the caller has
 * no say in it at all. That is a different fact from "the tainted part holds no quote", and it is a
 * fact about the value rather than about the family's attack: whatever the sink is, there is no
 * payload to put in it. So a bound that names its literals removes the finding for EVERY family,
 * while a bound that only names characters has to be asked the family's own question.
 *
 * @param allowed the characters the tainted part may contain
 * @param literals the whole values the tainted part may take, when the guard names them; empty when
 *     the guard says nothing about the whole value
 * @param pattern the pattern the bound was read from, for the trace and the log
 */
public record CharsetRestriction(Set<Character> allowed, Set<String> literals, String pattern) {

  public CharsetRestriction {
    allowed = Collections.unmodifiableSet(new LinkedHashSet<>(allowed));
    literals = Collections.unmodifiableSet(new LinkedHashSet<>(literals));
    pattern = pattern == null ? "" : pattern;
  }

  /**
   * A bound over the given characters.
   *
   * @param allowed the characters the tainted part may contain
   * @param pattern the pattern the bound was read from
   * @return the bound
   */
  public static CharsetRestriction of(Set<Character> allowed, String pattern) {
    return new CharsetRestriction(allowed, Set.of(), pattern);
  }

  /**
   * A bound over the given characters, naming the whole values as well.
   *
   * @param allowed the characters the tainted part may contain
   * @param literals the whole values the tainted part may take
   * @param pattern the pattern the bound was read from
   * @return the bound
   */
  public static CharsetRestriction of(
      Set<Character> allowed, Set<String> literals, String pattern) {
    return new CharsetRestriction(allowed, literals, pattern);
  }

  /**
   * Is this character provably absent from the tainted part?
   *
   * @param c the character
   * @return true when the allowlist does not admit it
   */
  public boolean excludes(char c) {
    return !allowed.contains(c);
  }

  /**
   * Whether the bound names the WHOLE values the tainted part may take.
   *
   * <p>A bound that names them says the tainted part is one of the program's own literals, so the
   * caller does not choose it and there is no payload in it.
   *
   * @return true when the bound names the whole values
   */
  public boolean isEnumerated() {
    return !literals.isEmpty();
  }

  /**
   * The bound that covers two tainted parts joined into one value.
   *
   * <p>The joined value carries BOTH parts, so it admits the characters of either: the union is the
   * bound. A part with no bound at all makes the union unbounded, and a bound with no bound in it
   * is no bound -- so the result is null, which is how "unrestricted" is spelled everywhere else in
   * the engine.
   *
   * <p>The joined value is NOT one of either part's literals: it is two of them side by side. So
   * the enumeration does not survive a join, and what is left is the character bound -- which is
   * still true of the joined value, and is the weaker claim anyway.
   *
   * @param a the first part's bound, or null when it has none
   * @param b the second part's bound, or null when it has none
   * @return the bound over the joined value, or null when there is none
   */
  public static CharsetRestriction merge(CharsetRestriction a, CharsetRestriction b) {
    if (a == null || b == null) return null;
    Set<Character> union = new LinkedHashSet<>(a.allowed());
    union.addAll(b.allowed());
    return new CharsetRestriction(union, Set.of(), a.pattern() + " and " + b.pattern());
  }
}
