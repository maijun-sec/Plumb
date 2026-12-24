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
 * WHERE the tainted part of a value sits: the quoted literal it is inside, and the quote characters
 * that are inert in it.
 *
 * <p><b>Why the context is a fact about the value.</b> A tainted value that reaches a SQL sink is
 * an injection only if it can change the STATEMENT. Whether it can depends on where the value sits
 * in the statement text: a value that is the statement's own text can change anything, and a value
 * that sits inside a quoted literal can only change the statement by LEAVING that literal. The
 * engine used to ask the sink family what characters the attack needs, and the answer did not
 * depend on this -- so an allowlist guard that excluded the quote character was read as "still an
 * attack", because a SQL statement accepts an alphanumeric payload.
 *
 * <p><b>Why the escape is a fact about the value too.</b> A program that doubles the quote it puts
 * into a literal -- {@code str(data).replace('"', '""')} -- has made the quote inert: the value
 * carries no quote that can close the literal. That is a property of the VALUE, not of the context,
 * and it is read from the call that produced it.
 *
 * <p><b>The dialect.</b> The escape read here is the one the SQL standard defines: a quote inside a
 * literal is written twice. A dialect whose escape character is the backslash is a different
 * dialect, and this model does not describe it -- see the note in {@link LiteralContextTracker}.
 *
 * @param quote the quote character whose literal the tainted part sits inside, or null when the
 *     tainted part is not inside a quoted literal
 * @param escapedQuotes the quote characters whose occurrences in the tainted part are inert
 */
public record LiteralContext(Character quote, Set<Character> escapedQuotes) {

  /** The value is not inside a quoted literal. */
  public static final LiteralContext OUTSIDE = new LiteralContext(null, Set.of());

  public LiteralContext {
    escapedQuotes =
        escapedQuotes == null || escapedQuotes.isEmpty()
            ? Set.of()
            : Collections.unmodifiableSet(new LinkedHashSet<>(escapedQuotes));
  }

  /**
   * Whether the given quote character cannot close the literal in this value.
   *
   * @param c the quote character
   * @return true when the character is inert in the tainted part
   */
  public boolean escapes(Character c) {
    return c != null && escapedQuotes.contains(c);
  }
}
