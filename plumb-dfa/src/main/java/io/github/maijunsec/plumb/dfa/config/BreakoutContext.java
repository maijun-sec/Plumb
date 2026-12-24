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
package io.github.maijunsec.plumb.dfa.config;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * The characters an attack needs, named by the CONTEXT the sink receives the value in.
 *
 * <p><b>Why the context and not the family.</b> A family groups many sinks, and the sinks of one
 * family do not always share a context. The XSS family is the case that forces the point: it holds
 * the HTML response builders (Django's {@code HttpResponse}, FastAPI's {@code HTMLResponse}) AND
 * the writers that are not HTML at all -- {@code encoding/json.Encoder.Encode}, {@code
 * encoding/csv.Writer.Write}, {@code net.Conn.Write}. A character bound answers the question "can
 * this family's attack still be written down?", and the answer differs per context: a CSV cell is
 * opened by {@code =}, {@code +}, {@code -} or {@code @}, a JSON document is opened by a quote, and
 * an HTML page is opened by a tag. So a bound that suppressed the finding would suppress it for the
 * WRONG reason on the sinks whose context is not the one the bound describes, and that is a false
 * negative.
 *
 * <p>So the context is declared on the sink ENTRY, by the entry that knows what the sink receives.
 * An entry that declares nothing keeps its finding: the engine has no proof to offer there, and a
 * finding the program did not need is better than one nobody sees.
 *
 * <p><b>Why the catalogue names a context instead of listing characters.</b> The characters are the
 * engine's claim about a syntax, and the argument for them belongs with the claim. Putting the raw
 * characters in the catalogue would put the argument in a YAML file, where nobody reads it.
 *
 * @see SinkFamily.SinkPattern#breakout()
 */
public enum BreakoutContext {

  /**
   * A value that reaches an HTML page.
   *
   * <p><b>Why these characters and not fewer.</b> The set is the union over the HTML contexts a
   * value can land in, and a bound that excludes ALL of them leaves the value no room to attack in
   * any of them:
   *
   * <ul>
   *   <li>{@code <} and {@code >} -- a tag. Any markup the value carries needs one, and a tag needs
   *       both ends.
   *   <li>{@code "} and {@code '} -- a value inside a quoted attribute can only leave it through
   *       the quote that ends it. The same holds for a value inside a quoted JavaScript string.
   *   <li>{@code `} -- the legacy attribute delimiter and the JavaScript template-literal quote.
   *   <li>{@code =} -- an UNQUOTED attribute value ends at the first space, so a value that may
   *       contain a space can add an attribute of its own. Giving that attribute a value needs the
   *       {@code =}, and an event handler without a value does nothing.
   *   <li>{@code (} and {@code )} -- the call that runs the script ({@code alert(1)}) and the CSS
   *       forms ({@code expression()}, {@code url()}).
   *   <li>{@code &} -- the entity form. A payload that cannot hold {@code (} can still hold {@code
   *       &#x28;}, so the entity character is what carries the others past a bound.
   * </ul>
   *
   * <p>The set is deliberately wider than the strictest context needs, because the engine does not
   * model WHICH context the sink writes into: a bound that excludes more characters than one
   * context needs simply suppresses fewer findings, and never a finding it should have kept.
   */
  HTML("html", Set.of('<', '>', '"', '\'', '`', '=', '(', ')', '&')),

  /**
   * A value that reaches a shell command line.
   *
   * <p><b>Why these characters and not fewer.</b> The set is the union of the ways a shell can be
   * told to do something the program did not ask for:
   *
   * <ul>
   *   <li>{@code ;} and {@code &} and a NEWLINE -- the separators that end one command and start
   *       another.
   *   <li>{@code |} -- the pipe, whose right hand side is a command of its own.
   *   <li>{@code $} and {@code `} and {@code (} and {@code )} -- the substitution, which runs a
   *       command to produce the text.
   *   <li>{@code <} and {@code >} -- the redirections, which read or write a file of the caller's
   *       choosing.
   *   <li>{@code '} and {@code "} -- the quotes, which end the literal the value sits in when the
   *       program put it inside one.
   *   <li>{@code \} -- the escape, which makes the character after it mean something else.
   * </ul>
   *
   * <p>A value that carries none of them cannot tell the shell to run a second command, to
   * substitute one, to redirect a file, or to leave the literal it was written into.
   *
   * <p><b>Why the SPACE is not among them.</b> The space is not what opens an attack; it is what
   * separates the words of the command. A value that reaches a command line is usually a PIECE of
   * it -- {@code os.system('echo ' + value)} -- and a piece can only add words to the command the
   * program named. A value that IS the whole command names the command itself, and no character
   * bound says anything about that, so this context asks the fragment question before it speaks:
   * see {@link #needsTheFragmentQuestion()}.
   */
  SHELL("shell", Set.of(';', '&', '|', '$', '(', ')', '<', '>', '\n', '\'', '"', '`', '\\')),

  /**
   * A value that reaches an LDAP filter or a distinguished name.
   *
   * <p><b>Why these characters and not fewer.</b> The set is the union of the ways an LDAP server
   * can be told to do something the program did not ask for:
   *
   * <ul>
   *   <li>{@code *} -- the wildcard. A filter that may hold it matches every entry, and that alone
   *       is the answer the attacker wants.
   *   <li>{@code (} and {@code )} -- the grouping. A filter is a bracketed expression, and the
   *       brackets are what let a value close the expression it sits in and open another one.
   *   <li>{@code \} -- the escape. A value that cannot hold the brackets can still hold their
   *       escaped forms ({@code \28} is {@code (}), so the escape is what carries the others past a
   *       bound that excludes them.
   *   <li>{@code &} and {@code |} -- the AND and OR operators. They cannot open an expression on
   *       their own, but they are what joins two of them, and they are excluded for that reason.
   *   <li>{@code ,} and {@code +} and {@code =} and {@code ;} -- the separators of a distinguished
   *       name. A name is a list of components, and a value that carries a separator can add one.
   *   <li>{@code "} and {@code <} and {@code >} -- the quoting of a distinguished name's component.
   *   <li>the NUL character -- the byte that truncates the filter the server reads.
   * </ul>
   *
   * <p>A value that carries none of them cannot widen the filter it sits in, cannot close the
   * expression it is written in, and cannot add a component to the name it is written in.
   *
   * <p><b>Why the DOT is not among them.</b> A dot is an ordinary character in a host name, and a
   * distinguished name's component may carry one without changing its meaning; a filter's value may
   * carry one too. The dot only becomes special when it is written twice in a row, and the bound
   * this context answers is about the characters a value may hold -- not about how many times it
   * may hold them.
   */
  LDAP("ldap", Set.of('*', '(', ')', '\\', '&', '|', ',', '+', '=', ';', '"', '<', '>', '\0'));

  private final String catalogueName;

  private final Set<Character> characters;

  BreakoutContext(String catalogueName, Set<Character> characters) {
    this.catalogueName = catalogueName;
    this.characters = Collections.unmodifiableSet(new LinkedHashSet<>(characters));
  }

  /**
   * Whether this context speaks only about a value that is a PIECE of the text the program built.
   *
   * <p><b>Why the question exists.</b> A character bound answers "can this attack still be written
   * down?". For most contexts the value is the payload and the bound answers it. For the shell it
   * depends on where the value sits: a piece of a command can only add words to it, so a bound that
   * excludes the metacharacters closes the attack; a value that IS the whole command names the
   * command, and the bound says nothing about that -- so the engine must not let the context speak
   * about it.
   *
   * @return true when the context answers only for a value that is a piece of a larger text
   */
  public boolean needsTheFragmentQuestion() {
    return this == SHELL;
  }

  /**
   * The name the catalogue uses for this context.
   *
   * @return the catalogue name
   */
  public String catalogueName() {
    return catalogueName;
  }

  /**
   * The characters an attack in this context needs.
   *
   * @return the characters
   */
  public Set<Character> characters() {
    return characters;
  }

  /**
   * The context a catalogue entry names.
   *
   * <p>An unknown name is a TYPO, not a context to ignore: a misspelled name would leave the sink
   * without a bound and silently keep every finding the bound would have suppressed. So the
   * catalogue fails to load instead.
   *
   * @param name the catalogue name
   * @return the context
   * @throws IllegalArgumentException when the name names no context
   */
  public static BreakoutContext fromCatalogueName(String name) {
    for (BreakoutContext context : values()) {
      if (context.catalogueName.equals(name)) return context;
    }
    throw new IllegalArgumentException(
        "unknown breakout context '"
            + name
            + "' in a sink entry; the known contexts are "
            + java.util.Arrays.toString(catalogueNames()));
  }

  /**
   * Every name the catalogue may use.
   *
   * @return the catalogue names
   */
  public static String[] catalogueNames() {
    BreakoutContext[] all = values();
    String[] names = new String[all.length];
    for (int i = 0; i < all.length; i++) names[i] = all[i].catalogueName;
    return names;
  }
}
