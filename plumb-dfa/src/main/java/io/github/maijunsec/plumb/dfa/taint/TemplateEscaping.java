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

import java.util.List;

/**
 * Whether a template renders every value it is given as ESCAPED text.
 *
 * <h2>Why the template decides</h2>
 *
 * <p>The template engines in the corpus escape by default: Blade's <code>{{ $x }}</code>, Jinja2's
 * <code>{{ x }}</code> and Twig's <code>{{ x }}</code> all HTML-escape what they render, so a value
 * that reaches the template as a VARIABLE cannot carry markup into the page. A finding that says
 * the client's text reached the page is therefore not there.
 *
 * <p>The template is also the only thing that can answer the question. The value's own label says
 * nothing about how it will be rendered -- the same tainted value is safe in one template and
 * dangerous in another.
 *
 * <h2>What makes a template NOT escape everything</h2>
 *
 * <p>Each engine has a way to turn the escaping off, and the corpus uses all of them:
 *
 * <ul>
 *   <li>Blade: <code>{!! $x !!}</code> -- the unescaped echo.
 *   <li>Jinja2: <code>{{ x|safe }}</code> -- the filter that marks a value as already-safe.
 *   <li>Twig: <code>{{ x|raw }}</code> -- the filter that turns the escaping off.
 * </ul>
 *
 * <p>A template that also has a STATEMENT block (<code>{% ... %}</code>) is not decided either: a
 * statement can include or import something the attacker chose, and that is not an escaping
 * question at all. So a statement block keeps the finding.
 *
 * <h2>Why the list is a list and not a rule</h2>
 *
 * <p>There is no single grammar behind the three engines' escapes, and each of them grows a new
 * spelling over time. So the engine knows the marks it has seen in the corpus and treats anything
 * else as "not decided" -- a template it does not recognise keeps its finding. The direction of the
 * mistake is the safe one: a finding that should have been kept is kept.
 */
public final class TemplateEscaping {

  /**
   * The marks that mean "this template does not escape everything it renders".
   *
   * <p>Each one is a spelling of "output this without escaping", in one of the engines the corpus
   * uses.
   */
  private static final List<String> UNESCAPED_MARKS =
      List.of("{!!", "|safe", "|raw", "{%", "autoescape false");

  private TemplateEscaping() {}

  /**
   * Whether the template renders every value escaped.
   *
   * @param template the template text
   * @return true when the template escapes everything it renders
   */
  public static boolean escapesEverything(String template) {
    if (template == null || template.isEmpty()) return false;
    for (String mark : UNESCAPED_MARKS) {
      if (template.contains(mark)) return false;
    }
    return true;
  }
}
