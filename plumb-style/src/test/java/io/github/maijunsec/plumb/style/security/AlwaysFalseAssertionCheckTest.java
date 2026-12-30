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
/*
 * R50 -- hermetic cases for {@link AlwaysFalseAssertionCheck}.
 *
 * <p>Seven that must report and eight that must stay silent. The silent half is the one that
 * matters: a constant evaluator that answers about things it cannot fold would turn every
 * `assert x > 0` into a finding.
 */
package io.github.maijunsec.plumb.style.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.Problem;
import com.github.javaparser.ast.CompilationUnit;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.AstDispatcher;
import io.github.maijunsec.plumb.style.StyleContext;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Tests for {@link AlwaysFalseAssertionCheck}. */
class AlwaysFalseAssertionCheckTest {

  private final AstChecker check = new AlwaysFalseAssertionCheck();
  private final ParserConfiguration cfg =
      new ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17);
  private final JavaParser parser = new JavaParser(cfg);

  private List<Finding> run(String body) {
    String src = "class T { void m(int x, boolean flag, String s) { " + body + " } }";
    CompilationUnit cu = parser.parse(src).getResult().get();
    ParsedSource ps = new ParsedSource(Path.of("Test.java"), src, cu, List.<Problem>of());
    RuleRegistry rules = new RuleRegistry().withBuiltinDefaults(true);
    StyleContext ctx = new StyleContext(ps, rules);
    new AstDispatcher().register(check).run(ctx);
    return ctx.findings();
  }

  // ---- must report ----

  @Test
  void assertFalseLiteral_fires() {
    List<Finding> f = run("assert false;");
    assertThat(f).hasSize(1);
    assertThat(f.get(0).cwe()).isEqualTo("CWE-617");
  }

  @Test
  void assertEmptyStringLength_fires() {
    assertThat(run("assert \"\".length() > 0;")).hasSize(1);
  }

  @Test
  void assertNegatedTrue_fires() {
    assertThat(run("assert !true;")).hasSize(1);
  }

  @Test
  void assertConstantComparison_fires() {
    assertThat(run("assert 1 == 2;")).hasSize(1);
  }

  @Test
  void assertShortCircuitAnd_fires() {
    // false && anything is false, whatever the unknown operand does.
    assertThat(run("assert false && x > 0;")).hasSize(1);
  }

  @Test
  void assertWithMessage_fires() {
    assertThat(run("assert false : \"unreachable\";")).hasSize(1);
  }

  @Test
  void assertParenthesised_fires() {
    assertThat(run("assert (3 < 2);")).hasSize(1);
  }

  // ---- must stay silent ----

  @Test
  void assertTrue_silent() {
    assertThat(run("assert true;")).isEmpty();
  }

  @Test
  void assertNonEmptyStringLength_silent() {
    assertThat(run("assert \"cwe617\".length() > 0;")).isEmpty();
  }

  @Test
  void assertVariable_silent() {
    assertThat(run("assert flag;")).isEmpty();
  }

  @Test
  void assertVariableComparison_silent() {
    assertThat(run("assert x > 0;")).isEmpty();
  }

  @Test
  void assertNegatedFalse_silent() {
    assertThat(run("assert !false;")).isEmpty();
  }

  @Test
  void assertUnknownOrFalse_silent() {
    // `x || false` is false only when x is false, which this rule cannot prove.
    assertThat(run("assert x || false;")).isEmpty();
  }

  @Test
  void assertMethodCallOnVariable_silent() {
    assertThat(run("assert s.length() > 0;")).isEmpty();
  }

  @Test
  void assertConstantTrueComparison_silent() {
    assertThat(run("assert 1 == 1;")).isEmpty();
  }
}
