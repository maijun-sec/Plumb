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
package io.github.maijunsec.plumb.style;

import static org.assertj.core.api.Assertions.assertThat;

import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.StaticJavaParser;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.style.SelfAssignmentCheck;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * S1656 "Variables should not be self-assigned" mirror (plumb-style).
 *
 * <p>Tests cover the canonical self-assignment patterns: plus no-fire on different vars, different
 * ops (, and field assignments ( which is NOT self-assignment).
 */
class R197SonarSelfAssignmentTest {

  @BeforeAll
  static void setupParser() {
    StaticJavaParser.getParserConfiguration()
        .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17);
  }

  private List<io.github.maijunsec.plumb.reporter.Finding> run(String src) {
    ParsedSource ps = new JavaSourceParser().parseFromString(Path.of("N.java"), src);
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher().register(new SelfAssignmentCheck()).run(ctx);
    return ctx.findings();
  }

  @Test
  void firesOnSelfAssignment() {
    String src = "class N { void m() {" + " int x = 1;" + " x = x;" + "} }";
    assertThat(run(src)).as("R197: x = x fires").isNotEmpty();
  }

  @Test
  void noFireOnDifferentVars() {
    String src = "class N { void m() {" + " int x = 1; int y = 2;" + " x = y;" + "} }";
    assertThat(run(src)).as("R197: x = y does not fire (different vars)").isEmpty();
  }

  @Test
  void noFireOnCompoundAssignment() {
    // x += x is NOT a no-op (it's x = x + x), so
    // we don't flag it.
    String src = "class N { void m() {" + " int x = 1;" + " x += x;" + "} }";
    assertThat(run(src)).as("R197: x += x does not fire (compound, not no-op)").isEmpty();
  }

  @Test
  void noFireOnFieldAssignment() {
    // this.x = x; is NOT self-assignment (different
    // scopes: the LHS is the field, the RHS is the
    // local var, even though they have the same name).
    String src = "class N { int x;" + " void m() { int x = 1; this.x = x; }" + "}";
    assertThat(run(src)).as("R197: this.x = x does not fire (field vs local)").isEmpty();
  }
}
