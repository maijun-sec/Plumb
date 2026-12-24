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

import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.style.ClassVariableVisibilityCheck;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

class R180SonarClassVariableVisibilityTest {

  private List<Finding> run(String src) {
    ParsedSource ps = new JavaSourceParser().parseFromString(Path.of("N.java"), src);
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher().register(new ClassVariableVisibilityCheck()).run(ctx);
    return ctx.findings();
  }

  @Test
  void firesOnPublicStaticMutableField() {
    String src = "class Foo { public static int COUNTER = 0; }";
    assertThat(run(src)).as("R180: public static int COUNTER fires").isNotEmpty();
  }

  @Test
  void noFindingForPublicStaticFinal() {
    String src = "class Foo { public static final int MAX = 100; }";
    assertThat(run(src)).as("R180: public static final is a constant, no fire").isEmpty();
  }

  @Test
  void noFindingForNonStatic() {
    String src = "class Foo { public int counter = 0; }";
    assertThat(run(src)).as("R180: non-static field is fine, no fire").isEmpty();
  }
}
