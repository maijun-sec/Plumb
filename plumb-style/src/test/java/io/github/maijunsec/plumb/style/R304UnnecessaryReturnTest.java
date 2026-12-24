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

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.style.UnnecessaryReturnCheck;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/** UnnecessaryReturnCheck — final `return;` in void method is dead code. */
class R304UnnecessaryReturnTest {

  private final RuleRegistry registry = new RuleRegistry().withBuiltinDefaults(true);
  private final JavaSourceParser parser = new JavaSourceParser();

  private long run(String src) {
    ParsedSource ps = parser.parseFromString(Path.of("Test.java"), src);
    StyleContext ctx = new StyleContext(ps, registry);
    // R-816: use AstDispatcher so per-node visit overloads fire.
    new AstDispatcher().register(new UnnecessaryReturnCheck()).run(ctx);
    return ctx.findings().stream()
        .filter(f -> f.rule().ruleId().id().equals("ast-style-unnecessary-return"))
        .count();
  }

  @Test
  void firesOnFinalReturnInVoidMethod() {
    String src =
        """
        class T {
        void m() {
        System.out.println("hi");
        return;
        }
        }
        """;
    long n = run(src);
    assertEquals(1, n, "void method final return — should fire");
  }

  @Test
  void noFireWhenNoFinalReturn() {
    String src =
        """
        class T {
        void m() {
        System.out.println("hi");
        }
        }
        """;
    long n = run(src);
    assertEquals(0, n, "no final return — no fire");
  }

  @Test
  void noFireOnNonVoidMethod() {
    String src =
        """
        class T {
        int m() {
        return 0;
        }
        }
        """;
    long n = run(src);
    assertEquals(0, n, "non-void method with return value — no fire");
  }
}
