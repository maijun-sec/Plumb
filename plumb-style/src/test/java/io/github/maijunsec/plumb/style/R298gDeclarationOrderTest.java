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
import io.github.maijunsec.plumb.style.style.DeclarationOrderCheck;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * DeclarationOrderCheck ? class members should be in canonical order: static, instance, ctor,
 * method.
 */
class R298gDeclarationOrderTest {

  private final RuleRegistry registry = new RuleRegistry().withBuiltinDefaults(true);
  private final JavaSourceParser parser = new JavaSourceParser();

  private long run(String src) {
    ParsedSource ps = parser.parseFromString(Path.of("Test.java"), src);
    StyleContext ctx = new StyleContext(ps, registry);
    // R-816: use AstDispatcher so per-node visit overloads fire.
    new AstDispatcher().register(new DeclarationOrderCheck()).run(ctx);
    return ctx.findings().stream()
        .filter(f -> f.rule().ruleId().id().equals("ast-style-declaration-order"))
        .count();
  }

  @Test
  void noFireOnCanonicalOrder() {
    String src =
        """
        class T {
        static int s;
        int i;
        T() {}
        void m() {}
        }
        """;
    long n = run(src);
    assertEquals(0, n, "canonical order — no fire");
  }

  @Test
  void firesOnMethodBeforeField() {
    String src =
        """
        class T {
        void m() {}
        int i;
        }
        """;
    long n = run(src);
    assertEquals(1, n, "method before field — out of order");
  }

  @Test
  void firesOnInstanceBeforeStatic() {
    String src =
        """
        class T {
        int i;
        static int s;
        }
        """;
    long n = run(src);
    assertEquals(1, n, "instance field before static field — out of order");
  }
}
