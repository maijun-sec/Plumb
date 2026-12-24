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
import io.github.maijunsec.plumb.style.naming.SingletonClassCheck;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/** SingletonClassCheck — class with all-private ctors + all-static should be enum. */
class R306SingletonClassTest {

  private final RuleRegistry registry = new RuleRegistry().withBuiltinDefaults(true);
  private final JavaSourceParser parser = new JavaSourceParser();

  private long run(String src) {
    ParsedSource ps = parser.parseFromString(Path.of("Test.java"), src);
    StyleContext ctx = new StyleContext(ps, registry);
    // R-816: use AstDispatcher so per-node visit overloads fire.
    new AstDispatcher().register(new SingletonClassCheck()).run(ctx);
    return ctx.findings().stream()
        .filter(f -> f.rule().ruleId().id().equals("ast-naming-singleton-class"))
        .count();
  }

  @Test
  void firesOnUtilityClass() {
    String src =
        """
        class T {
        private T() {}
        static int answer() { return 42; }
        }
        """;
    long n = run(src);
    assertEquals(1, n, "private ctor + all static — should fire");
  }

  @Test
  void noFireOnPublicCtor() {
    String src =
        """
        class T {
        public T() {}
        static int answer() { return 42; }
        }
        """;
    long n = run(src);
    assertEquals(0, n, "public ctor — not a singleton pattern");
  }

  @Test
  void noFireOnInstanceMethod() {
    String src =
        """
        class T {
        private T() {}
        int instance() { return 1; }
        }
        """;
    long n = run(src);
    assertEquals(0, n, "instance method exists — not all-static");
  }
}
