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
import io.github.maijunsec.plumb.style.bug.IncorrectReturnValueCheckChecker;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/** IncorrectReturnValueCheckChecker — `x == true` / `x != false` should be `x` / `!x`. */
class R310dIncorrectReturnCheckTest {

  private final RuleRegistry registry = new RuleRegistry().withBuiltinDefaults(true);
  private final JavaSourceParser parser = new JavaSourceParser();

  private long run(String src) {
    ParsedSource ps = parser.parseFromString(Path.of("Test.java"), src);
    StyleContext ctx = new StyleContext(ps, registry);
    // R-816: use AstDispatcher so per-node visit overloads fire.
    new AstDispatcher().register(new IncorrectReturnValueCheckChecker()).run(ctx);
    return ctx.findings().stream()
        .filter(f -> f.rule().ruleId().id().equals("ast-bug-incorrect-return-check"))
        .count();
  }

  @Test
  void firesOnEqualsTrue() {
    String src =
        """
        class T {
        void m(boolean b) {
        if (b == true) { System.out.println("hi"); }
        }
        }
        """;
    long n = run(src);
    assertEquals(1, n, "b == true — should fire");
  }

  @Test
  void firesOnNotEqualsFalse() {
    String src =
        """
        class T {
        void m(boolean b) {
        if (b != false) { System.out.println("hi"); }
        }
        }
        """;
    long n = run(src);
    assertEquals(1, n, "b != false — should fire");
  }

  @Test
  void noFireOnPlainBool() {
    String src =
        """
        class T {
        void m(boolean b) {
        if (b) { System.out.println("hi"); }
        }
        }
        """;
    long n = run(src);
    assertEquals(0, n, "if (b) — no fire");
  }
}
