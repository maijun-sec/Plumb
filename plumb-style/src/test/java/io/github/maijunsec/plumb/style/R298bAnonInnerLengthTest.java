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
import io.github.maijunsec.plumb.style.style.AnonInnerLengthCheck;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/** AnonInnerLengthCheck — anonymous inner classes should be no more than */
class R298bAnonInnerLengthTest {

  private final RuleRegistry registry = new RuleRegistry().withBuiltinDefaults(true);
  private final JavaSourceParser parser = new JavaSourceParser();

  private long run(String src) {
    ParsedSource ps = parser.parseFromString(Path.of("Test.java"), src);
    StyleContext ctx = new StyleContext(ps, registry);
    // R-816: use AstDispatcher so per-node visit overloads fire.
    new AstDispatcher().register(new AnonInnerLengthCheck()).run(ctx);
    return ctx.findings().stream()
        .filter(f -> f.rule().ruleId().id().equals("ast-style-anon-inner-length"))
        .count();
  }

  @Test
  void firesOnLongAnonymousClass() {
    // Anonymous class with 25 lines (default max 20)
    String body =
        """
        class T {
        Runnable r = new Runnable() {
        public void run() {
        int a = 1;
        int b = 2;
        int c = 3;
        int d = 4;
        int e = 5;
        int f = 6;
        int g = 7;
        int h = 8;
        int i = 9;
        int j = 10;
        int k = 11;
        int l = 12;
        int m = 13;
        int n = 14;
        int o = 15;
        int p = 16;
        int q = 17;
        int r = 18;
        int s = 19;
        int t = 20;
        int u = 21;
        int v = 22;
        }
        };
        }
        """;
    long n = run(body);
    assertEquals(1, n, "should fire on a long anonymous class");
  }

  @Test
  void noFireOnShortAnonymousClass() {
    String src =
        """
        class T {
        Runnable r = new Runnable() {
        public void run() {
        System.out.println("hi");
        }
        };
        }
        """;
    long n = run(src);
    assertEquals(0, n, "short anonymous class — no fire");
  }

  @Test
  void noFireOnRegularConstruction() {
    // `new ArrayList<>()` has no anonymous class body
    String src =
        """
        class T {
        java.util.List<String> l = new java.util.ArrayList<>();
        }
        """;
    long n = run(src);
    assertEquals(0, n, "regular `new` — no anonymous class body — no fire");
  }
}
