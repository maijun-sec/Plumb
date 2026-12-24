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
import io.github.maijunsec.plumb.style.style.PrintStackTraceCheck;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/** PrintStackTraceCheck — e.printStackTrace() should be replaced with a logger. */
class R299ePrintStackTraceTest {

  private final RuleRegistry registry = new RuleRegistry().withBuiltinDefaults(true);
  private final JavaSourceParser parser = new JavaSourceParser();

  private long run(String src) {
    ParsedSource ps = parser.parseFromString(Path.of("Test.java"), src);
    StyleContext ctx = new StyleContext(ps, registry);
    // R-816: use AstDispatcher so per-node visit overloads fire.
    new AstDispatcher().register(new PrintStackTraceCheck()).run(ctx);
    return ctx.findings().stream()
        .filter(f -> f.rule().ruleId().id().equals("ast-style-print-stack-trace"))
        .count();
  }

  @Test
  void firesOnPrintStackTrace() {
    String src =
        """
        class T {
        void doWork() {
        try {
        int x = 1 / 0;
        } catch (Exception e) {
        e.printStackTrace();
        }
        }
        }
        """;
    long n = run(src);
    assertEquals(1, n, "e.printStackTrace() — should fire");
  }

  @Test
  void noFireOnOtherMethod() {
    String src =
        """
        class T {
        void doWork() {
        try {
        int x = 1 / 0;
        } catch (Exception e) {
        e.getMessage();
        }
        }
        }
        """;
    long n = run(src);
    assertEquals(0, n, "e.getMessage() — no fire");
  }

  @Test
  void noFireOnPrintStackTraceWithStream() {
    // The overloaded `printStackTrace(PrintStream)` is fine —
    // the user is making a deliberate decision.
    String src =
        """
        class T {
        void doWork() {
        try {
        int x = 1 / 0;
        } catch (Exception e) {
        e.printStackTrace(System.out);
        }
        }
        }
        """;
    long n = run(src);
    assertEquals(0, n, "printStackTrace(stream) — not flagged");
  }
}
