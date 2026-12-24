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
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.concurrency.ServletAtomicityCheck;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** the SERVLET_ATOMICITY defect class tests. */
class R561ServletAtomicityTest {

  @BeforeAll
  static void setupParser() {
    StaticJavaParser.getParserConfiguration()
        .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17);
  }

  private List<Finding> run(String src) {
    ParsedSource ps = new JavaSourceParser().parseFromString(Path.of("N.java"), src);
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher().register(new ServletAtomicityCheck()).run(ctx);
    return ctx.findings();
  }

  @Test
  void firesOnGetSetOutsideSync() {
    // the canonical example.
    String src =
        "class N {\n"
            + "  void recordTemperatureStats(Integer newTemp,\n"
            + "      javax.servlet.http.HttpSession session) {\n"
            + "    Integer curTemp = (Integer) session.getAttribute(\"highestRecordedTemp\");\n"
            + "    if (newTemp > curTemp)\n"
            + "      session.setAttribute(\"highestRecordedTemp\", newTemp);\n"
            + "  }\n"
            + "}";
    assertThat(run(src)).as("SERVLET_ATOMICITY: get+set outside sync fires").isNotEmpty();
  }

  @Test
  void noFireWhenBothInSameSyncBlock() {
    String src =
        "class N {\n"
            + "  void recordTemperatureStats(Integer newTemp,\n"
            + "      javax.servlet.http.HttpSession session) {\n"
            + "    synchronized (session) {\n"
            + "      Integer curTemp = (Integer) session.getAttribute(\"highestRecordedTemp\");\n"
            + "      if (newTemp > curTemp)\n"
            + "        session.setAttribute(\"highestRecordedTemp\", newTemp);\n"
            + "    }\n"
            + "  }\n"
            + "}";
    assertThat(run(src))
        .as("SERVLET_ATOMICITY: get+set inside same sync block does not fire")
        .isEmpty();
  }

  @Test
  void noFireWhenDifferentKeys() {
    // Different attribute names : no race.
    String src =
        "class N {\n"
            + "  void m(javax.servlet.http.HttpSession session) {\n"
            + "    Integer a = (Integer) session.getAttribute(\"a\");\n"
            + "    session.setAttribute(\"b\", a);\n"
            + "  }\n"
            + "}";
    assertThat(run(src)).as("SERVLET_ATOMICITY: different keys does not fire").isEmpty();
  }

  @Test
  void noFireWhenOnlyGet() {
    String src =
        "class N {\n"
            + "  void m(javax.servlet.http.HttpSession session) {\n"
            + "    Object v = session.getAttribute(\"k\");\n"
            + "  }\n"
            + "}";
    assertThat(run(src)).as("SERVLET_ATOMICITY: get without set does not fire").isEmpty();
  }

  @Test
  void noFireWhenOnlySet() {
    String src =
        "class N {\n"
            + "  void m(javax.servlet.http.HttpSession session) {\n"
            + "    session.setAttribute(\"k\", 1);\n"
            + "  }\n"
            + "}";
    assertThat(run(src)).as("SERVLET_ATOMICITY: set without get does not fire").isEmpty();
  }
}
