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
import io.github.maijunsec.plumb.style.design.ClassInheritanceDepthCheck;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The inheritance-depth walk has to terminate on whatever a source file contains.
 *
 * <p>Nothing in a source file stops two classes from extending each other: {@code class A extends B
 * {} class B extends A {}} parses, and a walk that follows {@code extends} without a bound comes
 * straight back to where it started. Two distinct failures came out of that, and they need
 * different assertions:
 *
 * <ul>
 *   <li><b>The cycle blows the stack, and the dispatcher swallows it.</b> {@code AstDispatcher}
 *       catches the {@link StackOverflowError} and logs a warning, so a test that only asserts "the
 *       walk returned" passes on the broken code too -- it returned because it died. What
 *       distinguishes a walk that FINISHED from a walk that died is whether the checker reported
 *       anything, so the cycle cases below are long enough to exceed the depth limit and assert
 *       that a finding exists. The short cycles are asserted the other way round, and they pass on
 *       both sides: they are there to pin that a cycle below the limit stays quiet.
 *   <li><b>A diamond is not a cycle, but it is exponential.</b> Every path to the bottom was walked
 *       separately, so an interface hierarchy twenty levels deep is a million walks. That one
 *       really does stall the scan, and {@link #wideDiamondReturns()} pins it under a timeout.
 * </ul>
 */
class ClassInheritanceDepthCycleTest {

  private List<Finding> run(String src) {
    ParsedSource ps = new JavaSourceParser().parseFromString(Path.of("N.java"), src);
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher().register(new ClassInheritanceDepthCheck()).run(ctx);
    return ctx.findings();
  }

  /** A cycle of seven classes: the walk reports a depth, so a finding exists. */
  @Test
  @Timeout(20)
  void cycleOfSevenReportsADepth() {
    String src =
        "class C1 extends C2 {} class C2 extends C3 {} class C3 extends C4 {}"
            + " class C4 extends C5 {} class C5 extends C6 {} class C6 extends C7 {}"
            + " class C7 extends C1 {}";
    assertThat(run(src))
        .as("the walk must FINISH; a stack overflow leaves the checker silent")
        .isNotEmpty();
  }

  /** A short cycle reached through a longer chain: the chain still has to be walked to its end. */
  @Test
  @Timeout(20)
  void cycleBehindAChainReportsADepth() {
    String src =
        "class T1 extends T2 {} class T2 extends T3 {} class T3 extends T4 {}"
            + " class T4 extends T5 {} class T5 extends T6 {} class T6 extends T7 {}"
            + " class T7 extends T4 {}";
    assertThat(run(src))
        .as("the walk must FINISH; a stack overflow leaves the checker silent")
        .isNotEmpty();
  }

  /**
   * A two-class cycle resolves to a depth below the limit, so it stays quiet -- and it must stay
   * quiet rather than take the checker down with it.
   */
  @Test
  @Timeout(20)
  void mutualExtendsStaysQuiet() {
    assertThat(run("class A extends B {} class B extends A {}")).isEmpty();
  }

  @Test
  @Timeout(20)
  void selfExtendsStaysQuiet() {
    assertThat(run("class A extends A {}")).isEmpty();
  }

  @Test
  @Timeout(20)
  void interfaceCycleStaysQuiet() {
    assertThat(run("interface A extends B {} interface B extends A {}")).isEmpty();
  }

  /**
   * Twenty levels of interface diamond. Without a memo every path to the bottom is walked
   * separately, which is a million walks; with it, twenty.
   */
  @Test
  @Timeout(20)
  void wideDiamondReturns() {
    StringBuilder sb = new StringBuilder("interface N0 {}\n");
    String previousLeft = "N0";
    String previousRight = null;
    for (int level = 1; level <= 20; level++) {
      String left = "L" + level;
      String right = "R" + level;
      String parents = previousRight == null ? previousLeft : previousLeft + ", " + previousRight;
      sb.append("interface ").append(left).append(" extends ").append(parents).append(" {}\n");
      sb.append("interface ").append(right).append(" extends ").append(parents).append(" {}\n");
      previousLeft = left;
      previousRight = right;
    }
    assertThat(run(sb.toString())).isNotNull();
  }

  /** The bound must not change what an ordinary chain reports. */
  @Test
  void deepAcyclicChainStillReports() {
    String src =
        "class C1 {} class C2 extends C1 {} class C3 extends C2 {} class C4 extends C3 {}"
            + " class C5 extends C4 {} class C6 extends C5 {} class C7 extends C6 {}";
    assertThat(run(src)).as("a chain of 7 exceeds the limit of 5").isNotEmpty();
  }

  @Test
  void shallowChainStaysQuiet() {
    String src = "class C1 {} class C2 extends C1 {} class C3 extends C2 {}";
    assertThat(run(src)).as("a chain of 3 is within the limit of 5").isEmpty();
  }
}
