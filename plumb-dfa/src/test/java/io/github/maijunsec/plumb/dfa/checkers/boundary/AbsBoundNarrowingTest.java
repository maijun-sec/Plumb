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
package io.github.maijunsec.plumb.dfa.checkers.boundary;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A bound on an absolute value is a bound on the value it was taken of.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The engine records the argument of every {@code Math.abs} call, because a guard on the
 * absolute value says something about the value it was taken of: {@code Math.abs(x) > 0} proves
 * that {@code x} is not zero. What it did not do is put that fact on the value. The comparison is
 * against the RESULT of the call, so narrowing that result says nothing about the number the
 * arithmetic downstream uses -- and the arithmetic is what the boundary rules look at.
 *
 * <pre>{@code
 * void sink(byte data) {
 *   if ((data != Integer.MIN_VALUE) && (data != Long.MIN_VALUE)
 *       && (Math.abs(data) <= (long) Math.sqrt(Byte.MAX_VALUE))) {
 *     byte result = (byte) (data * data);   // |data| <= 11, so data * data <= 121
 *   }
 * }
 * }</pre>
 *
 * <p>The guard bounds the value between -11 and 11, so the squaring cannot leave the byte range,
 * and the overflow rule had nothing to report. It reported the squaring anyway, because the bound
 * was on a temporary and the value it was taken of was still unknown.
 *
 * <h2>The bound has to be put back together</h2>
 *
 * <p>The bound in that guard is the integer square root of a constant. The IR keeps the square root
 * as an ordinary call -- the engine has no semantics for it -- and the integer it truncates to as a
 * cast, so the comparison is against a variable nobody knows the value of. Reading the bound means
 * three things: the square root of a constant is a constant, the cast links the comparison back to
 * the call, and the comparison says something about the value under the root.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a bound on the absolute value narrows the value it was taken of -- the square root of a
 *       constant, the way the guard above is written;
 *   <li>a literal bound on the absolute value narrows it the same way;
 *   <li>a guard that comes after the sink does not narrow the sink;
 *   <li>a guard in one branch does not narrow the other branch;
 *   <li>without the guard the squaring is reported -- the rule still looks at the arithmetic;
 *   <li>a bound too loose to prove the squaring safe is still reported -- the narrowing does not
 *       swallow the hazard;
 *   <li>a bound on another value does not narrow this one;
 *   <li>a value written in another branch does not narrow this one.
 * </ul>
 *
 * <p>The first four are the claims: each of them turns red when the mechanism it pins is removed.
 * The others are the controls: without them, "the rule learned the bound" and "the rule stopped
 * reporting" would be the same claim. The last one is a guard against a regression rather than a
 * claim about a mechanism: it stays green in every configuration of the revert matrix.
 */
class AbsBoundNarrowingTest {

  private static final String OVERFLOW_RULE = "dfa-boundary-integer-overflow";

  /** The guard bounds the absolute value of the value the squaring uses. */
  private static final String ABS_BOUND_SINK =
      """
      class AbsBoundSink {
        void sink(byte data) {
          if ((data != Integer.MIN_VALUE) && (data != Long.MIN_VALUE)
              && (Math.abs(data) <= (long) Math.sqrt(Byte.MAX_VALUE))) {
            byte result = (byte) (data * data); // ABS_BOUND_SINK
          }
        }
      }
      """;

  /** The same guard, with the bound written as a literal. */
  private static final String LITERAL_BOUND_SINK =
      """
      class LiteralBoundSink {
        void sink(byte data) {
          if (Math.abs(data) <= 11) {
            byte result = (byte) (data * data); // LITERAL_BOUND_SINK
          }
        }
      }
      """;

  /** No guard at all. */
  private static final String UNGUARDED_SINK =
      """
      class UnguardedSink {
        void sink(byte data) {
          byte result = (byte) (data * data); // UNGUARDED_SINK
        }
      }
      """;

  /** The bound is too loose to prove the squaring safe. */
  private static final String LOOSE_BOUND_SINK =
      """
      class LooseBoundSink {
        void sink(byte data) {
          if (Math.abs(data) <= (long) Math.sqrt(Integer.MAX_VALUE)) {
            byte result = (byte) (data * data); // LOOSE_BOUND_SINK
          }
        }
      }
      """;

  /** The bound is on another value. */
  private static final String OTHER_VALUE_SINK =
      """
      class OtherValueSink {
        void sink(byte data, byte other) {
          if (Math.abs(other) <= (long) Math.sqrt(Byte.MAX_VALUE)) {
            byte result = (byte) (data * data); // OTHER_VALUE_SINK
          }
        }
      }
      """;

  /** The guard comes after the sink, so it cannot narrow the sink. */
  private static final String GUARD_AFTER_SINK =
      """
      class GuardAfterSink {
        void sink(byte data) {
          byte before = (byte) (data * data); // SINK_BEFORE_GUARD
          if (Math.abs(data) <= 11) {
            byte after = (byte) (data * data); // SINK_AFTER_GUARD
          }
        }
      }
      """;

  /** One branch reads a value nobody knows, the other writes a small constant. */
  private static final String SIBLING_WRITE_SINK =
      """
      class SiblingWriteSink {
        int read() { return 0; }
        void sink(byte data) {
          if (data > 0) {
            data = (byte) read();
          } else {
            data = 2;
          }
          byte result = (byte) (data * data); // SIBLING_WRITE_SINK
        }
      }
      """;

  /** The guard sits in one branch; the squaring in the other branch has no guard. */
  private static final String BRANCH_SCOPED_SINK =
      """
      class BranchScopedSink {
        void sink(byte data, boolean cond) {
          if (cond) {
            byte unguarded = (byte) (data * data); // BRANCH_UNGUARDED
          } else {
            if (Math.abs(data) <= 11) {
              byte guarded = (byte) (data * data); // BRANCH_GUARDED
            }
          }
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aBoundOnAnAbsoluteValueNarrowsTheValueItWasTakenOf() throws Exception {
    List<Finding> findings = scan(List.of(source("AbsBoundSink.java", ABS_BOUND_SINK)));

    assertThat(inFile(findings, "AbsBoundSink.java"))
        .as(
            "the guard bounds the absolute value at 11, so data is between -11 and 11 and the"
                + " squaring is at most 121 -- which fits a byte")
        .isEmpty();
  }

  @Test
  void aLiteralBoundOnAnAbsoluteValueNarrowsItTheSameWay() throws Exception {
    List<Finding> findings = scan(List.of(source("LiteralBoundSink.java", LITERAL_BOUND_SINK)));

    assertThat(inFile(findings, "LiteralBoundSink.java"))
        .as("the bound is written as a literal here, and it says the same thing")
        .isEmpty();
  }

  @Test
  void withoutTheGuardTheSquaringIsReported() throws Exception {
    List<Finding> findings = scan(List.of(source("UnguardedSink.java", UNGUARDED_SINK)));

    assertThat(inFile(findings, "UnguardedSink.java"))
        .as("without a guard the value may be Byte.MAX_VALUE, and 127 * 127 does not fit a byte")
        .extracting(Finding::line)
        .containsExactly(lineOf(UNGUARDED_SINK, "UNGUARDED_SINK"));
  }

  @Test
  void aBoundTooLooseToProveTheSquaringSafeIsStillReported() throws Exception {
    List<Finding> findings = scan(List.of(source("LooseBoundSink.java", LOOSE_BOUND_SINK)));

    assertThat(inFile(findings, "LooseBoundSink.java"))
        .as(
            "the bound is the square root of Integer.MAX_VALUE, which every byte fits inside --"
                + " narrowing by it proves nothing")
        .extracting(Finding::line)
        .containsExactly(lineOf(LOOSE_BOUND_SINK, "LOOSE_BOUND_SINK"));
  }

  @Test
  void aBoundOnAnotherValueDoesNotNarrowThisOne() throws Exception {
    List<Finding> findings = scan(List.of(source("OtherValueSink.java", OTHER_VALUE_SINK)));

    assertThat(inFile(findings, "OtherValueSink.java"))
        .as("the guard bounds `other`, and `data` is still whatever the caller passed")
        .extracting(Finding::line)
        .containsExactly(lineOf(OTHER_VALUE_SINK, "OTHER_VALUE_SINK"));
  }

  @Test
  void aGuardThatComesAfterTheSinkDoesNotNarrowTheSink() throws Exception {
    List<Finding> findings = scan(List.of(source("GuardAfterSink.java", GUARD_AFTER_SINK)));

    assertThat(inFile(findings, "GuardAfterSink.java"))
        .as(
            "the guard is established after the first squaring, so it says nothing about that"
                + " squaring -- the value there is still whatever the caller passed")
        .extracting(Finding::line)
        .containsExactly(lineOf(GUARD_AFTER_SINK, "SINK_BEFORE_GUARD"));
  }

  @Test
  void aValueWrittenInAnotherBranchDoesNotNarrowThisOne() throws Exception {
    List<Finding> findings = scan(List.of(source("SiblingWriteSink.java", SIBLING_WRITE_SINK)));

    assertThat(inFile(findings, "SiblingWriteSink.java"))
        .as(
            "one branch reads a value nobody knows and the other writes a small constant, so the"
                + " squaring sees either -- the constant of the other branch is not this value")
        .extracting(Finding::line)
        .containsExactly(lineOf(SIBLING_WRITE_SINK, "SIBLING_WRITE_SINK"));
  }

  @Test
  void aGuardInOneBranchDoesNotNarrowTheOtherBranch() throws Exception {
    List<Finding> findings = scan(List.of(source("BranchScopedSink.java", BRANCH_SCOPED_SINK)));

    assertThat(inFile(findings, "BranchScopedSink.java"))
        .as(
            "the guard bounds the value on the branch it stands on; the squaring in the other"
                + " branch is not under it, so the value there is still whatever the caller passed")
        .extracting(Finding::line)
        .contains(lineOf(BRANCH_SCOPED_SINK, "BRANCH_UNGUARDED"));
  }

  /** The findings a scan reported for the overflow rule in one file of the program. */
  private static List<Finding> inFile(List<Finding> findings, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      if (!OVERFLOW_RULE.equals(f.ruleId())) continue;
      if ((f.filePath() == null ? "" : f.filePath()).contains(fileName)) out.add(f);
    }
    return out;
  }

  /**
   * The line a marker sits on, counted the way the scanner counts them: the text block's first line
   * is line 1 of the written file.
   */
  private static int lineOf(String source, String marker) {
    String[] lines = source.split("\n");
    for (int i = 0; i < lines.length; i++) {
      if (lines[i].contains(marker)) return i + 1;
    }
    throw new IllegalStateException("no marker " + marker + " in the source");
  }

  private List<Finding> scan(List<TacProgram> programs) {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(base, List.of(new OverflowConstraintChecker()), "global", null)
            .runWithGlobalStore(programs, 0);
    return new ArrayList<>(reporter.all());
  }

  private TacProgram source(String name, String text) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, text);
    ParsedSource ps = new JavaSourceParser().parse(file);
    return new TacTranslator(ps).translate();
  }
}
