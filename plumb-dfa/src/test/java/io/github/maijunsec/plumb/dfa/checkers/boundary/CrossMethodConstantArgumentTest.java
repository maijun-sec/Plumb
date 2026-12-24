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
 * A parameter the program always hands the same constant is not an unknown.
 *
 * <h2>What was wrong</h2>
 *
 * <p>Functions are analysed in reverse post-order, so a callee is analysed BEFORE any of its
 * callers. When the callee's body is walked, the caller's assignment has not happened yet, as far
 * as the analysis is concerned, and the parameter looks like an entry boundary: unknown, and
 * therefore possibly {@code Integer.MAX_VALUE}.
 *
 * <pre>{@code
 * void go() {
 *   int n = 2;
 *   check(n);            // the caller KNOWS n is 2
 * }
 *
 * void check(int n) {
 *   int r = n + 1;       // 2 + 1 cannot overflow an int
 * }
 * }</pre>
 *
 * <p>The rule reported the addition anyway, because inside {@code check} the parameter {@code n}
 * could be anything. Every repaired program that hands a constant to a helper is then reported, and
 * no amount of precision work inside the callee can fix it.
 *
 * <h2>What the proof has to be</h2>
 *
 * <p>A parameter is only given the constant when EVERY call site that can be resolved passes the
 * SAME value. A call site that passes something else, a call site whose argument the analysis
 * cannot reconstruct, and a call site that cannot be attributed to one method at all all leave the
 * parameter unknown. The third case is what keeps the proof honest in a merged corpus, where
 * thousands of methods share a name and an arity.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a parameter every call site fills with the same literal is not a hazard -- the addition
 *       cannot overflow;
 *   <li>a literal the caller assigns to a variable and passes on is the same constant -- the
 *       caller's own copy has to be reconstructed first;
 *   <li>a constant the callee RETURNS reaches the caller -- the other direction across the same
 *       boundary;
 *   <li>the constant survives a chain of helpers -- two hops, so the fixed point has to drive the
 *       iteration;
 *   <li>a parameter two call sites fill with DIFFERENT constants is still a hazard -- one of the
 *       calls does overflow;
 *   <li>a parameter NOBODY calls is still a hazard -- the entry boundary is a real boundary;
 *   <li>a parameter that receives a value the analysis cannot reconstruct is still a hazard;
 *   <li>a call site that cannot be attributed to one method leaves the parameter unknown -- the
 *       argument may reach any of the candidates.
 * </ul>
 *
 * <p>The first four are the claims: they turn red when the mechanism is removed. The others are the
 * controls: without them, "the rule learned the constant" and "the rule stopped reporting" would be
 * the same claim.
 */
class CrossMethodConstantArgumentTest {

  private static final String OVERFLOW_RULE = "dfa-boundary-integer-overflow";

  /** The caller hands the callee a literal. */
  private static final String LITERAL_ARGUMENT =
      """
      class LiteralArgumentCaller {
        void go() {
          new LiteralArgumentSink().check(2); // LITERAL_ARGUMENT_CALL
        }
      }
      """;

  private static final String LITERAL_ARGUMENT_SINK =
      """
      class LiteralArgumentSink {
        void check(int n) {
          int r = n + 1; // LITERAL_ARGUMENT_SINK
        }
      }
      """;

  /** The caller assigns the literal to a variable first. */
  private static final String VARIABLE_ARGUMENT =
      """
      class VariableArgumentCaller {
        void go() {
          int n = 2;
          new VariableArgumentSink().check(n); // VARIABLE_ARGUMENT_CALL
        }
      }
      """;

  private static final String VARIABLE_ARGUMENT_SINK =
      """
      class VariableArgumentSink {
        void check(int n) {
          int r = n + 1; // VARIABLE_ARGUMENT_SINK
        }
      }
      """;

  /** The constant comes back out of a method. */
  private static final String CONSTANT_RETURN =
      """
      class ConstantReturnCaller {
        void go() {
          int n = new ConstantReturnSource().value();
          int r = n + 1; // CONSTANT_RETURN_SINK
        }
      }
      """;

  private static final String CONSTANT_RETURN_SOURCE =
      """
      class ConstantReturnSource {
        int value() {
          int n = 2;
          return n;
        }
      }
      """;

  /** Two hops: the constant has to cross two boundaries. */
  private static final String CHAIN_CALLER =
      """
      class ChainCaller {
        void go() {
          new ChainHelper().pass(2);
        }
      }
      """;

  private static final String CHAIN_HELPER =
      """
      class ChainHelper {
        void pass(int n) {
          new ChainSink().check(n);
        }
      }
      """;

  private static final String CHAIN_SINK =
      """
      class ChainSink {
        void check(int n) {
          int r = n + 1; // CHAIN_SINK
        }
      }
      """;

  /** Two call sites, two different constants. */
  private static final String TWO_VALUES_CALLER =
      """
      class TwoValuesCaller {
        void go() {
          new TwoValuesSink().check(2);
          new TwoValuesSink().check(2147483647);
        }
      }
      """;

  private static final String TWO_VALUES_SINK =
      """
      class TwoValuesSink {
        void check(int n) {
          int r = n + 1; // TWO_VALUES_SINK
        }
      }
      """;

  /** Nobody calls it. */
  private static final String UNCALLED_SINK =
      """
      class UncalledSink {
        void check(int n) {
          int r = n + 1; // UNCALLED_SINK
        }
      }
      """;

  /** The caller hands over a value it does not know. */
  private static final String UNKNOWN_ARGUMENT_CALLER =
      """
      class UnknownArgumentCaller {
        void go(int x) {
          new UnknownArgumentSink().check(x);
        }
      }
      """;

  private static final String UNKNOWN_ARGUMENT_SINK =
      """
      class UnknownArgumentSink {
        void check(int n) {
          int r = n + 1; // UNKNOWN_ARGUMENT_SINK
        }
      }
      """;

  /** The call names a method the analysis cannot attribute to one class. */
  private static final String INHERITED_CALL =
      """
      class InheritedCallChild extends InheritedCallBase {
        void go() {
          check(2);
        }
      }
      """;

  private static final String INHERITED_CALL_BASE =
      """
      class InheritedCallBase {
        void check(int n) {
          int r = n + 1; // INHERITED_CALL_SINK
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aParameterEveryCallSiteFillsWithTheSameLiteralIsNotAHazard() throws Exception {
    List<Finding> findings =
        scan(
            List.of(
                source("LiteralArgumentCaller.java", LITERAL_ARGUMENT),
                source("LiteralArgumentSink.java", LITERAL_ARGUMENT_SINK)));

    assertThat(inFile(findings, "LiteralArgumentSink.java"))
        .as(
            "the only call site passes 2, so n + 1 is 3 and cannot overflow an int -- the"
                + " parameter is not an entry boundary the callee has to assume")
        .isEmpty();
  }

  @Test
  void aLiteralTheCallerAssignsToAVariableIsTheSameConstant() throws Exception {
    List<Finding> findings =
        scan(
            List.of(
                source("VariableArgumentCaller.java", VARIABLE_ARGUMENT),
                source("VariableArgumentSink.java", VARIABLE_ARGUMENT_SINK)));

    assertThat(inFile(findings, "VariableArgumentSink.java"))
        .as(
            "the caller assigns 2 to a variable and passes that variable, so the value the"
                + " callee receives is still 2")
        .isEmpty();
  }

  @Test
  void aConstantTheCalleeReturnsReachesTheCaller() throws Exception {
    List<Finding> findings =
        scan(
            List.of(
                source("ConstantReturnCaller.java", CONSTANT_RETURN),
                source("ConstantReturnSource.java", CONSTANT_RETURN_SOURCE)));

    assertThat(inFile(findings, "ConstantReturnCaller.java"))
        .as(
            "the helper returns 2 at its only return site, so the caller's n is 2 and n + 1 cannot"
                + " overflow -- the other direction across the same boundary")
        .isEmpty();
  }

  @Test
  void theConstantSurvivesAChainOfHelpers() throws Exception {
    List<Finding> findings =
        scan(
            List.of(
                source("ChainCaller.java", CHAIN_CALLER),
                source("ChainHelper.java", CHAIN_HELPER),
                source("ChainSink.java", CHAIN_SINK)));

    assertThat(inFile(findings, "ChainSink.java"))
        .as(
            "the constant crosses two boundaries, so the fixed point has to drive the iteration --"
                + " one round is not enough to settle it")
        .isEmpty();
  }

  @Test
  void aParameterTwoCallSitesFillWithDifferentConstantsIsStillAHazard() throws Exception {
    List<Finding> findings =
        scan(
            List.of(
                source("TwoValuesCaller.java", TWO_VALUES_CALLER),
                source("TwoValuesSink.java", TWO_VALUES_SINK)));

    assertThat(inFile(findings, "TwoValuesSink.java"))
        .as("one call site passes Integer.MAX_VALUE, and that call really does overflow")
        .extracting(Finding::line)
        .containsExactly(lineOf(TWO_VALUES_SINK, "TWO_VALUES_SINK"));
  }

  @Test
  void aParameterNobodyCallsIsStillAHazard() throws Exception {
    List<Finding> findings = scan(List.of(source("UncalledSink.java", UNCALLED_SINK)));

    assertThat(inFile(findings, "UncalledSink.java"))
        .as("the entry boundary of a method nobody calls really is a trust boundary")
        .extracting(Finding::line)
        .containsExactly(lineOf(UNCALLED_SINK, "UNCALLED_SINK"));
  }

  @Test
  void aParameterThatReceivesAnUnknownValueIsStillAHazard() throws Exception {
    List<Finding> findings =
        scan(
            List.of(
                source("UnknownArgumentCaller.java", UNKNOWN_ARGUMENT_CALLER),
                source("UnknownArgumentSink.java", UNKNOWN_ARGUMENT_SINK)));

    assertThat(inFile(findings, "UnknownArgumentSink.java"))
        .as("the caller hands over a value it does not know, so n may be Integer.MAX_VALUE")
        .extracting(Finding::line)
        .containsExactly(lineOf(UNKNOWN_ARGUMENT_SINK, "UNKNOWN_ARGUMENT_SINK"));
  }

  @Test
  void aCallSiteThatCannotBeAttributedLeavesTheParameterUnknown() throws Exception {
    List<Finding> findings =
        scan(
            List.of(
                source("InheritedCallChild.java", INHERITED_CALL),
                source("InheritedCallBase.java", INHERITED_CALL_BASE)));

    assertThat(inFile(findings, "InheritedCallBase.java"))
        .as(
            "the call names no class and the method is declared in a superclass, so the argument"
                + " may reach any of the candidates -- the parameter stays unknown")
        .extracting(Finding::line)
        .containsExactly(lineOf(INHERITED_CALL_BASE, "INHERITED_CALL_SINK"));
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
