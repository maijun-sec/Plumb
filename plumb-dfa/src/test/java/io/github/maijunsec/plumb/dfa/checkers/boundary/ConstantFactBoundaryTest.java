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
 * The boundary rules decide reachability from a range lattice, and the lattice used to hold one
 * kind of constant: a plain integer literal.
 *
 * <h2>What was wrong</h2>
 *
 * <p>Every other compile-time constant fell out of the lattice on the way in, so a divisor or a
 * bound that the compiler already knew looked unknown to the rule:
 *
 * <ul>
 *   <li>a floating-point literal — {@code float data = 2.0f;} — was not a number the lattice could
 *       hold, so {@code 100.0 / data} looked like a division by an unknown value and the
 *       divide-by-zero rule reported it;
 *   <li>a bound written as folded constant arithmetic — {@code data > (Byte.MIN_VALUE / 2)}, which
 *       reaches the IR as {@code (-128 DIV 2)} — was never evaluated, so the guard's bound was
 *       unknown and the multiplication it protects looked unbounded.
 * </ul>
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a divisor that is a constant ⇒ NOT reported;
 *   <li>a bound written as folded constant arithmetic ⇒ the multiplication it protects is NOT
 *       reported;
 *   <li>an unknown divisor ⇒ still reported;
 *   <li>a divisor that is zero ⇒ still reported;
 *   <li>a float constant that is not an integer ⇒ still reported (it is not a number the lattice
 *       may hold as an integer);
 *   <li>the same multiplication without the bound ⇒ still reported;
 *   <li>an integer divisor that is a constant ⇒ still silent (the behaviour that already worked).
 * </ul>
 *
 * <p>The last five are the controls: without them, "the lattice learned the constant" and "the rule
 * stopped reporting" would be the same claim.
 */
class ConstantFactBoundaryTest {

  private static final String DIV_ZERO_RULE = "dfa-boundary-divide-by-zero";
  private static final String UNDERFLOW_RULE = "dfa-boundary-integer-underflow";

  /** The divisor is a floating-point constant. */
  private static final String FLOAT_CONSTANT_DIVISOR =
      """
      class FloatConstantDivisor {
        int go() {
          float data;
          data = 2.0f;
          int result = (int) (100.0 / data);
          return result;
        }
      }
      """;

  /** Nothing says what the divisor is. */
  private static final String UNKNOWN_FLOAT_DIVISOR =
      """
      class UnknownFloatDivisor {
        int go(java.io.BufferedReader reader) throws Exception {
          float data;
          data = Float.parseFloat(reader.readLine());
          int result = (int) (100.0 / data);
          return result;
        }
      }
      """;

  /** The divisor is the constant zero. */
  private static final String ZERO_FLOAT_DIVISOR =
      """
      class ZeroFloatDivisor {
        int go() {
          float data;
          data = 0.0f;
          int result = (int) (100.0 / data);
          return result;
        }
      }
      """;

  /** The divisor is a float that does not denote an integer. */
  private static final String FRACTIONAL_FLOAT_DIVISOR =
      """
      class FractionalFloatDivisor {
        int go() {
          float data;
          data = 2.5f;
          int result = (int) (100.0 / data);
          return result;
        }
      }
      """;

  /** The multiplication is protected by a bound written as folded constant arithmetic. */
  private static final String FOLDED_CONSTANT_BOUND =
      """
      class FoldedConstantBound {
        void go(java.io.BufferedReader reader) throws Exception {
          byte data;
          data = Byte.parseByte(reader.readLine());
          if (data > (Byte.MIN_VALUE / 2)) {
            byte result = (byte) (data * 2);
            System.out.println(result);
          }
        }
      }
      """;

  /** The same multiplication without the bound. */
  private static final String UNBOUNDED_MULTIPLICATION =
      """
      class UnboundedMultiplication {
        void go(java.io.BufferedReader reader) throws Exception {
          byte data;
          data = Byte.parseByte(reader.readLine());
          byte result = (byte) (data * 2);
          System.out.println(result);
        }
      }
      """;

  /** The divisor is an integer constant — the case that already worked. */
  private static final String INT_CONSTANT_DIVISOR =
      """
      class IntConstantDivisor {
        int go() {
          int data;
          data = 2;
          int result = 100 / data;
          return result;
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aDivisorThatIsAConstantIsNotADivideByZero() throws Exception {
    List<Finding> findings = scan(FLOAT_CONSTANT_DIVISOR, "FloatConstantDivisor.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "FloatConstantDivisor.java"))
        .as(
            "the divisor is the constant 2.0, so the division cannot divide by zero — the lattice"
                + " has to hold a floating-point constant for the rule to see that")
        .isEmpty();
  }

  @Test
  void aBoundWrittenAsFoldedConstantArithmeticProtectsTheMultiplication() throws Exception {
    List<Finding> findings = scan(FOLDED_CONSTANT_BOUND, "FoldedConstantBound.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "FoldedConstantBound.java"))
        .as(
            "the guard bounds the value by Byte.MIN_VALUE/2, which is -64, so doubling it cannot"
                + " underflow a byte — the bound is only visible if the constant division is"
                + " evaluated")
        .isEmpty();
  }

  @Test
  void anUnknownDivisorIsStillADivideByZero() throws Exception {
    List<Finding> findings = scan(UNKNOWN_FLOAT_DIVISOR, "UnknownFloatDivisor.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "UnknownFloatDivisor.java"))
        .as("nothing says what the divisor is, so it may well be zero")
        .hasSize(1);
  }

  @Test
  void aDivisorThatIsZeroIsStillADivideByZero() throws Exception {
    List<Finding> findings = scan(ZERO_FLOAT_DIVISOR, "ZeroFloatDivisor.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "ZeroFloatDivisor.java"))
        .as("the divisor is the constant zero, so the division always divides by zero")
        .hasSize(1);
  }

  @Test
  void aFloatConstantThatIsNotAnIntegerIsNotAHeldValue() throws Exception {
    List<Finding> findings = scan(FRACTIONAL_FLOAT_DIVISOR, "FractionalFloatDivisor.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "FractionalFloatDivisor.java"))
        .as(
            "2.5 is not an integer, so the lattice must not hold it as one — a wrong number there"
                + " would make every bound derived from it wrong")
        .hasSize(1);
  }

  @Test
  void theSameMultiplicationWithoutTheBoundIsStillReported() throws Exception {
    List<Finding> findings = scan(UNBOUNDED_MULTIPLICATION, "UnboundedMultiplication.java");

    assertThat(inFile(findings, UNDERFLOW_RULE, "UnboundedMultiplication.java"))
        .as("nothing bounds the value, so doubling it can underflow a byte")
        .hasSize(1);
  }

  @Test
  void anIntegerDivisorThatIsAConstantIsStillSilent() throws Exception {
    List<Finding> findings = scan(INT_CONSTANT_DIVISOR, "IntConstantDivisor.java");

    assertThat(inFile(findings, DIV_ZERO_RULE, "IntConstantDivisor.java"))
        .as("the divisor is the constant 2, so the division cannot divide by zero")
        .isEmpty();
  }

  /** The findings a scan reported for one rule in one file of the program. */
  private static List<Finding> inFile(List<Finding> findings, String ruleId, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      if (!ruleId.equals(f.ruleId())) continue;
      if ((f.filePath() == null ? "" : f.filePath()).contains(fileName)) out.add(f);
    }
    return out;
  }

  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(
                base,
                List.of(new DivZeroConstraintChecker(), new UnderflowConstraintChecker()),
                "global",
                null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
