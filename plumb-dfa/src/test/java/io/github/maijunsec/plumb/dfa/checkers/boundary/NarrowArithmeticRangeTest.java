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
 * A byte arithmetic is judged against the byte's range, not against the int's.
 *
 * <h2>Why the two rules have to agree</h2>
 *
 * <p>The IR leaves the destination type of an arithmetic operation as {@code <unknown>}: the
 * front-end has not propagated the operand type to the new temporary. The underflow rule has always
 * fallen back to the OPERAND's type in that case, so {@code data - 1} on a byte is judged against
 * {@code [-128, 127]} rather than against the int default.
 *
 * <p>The overflow rule used the int default instead. The two rules therefore judged the same
 * expression against different ranges, and the difference only showed up once the value became
 * KNOWN:
 *
 * <pre>{@code
 * byte data = 127;
 * byte result = (byte) (data + 1);   // 128 fits an int, and does not fit a byte
 * }</pre>
 *
 * <p>Judged against the int range, {@code 127 + 1} is nowhere near {@code Integer.MAX_VALUE}, so
 * the finding was refuted and the overflow disappeared. Judged against the byte range it is exactly
 * one past the end, and the overflow is reported.
 *
 * <p>That is not a cosmetic difference. The overflow disappeared precisely when the analysis got
 * BETTER at knowing the value, so a caller that always passes the same constant made the finding
 * vanish -- the value was known, and knowing it was what hid the bug.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a byte arithmetic whose result leaves the byte range is reported -- 127 + 1 does not fit a
 *       byte, whatever it fits an int;
 *   <li>a byte arithmetic whose result fits the byte range is not reported;
 *   <li>an int arithmetic that overflows an int is still reported -- the fallback only speaks for
 *       the operand's own type;
 *   <li>an int arithmetic that fits an int is not reported.
 * </ul>
 *
 * <p>The first is the claim: it turns red when the fallback is removed. The others are the
 * controls: without them, "the rule now uses the byte range" and "the rule stopped reporting" would
 * be the same claim.
 */
class NarrowArithmeticRangeTest {

  private static final String OVERFLOW_RULE = "dfa-boundary-integer-overflow";

  /** The result leaves the byte range. */
  private static final String BYTE_RESULT_LEAVES_THE_BYTE_RANGE =
      """
      class ByteResultLeavesTheByteRange {
        void go() {
          byte data = 127;
          byte result = (byte) (data + 1); // BYTE_OVERFLOW_SINK
        }
      }
      """;

  /** The result fits the byte range. */
  private static final String BYTE_RESULT_FITS =
      """
      class ByteResultFits {
        void go() {
          byte data = 2;
          byte result = (byte) (data + 1); // BYTE_SAFE_SINK
        }
      }
      """;

  /** The result overflows an int. */
  private static final String INT_RESULT_OVERFLOWS =
      """
      class IntResultOverflows {
        void go() {
          int data = 2147483647;
          int result = data + 1; // INT_OVERFLOW_SINK
        }
      }
      """;

  /** The result fits an int. */
  private static final String INT_RESULT_FITS =
      """
      class IntResultFits {
        void go() {
          int data = 2;
          int result = data + 1; // INT_SAFE_SINK
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aByteArithmeticThatLeavesTheByteRangeIsReported() throws Exception {
    List<Finding> findings =
        scan(BYTE_RESULT_LEAVES_THE_BYTE_RANGE, "ByteResultLeavesTheByteRange.java");

    assertThat(inFile(findings, "ByteResultLeavesTheByteRange.java"))
        .as(
            "127 + 1 is 128, which does not fit a byte -- the value being known is not a reason to"
                + " stop reporting it")
        .extracting(Finding::line)
        .containsExactly(lineOf(BYTE_RESULT_LEAVES_THE_BYTE_RANGE, "BYTE_OVERFLOW_SINK"));
  }

  @Test
  void aByteArithmeticThatFitsTheByteRangeIsNotReported() throws Exception {
    List<Finding> findings = scan(BYTE_RESULT_FITS, "ByteResultFits.java");

    assertThat(inFile(findings, "ByteResultFits.java"))
        .as("2 + 1 is 3, which fits a byte")
        .isEmpty();
  }

  @Test
  void anIntArithmeticThatOverflowsAnIntIsStillReported() throws Exception {
    List<Finding> findings = scan(INT_RESULT_OVERFLOWS, "IntResultOverflows.java");

    assertThat(inFile(findings, "IntResultOverflows.java"))
        .as(
            "the fallback speaks for the operand's own type, and an int operand keeps the int"
                + " range")
        .extracting(Finding::line)
        .containsExactly(lineOf(INT_RESULT_OVERFLOWS, "INT_OVERFLOW_SINK"));
  }

  @Test
  void anIntArithmeticThatFitsAnIntIsNotReported() throws Exception {
    List<Finding> findings = scan(INT_RESULT_FITS, "IntResultFits.java");

    assertThat(inFile(findings, "IntResultFits.java"))
        .as("2 + 1 is 3, which fits an int")
        .isEmpty();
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

  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(base, List.of(new OverflowConstraintChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
