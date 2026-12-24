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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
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
 * The program has already decided; the rule asked anyway.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The array upper bound asks one question: can the index reach past the end of the array? The
 * index's answer is read from the join of every value the index was ever given, and that join
 * carries two things the program does not have:
 *
 * <ul>
 *   <li><b>The values that are dead.</b> {@code index = 7; index = 2;} leaves the join at {@code
 *       [2, 7]}, so the rule asks whether the index can reach 7 -- and at the array access the
 *       index is 2. The join is over TIME, and the rule needs the answer over PATHS.
 *   <li><b>The arms that cannot run.</b> A condition the program has already decided leaves its arm
 *       alive in the analysis, because the branch reader only reads a comparison and not a
 *       conjunction of comparisons. So {@code if (index >= 0 && index < 4)} with an index of 7
 *       keeps the arm that the program cannot enter, and the access inside it is reported.
 * </ul>
 *
 * <p>Both are the same mistake: the rule asks a question the engine has already answered. The
 * engine knows the value of a variable at a point when every write that reaches that point put the
 * same constant there, and it knows a branch is decided when the comparison behind it is decided.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a compound condition that cannot hold leaves the arm it excludes unreported;
 *   <li>the same condition written the other way round is also unreported;
 *   <li>an index that was overwritten before the access is not reported;
 *   <li>an index that really is past the end is still reported;
 *   <li>two arms that write different indexes are still reported -- the join decides there, because
 *       the two paths disagree;
 *   <li>a compound condition that DOES hold keeps its arm, and the access inside it is reported;
 *   <li>a guard on one side only does not make the other side safe.
 * </ul>
 */
class ArrayBoundsDecidedConditionTest {

  private static final String OOB_RULE = "dfa-boundary-array-out-of-bounds";

  /** A compound condition whose second half cannot hold: the arm cannot run. */
  private static final String COMPOUND_GUARD_THAT_CANNOT_HOLD =
      """
      class CompoundGuardThatCannotHold {
        void go() {
          int[] data = new int[4];
          int index = 7;
          if (index >= 0 && index < 4) {
            data[index] = 1; // COMPOUND_SINK
          }
        }
      }
      """;

  /** The same condition written the other way round: the arm cannot run either. */
  private static final String COMPOUND_GUARD_REVERSED =
      """
      class CompoundGuardReversed {
        void go() {
          int[] data = new int[4];
          int index = 7;
          if (index < 4 && index >= 0) {
            data[index] = 1; // REVERSED_SINK
          }
        }
      }
      """;

  /** The index is overwritten before the access, so the value 7 is dead. */
  private static final String OVERWRITTEN_INDEX =
      """
      class OverwrittenIndex {
        void go() {
          int[] data = new int[4];
          int index = 7;
          index = 2;
          data[index] = 1; // OVERWRITTEN_SINK
        }
      }
      """;

  /** Nothing overwrites the index, so the access really is past the end. */
  private static final String THE_INDEX_THAT_IS_OUT_OF_BOUNDS =
      """
      class TheIndexThatIsOutOfBounds {
        void go() {
          int[] data = new int[4];
          int index = 7;
          data[index] = 1; // OUT_OF_BOUNDS_SINK
        }
      }
      """;

  /** Two arms write different indexes, so the paths disagree and the join decides. */
  private static final String TWO_ARMS_TWO_INDEXES =
      """
      class TwoArmsTwoIndexes {
        void go(boolean flag) {
          int[] data = new int[4];
          int index = 2;
          if (flag) {
            index = 7; // ARM_ASSIGN
          }
          data[index] = 1; // TWO_ARMS_SINK
        }
      }
      """;

  /** The compound condition holds, so the arm runs and the access inside it is real. */
  private static final String COMPOUND_GUARD_THAT_HOLDS =
      """
      class CompoundGuardThatHolds {
        void go() {
          int[] data = new int[4];
          int index = 2;
          if (index >= 0 && index < 4) {
            data[index + 5] = 1; // HOLDING_SINK
          }
        }
      }
      """;

  /** A guard on the lower side only: the index is still past the end. */
  private static final String GUARD_ON_ONE_SIDE_ONLY =
      """
      class GuardOnOneSideOnly {
        void go() {
          int[] data = new int[4];
          int index = 7;
          if (index >= 0) {
            data[index] = 1; // ONE_SIDE_SINK
          }
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aCompoundConditionThatCannotHoldLeavesItsArmUnreported() throws Exception {
    List<Finding> findings =
        scan(COMPOUND_GUARD_THAT_CANNOT_HOLD, "CompoundGuardThatCannotHold.java");

    assertThat(inFile(findings, OOB_RULE, "CompoundGuardThatCannotHold.java"))
        .as(
            "the index is 7, so the second half of the condition cannot hold -- the arm cannot run,"
                + " and the access inside it is not a finding")
        .isEmpty();
  }

  @Test
  void aCompoundConditionWrittenTheOtherWayRoundLeavesItsArmUnreported() throws Exception {
    List<Finding> findings = scan(COMPOUND_GUARD_REVERSED, "CompoundGuardReversed.java");

    assertThat(inFile(findings, OOB_RULE, "CompoundGuardReversed.java"))
        .as(
            "the order of the two halves does not change the answer -- the arm still cannot run,"
                + " so the access inside it is not a finding")
        .isEmpty();
  }

  @Test
  void anIndexThatWasOverwrittenIsNotReported() throws Exception {
    List<Finding> findings = scan(OVERWRITTEN_INDEX, "OverwrittenIndex.java");

    assertThat(inFile(findings, OOB_RULE, "OverwrittenIndex.java"))
        .as(
            "the index is 2 when the array is written to -- the 7 was overwritten before the"
                + " program got here, and a value that is no longer there is not a finding")
        .isEmpty();
  }

  @Test
  void anIndexThatIsReallyOutOfBoundsIsStillReported() throws Exception {
    List<Finding> findings =
        scan(THE_INDEX_THAT_IS_OUT_OF_BOUNDS, "TheIndexThatIsOutOfBounds.java");

    assertThat(inFile(findings, OOB_RULE, "TheIndexThatIsOutOfBounds.java"))
        .as("the array has four elements and the index is 7")
        .extracting(Finding::line)
        .containsExactly(lineOf(THE_INDEX_THAT_IS_OUT_OF_BOUNDS, "OUT_OF_BOUNDS_SINK"));
  }

  @Test
  void twoArmsThatWriteDifferentIndexesAreStillReported() throws Exception {
    List<Finding> findings = scan(TWO_ARMS_TWO_INDEXES, "TwoArmsTwoIndexes.java");

    assertThat(inFile(findings, OOB_RULE, "TwoArmsTwoIndexes.java"))
        .as(
            "one arm writes 7 and the other writes 2, so the value at the access is not known --"
                + " on the path where it is 7 the access is past the end")
        .extracting(Finding::line)
        .containsExactly(lineOf(TWO_ARMS_TWO_INDEXES, "TWO_ARMS_SINK"));
  }

  @Test
  void aCompoundConditionThatHoldsKeepsItsArm() throws Exception {
    List<Finding> findings = scan(COMPOUND_GUARD_THAT_HOLDS, "CompoundGuardThatHolds.java");

    assertThat(inFile(findings, OOB_RULE, "CompoundGuardThatHolds.java"))
        .as(
            "the index is 2, so both halves of the condition hold and the arm runs -- the access"
                + " inside it writes at 7, which is past the end of a four-element array")
        .extracting(Finding::line)
        .containsExactly(lineOf(COMPOUND_GUARD_THAT_HOLDS, "HOLDING_SINK"));
  }

  @Test
  void aGuardOnOneSideOnlyDoesNotMakeTheOtherSideSafe() throws Exception {
    List<Finding> findings = scan(GUARD_ON_ONE_SIDE_ONLY, "GuardOnOneSideOnly.java");

    assertThat(inFile(findings, OOB_RULE, "GuardOnOneSideOnly.java"))
        .as(
            "the guard proves the index is not negative, and says nothing about the other side --"
                + " the index is 7 and the array has four elements")
        .extracting(Finding::line)
        .containsExactly(lineOf(GUARD_ON_ONE_SIDE_ONLY, "ONE_SIDE_SINK"));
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
        new DfaEngine(base, List.of(new ArrayBoundsConstraintChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
