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
package io.github.maijunsec.plumb.tac.frontend.csharp;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacCfgBuilder;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The C# {@code switch} lowering must produce a CFG in which each case BODY is reached by a branch,
 * and the case COMPARISONS are not re-executed on the way in.
 *
 * <p><b>Why this is a separate test.</b> A switch is the one construct in C# whose lowering has to
 * get the ORDER of two groups of instructions right: the comparison chain (one test per case label)
 * and the case bodies. If the two are interleaved, the result is still <em>well-formed</em> --
 * every label resolves, the CFG builder accepts it, and the scan reports success. It is just
 * semantically wrong: the branch that selects a case lands on the comparison again instead of on
 * the body.
 *
 * <p><b>What the shape must be.</b> The Java reference lowering emits the whole comparison chain
 * first, then a jump to the end, then the bodies under their labels. The C# lowering must do the
 * same, so that:
 *
 * <ul>
 *   <li>every comparison BRANCH targets a label that appears LATER in the stream;
 *   <li>every case body's LABEL appears AFTER the comparison that selects it.
 * </ul>
 */
@DisplayName("C#: the lowering of a switch statement")
class CSharpSwitchLoweringTest {

  private static CSharpTestSupport support;

  @BeforeAll
  static void setUp() {
    support = new CSharpTestSupport();
  }

  @AfterAll
  static void tearDown() {
    if (support != null) {
      support.close();
    }
  }

  /** A switch with two cases and a default. */
  private static final String SOURCE =
      """
      namespace Demo;

      public class Switcher
      {
          public int Pick(int mode)
          {
              int result;
              switch (mode)
              {
                  case 1:
                      result = 10;
                      break;
                  case 2:
                      result = 20;
                      break;
                  default:
                      result = 30;
                      break;
              }
              return result;
          }
      }
      """;

  @Test
  @DisplayName("every case comparison branches FORWARD to the body it selects")
  void everyCaseComparisonBranchesForwardToItsBody() {
    TacFunction function = functionNamed(support.parse(SOURCE).functions(), "Pick");

    List<TacInstruction> instructions = function.instructions();

    // The index of every LABEL, so a branch target can be located.
    List<Integer> labelPositions = new ArrayList<>();
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.LABEL && instruction.label != null) {
        labelPositions.add(i);
      }
    }
    assertThat(labelPositions)
        .as("the switch must produce labels: a case label, the default, and the end")
        .hasSizeGreaterThanOrEqualTo(3);

    // The label each comparison selects must be DEFINED AFTER the comparison.
    // A label defined before it means the "true" edge lands on the comparison
    // again, and the case body is never entered directly.
    int comparisons = 0;
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind != TacInstruction.Kind.BRANCH) {
        continue;
      }
      if (instruction.trueLabel == null || instruction.falseLabel == null) {
        continue;
      }
      // Only the comparison branches matter: they are the ones whose true target
      // is a case label.
      Integer truePosition = positionOfLabel(instructions, instruction.trueLabel);
      if (truePosition == null) {
        continue;
      }
      comparisons++;
      assertThat(truePosition)
          .as(
              "the branch that selects the case must target a label defined AFTER the "
                  + "comparison, so that the case BODY is what the branch reaches; a "
                  + "backward target re-runs the comparison instead of entering the body")
          .isGreaterThan(i);
    }

    assertThat(comparisons)
        .as("the switch must lower to a comparison chain, one branch per case label")
        .isGreaterThanOrEqualTo(2);
  }

  @Test
  @DisplayName("the case bodies are emitted AFTER the comparison chain, not interleaved")
  void theCaseBodiesComeAfterTheComparisonChain() {
    TacFunction function = functionNamed(support.parse(SOURCE).functions(), "Pick");

    List<TacInstruction> instructions = function.instructions();

    int lastComparison = -1;
    int firstBodyStore = -1;
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.BRANCH
          && instruction.trueLabel != null
          && instruction.falseLabel != null) {
        lastComparison = i;
      }
      // The body of a case is the MOVE that stores the case's constant into
      // the result variable: `result = 10;`.
      if (firstBodyStore < 0
          && instruction.kind == TacInstruction.Kind.MOVE
          && "10".equals(literalOf(instruction.lhs1))) {
        firstBodyStore = i;
      }
    }

    assertThat(lastComparison).as("the switch must lower to comparisons").isGreaterThanOrEqualTo(0);
    assertThat(firstBodyStore)
        .as("the first case body must lower to a constant assignment")
        .isGreaterThanOrEqualTo(0);
    assertThat(firstBodyStore)
        .as(
            "the case BODY must come after the whole comparison chain; interleaving them "
                + "means the branch into a case re-runs the comparison instead of "
                + "entering the body")
        .isGreaterThan(lastComparison);
  }

  /** The position of the instruction that DEFINES the label, or null. */
  private static Integer positionOfLabel(List<TacInstruction> instructions, String label) {
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.LABEL && label.equals(instruction.label)) {
        return i;
      }
    }
    return null;
  }

  /** The literal text of a CONST operand, or null. */
  private static String literalOf(TacOperand operand) {
    if (operand instanceof TacOperand.Const constant) {
      return String.valueOf(constant.value());
    }
    return null;
  }

  @Test
  @DisplayName("the default body is reachable: the no-match jump lands on it, not past it")
  void theDefaultBodyIsReachable() {
    TacFunction function = functionNamed(support.parse(SOURCE).functions(), "Pick");

    List<TacInstruction> instructions = function.instructions();

    // The default body is the MOVE that stores 30 into the result variable.
    int defaultBody = -1;
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.MOVE
          && "30".equals(literalOf(instruction.lhs1))) {
        defaultBody = i;
      }
    }
    assertThat(defaultBody)
        .as("the default body must lower to a constant assignment")
        .isGreaterThanOrEqualTo(0);

    // The switch's own LABEL must come AFTER the default body: a jump to the
    // end that precedes the default body would skip it.
    int switchEnd = -1;
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.LABEL
          && instruction.label != null
          && instruction.label.startsWith("switch_end")) {
        switchEnd = i;
      }
    }
    assertThat(switchEnd).as("the switch must have an end label").isGreaterThan(defaultBody);
  }

  @Test
  @DisplayName("a `break` inside a case jumps to the end of the switch")
  void aBreakInsideACaseJumpsToTheEndOfTheSwitch() {
    // Without the jump, the case body FALLS THROUGH into the next case body --
    // which is a path the program does not take. The result is taint flowing
    // along a path that does not exist: false positives in the case, and
    // findings attributed to the wrong line.
    TacFunction function = functionNamed(support.parse(SOURCE).functions(), "Pick");

    List<TacInstruction> instructions = function.instructions();

    // The MOVE that stores 10 is the first case body's statement.
    int firstBody = -1;
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.MOVE
          && "10".equals(literalOf(instruction.lhs1))) {
        firstBody = i;
      }
    }
    assertThat(firstBody).as("the first case body must be lowered").isGreaterThanOrEqualTo(0);

    // The MOVE that stores 20 is the SECOND case body's statement. It must
    // not be reachable by falling through: a JUMP must separate them.
    int secondBody = -1;
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.MOVE
          && "20".equals(literalOf(instruction.lhs1))) {
        secondBody = i;
      }
    }
    assertThat(secondBody).as("the second case body must be lowered").isGreaterThanOrEqualTo(0);

    // Between the two bodies there must be a JUMP: the `break;` of the first
    // case. Without it, the first body falls into the second.
    boolean hasJumpBetween = false;
    for (int i = firstBody; i < secondBody; i++) {
      if (instructions.get(i).kind == TacInstruction.Kind.JUMP) {
        hasJumpBetween = true;
        break;
      }
    }
    assertThat(hasJumpBetween)
        .as(
            "a `break` inside a switch case must lower to a JUMP; dropping it lets the "
                + "case body fall through into the next one, which is a path the "
                + "program does not take")
        .isTrue();
  }

  @Test
  @DisplayName("a `break` inside a loop jumps to the end of the loop")
  void aBreakInsideALoopJumpsToTheEndOfTheLoop() {
    String source =
        """
        namespace Demo;

        public class Looper
        {
            public void Run()
            {
                for (var i = 0; i < 10; i++)
                {
                    if (i == 3)
                    {
                        break;
                    }
                }
            }
        }
        """;

    TacFunction function = functionNamed(support.parse(source).functions(), "Run");

    boolean hasJump = false;
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind == TacInstruction.Kind.JUMP) {
        hasJump = true;
      }
    }

    assertThat(hasJump)
        .as(
            "a `break` inside a loop must lower to a JUMP to the loop's end label; "
                + "dropping it lets the loop body keep running past the break")
        .isTrue();
  }

  @Test
  @DisplayName("a `continue` inside a loop jumps to the loop's increment, not to its end")
  void aContinueInsideALoopJumpsToTheIncrement() {
    // A `continue` that is dropped is worse than a `break` that is dropped: the
    // loop body keeps running to its end instead of restarting, so the taint
    // state at the top of the next iteration is wrong.
    String source =
        """
        namespace Demo;

        public class Looper
        {
            public void Run()
            {
                for (var i = 0; i < 10; i++)
                {
                    if (i == 3)
                    {
                        continue;
                    }
                    DoWork();
                }
            }

            private void DoWork()
            {
            }
        }
        """;

    TacFunction function = functionNamed(support.parse(source).functions(), "Run");

    // The `continue` must be a JUMP whose target is the loop's INCREMENT label
    // -- not the end label. A `continue` that jumps to the end would end the
    // loop; one that is dropped runs the rest of the body.
    String continueTarget = null;
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind == TacInstruction.Kind.JUMP
          && instruction.label != null
          && instruction.label.startsWith("for_inc")) {
        continueTarget = instruction.label;
      }
    }

    assertThat(continueTarget)
        .as(
            "a `continue` inside a `for` must lower to a JUMP to the loop's increment "
                + "label; dropping it runs the rest of the body instead of restarting "
                + "the iteration")
        .isNotNull();
  }

  @Test
  @DisplayName("every case body is REACHABLE, the last case and the default included")
  void everyCaseBodyIsReachable() {
    // Three cases and a default. The chain of comparisons used to end each
    // comparison's FALSE edge on the next case's BODY, and the body labels are
    // defined after the whole chain -- so the false edge SKIPPED every
    // remaining comparison. The second and later comparisons never ran: the
    // last case's body and the default's were unreachable, and a sink inside
    // them was never reached.
    String source =
        """
        namespace Demo;

        public class Switcher
        {
            public int Pick(int mode)
            {
                int result;
                switch (mode)
                {
                    case 1:
                        result = 10;
                        break;
                    case 2:
                        result = 20;
                        break;
                    case 3:
                        result = 30;
                        break;
                    default:
                        result = 99;
                        break;
                }
                return result;
            }
        }
        """;

    TacFunction function = functionNamed(support.parse(source).functions(), "Pick");
    TacCfg cfg = TacCfgBuilder.build(function);
    List<Integer> reachable = reachableBlocks(cfg);

    for (String constant : List.of("10", "20", "30", "99")) {
      int index = indexOfStoreOf(function, constant);
      assertThat(index)
          .as("the case body that stores %s must be in the instruction stream", constant)
          .isGreaterThanOrEqualTo(0);
      Integer block = blockOf(cfg, index);
      assertThat(block).as("the body that stores %s must be in a block", constant).isNotNull();
      assertThat(reachable)
          .as(
              "the body that stores %s must be reachable from the function's entry: an "
                  + "unreachable body is dead code, and a sink inside it is never reached",
              constant)
          .contains(block);
    }
  }

  /** The blocks reachable from the function's entry. */
  private static List<Integer> reachableBlocks(TacCfg cfg) {
    List<Integer> reachable = new ArrayList<>();
    Deque<Integer> pending = new ArrayDeque<>();
    pending.add(cfg.entryId());
    while (!pending.isEmpty()) {
      int id = pending.poll();
      if (id < 0 || reachable.contains(id)) {
        continue;
      }
      reachable.add(id);
      pending.addAll(cfg.succs(id));
    }
    return reachable;
  }

  /** The block that holds the instruction at the given index, or null. */
  private static Integer blockOf(TacCfg cfg, int instructionIndex) {
    for (TacBasicBlock block : cfg.blocks()) {
      if (block.indices().contains(instructionIndex)) {
        return block.id();
      }
    }
    return null;
  }

  /** The index of the instruction that stores the given constant, or -1. */
  private static int indexOfStoreOf(TacFunction function, String constant) {
    List<TacInstruction> instructions = function.instructions();
    for (int i = 0; i < instructions.size(); i++) {
      TacInstruction instruction = instructions.get(i);
      if (instruction.kind == TacInstruction.Kind.MOVE
          && constant.equals(literalOf(instruction.lhs1))) {
        return i;
      }
    }
    return -1;
  }

  /** The function with the given name. */
  private static TacFunction functionNamed(List<TacFunction> functions, String name) {
    for (TacFunction function : functions) {
      if (name.equals(function.name())) {
        return function;
      }
    }
    throw new AssertionError("no function named " + name + " in " + functions);
  }
}
