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
package io.github.maijunsec.plumb.dfa.checkers.taint;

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
 * An index that is proven to be inside the array is an index that cannot leave it.
 *
 * <h2>What was wrong</h2>
 *
 * <p>This checker kept its OWN guard tracker and fed it in the order the engine walks the function.
 * The engine walks a function's blocks in reverse post-order, and that order visits a branch's
 * FALSE arm before the TRUE arm's terminator — so the tracker still held the true arm's guard while
 * the false arm was analysed.
 *
 * <p>That guard is what proves the index is inside the array:
 *
 * <pre>{@code
 * if (length >= 0 && length < data.length) {
 *   ...
 * } else {
 *   int bad = data[length];     // the bounds do NOT hold here
 * }
 * }</pre>
 *
 * <p>The bounds belong to the arm the branch tested, so the access in the else arm is an access
 * that can leave the array — and the rule that used the leaked guard said nothing about it.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>the access inside the guarded arm is not reported — the index is proven to be inside the
 *       array there;
 *   <li>the access in the sibling arm IS reported — the bounds do not hold there;
 *   <li>an access with no bounds at all is still reported.
 * </ul>
 *
 * <p>The first and the third are the controls: without them, "the rule stopped reporting" and "the
 * rule learned the guard" would be the same claim.
 */
class ArrayIndexBranchGuardScopeTest {

  private static final String INDEX_RULE = "dfa-taint-unchecked-array-index";

  /** The index is proven to be inside the array in the guarded arm. */
  private static final String GUARDED_ARM =
      """
      class GuardedArm {
        void go(int[] data, int length, boolean safe) {
          if (safe && length >= 0 && length < data.length) {
            int ok = data[length];
            System.out.println(ok);
          }
        }
      }
      """;

  /** The sibling arm has no bounds, so the access can leave the array. */
  private static final String SIBLING_ARM =
      """
      class SiblingArm {
        void go(int[] data, int length, boolean safe) {
          if (safe && length >= 0 && length < data.length) {
            System.out.println(length);
          } else {
            int bad = data[length];
            System.out.println(bad);
          }
        }
      }
      """;

  /** No bounds at all. */
  private static final String UNGUARDED =
      """
      class Unguarded {
        void go(int[] data, int length) {
          int bad = data[length];
          System.out.println(bad);
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void anIndexProvenInRangeIsNotReported() throws Exception {
    List<Finding> findings = scan(GUARDED_ARM, "GuardedArm.java");

    assertThat(inFile(findings, INDEX_RULE, "GuardedArm.java"))
        .as(
            "the branch proves 0 <= length < data.length, so the access cannot leave the array"
                + " there")
        .isEmpty();
  }

  @Test
  void theBoundsDoNotReachTheSiblingArm() throws Exception {
    List<Finding> findings = scan(SIBLING_ARM, "SiblingArm.java");

    assertThat(inFile(findings, INDEX_RULE, "SiblingArm.java"))
        .as(
            "the else arm is reached exactly when the bounds do NOT hold, and the index there can"
                + " be negative or past the end — the access must be reported")
        .hasSize(1);
  }

  @Test
  void anAccessWithNoBoundsIsStillReported() throws Exception {
    List<Finding> findings = scan(UNGUARDED, "Unguarded.java");

    assertThat(inFile(findings, INDEX_RULE, "Unguarded.java"))
        .as("nothing bounds the index, so the access can leave the array")
        .hasSize(1);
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
        new DfaEngine(base, List.of(new ArrayIndexChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    return new ArrayList<>(reporter.all());
  }
}
