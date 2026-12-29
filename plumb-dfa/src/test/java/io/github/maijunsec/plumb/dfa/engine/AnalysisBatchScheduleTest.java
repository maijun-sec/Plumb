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
package io.github.maijunsec.plumb.dfa.engine;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.CommandInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.config.TuningConfig;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The batch size must not change the findings.
 *
 * <h2>What a batch is</h2>
 *
 * <p>A batch is a group of functions the forward walk analyses back to back. The whole-program
 * state -- the call graph, the points-to solution, the copy equivalence, the summary store, the
 * cross-function taint state -- belongs to the PROGRAM and is shared by every batch. So the batch
 * is a SCHEDULE and not a partition: it decides where the fixpoint boundary falls, and the fixpoint
 * boundary is where the queue of functions that have to be re-analysed is drained.
 *
 * <p>This is what turns "cut the corpus into chunks" from a thing that changes the answer into a
 * thing that only changes the schedule. A chunk boundary that was an analysis boundary would lose
 * the cross-file findings; a chunk boundary that is a scheduling boundary cannot, because the
 * program is still one program.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>The drain is a fixpoint step: it re-analyses the functions whose first walk ran before a fact
 * they needed was published. Running it more often has to converge to the same answer -- the drain
 * publishes facts of its own, and those facts can queue further re-analyses. If the batch size
 * changes the findings, then the analysis is not a fixpoint and this knob is a semantic knob
 * wearing a scheduling knob's name.
 *
 * <h2>The fixture</h2>
 *
 * <p>The program stores an attacker-controlled value into a shared field and reads it back in
 * another method. The walk visits the READER before the WRITER -- the reader is the callee, and the
 * walk is callee-first -- so the reader's first walk ran before the field carried any taint, and
 * the finding only exists because the re-analysis queue was drained. That is what makes the fixture
 * exercise the boundary this knob moves, rather than merely walking past it.
 */
class AnalysisBatchScheduleTest {

  @TempDir Path tmp;

  /** The batch sizes the same program is run with. Zero is "the whole program in one batch". */
  private static final List<Integer> BATCH_SIZES = List.of(0, 1, 2, 3, 1000);

  private static final String PROGRAM =
      """
      class BatchSchedule {
        static String stored;

        void entry(String userInput) throws Exception {
          stored = userInput;
          readBack();
        }

        void readBack() throws Exception {
          String value = stored;
          Runtime.getRuntime().exec(value);
        }
      }
      """;

  @Test
  @DisplayName("the batch size does not change the findings")
  void theBatchSizeDoesNotChangeTheFindings() throws Exception {
    Map<Integer, List<String>> byBatch = new LinkedHashMap<>();
    for (int batchSize : BATCH_SIZES) {
      byBatch.put(batchSize, run(batchSize));
    }
    List<String> reference = byBatch.get(BATCH_SIZES.get(0));
    assertThat(reference)
        .as(
            "the fixture must actually produce findings, or the comparison below is vacuous: two"
                + " empty lists are equal. The finding exists ONLY because the re-analysis queue"
                + " is drained: the walk visits the reader before the writer, so the reader's"
                + " first walk ran before the field carried any taint")
        .isNotEmpty();

    for (Map.Entry<Integer, List<String>> entry : byBatch.entrySet()) {
      assertThat(entry.getValue())
          .as(
              "batch size "
                  + entry.getKey()
                  + " must find exactly what batch size 0 finds; the batch is a schedule and the"
                  + " program is one program")
          .isEqualTo(reference);
    }
  }

  @Test
  @DisplayName("every copy of the tuning keeps the batch size")
  void everyCopyKeepsTheBatchSize() {
    TuningConfig base = ConfigLoader.loadFromClasspath().tuning();
    TuningConfig tuned = base.withAnalysisBatchSize(64);
    assertThat(tuned.analysisBatchSize()).isEqualTo(64);

    for (TuningConfig copy :
        List.of(
            tuned.withParallel(true),
            tuned.withPathSensitivity("full"),
            tuned.withContextDepth(2),
            tuned.withSummaryCacheSize(1234),
            tuned.withTaintCallerStringConcat(false))) {
      assertThat(copy.analysisBatchSize())
          .as("a copy that dropped the batch size would silently undo the other knob")
          .isEqualTo(64);
    }
  }

  @Test
  @DisplayName("a copy of the tuning does not drop the points-to policy")
  void aCopyDoesNotDropThePointsToPolicy() {
    TuningConfig base = ConfigLoader.loadFromClasspath().tuning();
    TuningConfig withPolicy =
        base.withPointsToPolicy(
            io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy.CONTEXT_INSENSITIVE);
    assertThat(withPolicy.pointsToPolicy()).isNotNull();

    for (TuningConfig copy :
        List.of(
            withPolicy.withParallel(true),
            withPolicy.withPathSensitivity("full"),
            withPolicy.withContextDepth(2),
            withPolicy.withSummaryCacheSize(1234),
            withPolicy.withTaintCallerStringConcat(false),
            withPolicy.withAnalysisBatchSize(8))) {
      assertThat(copy.pointsToPolicy())
          .as(
              "a copy that dropped the points-to policy would change the analysis behind the"
                  + " caller's back")
          .isEqualTo(withPolicy.pointsToPolicy());
    }
  }

  /** Runs the fixture with the given batch size and returns the findings, sorted. */
  private List<String> run(int batchSize) throws Exception {
    // The SAME file name every time: the finding carries the file it was found in, so a
    // per-run file name would make the comparison fail for a reason that has nothing to do
    // with the batch size.
    Path file = tmp.resolve("BatchSchedule.java");
    Files.writeString(file, PROGRAM);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig config =
        base.withTuning(base.tuning().withParallel(false).withAnalysisBatchSize(batchSize));
    FindingReporter reporter =
        new DfaEngine(config, List.of(new CommandInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<String> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      out.add(f.ruleId() + "@" + f.file() + ":" + f.line() + ":" + f.message());
    }
    out.sort(String::compareTo);
    return out;
  }
}
