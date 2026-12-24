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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.SqlInjectionChecker;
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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A taint label cannot grow without bound.
 *
 * <p><b>What was broken.</b> A label names where a taint came from, but it was also built by
 * JOINING the labels of the parts a value was made of, and a join copied both sides. A value
 * assembled from other tainted values therefore doubled its label at every level, and the growth
 * was exponential in the number of joins rather than linear in it.
 *
 * <p><b>What that cost.</b> The label is carried by the taint fact, by the flow summary and by the
 * flow steps, so an unbounded label is an unbounded FINDING. Measured on one PHP file: a single
 * finding carried a label of 17.8 MB (814,347 components, of which six were distinct), the report
 * for that one file was 425 MB, and the scan exhausted the heap and died before it could write a
 * single line of it.
 *
 * <p><b>What the bound must not do.</b> The bound is a statement about SIZE, not about soundness:
 * the finding has to still be there. A fix that dropped the taint when the label grew would pass a
 * size assertion and lose the vulnerability, so the end-to-end half asserts both.
 */
@DisplayName("Taint: a label cannot grow without bound")
class R1114TaintLabelBoundTest {

  /** The longest a label may be. */
  private static final int MAX = TaintedCheckerBase.MAX_TAINT_LABEL_LENGTH;

  // ------------------------------------------------------------------ the join itself

  @Test
  @DisplayName("a label that fits is joined the way it always was")
  void aLabelThatFitsIsJoinedTheWayItAlwaysWas() {
    assertThat(TaintedCheckerBase.joinTaintLabels("param:data", "input:readLine"))
        .as("a label that fits is byte-for-byte what it was")
        .isEqualTo("param:data+input:readLine");
  }

  @Test
  @DisplayName("a label that does not fit keeps its head and its tail")
  void aLabelThatDoesNotFitKeepsItsHeadAndItsTail() {
    String left = "param:" + "a".repeat(400);
    String right = "uninterpreted:" + "b".repeat(400);

    String joined = TaintedCheckerBase.joinTaintLabels(left, right);

    assertThat(joined.length()).as("the label is bounded").isLessThanOrEqualTo(MAX);
    assertThat(joined).as("the head is the origin, and it stays").startsWith("param:");
    assertThat(joined).as("the tail is the most recent hop, and it stays").endsWith("b".repeat(20));
    assertThat(joined).as("the reader is told that something was left out").contains("elided");
  }

  @Test
  @DisplayName("a label joined with itself stops growing")
  void aLabelJoinedWithItselfStopsGrowing() {
    // The shape that produced the 17.8 MB label: a value built from two copies of itself, again
    // and again. Without the bound the label doubles at every step, so twenty steps are a million
    // copies of the original.
    String label = "param:data";
    for (int step = 0; step < 40; step++) {
      label = TaintedCheckerBase.joinTaintLabels(label, label);
      assertThat(label.length()).as("step %s stays bounded", step).isLessThanOrEqualTo(MAX);
    }
  }

  @Test
  @DisplayName("every fact carries a bounded label")
  void everyFactCarriesABoundedLabel() {
    String huge = "param:" + "x".repeat(100_000);

    TaintFact fact = TaintedCheckerBase.factFor(null, huge);

    assertThat(fact.label().length()).as("the fact's label is bounded").isLessThanOrEqualTo(MAX);
    assertThat(fact.label()).as("the origin is still there").startsWith("param:");
  }

  // ------------------------------------------------------------------ end to end

  /**
   * A program whose tainted value is doubled into itself again and again.
   *
   * <p>Each assignment joins the value's own label with itself, which is the shape that made the
   * label grow without bound.
   */
  private static String doublingSource(int steps) {
    StringBuilder body = new StringBuilder();
    body.append("class LabelBound {\n");
    body.append("  void run(String userInput, java.sql.Statement st) throws Exception {\n");
    body.append("    String v = userInput;\n");
    for (int i = 0; i < steps; i++) {
      body.append("    v = v + v;\n");
    }
    body.append("    st.executeQuery(v);\n");
    body.append("  }\n");
    body.append("}\n");
    return body.toString();
  }

  @Test
  @DisplayName("a finding that is built from a doubling chain carries a bounded label")
  void aFindingThatIsBuiltFromADoublingChainCarriesABoundedLabel(@TempDir Path directory)
      throws Exception {
    // Eighteen doublings: without the bound the label would be a quarter of a million components
    // long, and the finding would carry every one of them.
    Path file = directory.resolve("LabelBound.java");
    Files.writeString(file, doublingSource(18));

    List<Finding> findings = scan(file);

    assertThat(findings).as("the sink is still reached").isNotEmpty();
    Finding finding = findings.get(0);
    assertThat(finding.ruleId()).as("it is the SQL rule").isEqualTo("dfa-taint-sql-injection");
    assertThat(finding.dataflowHead().length())
        .as("the finding's flow summary is bounded")
        .isLessThanOrEqualTo(MAX + 200);
    for (Finding f : findings) {
      for (io.github.maijunsec.plumb.reporter.FlowStep step : f.dataflowSteps()) {
        assertThat(step.toCanonicalString().length())
            .as("no step of the trace is unbounded")
            .isLessThanOrEqualTo(MAX + 400);
      }
    }
  }

  /**
   * Run the source through the Java front end, then through the engine.
   *
   * @param file the file to scan
   * @return the taint findings
   */
  private static List<Finding> scan(Path file) throws Exception {
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new SqlInjectionChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId().startsWith("dfa-taint-")) out.add(f);
    }
    return out;
  }
}
