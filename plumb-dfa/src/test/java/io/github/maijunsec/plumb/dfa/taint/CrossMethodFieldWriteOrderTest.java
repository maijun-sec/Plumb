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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Two writes to one field, in two functions: which one does the field hold?
 *
 * <h2>Why the order matters</h2>
 *
 * <p>A field holds one value, and the value it holds is the one the LAST write put there. Inside
 * one function the engine knows the order, so it applies the rule there. Across functions the
 * class-level tracker says only WHO wrote the field, and a read that found a clean write of its own
 * stopped there -- so the answer was "clean" whatever the order was.
 *
 * <p><b>What these two cases pin.</b> The two directions of the order, for the shape where the
 * reader calls the writer by name: a tainted write in a callee the reader calls AFTER its clean
 * write is the newer one and is reported; a clean write in the reader after the callee's tainted
 * write is the newer one and is not reported. The second case is the guard against the ordering
 * read over-reporting -- the reader's own write is the last write before the sink, so the sink sees
 * a literal.
 *
 * <p>The shape that NEEDED the ordering read -- a write in a closure the reader does not call by
 * name -- is pinned by {@link ScalaCaptureCellWriteOrderTest}, which is where the two sides of the
 * comparison differ.
 */
class CrossMethodFieldWriteOrderTest {

  /** The caller cleans the field first, then a callee writes a tainted value into it. */
  private static final String TAINTED_WRITE_AFTER_THE_CLEAN_ONE =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class TaintedAfterClean {
        private String value;
        void init() {
          this.value = "constant";
        }
        void poison(String userInput) {
          this.value = userInput;
        }
        public void use(Statement st, String userInput) throws SQLException {
          this.init();
          this.poison(userInput);
          st.executeQuery("SELECT * FROM t WHERE c = '" + this.value + "'");
        }
      }
      """;

  /** The caller writes a literal into the field after the callee's tainted write. */
  private static final String CLEAN_WRITE_AFTER_THE_TAINTED_ONE =
      """
      package mini;
      import java.sql.SQLException;
      import java.sql.Statement;
      public class CleanAfterTainted {
        private String value;
        void fill(String userInput) {
          this.value = userInput;
        }
        public void use(Statement st, String userInput) throws SQLException {
          this.fill(userInput);
          this.value = "constant";
          st.executeQuery("SELECT * FROM t WHERE c = '" + this.value + "'");
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aTaintedWriteInACalleeCalledAfterTheCleanWriteIsReported() throws Exception {
    String dir = "a" + uid();
    List<Finding> findings =
        scan(
            List.of(translate(dir + "/TaintedAfterClean.java", TAINTED_WRITE_AFTER_THE_CLEAN_ONE)));

    assertThat(inFile(findings, "TaintedAfterClean.java"))
        .as(
            "the callee that writes the tainted value runs after the call that cleaned the field,"
                + " so the field holds the tainted value -- the later write is the one the field"
                + " holds")
        .hasSize(1);
  }

  @Test
  void aCleanWriteAfterTheCalleesTaintedWriteIsNotReported() throws Exception {
    String dir = "b" + uid();
    List<Finding> findings =
        scan(
            List.of(translate(dir + "/CleanAfterTainted.java", CLEAN_WRITE_AFTER_THE_TAINTED_ONE)));

    assertThat(inFile(findings, "CleanAfterTainted.java"))
        .as(
            "the caller writes the literal after the callee wrote the tainted value, so the field"
                + " holds the literal -- the later write is the one the field holds")
        .isEmpty();
  }

  /** The findings a scan reported for one file of the program. */
  private static List<Finding> inFile(List<Finding> findings, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      if ((f.filePath() == null ? "" : f.filePath()).contains(fileName)) out.add(f);
    }
    return out;
  }

  private List<Finding> scan(List<TacProgram> programs) {
    // Mirror ScanRunner.runUnifiedCheckers' EngineConfig exactly, for the reason spelled out
    // in ContainerContentFollowsTheCallSiteTest: a different config would assert against a
    // configuration no user ever runs.
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds.registryWithBuiltins(),
            base.checkers(),
            base.cweMappings(),
            new io.github.maijunsec.plumb.dfa.config.TuningConfig(
                2,
                1000,
                1000,
                100,
                4,
                false,
                false,
                false,
                "full",
                "cwe_family",
                "sarif",
                false,
                0),
            base.receiverPassthroughPatterns());
    FindingReporter reporter =
        new DfaEngine(cfg, List.of(new SqlInjectionChecker()), "global", null)
            .runWithGlobalStore(programs, 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if ("dfa-taint-sql-injection".equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  private TacProgram translate(String relPath, String source) throws Exception {
    Path file = tmp.resolve(relPath);
    Files.createDirectories(file.getParent());
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    return new TacTranslator(ps).translate();
  }

  /** Per-call suffix so each test gets its own package, keeping @TempDir dirs independent. */
  private static String uid() {
    return java.util.UUID.randomUUID().toString().substring(0, 8);
  }
}
