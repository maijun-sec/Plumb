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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.FlowStep;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A taint source belongs to the file that read it.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>A merged program holds every file of a project in one analysis unit, and the store that tracks
 * where taint sits is program-wide: one slot per LOCATION, shared by every function of the run. A
 * location is named by an access path, and the path's root has to say which object it is.
 *
 * <p>When the engine cannot say which object a receiver holds, it falls back to the coarse root:
 * the receiver's VARIABLE NAME. A bare name is not a location in a program. {@code slot} is a
 * parameter of every method that takes one, and {@code t_t8} is a per-file counter, so every file
 * of a directory has one. A root that names only the variable therefore merges every file's {@code
 * slot} into a single slot, and the write one file makes is read back by another.
 *
 * <p>The consequence is not a wrong severity -- it is a finding that names the wrong SOURCE. The
 * reader's file reports the value the WRITER's file read, and its trace starts at the writer's
 * line. The engine is describing a program that does not exist.
 *
 * <h2>What the test pins</h2>
 *
 * <ul>
 *   <li>the reader's finding names the reader's own source, not the writer's -- the isolation;
 *   <li>the same flow inside ONE file still reaches the sink -- the fix does not cost a real
 *       finding.
 * </ul>
 *
 * <p>Both directions are needed: a fix that simply stopped tracking coarse locations would pass the
 * first and fail the second.
 */
@DisplayName("Python: a taint source never crosses from one file into another")
class CrossFileTaintSourceIsolationTest {

  private static final String RULE_ID = "dfa-taint-command-injection";

  /** The writer's own parameter: the value only the WRITER's file ever held. */
  private static final String WRITER_ONLY = "writerOnlyPayload";

  /** The file that writes an untrusted value into a slot. */
  private static final String WRITER =
      """
      def stash(slot, writerOnlyPayload):
          slot["quantity"] = writerOnlyPayload
      """;

  /** The file that reads a slot back and runs what it finds there. */
  private static final String READER =
      """
      import os


      def use(slot):
          for item in slot:
              os.system(item)
      """;

  /** The same flow inside ONE file: what the function writes is what it reads. */
  private static final String SELF_FLOW =
      """
      import os


      def use(slot, writerOnlyPayload):
          slot["quantity"] = writerOnlyPayload
          for item in slot:
              os.system(item)
      """;

  @TempDir Path tmp;

  /** The file a source is written to. */
  private Path write(String name, String source) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    return file;
  }

  /**
   * Run the engine over the sources and report the findings.
   *
   * <p>The engine is given ONE worker, so the order the files are analysed in is the order they are
   * listed in. The finding under test depends on the writer being analysed first, and a test that
   * depended on a race would be a test that passed for the wrong reason.
   *
   * @param sources the sources to analyse, in the order they are given
   * @return the findings of the command-injection rule
   */
  private List<Finding> run(String... sources) throws Exception {
    List<TacProgram> programs = new ArrayList<>();
    for (int i = 0; i < sources.length; i++) {
      Path file = write("module" + i + ".py", sources[i]);
      TacFrontend.ParseResult result = new PythonTacFrontend().parse(sources[i], file, null);
      assertThat(result.problems()).as("the source must lower without a problem").isEmpty();
      TacProgram program = new TacProgram(file, "module" + i);
      for (TacFunction function : result.functions()) {
        program.addFunction(function);
      }
      programs.add(program);
    }
    FindingReporter reporter =
        new DfaEngine(
                ConfigLoader.loadFromClasspath(),
                List.of(new CommandInjectionChecker()),
                "global",
                null)
            .runWithGlobalStore(programs, 1);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (RULE_ID.equals(f.ruleId())) {
        out.add(f);
      }
    }
    return out;
  }

  /** Everything the finding says about where the taint came from. */
  private static String traceTextOf(Finding finding) {
    StringBuilder sb = new StringBuilder();
    for (FlowStep step : finding.dataflowSteps()) {
      sb.append(step.role())
          .append(' ')
          .append(step.expr())
          .append(' ')
          .append(step.functionSig())
          .append('\n');
    }
    return sb.toString();
  }

  /**
   * The writer's source must not show up in the reader's finding.
   *
   * <p>The reader's own slot is a parameter, so the reader's finding exists either way. What
   * changes is WHICH source it names -- and a finding that names another file's source is a finding
   * about a program that does not exist.
   */
  @Test
  @DisplayName("a source read by one file does not become the source of another")
  void aSourceReadByOneFileDoesNotBecomeTheSourceOfAnother() throws Exception {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");

    List<Finding> findings = run(WRITER, READER);

    assertThat(findings)
        .as("the reader runs what its own slot holds, so the rule has something to say")
        .hasSize(1);
    Finding inReader = findings.get(0);
    assertThat(inReader.filePath()).as("the finding is the reader's").endsWith("module1.py");
    assertThat(traceTextOf(inReader))
        .as("the reader's finding must name the reader's own source")
        .doesNotContain(WRITER_ONLY);
  }

  /**
   * The same flow inside one file still reaches the sink.
   *
   * <p>This is the direction that keeps the fix honest. A fix that dropped the coarse location
   * altogether would pass the isolation case and lose this one.
   */
  @Test
  @DisplayName("a source a function reads and uses itself still reaches the sink")
  void aSourceAFunctionReadsAndUsesItselfStillReachesTheSink() throws Exception {
    assumeTrue(
        PythonRuntime.locate() != null,
        "the Python front end needs a Python 3 runtime on the PATH");

    List<Finding> findings = run(SELF_FLOW);

    assertThat(findings).as("the function runs the value it stored").hasSize(1);
    assertThat(traceTextOf(findings.get(0)))
        .as("the finding names the value the function itself stored")
        .contains(WRITER_ONLY);
  }
}
