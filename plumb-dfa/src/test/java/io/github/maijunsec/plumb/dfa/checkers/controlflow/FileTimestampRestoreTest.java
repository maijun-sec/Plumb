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
package io.github.maijunsec.plumb.dfa.checkers.controlflow;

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
 * A program that reads a file's last-modified time and writes a time derived from it back hides
 * when it changed the file (CWE-506).
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>reading the time and writing a derived value back is reported;
 *   <li>writing through a copy of the file variable is still the same file, so it is reported;
 *   <li>stamping the current time is not: nothing was hidden;
 *   <li>stamping a literal is not;
 *   <li>restoring one file's time onto ANOTHER file is not: this rule does not claim that shape;
 *   <li>reading in one function and writing in another is not -- the fact is per function.
 * </ul>
 */
class FileTimestampRestoreTest {

  @TempDir Path tmp;

  @Test
  void aTimeReadFromTheFileAndWrittenBackIsReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.io.File file = new java.io.File("C:\\\\test.txt");
                long lastModified = file.lastModified();
                java.io.FileOutputStream stream = new java.io.FileOutputStream(file);
                stream.write("a new line".getBytes("UTF-8"));
                file.setLastModified(lastModified - 10000L);
              }
            }
            """);

    assertThat(found).as("the modification does not show up in the file's metadata").hasSize(1);
    assertThat(found.get(0).cwe()).isEqualTo("CWE-506");
  }

  @Test
  void writingThroughACopyOfTheFileVariableIsStillTheSameFile() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.io.File file = new java.io.File("C:\\\\test.txt");
                long lastModified = file.lastModified();
                java.io.File same = file;
                same.setLastModified(lastModified);
              }
            }
            """);

    assertThat(found).as("the copy names the same file object").hasSize(1);
  }

  @Test
  void stampingTheCurrentTimeIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.io.File file = new java.io.File("C:\\\\test.txt");
                file.setLastModified(System.currentTimeMillis());
              }
            }
            """);

    assertThat(found).as("a touch helper hides nothing").isEmpty();
  }

  @Test
  void stampingALiteralIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.io.File file = new java.io.File("C:\\\\test.txt");
                file.setLastModified(0L);
              }
            }
            """);

    assertThat(found).as("nothing was read from the file, so nothing was restored").isEmpty();
  }

  @Test
  void restoringOneFilesTimeOntoAnotherIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.io.File source = new java.io.File("C:\\\\source.txt");
                java.io.File target = new java.io.File("C:\\\\target.txt");
                long lastModified = source.lastModified();
                target.setLastModified(lastModified);
              }
            }
            """);

    assertThat(found).as("this rule claims only the same-file shape").isEmpty();
  }

  @Test
  void aTimeReadInAnotherFunctionIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.io.File file = new java.io.File("C:\\\\test.txt");
                restore(file, read(file));
              }

              long read(java.io.File file) {
                return file.lastModified();
              }

              void restore(java.io.File file, long lastModified) {
                file.setLastModified(lastModified);
              }
            }
            """);

    assertThat(found)
        .as("the fact is per function; a cross-function version needs a summary")
        .isEmpty();
  }

  private List<Finding> scan(String source) throws Exception {
    Path file = tmp.resolve("Probe.java");
    Files.writeString(file, source);
    ParsedSource parsed = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(parsed).translate();
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new FileTimestampRestoreChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId() != null && f.ruleId().startsWith("dfa-controlflow-file-timestamp-restore")) {
        out.add(f);
      }
    }
    return out;
  }
}
