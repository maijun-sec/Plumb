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
 * A program that captures the screen and writes the picture out carries a capability nobody asked
 * for (CWE-506).
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a capture written to a file is reported;
 *   <li>a capture written to a stream is reported: the picture still leaves the process;
 *   <li>a capture that is only inspected is not: nothing was written out;
 *   <li>an image that was built in memory is not: it is not a capture;
 *   <li>a capture written in another function is not -- the fact is per function;
 *   <li>a capture that went through a field and came back is not -- the walk has no field state.
 * </ul>
 */
class ScreenCaptureToDiskTest {

  @TempDir Path tmp;

  @Test
  void aCaptureWrittenToAFileIsReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.awt.Robot robot = new java.awt.Robot();
                java.awt.image.BufferedImage shot =
                    robot.createScreenCapture(new java.awt.Rectangle(100, 100));
                javax.imageio.ImageIO.write(shot, "jpg", new java.io.File("C:/screen.jpg"));
              }
            }
            """);

    assertThat(found).as("the screen is captured and the picture is put on disk").hasSize(1);
    assertThat(found.get(0).cwe()).isEqualTo("CWE-506");
  }

  @Test
  void aCaptureWrittenToAStreamIsReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.awt.Robot robot = new java.awt.Robot();
                java.awt.image.BufferedImage shot =
                    robot.createScreenCapture(new java.awt.Rectangle(100, 100));
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                javax.imageio.ImageIO.write(shot, "png", out);
              }
            }
            """);

    assertThat(found).as("the picture still leaves the screen, only into memory first").hasSize(1);
  }

  @Test
  void aCaptureThatIsOnlyInspectedIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.awt.Robot robot = new java.awt.Robot();
                java.awt.image.BufferedImage shot =
                    robot.createScreenCapture(new java.awt.Rectangle(100, 100));
                System.out.println(shot.getWidth());
              }
            }
            """);

    assertThat(found).as("nothing was written out").isEmpty();
  }

  @Test
  void anImageBuiltInMemoryIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.awt.image.BufferedImage canvas =
                    new java.awt.image.BufferedImage(10, 10, java.awt.image.BufferedImage.TYPE_INT_RGB);
                javax.imageio.ImageIO.write(canvas, "png", new java.io.File("out.png"));
              }
            }
            """);

    assertThat(found).as("an image the program drew is ordinary image handling").isEmpty();
  }

  @Test
  void aCaptureWrittenInAnotherFunctionIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.awt.Robot robot = new java.awt.Robot();
                java.awt.image.BufferedImage shot =
                    robot.createScreenCapture(new java.awt.Rectangle(100, 100));
                save(shot);
              }

              void save(java.awt.image.BufferedImage image) throws Exception {
                javax.imageio.ImageIO.write(image, "jpg", new java.io.File("C:/screen.jpg"));
              }
            }
            """);

    assertThat(found)
        .as("the fact is per function; a cross-function version needs a summary")
        .isEmpty();
  }

  @Test
  void aCaptureThatCameBackFromAFieldIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              java.awt.image.BufferedImage last;

              void go() throws Exception {
                java.awt.Robot robot = new java.awt.Robot();
                this.last = robot.createScreenCapture(new java.awt.Rectangle(100, 100));
                javax.imageio.ImageIO.write(this.last, "jpg", new java.io.File("C:/screen.jpg"));
              }
            }
            """);

    assertThat(found)
        .as("the walk has no field state, so the capture is no longer known")
        .isEmpty();
  }

  private List<Finding> scan(String source) throws Exception {
    Path file = tmp.resolve("Probe.java");
    Files.writeString(file, source);
    ParsedSource parsed = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(parsed).translate();
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new ScreenCaptureToDiskChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId() != null && f.ruleId().startsWith("dfa-controlflow-screen-capture-to-disk")) {
        out.add(f);
      }
    }
    return out;
  }
}
