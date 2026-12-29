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
package io.github.maijunsec.plumb.main;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The scan configuration's scheduling knobs have to reach the engine.
 *
 * <p><b>What this pins.</b> Two knobs the SCAN owns: {@code performance.parallel}, which decides
 * whether the forward walk may use several threads, and {@code performance.batch_size}, which
 * decides where the fixpoint boundary of that walk falls. Both live in the engine's own {@code
 * tuning.yaml} on the classpath, and before they were read here a scan could not ask for either of
 * them -- the only way to reach them was to edit the resource inside the jar.
 *
 * <p>A knob that is declared but unreachable teaches that it works, so this test is what keeps the
 * declaration honest.
 */
class ScanSchedulingKnobsReachTheEngineTest {

  @Test
  @DisplayName("the scan configuration declares the analysis parallelism and the batch size")
  void theScanConfigurationCarriesBothKnobs() throws Exception {
    Path yaml =
        writeYaml(
            """
            inputs:
              - src/main/java
            performance:
              parallel: true
              batch_size: 64
            """);
    try {
      ScanConfig cfg = ConfigLoader.load(yaml);
      assertThat(cfg.parallelAnalysis).as("the analysis parallelism the scan declared").isTrue();
      assertThat(cfg.analysisBatchSize).as("the batch size the scan declared").isEqualTo(64);
    } finally {
      Files.deleteIfExists(yaml);
    }
  }

  @Test
  @DisplayName("the knobs the scan declared reach the engine's tuning")
  void theKnobsReachTheEngine() {
    ScanConfig cfg = new ScanConfig();
    cfg.parallelAnalysis = true;
    cfg.analysisBatchSize = 32;

    io.github.maijunsec.plumb.dfa.config.TuningConfig tuning =
        new ScanRunner(cfg).unifiedEngineConfig().tuning();

    assertThat(tuning.parallel()).as("the analysis parallelism the scan declared").isTrue();
    assertThat(tuning.analysisBatchSize()).as("the batch size the scan declared").isEqualTo(32);
  }

  @Test
  @DisplayName("a scan that says nothing keeps the whole program in one batch")
  void theDefaultIsOneBatch() {
    io.github.maijunsec.plumb.dfa.config.TuningConfig tuning =
        new ScanRunner(new ScanConfig()).unifiedEngineConfig().tuning();
    assertThat(tuning.analysisBatchSize())
        .as("zero means the whole program in one batch, which is the historical behaviour")
        .isZero();
  }

  private static Path writeYaml(String body) throws Exception {
    Path tmp = Files.createTempFile("scan-scheduling", ".yaml");
    Files.writeString(tmp, body);
    return tmp;
  }
}
